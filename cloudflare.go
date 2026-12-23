package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

func cfAPI() string { return env("CLOUDFLARE_API", "https://api.cloudflare.com/client/v4") }

type cfZone struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	NameServers []string `json:"name_servers"`
}

func cfCall(ctx context.Context, token, method, path string, in, out any) error {
	if token == "" {
		return errors.New("add a Cloudflare API token in Settings first")
	}
	var b bytes.Buffer
	if in != nil {
		json.NewEncoder(&b).Encode(in)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, cfAPI()+path, &b)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach Cloudflare: %w", err)
	}
	defer resp.Body.Close()
	var r struct {
		Success bool `json:"success"`
		Errors  []struct{ Message string }
		Result  json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return fmt.Errorf("Cloudflare replied with status %d", resp.StatusCode)
	}
	if !r.Success {
		if len(r.Errors) > 0 {
			return fmt.Errorf("Cloudflare refused: %s", r.Errors[0].Message)
		}
		return fmt.Errorf("Cloudflare refused with status %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

// cloudflareZones lists the domains a token can see, which also proves it works.
func cloudflareZones(ctx context.Context, token string) ([]string, error) {
	var zones []cfZone
	if err := cfCall(ctx, token, "GET", "/zones?per_page=50", nil, &zones); err != nil {
		return nil, err
	}
	names := []string{}
	for _, z := range zones {
		names = append(names, z.Name)
	}
	return names, nil
}

// cloudflareTXT publishes a TXT record, waits until the zone's own nameservers
// serve it, and returns a function that removes it.
func cloudflareTXT(ctx context.Context, token, name, value string) (func(), error) {
	var zone cfZone
	labels := strings.Split(name, ".")
	for i := 1; i < len(labels)-1 && zone.ID == ""; i++ {
		var found []cfZone
		if err := cfCall(ctx, token, "GET", "/zones?name="+url.QueryEscape(strings.Join(labels[i:], ".")), nil, &found); err != nil {
			return nil, err
		}
		if len(found) > 0 {
			zone = found[0]
		}
	}
	if zone.ID == "" {
		return nil, fmt.Errorf("the Cloudflare token can't see a zone for %s", strings.TrimPrefix(name, "_acme-challenge."))
	}
	var rec struct{ ID string }
	err := cfCall(ctx, token, "POST", "/zones/"+zone.ID+"/dns_records",
		map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 60}, &rec)
	if err != nil {
		return nil, err
	}
	undo := func() {
		cfCall(context.Background(), token, "DELETE", "/zones/"+zone.ID+"/dns_records/"+rec.ID, nil, nil)
	}
	deadline := time.Now().Add(90 * time.Second)
	for _, ns := range zone.NameServers {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ns, "53"))
		}}
		// If outbound DNS is blocked here this runs out and the authority decides.
		for time.Now().Before(deadline) {
			if txt, _ := r.LookupTXT(ctx, name+"."); slices.Contains(txt, value) {
				break
			}
			select {
			case <-ctx.Done():
				undo()
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	}
	return undo, nil
}
