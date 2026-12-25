package main

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Service passes a TCP port on to other servers, for things that aren't
// websites: databases, mail, SSH and so on.
type Service struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Status    string   `json:"status"` // live, off
	Groups    []string `json:"groups"`
	Port      int      `json:"port"`
	Allow     []string `json:"allow"`
	Idle      int      `json:"idle"`      // seconds a quiet connection is kept
	SendProxy bool     `json:"sendProxy"` // tell servers the visitor's address
	Pool      Pool     `json:"pool"`      // the website-only fields stay empty
}

// Ports opened by a location's extra configuration. HAProxy would accept the
// same port twice and split connections between the two.
var reBind = regexp.MustCompile(`(?m)^[ \t]*bind[ \t]+(\S+)`)

func bindsPort(cfg string, port int) bool {
	for _, m := range reBind.FindAllStringSubmatch(cfg, -1) {
		for _, a := range strings.Split(m[1], ",") {
			from, to, isRange := strings.Cut(a[strings.LastIndex(a, ":")+1:], "-")
			if !isRange {
				to = from
			}
			lo, err1 := strconv.Atoi(from)
			hi, err2 := strconv.Atoi(to)
			if err1 == nil && err2 == nil && lo <= port && port <= hi {
				return true
			}
		}
	}
	return false
}

func (st *State) servicesIn(group string) []Service {
	out := []Service{}
	for _, s := range st.Services {
		if slices.Contains(s.Groups, group) {
			out = append(out, s)
		}
	}
	return out
}

func (st *State) normalizeServices() error {
	if st.Services == nil {
		st.Services = []Service{}
	}
	ids, owner := map[string]bool{}, map[string]string{}
	for i := range st.Services {
		s := &st.Services[i]
		if err := s.normalize(); err != nil {
			if s.Name == "" {
				return err
			}
			return fmt.Errorf("%s: %w", s.Name, err)
		}
		if ids[s.ID] {
			return fmt.Errorf("two services share the ID %q", s.ID)
		}
		ids[s.ID] = true
		for _, id := range s.Groups {
			g := st.group(id)
			if g == nil {
				return fmt.Errorf("%s: location %q no longer exists", s.Name, id)
			}
			if s.Status == "off" {
				continue
			}
			key := fmt.Sprintf("%s %d", id, s.Port)
			switch {
			case s.Port == g.HTTPPort || s.Port == g.HTTPSPort:
				return fmt.Errorf("%s: port %d is used by the websites in %s", s.Name, s.Port, g.Name)
			case owner[key] != "":
				return fmt.Errorf("%s: port %d is already used by %s in %s", s.Name, s.Port, owner[key], g.Name)
			case bindsPort(g.ExtraSections, s.Port):
				return fmt.Errorf("%s: port %d is already used in the extra HAProxy configuration of %s", s.Name, s.Port, g.Name)
			}
			owner[key] = s.Name
		}
		if err := st.checkPlaces(s.Pool, s.Groups); err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
	}
	return nil
}

func (s *Service) normalize() error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" || len(s.Name) > 80 || hasControl(s.Name, false) {
		return fmt.Errorf("give the service a name of up to 80 characters")
	}
	if !reID.MatchString(s.ID) {
		return fmt.Errorf("service ID %q is not valid", s.ID)
	}
	if s.Status == "" {
		s.Status = "live"
	}
	if s.Status != "live" && s.Status != "off" {
		return fmt.Errorf("status %q is not valid", s.Status)
	}
	s.Groups = cleanList(s.Groups, false)
	if len(s.Groups) == 0 {
		return fmt.Errorf("choose at least one location")
	}
	if err := inRange(s.Port, 1, 65535, "the port"); err != nil {
		return err
	}
	s.Allow = cleanList(s.Allow, false)
	if err := checkNets(s.Allow, "Allowed addresses"); err != nil {
		return err
	}
	if s.Idle == 0 {
		s.Idle = 3600
	}
	if err := inRange(s.Idle, 1, 604800, "the idle time"); err != nil {
		return err
	}
	s.Pool.Sticky, s.Pool.HealthPath, s.Pool.HostHeader = false, "", ""
	for i := range s.Pool.Servers {
		s.Pool.Servers[i].TLS, s.Pool.Servers[i].TLSVerify = false, false
	}
	return s.Pool.normalize()
}

func renderService(w func(string, ...any), env RenderEnv, group string, s Service, ipv6, logs bool) {
	w("")
	w("# %s", s.Name)
	w("listen hadeck_tcp_%s", s.ID)
	w("    mode tcp")
	if ipv6 {
		w("    bind [::]:%d v4v6", s.Port)
	} else {
		w("    bind *:%d", s.Port)
	}
	if logs {
		w("    option tcplog")
	}
	w("    option tcpka")
	w("    timeout client %ds", s.Idle)
	w("    timeout server %ds", s.Idle)
	if len(s.Allow) > 0 {
		for _, c := range chunk(s.Allow, 20) {
			w("    acl allowed src %s", strings.Join(c, " "))
		}
		w("    tcp-request connection reject if !allowed")
	}
	w("    balance %s", s.Pool.Balance)
	writeCustom(w, s.Pool)
	w("    default-server check inter 5s fall 3 rise 2")
	for i, x := range s.Pool.Servers {
		if !x.at(group) {
			continue
		}
		line := serverLine(env, i, x)
		if s.SendProxy {
			line += " send-proxy-v2"
		}
		w("%s", line+serverState(x))
	}
}
