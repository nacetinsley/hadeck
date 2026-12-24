package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// acmeManager obtains and renews certificates using HTTP-01 challenges that
// HAProxy forwards to its handler.
type acmeManager struct {
	hub    *Hub
	mu     sync.Mutex
	tokens map[string]string
	state  map[string]*acmeAttempt // by site ID
	kick   chan struct{}
}

type acmeAttempt struct {
	Domains string    `json:"-"`
	Busy    bool      `json:"busy"`
	Error   string    `json:"error"`
	Next    time.Time `json:"next"`
}

func newAcme(hub *Hub) *acmeManager {
	return &acmeManager{hub: hub, tokens: map[string]string{}, state: map[string]*acmeAttempt{}, kick: make(chan struct{}, 1)}
}

func (m *acmeManager) wake() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func (m *acmeManager) snapshot() map[string]acmeAttempt {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]acmeAttempt{}
	for k, v := range m.state {
		out[k] = *v
	}
	return out
}

// retry forgets a failed attempt so the next pass tries again straight away.
func (m *acmeManager) retry(site string) {
	m.mu.Lock()
	if a := m.state[site]; a != nil && !a.Busy {
		delete(m.state, site)
	}
	m.mu.Unlock()
	m.wake()
}

func (m *acmeManager) loop() {
	for {
		m.pass()
		select {
		case <-m.kick:
		case <-time.After(time.Hour):
		}
	}
}

func (m *acmeManager) pass() {
	st, err := m.hub.store.load()
	if err != nil {
		return
	}
	// Work from what is in service, not from the draft.
	type want struct {
		site   Site
		set    Settings
		groups []string
		at     time.Time
	}
	wants := map[string]*want{}
	for _, g := range st.Groups {
		ap, err := m.hub.store.applied(g.ID)
		if err != nil || ap == nil {
			continue
		}
		for _, site := range ap.State.sitesIn(g.ID) {
			if !site.auto() || site.Status == "off" {
				continue
			}
			w := wants[site.ID]
			if w == nil {
				w = &want{}
				wants[site.ID] = w
			}
			w.groups = append(w.groups, g.ID)
			if ap.Time.After(w.at) {
				w.site, w.set, w.at = site, ap.State.Settings, ap.Time
			}
		}
	}
	certs := listCerts(m.hub.store.path("certs"))
	for id, w := range wants {
		if needsCert(w.site, certs) {
			key := w.site.TLS + " " + strings.Join(w.site.Domains, ",")
			m.mu.Lock()
			if a := m.state[id]; a != nil && a.Domains == key && time.Now().Before(a.Next) {
				m.mu.Unlock()
				continue
			}
			m.state[id] = &acmeAttempt{Domains: key, Busy: true}
			m.mu.Unlock()

			err := m.obtain(w.set, w.site, w.groups)
			m.mu.Lock()
			if err != nil {
				log.Printf("certificate for %s: %v", id, err)
				// Slow retries: certificate authorities lock out repeated failures.
				m.state[id] = &acmeAttempt{Domains: key, Error: err.Error(), Next: time.Now().Add(6 * time.Hour)}
			} else {
				log.Printf("certificate for %s issued", id)
				delete(m.state, id)
			}
			m.mu.Unlock()
			if err != nil {
				continue
			}
		} else {
			m.mu.Lock()
			delete(m.state, id) // an earlier failure no longer matters
			m.mu.Unlock()
		}
		for _, g := range w.groups {
			if err := m.hub.refreshAutoCert(g, id); err != nil {
				log.Printf("sending the certificate for %s to %s: %v", id, g, err)
			}
		}
	}
}

// needsCert: true when the site's automatic certificate is missing, misses a
// domain, or has less than a third of its life (at most 30 days) left.
func needsCert(site Site, certs []CertInfo) bool {
	for _, c := range certs {
		if c.ID != autoPrefix+site.ID {
			continue
		}
		for _, d := range site.Domains {
			if !slices.Contains(c.Domains, d) {
				return true
			}
		}
		return time.Until(c.Expires) < min(30*24*time.Hour, c.Expires.Sub(c.Issued)/3)
	}
	return true
}

func (m *acmeManager) accountKey() (crypto.Signer, error) {
	path := m.hub.store.path("acme-account.pem")
	if b, err := os.ReadFile(path); err == nil {
		if p, _ := pem.Decode(b); p != nil {
			return x509.ParseECPrivateKey(p.Bytes)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func (m *acmeManager) obtain(s Settings, site Site, groups []string) error {
	if !s.AcmeAgree {
		return errors.New("accept the certificate authority's terms in Settings, then apply")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	key, err := m.accountKey()
	if err != nil {
		return err
	}
	c := &acme.Client{Key: key, DirectoryURL: s.AcmeDirectory, UserAgent: "hadeck/" + version}
	acct := &acme.Account{}
	if s.AcmeEmail != "" {
		acct.Contact = []string{"mailto:" + s.AcmeEmail}
	}
	if _, err := c.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("registering with the certificate authority: %w", err)
	}
	order, err := c.AuthorizeOrder(ctx, acme.DomainIDs(site.Domains...))
	if err != nil {
		return err
	}
	for _, u := range order.AuthzURLs {
		if err := m.authorize(ctx, c, u, site.TLS, groups); err != nil {
			return err
		}
	}
	orderURI := order.URI
	if order, err = c.WaitOrder(ctx, orderURI); err != nil {
		return err
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: site.Domains}, certKey)
	if err != nil {
		return err
	}
	ders, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		// Some authorities finalize without repeating the order's address, which
		// the library needs to wait for the result. We know the address, so ask.
		done, werr := c.WaitOrder(ctx, orderURI)
		if werr != nil || done.CertURL == "" {
			return err
		}
		if ders, err = c.FetchCert(ctx, done.CertURL, true); err != nil {
			return err
		}
	}
	var out []byte
	for _, d := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	k, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return err
	}
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})...)
	return writeFile(m.hub.store.path("certs", autoPrefix+site.ID+".pem"), out, 0o600)
}

func (m *acmeManager) authorize(ctx context.Context, c *acme.Client, url, method string, groups []string) error {
	z, err := c.GetAuthorization(ctx, url)
	if err != nil {
		return err
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	kind := "http-01"
	if method == "acme-dns" {
		kind = "dns-01"
	}
	for _, ch := range z.Challenges {
		if ch.Type != kind {
			continue
		}
		hint := "Check that it points to this location and that port 80 is reachable from the internet."
		if kind == "http-01" {
			resp, err := c.HTTP01ChallengeResponse(ch.Token)
			if err != nil {
				return err
			}
			path := c.HTTP01ChallengePath(ch.Token)
			// Any machine at the location may receive the check, so all of them
			// get the answer first.
			m.setToken(path, resp)
			defer func() {
				m.setToken(path, "")
				m.hub.sendTokens(groups, m.allTokens())
			}()
			if m.hub.sendTokens(groups, m.allTokens()) == 0 {
				return errors.New("no machine at this website's locations is connected to answer the check")
			}
		} else {
			hint = "Check that its DNS is hosted on Cloudflare."
			value, err := c.DNS01ChallengeRecord(ch.Token)
			if err != nil {
				return err
			}
			undo, err := cloudflareTXT(ctx, m.hub.store.secrets().Cloudflare, "_acme-challenge."+z.Identifier.Value, value)
			if err != nil {
				return err
			}
			defer undo()
		}
		if _, err := c.Accept(ctx, ch); err != nil {
			return err
		}
		if _, err := c.WaitAuthorization(ctx, z.URI); err != nil {
			var ae *acme.AuthorizationError
			if errors.As(err, &ae) && len(ae.Errors) > 0 {
				return fmt.Errorf("%s could not be verified. %s (%v)", z.Identifier.Value, hint, ae.Errors[0])
			}
			return fmt.Errorf("%s: %w", z.Identifier.Value, err)
		}
		return nil
	}
	return fmt.Errorf("the certificate authority offered no %s challenge for %s", kind, z.Identifier.Value)
}

func (m *acmeManager) setToken(path, value string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if value == "" {
		delete(m.tokens, path)
	} else {
		m.tokens[path] = value
	}
}

func (m *acmeManager) allTokens() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.tokens)
}
