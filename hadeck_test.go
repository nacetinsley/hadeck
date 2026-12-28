package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Everything HAProxy's config gives a meaning to, in a page of the person's own.
const trickyPage = "<!doctype html>\r\n<title>Zur\u00fcck \"bald\"</title>\n\t<p style='x'>100% $HOME ${HOME} \\n \\x41 \\\" # {a} %[src] %% 'q' \\</p>\n\n<p>\u65e5\u672c\u8a9e</p> if { always_false }"

func srv(a string, p int) Server { return Server{Address: a, Port: p} }

func fullState() State {
	st := defaultState()
	st.Groups[0].TrustedProxies = []string{"10.0.0.0/8", "fd00::1"}
	st.Groups[0].UnknownHost = "site:blog"
	st.Groups[0].ClientCAs = newAuthority(nil, "Clients").pem
	st.Groups[0].HTTP3 = true
	st.Groups[0].ExtraSections = "listen mysql\n    mode tcp\n    bind 127.0.0.1:33060\n    server a 127.0.0.1:3306"
	st.Sites = []Site{
		{ID: "blog", Name: "Bob's \"blog\" # {x}", Domains: []string{"Blog.Example.com.", "www.example.com"}, TLS: "acme", RedirectHTTPS: true, HSTS: true,
			Headers: []Header{{On: "request", Action: "set", Name: "X-Api_Key", Value: `it's "100%" $HOME %[src] \ #`}, {On: "request", Action: "remove", Name: "X-Debug"}, {On: "response", Action: "set", Name: "X-Api_Key", Value: "x"}, {On: "response", Action: "remove", Name: "Server"}},
			Pool:    Pool{Servers: []Server{srv("127.0.0.1", 8001), {Address: "::1", Port: 8002, Backup: true, Weight: 5}}, HealthPath: "/health?x=1&y=2", Sticky: true},
			Paths: []Path{{Path: "/api/", Strip: true, Pool: Pool{Servers: []Server{{Address: "localhost", Port: 9443, TLS: true, TLSVerify: true}}}},
				{Path: "/api/v2.0", Pool: Pool{Servers: []Server{{Address: "10.1.1.1", Port: 443, TLS: true, Disabled: true}}, HostHeader: "in.example.com:8443", CustomLines: "http-request set-header X-A b"}}}},
		{ID: "wild", Name: "Wild", Domains: []string{"*.example.com"}, TLS: "cert", ClientCert: true, ErrorPage: trickyPage, Allow: []string{"192.168.0.0/16", "::1"}, Users: []User{{Name: "a.b@c", Password: "it's \"$HOME\" #1"}}, LimitRequests: 50, LimitSeconds: 10, Pool: Pool{Servers: []Server{srv("127.0.0.1", 8003)}, Balance: "leastconn"}},
		{ID: "old", Name: "Old", Domains: []string{"old.example.org"}, Kind: "redirect", RedirectTo: "https://blog.example.com/x?a=1", RedirectCode: 301},
		{ID: "keep", Name: "Keep", Domains: []string{"keep.example.org"}, Kind: "redirect", RedirectTo: "https://blog.example.com/", RedirectKeep: true},
		{ID: "down", Name: "Down", Domains: []string{"down.example.org"}, Status: "maintenance", MaintenancePage: trickyPage, Pool: Pool{Servers: []Server{srv("127.0.0.1", 1)}}},
		{ID: "off", Name: "Off", Domains: []string{"down.example.org"}, Status: "off", Pool: Pool{Servers: []Server{srv("127.0.0.1", 1)}}},
	}
	for i := range st.Sites {
		st.Sites[i].Groups = []string{"main"}
	}
	st.Services = []Service{
		{ID: "db", Name: "Bob's \"db\" # {x}", Groups: []string{"main"}, Port: 5432, Allow: []string{"192.168.0.0/16", "::1"}, Idle: 86400, SendProxy: true,
			Pool: Pool{Servers: []Server{srv("127.0.0.1", 5433), {Address: "::1", Port: 5434, Backup: true}, {Address: "localhost", Port: 5432, Disabled: true}}, Balance: "leastconn", CustomLines: "option pgsql-check user x"}},
		{ID: "ssh", Name: "SSH", Groups: []string{"main"}, Port: 2222, Pool: Pool{Servers: []Server{srv("localhost", 22)}}},
		{ID: "off", Name: "Off", Status: "off", Groups: []string{"main"}, Port: 80, Pool: Pool{Servers: []Server{srv("127.0.0.1", 1)}}},
	}
	return st
}

func testAgent(t *testing.T) *Agent {
	return newAgent(options{data: t.TempDir(), config: t.TempDir() + "/haproxy.cfg", mode: "none", bin: findHAProxy(), acmeAddr: "127.0.0.1:8405"})
}

func (a *Agent) bundle(st State, certs map[string]string) Bundle {
	return bundleFor(&Applied{State: st, Certs: certs}, "main", a.report().Env)
}

// Real HAProxy must accept what we generate.
func TestHAProxyAccepts(t *testing.T) {
	a := testAgent(t)
	if a.ctl.Bin == "" {
		t.Skip("haproxy not installed")
	}
	v, _ := exec.Command(a.ctl.Bin, "-v").Output()
	t.Log(strings.SplitN(string(v), "\n", 2)[0])
	many := defaultState()
	for i := 0; i < 90; i++ {
		many.Groups[0].TrustedProxies = append(many.Groups[0].TrustedProxies, "10.0."+string(rune('0'+i/10))+"."+string(rune('0'+i%10)))
	}
	for _, name := range []string{"empty", "full", "ipv6", "ports", "many", "log", "requests"} {
		st := fullState()
		switch name {
		case "empty":
			st = defaultState()
		case "ipv6":
			st.Groups[0].IPv6 = true
			st.Groups[0].UnknownHost = "drop"
			st.Groups[0].TrustedProxies = nil
		case "ports":
			st.Groups[0].HTTPPort, st.Groups[0].HTTPSPort = 8080, 9443
		case "many":
			st = many
		case "log", "requests":
			st.Groups[0].ExtraSections = ""
			st.Groups[0].Requests = name == "requests"
		}
		if err := st.normalize(); err != nil {
			t.Fatal(name, err)
		}
		pem, _ := selfSigned([]string{"*.example.com"}, 10)
		certs := map[string]string{"wildcard-example-com": string(pem)}
		env := a.report().Env
		env.LogTarget = "" // or HAProxy warns about the extra section, which has its own mode
		if name == "log" {
			env.LogTarget = "127.0.0.1:514 local0"
		}
		b := bundleFor(&Applied{State: st, Certs: certs}, "main", env)
		out, err := a.check(b)
		if err != nil || strings.Contains(out, "WARNING") {
			t.Errorf("%s: %v\n%s\n%s", name, err, out, b.Cfg)
		}
	}
}

func TestRejectsBadInput(t *testing.T) {
	cases := map[string]func(*State){
		"domain newline":   func(s *State) { s.Sites[0].Domains = []string{"a.com\nbackend x"} },
		"domain space":     func(s *State) { s.Sites[0].Domains = []string{"a.com }"} },
		"name newline":     func(s *State) { s.Sites[0].Name = "x\nglobal" },
		"server space":     func(s *State) { s.Sites[0].Pool.Servers[0].Address = "1.1.1.1 ssl" },
		"server zone":      func(s *State) { s.Sites[0].Pool.Servers[0].Address = "fe80::1%x y" },
		"path quote":       func(s *State) { s.Sites[0].Paths[0].Path = "/a'b" },
		"health space":     func(s *State) { s.Sites[0].Pool.HealthPath = "/a b" },
		"host header":      func(s *State) { s.Sites[0].Pool.HostHeader = "a b" },
		"allow":            func(s *State) { s.Sites[0].Allow = []string{"1.1.1.1 }"} },
		"service port":     func(s *State) { s.Services[0].Port = 70000 },
		"service on web":   func(s *State) { s.Services[0].Port = 443 },
		"service twice":    func(s *State) { s.Services[1].Port = 5432 },
		"service in extra": func(s *State) { s.Services[0].Port = 33060 },
		"service range":    func(s *State) { s.Groups[0].ExtraSections = "listen x\n\tbind :80,[::]:5400-5500 v4v6" },
		"service name":     func(s *State) { s.Services[0].Name = "x\nglobal" },
		"service allow":    func(s *State) { s.Services[0].Allow = []string{"1.1.1.1 }"} },
		"service custom":   func(s *State) { s.Services[0].Pool.CustomLines = "backend x" },
		"service server":   func(s *State) { s.Services[0].Pool.Servers = nil },
		"service location": func(s *State) { s.Services[0].Groups = []string{"nope"} },
		"user name":        func(s *State) { s.Sites[0].Users = []User{{Name: "a b", Password: "longenough"}} },
		"user twice":       func(s *State) { s.Sites[1].Users = append(s.Sites[1].Users, s.Sites[1].Users[0]) },
		"no password":      func(s *State) { s.Sites[0].Users = []User{{Name: "a"}} },
		"short password":   func(s *State) { s.Sites[0].Users = []User{{Name: "a", Password: "short"}} },
		"hash newline":     func(s *State) { s.Sites[0].Users = []User{{Name: "a", Hash: "$6$x\nglobal"}} },
		"negative limit":   func(s *State) { s.Sites[0].LimitRequests, s.Sites[0].LimitSeconds = -1, 10 },
		"limit no period":  func(s *State) { s.Sites[0].LimitRequests = 5 },
		"allow zone":       func(s *State) { s.Sites[0].Allow = []string{"fe80::1%a b"} },
		"custom section":   func(s *State) { s.Sites[0].Pool.CustomLines = "http-reuse safe\n  backend x" },
		"custom quoted":    func(s *State) { s.Sites[0].Pool.CustomLines = `"global"` },
		"redirect format":  func(s *State) { s.Sites[2].RedirectTo = "https://a/%[env(X)]" },
		"redirect scheme":  func(s *State) { s.Sites[2].RedirectTo = "javascript:alert(1)" },
		"duplicate domain": func(s *State) { s.Sites[1].Domains = []string{"www.example.com"} },
		"acme wildcard":    func(s *State) { s.Sites[0].Domains = []string{"*.a.com"} },
		"bad id":           func(s *State) { s.Sites[0].ID = "../x" },
		"unknown site":     func(s *State) { s.Groups[0].UnknownHost = "site:nope" },
		"same ports":       func(s *State) { s.Groups[0].HTTPSPort = 80 },
		"no servers":       func(s *State) { s.Sites[0].Pool.Servers = nil },
		"acme http":        func(s *State) { s.Settings.AcmeDirectory = "http://x" },
		"trusted":          func(s *State) { s.Groups[0].TrustedProxies = []string{"x"} },
		"header name": func(s *State) {
			s.Sites[0].Headers = []Header{{On: "response", Action: "set", Name: "X-A: b\r\nX-C", Value: "d"}}
		},
		"header space": func(s *State) { s.Sites[0].Headers = []Header{{On: "response", Action: "remove", Name: "X-A if"}} },
		"header newline": func(s *State) {
			s.Sites[0].Headers = []Header{{On: "response", Action: "set", Name: "X-A", Value: "b\nglobal"}}
		},
		"header no value": func(s *State) { s.Sites[0].Headers = []Header{{On: "request", Action: "set", Name: "X-A", Value: " "}} },
		"header twice": func(s *State) {
			s.Sites[0].Headers = []Header{{On: "request", Action: "set", Name: "X-A", Value: "b"}, {On: "request", Action: "remove", Name: "x-a"}}
		},
		"header framing": func(s *State) {
			s.Sites[0].Headers = []Header{{On: "response", Action: "remove", Name: "Content-Length"}}
		},
		"header host": func(s *State) {
			s.Sites[0].Headers = []Header{{On: "request", Action: "set", Name: "HOST", Value: "x"}}
		},
		"header where": func(s *State) {
			s.Sites[0].Headers = []Header{{On: "frontend", Action: "set", Name: "X-A", Value: "x"}}
		},
		"header action":     func(s *State) { s.Sites[0].Headers = []Header{{On: "request", Action: "add", Name: "X-A", Value: "x"}} },
		"client cert plain": func(s *State) { s.Sites[1].TLS = "off" },
		"client cert no ca": func(s *State) { s.Groups[0].ClientCAs = " " },
		"ca with key": func(s *State) {
			b, _ := selfSigned([]string{"x"}, 1)
			s.Groups[0].ClientCAs = string(b)
		},
		"ca is a visitor": func(s *State) {
			c := newAuthority(nil, "CA").issue(nil, "ann", 1)
			s.Groups[0].ClientCAs = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}))
		},
		"ca garbage":    func(s *State) { s.Groups[0].ClientCAs = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----" },
		"ca not pem":    func(s *State) { s.Groups[0].ClientCAs = "my authority" },
		"page control":  func(s *State) { s.Sites[0].MaintenancePage = "<p>a\x00b" },
		"page not text": func(s *State) { s.Sites[0].ErrorPage = "<p>\xff\xfe" },
		"page too long": func(s *State) { s.Sites[0].ErrorPage = strings.Repeat("x", maxPage+1) },
	}
	for name, f := range cases {
		st := fullState()
		f(&st)
		if err := st.normalize(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	st := fullState()
	if err := st.normalize(); err != nil {
		t.Error(err)
	}
}

func freePort(t *testing.T) *net.TCPAddr {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr)
}

// startHAProxy runs a real HAProxy with cfg until the test ends, and returns
// what it prints.
func startHAProxy(t *testing.T, cfg string) *bytes.Buffer {
	bin := findHAProxy()
	if bin == "" {
		t.Skip("haproxy not installed")
	}
	file := filepath.Join(t.TempDir(), "haproxy.cfg")
	if err := os.WriteFile(file, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-db", "-f", file)
	out := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return out
}

// serve does that, and returns a way to ask it for a page as a visitor would.
func serve(t *testing.T, cfg string, addr *net.TCPAddr, headers map[string]string) func(host, path string) (*http.Response, string) {
	out := startHAProxy(t, cfg)
	return func(host, path string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+addr.String()+path, nil)
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		var res *http.Response
		var err error
		for i := 0; i < 50; i++ {
			if res, err = http.DefaultClient.Do(req); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("%v\n%s\n%s", err, out, cfg)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
}

// Visitors must get a page of the person's own exactly as it was typed, and
// whole, from a real HAProxy.
func TestOwnPages(t *testing.T) {
	st, addr := defaultState(), freePort(t)
	st.Groups[0].HTTPPort, st.Groups[0].HTTPSPort = addr.Port, 1
	long := strings.Repeat("\u00e9\"$\\\n", maxPage/6)
	none := Pool{Servers: []Server{{Address: "127.0.0.1", Port: 1, Disabled: true}}}
	st.Sites = []Site{
		{ID: "down", Name: "Down", Domains: []string{"down.test"}, Status: "maintenance", MaintenancePage: trickyPage, Pool: none},
		{ID: "long", Name: "Long", Domains: []string{"long.test"}, Status: "maintenance", MaintenancePage: long, Pool: none},
		{ID: "moved", Name: "Moved", Domains: []string{"moved.test"}, Status: "maintenance", Kind: "redirect", RedirectTo: "https://example.com", MaintenancePage: "<p>moving", ErrorPage: "<p>unused"},
		{ID: "plain", Name: "Plain", Domains: []string{"plain.test"}, Status: "maintenance", Pool: none},
		{ID: "dead", Name: "Dead", Domains: []string{"dead.test"}, ErrorPage: long, Pool: none,
			Paths: []Path{{Path: "/own", Pool: Pool{Servers: none.Servers, CustomLines: "http-error status 503 content-type text/plain string path hdr Cache-Control no-store"}}}},
		{ID: "usual", Name: "Usual", Domains: []string{"usual.test"}, Pool: none},
	}
	for i := range st.Sites {
		st.Sites[i].Groups = []string{"main"}
	}
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	if st.Sites[2].ErrorPage != "" {
		t.Error("a redirect kept an error page it can't show")
	}
	get := serve(t, render(st, "main", "", RenderEnv{}), addr, nil)
	typed := strings.ReplaceAll(trickyPage, "\r\n", "\n")
	for _, c := range []struct{ host, path, want, kind string }{
		{"down.test", "/", typed, "text/html; charset=utf-8"},
		{"long.test", "/", strings.TrimSpace(long), "text/html; charset=utf-8"},
		{"moved.test", "/", "<p>moving", "text/html; charset=utf-8"},
		{"dead.test", "/", strings.TrimSpace(long), "text/html; charset=utf-8"},
		{"dead.test", "/own/x", "path", "text/plain"}, // the path's own directives come later, and win
	} {
		res, body := get(c.host, c.path)
		if res.StatusCode != 503 || body != c.want || res.Header.Get("Content-Type") != c.kind || res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s%s: %d %q %q, %d bytes for %d:\n%.300q", c.host, c.path, res.StatusCode, res.Header.Get("Content-Type"), res.Header.Get("Cache-Control"), len(body), len(c.want), body)
		}
	}
	if _, body := get("plain.test", "/"); !strings.Contains(body, "<h1>Down for maintenance</h1>") {
		t.Errorf("hadeck's own maintenance page: %q", body)
	}
	if res, body := get("usual.test", "/"); res.StatusCode != 503 || !strings.Contains(body, "No server is available") {
		t.Errorf("HAProxy's own error: %d %q", res.StatusCode, body)
	}
}

// Headers from the form must arrive exactly as typed, at the servers and at
// visitors, through a real HAProxy.
func TestHeaders(t *testing.T) {
	var got http.Header
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Server", "secret/1.0")
		w.Header().Set("X-Frame-Options", "ALLOWALL")
		w.Header().Set("X-Kept", "yes")
	}))
	defer back.Close()
	to := back.Listener.Addr().(*net.TCPAddr)
	st, addr := defaultState(), freePort(t)
	st.Groups[0].HTTPPort, st.Groups[0].HTTPSPort = addr.Port, 1
	const tricky = `it's "100%" $HOME %[src] %ci \ # {x}  é`
	live := Pool{Servers: []Server{srv("127.0.0.1", to.Port)}}
	none := Pool{Servers: []Server{{Address: "127.0.0.1", Port: 1, Disabled: true}}}
	st.Sites = []Site{
		{ID: "a", Name: "A", Groups: []string{"main"}, Domains: []string{"a.test"}, Pool: live, ErrorPage: "<p>sorry",
			Paths: []Path{{Path: "/deep", Pool: live}, {Path: "/gone", Pool: none}},
			Headers: []Header{
				{On: "request", Action: "set", Name: "X-Api-Key", Value: " " + tricky + " "},
				{On: "request", Action: "set", Name: "Accept-Language", Value: "de"},
				{On: "request", Action: "remove", Name: "X-Debug", Value: "ignored"},
				{On: "response", Action: "set", Name: "X-Frame-Options", Value: "DENY"},
				{On: "response", Action: "set", Name: "X-Note", Value: tricky},
				{On: "response", Action: "remove", Name: "Server"},
			}},
		{ID: "b", Name: "B", Groups: []string{"main"}, Domains: []string{"b.test"}, Pool: live},
		{ID: "c", Name: "C", Groups: []string{"main"}, Domains: []string{"c.test"}, Kind: "redirect", RedirectTo: "https://example.com", Headers: []Header{{On: "response", Action: "set", Name: "X-A", Value: "b"}}},
	}
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	if st.Sites[1].Headers != nil || st.Sites[2].Headers != nil {
		t.Error("a redirect kept headers it can't send, or a website without any looks changed")
	}
	get := serve(t, render(st, "main", "", RenderEnv{}), addr, map[string]string{"X-Debug": "1", "Accept-Language": "en", "X-Other": "stays"})
	for _, path := range []string{"/", "/deep/x"} {
		res, _ := get("a.test", path)
		if got.Get("X-Api-Key") != tricky || got.Get("Accept-Language") != "de" || len(got.Values("Accept-Language")) != 1 || got.Get("X-Debug") != "" || got.Get("X-Other") != "stays" {
			t.Errorf("%s: the server got %q", path, got)
		}
		h := res.Header
		if h.Get("X-Frame-Options") != "DENY" || len(h.Values("X-Frame-Options")) != 1 || h.Get("X-Note") != tricky || h.Get("Server") != "" || h.Get("X-Kept") != "yes" {
			t.Errorf("%s: the visitor got %q", path, h)
		}
	}
	if res, body := get("a.test", "/gone"); res.StatusCode != 503 || body != "<p>sorry" || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("HAProxy's own answer: %d %q %q", res.StatusCode, body, res.Header)
	}
	// Other websites on the same listener are left alone.
	res, _ := get("b.test", "/")
	if got.Get("X-Api-Key") != "" || got.Get("X-Debug") != "1" || got.Get("Accept-Language") != "en" || res.Header.Get("X-Frame-Options") != "ALLOWALL" || res.Header.Get("Server") != "secret/1.0" {
		t.Errorf("another website: the server got %q, the visitor %q", got, res.Header)
	}
}

// authority makes a certificate authority for client certificates, and issue
// signs one with it that is valid for the given number of days from today, or
// was until that many days ago.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newAuthority(t *testing.T, name string) authority {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return authority{c, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (a authority) issue(t *testing.T, name string, days int) *tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().AddDate(0, 0, -30), NotAfter: time.Now().AddDate(0, 0, days),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, key.Public(), a.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Only visitors with a certificate from the location's authorities get into a
// website that asks for one, however they connect, and the other websites on
// the same port stay open to everyone.
func TestClientCertificates(t *testing.T) {
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "in") }))
	defer back.Close()
	ours, second, theirs := newAuthority(t, "Ours"), newAuthority(t, "Second"), newAuthority(t, "Theirs")
	dir := t.TempDir()
	env := RenderEnv{CertDir: filepath.Join(dir, "certs"), DefaultCert: filepath.Join(dir, "certs", "_default.pem"), ClientCADir: filepath.Join(dir, "client-ca")}
	os.MkdirAll(env.CertDir, 0o700)
	if err := ensureSelfSigned(env.DefaultCert, []string{"secret.test", "open.test"}); err != nil {
		t.Fatal(err)
	}
	web, webs := freePort(t), freePort(t)
	st := defaultState()
	st.Groups[0].HTTPPort, st.Groups[0].HTTPSPort = web.Port, webs.Port
	st.Groups[0].ClientCAs = "\n" + ours.pem + "junk between\n" + second.pem + ours.pem
	pool := Pool{Servers: []Server{srv("127.0.0.1", back.Listener.Addr().(*net.TCPAddr).Port)}}
	st.Sites = []Site{
		{ID: "secret", Name: "Secret", Groups: []string{"main"}, Domains: []string{"secret.test"}, TLS: "cert", ClientCert: true, Pool: pool},
		{ID: "open", Name: "Open", Groups: []string{"main"}, Domains: []string{"open.test"}, TLS: "cert", Pool: pool},
	}
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	ca := clientCAFor(st, "main")
	if ca != ours.pem+second.pem {
		t.Fatalf("the authorities weren't tidied:\n%s", ca)
	}
	if err := writeCA(env.ClientCADir, ca); err != nil {
		t.Fatal(err)
	}
	cfg := render(st, "main", "", env)
	out := startHAProxy(t, cfg)

	// visitor is one browser: it keeps its TLS sessions, and opens a new
	// connection for every request so that later ones resume the first.
	visitor := func(cert *tls.Certificate, max uint16) func(sni, host string) (int, string, bool) {
		conf := &tls.Config{InsecureSkipVerify: true, MaxVersion: max, ClientSessionCache: tls.NewLRUClientSessionCache(8),
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if cert == nil {
					return &tls.Certificate{}, nil
				}
				return cert, nil
			}}
		return func(sni, host string) (int, string, bool) {
			t.Helper()
			c := conf.Clone()
			c.ServerName = sni
			// One session for every name, as a browser may do when one certificate covers them.
			c.ClientSessionCache = sameSession{conf.ClientSessionCache}
			cl := &http.Client{Transport: &http.Transport{TLSClientConfig: c, DisableKeepAlives: true}}
			req, _ := http.NewRequest("GET", "https://"+webs.String()+"/", nil)
			req.Host = host
			var res *http.Response
			var err error
			for i := 0; i < 50; i++ {
				if res, err = cl.Do(req); err == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if err != nil {
				t.Fatalf("%v\n%s\n%s", err, out, cfg)
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			return res.StatusCode, string(b), res.TLS.DidResume
		}
	}
	const needs, refused = "This website needs a client certificate.", "Your client certificate was not accepted."
	resumed := false
	for _, c := range []struct {
		who  string
		cert *tls.Certificate
		want string
	}{
		{"nobody", nil, needs},
		{"ours", ours.issue(t, "ann", 1), "in"},
		{"the second authority's", second.issue(t, "bob", 1), "in"},
		{"expired", ours.issue(t, "old", -1), refused},
		{"another authority's", theirs.issue(t, "eve", 1), refused},
	} {
		// The same answer three ways: on a first connection, on one that
		// resumes it, and on one that resumes a visit to the open website.
		for _, first := range []string{"secret.test", "open.test", "secret.test TLS 1.2", "open.test TLS 1.2"} {
			get := visitor(c.cert, 0)
			if name, old := strings.CutSuffix(first, " TLS 1.2"); old {
				first, get = name, visitor(c.cert, tls.VersionTLS12)
			}
			if code, body, _ := get(first, first); first == "open.test" && (code != 200 || body != "in") {
				t.Errorf("%s at the open website: %d %q", c.who, code, body)
			}
			for i := 0; i < 2; i++ {
				code, body, again := get("secret.test", "secret.test")
				resumed = resumed || again
				if (code == 200) != (c.want == "in") || !strings.HasPrefix(body, c.want) {
					t.Errorf("%s, after %s, visit %d, resumed %v: %d %q", c.who, first, i+1, again, code, body)
				}
			}
			// Naming the open website to TLS and the secret one to HTTP gets no further.
			if code, body, _ := get("open.test", "secret.test"); (code == 200) != (c.want == "in") {
				t.Errorf("%s, connected as open.test: %d %q", c.who, code, body)
			}
		}
	}
	if !resumed {
		t.Error("no connection was resumed, so that wasn't tested")
	}
	req, _ := http.NewRequest("GET", "http://"+web.String()+"/", nil)
	req.Host = "secret.test"
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != 403 {
		t.Errorf("without HTTPS: %v %v", res, err)
	}

	// Without a website that asks, nothing changes for the machines.
	st.Sites[0].ClientCert = false
	if plain := render(st, "main", "", env); strings.Contains(plain, "ca-file") || strings.Contains(plain, "ssl_c_") || clientCAFor(st, "main") != "" {
		t.Errorf("client certificates are asked for though no website needs them:\n%s", plain)
	}
}

// sameSession keeps one TLS session whatever name the server goes by.
type sameSession struct{ tls.ClientSessionCache }

func (s sameSession) Get(string) (*tls.ClientSessionState, bool) {
	return s.ClientSessionCache.Get("x")
}
func (s sameSession) Put(_ string, cs *tls.ClientSessionState) { s.ClientSessionCache.Put("x", cs) }

// HTTP/3 is only configured where HAProxy can serve it, and changes nothing
// while it is turned off.
func TestHTTP3(t *testing.T) {
	st := fullState()
	st.Groups[0].HTTP3 = false
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	env := stdEnv
	off := render(st, "main", "", env)
	st.Groups[0].HTTP3 = true
	for quic, want := range map[string]bool{"": false, "no": false, "yes": true, "limited": true} {
		env.QUIC = quic
		cfg := render(st, "main", "", env)
		certs := "ssl crt '/var/lib/hadeck-agent/certs/_default.pem' crt '/var/lib/hadeck-agent/certs' alpn h3 ca-file '/var/lib/hadeck-agent/client-ca/"
		if got := strings.Contains(cfg, "\n    bind quic4@*:443 "+certs) && strings.Contains(cfg, `set-header Alt-Svc 'h3=":443"; ma=86400' if { ssl_fc }`); got != want {
			t.Errorf("HAProxy with QUIC %q: HTTP/3 is %v\n%s", quic, got, cfg)
		}
		if strings.Contains(cfg, "\n    limited-quic\n") != (quic == "limited") || strings.Contains(cfg, "quic6@") {
			t.Errorf("HAProxy with QUIC %q:\n%s", quic, cfg)
		}
		if !want && cfg != off {
			t.Errorf("HAProxy with QUIC %q gets another config than with HTTP/3 turned off", quic)
		}
	}
	env.QUIC = "yes"
	st.Groups[0].IPv6, st.Groups[0].HTTPSPort = true, 8443
	cfg := render(st, "main", "", env)
	if !strings.Contains(cfg, "\n    bind quic4@*:8443 ssl ") || !strings.Contains(cfg, "\n    bind quic6@[::]:8443 v6only ssl ") || !strings.Contains(cfg, `'h3=":8443"; ma=86400'`) {
		t.Errorf("IPv6 and another port:\n%s", cfg)
	}
	for i := range st.Sites {
		st.Sites[i].TLS, st.Sites[i].ClientCert = "off", false
	}
	if cfg := render(st, "main", "", env); strings.Contains(cfg, "quic") || strings.Contains(cfg, "Alt-Svc") {
		t.Errorf("HTTP/3 without any HTTPS website:\n%s", cfg)
	}
	// The draft must count as changed when only this is turned on.
	a, b := fullState(), fullState()
	b.Groups[0].HTTP3 = false
	a.normalize()
	b.normalize()
	if render(a, "main", "", stdEnv) == render(b, "main", "", stdEnv) {
		t.Error("turning HTTP/3 on doesn't show as a change to apply")
	}
}

// Whether HAProxy can serve HTTP/3 depends on how it was built, so it is asked.
func TestHTTP3Detection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	dir := t.TempDir()
	for build, want := range map[string]string{"yes": "yes", "limited": "limited", "none": "no", "odd": "no"} {
		bin := filepath.Join(dir, "haproxy-"+build)
		script := `#!/bin/sh
case "$1" in
-vv) echo "HAProxy version 2.6.12-1+deb12u2 2025/01/01 - https://haproxy.org/"; echo "Feature list : +EPOLL FEATURES +SSL";;
-c) if [ BUILD = yes ] || { [ BUILD = limited ] && grep -q limited-quic "$3"; }; then echo "Configuration file is valid"; exit 0; fi
    echo "[NOTICE]   (1) : haproxy version is 2.6.12"
    echo "[ALERT]    (1) : config : parsing [$3:8] : 'bind' : unknown protocol family 'quic4'"
    echo "[ALERT]    (1) : config : Fatal errors found in configuration."
    exit 1;;
esac
`
		features := "-QUIC"
		if build != "none" {
			features = "+QUIC +QUIC_OPENSSL_COMPAT"
		}
		script = strings.ReplaceAll(strings.ReplaceAll(script, "BUILD", build), "FEATURES", features)
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		c := &Control{Bin: bin}
		is, why := c.quic(dir, "/x.pem")
		if is != want || (is == "no") != (why != "") {
			t.Errorf("%s: %q %q", build, is, why)
		}
		switch build {
		case "none":
			if !strings.Contains(why, "HAProxy 2.6.12 on this machine was built without QUIC") {
				t.Error(why)
			}
		case "odd":
			if why != "HAProxy 2.6.12 on this machine doesn't accept an HTTP/3 listener: 'bind' : unknown protocol family 'quic4'" {
				t.Error(why)
			}
		}
		// A program that is replaced, as when HAProxy is upgraded, is asked again.
		if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if is, _ := c.quic(dir, "/x.pem"); is != "yes" {
			t.Errorf("%s: after HAProxy was replaced by one that can: %q", build, is)
		}
	}
	if is, why := (&Control{}).quic(dir, "/x.pem"); is != "no" || !strings.Contains(why, "can't find the haproxy program") {
		t.Error("without HAProxy:", is, why)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.cfg")); len(left) != 0 {
		t.Error("the trial configuration was left behind")
	}
}

func TestPasswordHash(t *testing.T) {
	st := fullState()
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	u := st.Sites[1].Users[0]
	if u.Password != "" || !reHash.MatchString(u.Hash) {
		t.Errorf("password wasn't replaced by its hash: %+v", u)
	}
	if err := st.normalize(); err != nil || st.Sites[1].Users[0] != u {
		t.Error("saving again changed the password")
	}
	if bcrypt.CompareHashAndPassword([]byte(u.Hash), []byte(fullState().Sites[1].Users[0].Password)) != nil {
		t.Error("the hash is for another password")
	}
	// Passwords saved by older versions keep working.
	old := User{Name: "old", Hash: "$6$rounds=1000$ab$PjG1Vkf5LHNL84dByLtuSYjVz6Hy575FC7tz8wX4DtJ2WMsZQu0/miZCNEiAa8uwa8QG5xPQJgcyUioQ0Ac/G/"}
	st.Sites[1].Users[0] = old
	if err := st.normalize(); err != nil || st.Sites[1].Users[0] != old {
		t.Error("an older password was refused or changed", err)
	}
	st.Sites[1].Users[0].Password = strings.Repeat("x", 73)
	if st.normalize() == nil {
		t.Error("accepted a password bcrypt can't hold")
	}
}

func TestPinnedClient(t *testing.T) {
	serve := func(names ...string) (*httptest.Server, string, *int) {
		b, err := selfSigned(names, 0) // expired: only the fingerprint counts
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(b, b)
		if err != nil {
			t.Fatal(err)
		}
		n := new(int)
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			*n++
			w.Write(b)
		}))
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		s.StartTLS()
		t.Cleanup(s.Close)
		sum := sha256.Sum256(pair.Certificate[0])
		return s, hex.EncodeToString(sum[:]), n
	}
	right, print, n := serve("hadeck-controller")
	cl := pinnedClient(print)
	for range 2 {
		resp, err := cl.Post(right.URL+"/x", "text/plain", strings.NewReader("hello"))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "hello" {
			t.Errorf("got %q", b)
		}
	}
	if *n != 2 {
		t.Errorf("%d requests arrived, want 2", *n)
	}
	// The same name with another key, before and after the right one is known.
	wrong, _, n := serve("hadeck-controller")
	for _, c := range []*http.Client{cl, pinnedClient(print)} {
		if resp, err := c.Post(wrong.URL, "text/plain", strings.NewReader("secret")); err == nil {
			resp.Body.Close()
			t.Error("trusted another certificate")
		}
	}
	if *n != 0 {
		t.Error("something was sent to the wrong controller")
	}
}
func TestCertUpload(t *testing.T) {
	dir := t.TempDir()
	a, _ := selfSigned([]string{"*.a.com", "a.com"}, 10)
	b, _ := selfSigned([]string{"b.com"}, 10)
	id, err := saveUploaded(dir, string(a), "")
	if err != nil || id != "wildcard-a-com" {
		t.Fatal(id, err)
	}
	if l := listCerts(dir); len(l) != 1 || len(l[0].Domains) != 2 {
		t.Fatal(l)
	}
	cert := string(a[:strings.Index(string(a), "-----BEGIN PRIVATE")])
	key := string(b[strings.Index(string(b), "-----BEGIN PRIVATE"):])
	if _, err := saveUploaded(dir, cert, key); err == nil {
		t.Error("mismatched key accepted")
	}
	if _, err := saveUploaded(dir, cert, ""); err == nil {
		t.Error("missing key accepted")
	}
	old, _ := selfSigned([]string{"c.com"}, -1)
	if _, err := saveUploaded(dir, string(old), ""); err == nil {
		t.Error("expired certificate accepted")
	}
}

func TestPasswordAndSetup(t *testing.T) {
	s, _ := openStore(t.TempDir())
	if !s.needsSetup() {
		t.Fatal("should need setup")
	}
	c1, _ := s.setupCode()
	c2, _ := s.setupCode()
	if c1 != c2 || len(c1) != 19 {
		t.Fatal(c1, c2)
	}
	if s.setPassword("short") == nil {
		t.Error("short password accepted")
	}
	if err := s.setPassword("correct horse"); err != nil {
		t.Fatal(err)
	}
	if s.needsSetup() || !s.checkPassword("correct horse") || s.checkPassword("wrong horse!") {
		t.Error("password check is wrong")
	}
}

func TestTakeoverAndRollback(t *testing.T) {
	a := testAgent(t)
	os.WriteFile(a.ctl.Config, []byte("global\n"), 0o644)
	one := a.bundle(defaultState(), nil)
	if _, err := a.apply(one, false); err == nil {
		t.Fatal("overwrote a foreign config without asking")
	}
	if _, err := a.apply(one, true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadDir(a.path("backups")); len(b) != 1 {
		t.Error("no backup of the foreign config")
	}
	if k, _ := a.diskState(); k != "ours" {
		t.Fatal(k)
	}
	if err := a.rollback("other"); err != nil {
		t.Fatal(err)
	}
	if k, _ := a.diskState(); k != "ours" {
		t.Error("rolled back a config that wasn't in place")
	}
	pem, _ := selfSigned([]string{"x.com"}, 10)
	st := defaultState()
	st.Groups[0].MaxConn = 99
	two := a.bundle(st, map[string]string{"x-com": string(pem)})
	if _, err := a.apply(two, false); err != nil {
		t.Fatal(err)
	}
	if len(a.readCerts()) != 1 {
		t.Error("certificate missing")
	}
	if err := a.rollback(two.ID); err != nil {
		t.Fatal(err)
	}
	if r := a.report(); r.Running != one.ID || len(a.readCerts()) != 0 {
		t.Error("rollback did not restore the first config", r.Running)
	}
	f, _ := os.OpenFile(a.ctl.Config, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("# edit\n")
	f.Close()
	if _, err := a.apply(two, false); err == nil {
		t.Error("overwrote an outside edit without asking")
	}
	two.Cfg += "#"
	if _, err := a.apply(two, true); err == nil {
		t.Error("accepted a damaged bundle")
	}
}

// The authorities for client certificates travel with the config that names
// them, and a machine notices when they are changed behind its back.
func TestClientAuthoritiesFollowTheConfig(t *testing.T) {
	a := testAgent(t)
	without := defaultState()
	without.Groups[0].ClientCAs = newAuthority(t, "First").pem
	without.Sites = []Site{{ID: "x", Name: "X", Groups: []string{"main"}, Domains: []string{"x.com"}, TLS: "cert", Pool: Pool{Servers: []Server{srv("127.0.0.1", 1)}}}}
	with := without
	with.Sites = []Site{without.Sites[0]}
	with.Sites[0].ClientCert = true
	other := with
	other.Groups = []Group{with.Groups[0]}
	other.Groups[0].ClientCAs += newAuthority(t, "Second").pem
	for _, st := range []*State{&without, &with, &other} {
		if err := st.normalize(); err != nil {
			t.Fatal(err)
		}
	}
	plain, first, second := a.bundle(without, nil), a.bundle(with, nil), a.bundle(other, nil)
	if plain.ClientCA != "" || first.ClientCA == "" || first.ID == second.ID || first.ID == plain.ID {
		t.Fatal("the config doesn't follow the authorities", plain.ClientCA != "", first.ID, second.ID)
	}
	kept := func() string { return readCA(a.path("client-ca")) }
	for _, b := range []Bundle{plain, first, second} {
		if _, err := a.apply(b, false); err != nil {
			t.Fatal(err)
		}
		if k, _ := a.diskState(); k != "ours" || kept() != b.ClientCA {
			t.Fatal("after applying:", k, kept() == b.ClientCA)
		}
	}
	if err := a.rollback(second.ID); err != nil {
		t.Fatal(err)
	}
	if r := a.report(); r.Running != first.ID || r.Disk != "ours" || kept() != first.ClientCA {
		t.Error("rollback did not restore the first authorities", r.Running, r.Disk)
	}
	file := filepath.Join(a.path("client-ca"), caFile(first.ClientCA))
	os.WriteFile(file, []byte(second.ClientCA), 0o600)
	if k, _ := a.diskState(); k != "modified" {
		t.Error("swapped authorities went unnoticed:", k)
	}
	os.WriteFile(file, []byte(first.ClientCA), 0o600)
	swapped := second
	swapped.ClientCA = first.ClientCA
	if _, err := a.apply(swapped, false); err == nil {
		t.Error("accepted a config with other authorities than it names")
	}
	if _, err := a.apply(plain, false); err != nil || kept() != "" {
		t.Error("the authorities stayed after the last website that needs them:", err)
	}
}

func TestCertsOnlyGoWhereNeeded(t *testing.T) {
	s, _ := openStore(t.TempDir())
	for _, n := range []string{"*.a.com", "b.com", "unused.com"} {
		pem, _ := selfSigned([]string{n}, 10)
		if _, err := saveUploaded(s.path("certs"), string(pem), ""); err != nil {
			t.Fatal(err)
		}
	}
	st := defaultState()
	st.Groups = append(st.Groups, newGroup("office", "Office"))
	pool := Pool{Servers: []Server{srv("127.0.0.1", 1)}}
	st.Sites = []Site{
		{ID: "a", Name: "a", Groups: []string{"main"}, Domains: []string{"x.a.com"}, TLS: "cert", Pool: pool},
		{ID: "b", Name: "b", Groups: []string{"office"}, Domains: []string{"b.com"}, TLS: "cert", Pool: pool},
	}
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	m, _ := s.certsFor(st, "main")
	o, _ := s.certsFor(st, "office")
	if len(m) != 1 || m["wildcard-a-com"] == "" || len(o) != 1 || o["b-com"] == "" {
		t.Error(len(m), len(o))
	}
	for _, c := range []struct {
		n, d string
		ok   bool
	}{{"*.a.com", "x.a.com", true}, {"*.a.com", "a.com", false}, {"*.a.com", "x.y.a.com", false}, {"*.a.com", "*.a.com", true}, {"a.com", "*.a.com", false}, {"*.com", "*.com.com", false}} {
		if covers(c.n, c.d) != c.ok {
			t.Error(c)
		}
	}
}

func releaseFile(ver, name, content, sum string) []byte {
	if sum == "" {
		s := sha256.Sum256([]byte(content))
		sum = hex.EncodeToString(s[:])
	}
	sums := sum + "  " + name + "\n"
	return tarred([2]string{"VERSION", ver + "\n"}, [2]string{"SHA256SUMS", sums}, [2]string{name, content}, [2]string{"SIGNATURE", testSignature(ver, sums)})
}

func tarred(files ...[2]string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for _, f := range files {
		w.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg})
		w.Write([]byte(f[1]))
	}
	w.Close()
	gz.Close()
	return b.Bytes()
}

func TestReleases(t *testing.T) {
	s, _ := openStore(t.TempDir())
	h, _ := newHub(s)
	good := releaseFile("1.10.0", "hadeck-linux-amd64", "x", "")
	for name, b := range map[string][]byte{
		"junk":         []byte("junk"),
		"cut short":    good[:len(good)/2],
		"bad checksum": releaseFile("1.0.0", "hadeck-linux-amd64", "x", strings.Repeat("0", 64)),
		"bad version":  releaseFile("latest", "hadeck-linux-amd64", "x", ""),
		"path escape":  releaseFile("1.0.0", "../hadeck-linux-amd64", "x", ""),
	} {
		if _, err := h.storeRelease(bytes.NewReader(b)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if h.release() != nil {
		t.Error("a refused release was kept")
	}

	auth := ""
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/repos/" + defaultRepo + "/releases/latest":
			if auth != "Bearer tok" {
				w.WriteHeader(404)
				return
			}
			fmt.Fprintf(w, `{"tag_name":"v1.10.0","assets":[{"name":"SHA256SUMS","url":"x"},{"name":"hadeck-1.10.0.tar.gz","url":"%s/file"}]}`, srv.URL)
		case "/file":
			w.Write(good)
		}
	}))
	defer srv.Close()
	t.Setenv("HADECK_GITHUB_API", srv.URL)
	ctx := context.Background()
	h.checkGitHub(ctx)
	if u := h.updateState(); !strings.Contains(u.Error, "needs a token") {
		t.Error(u.Error)
	}
	s.editSecrets(func(x *Secrets) { x.GitHub = "tok" })
	h.checkGitHub(ctx)
	if u := h.updateState(); u.Error != "" || u.Latest != "1.10.0" {
		t.Error(u)
	}
	if err := h.downloadLatest(ctx); err != nil || h.release().Version != "1.10.0" {
		t.Error(err)
	}
	for _, c := range []struct {
		a, b string
		ok   bool
	}{{"1.10.0", "1.9.9", true}, {"1.0.0", "1.0.0", false}, {"0.9.0", "1.0.0", false}, {"2.0.0", "dev", false}, {"", "1.0.0", false}} {
		if newer(c.a, c.b) != c.ok {
			t.Error(c)
		}
	}
}

// FreeBSD's service would otherwise wait for HAProxy forever.
func TestDaemonOnlyOnFreeBSD(t *testing.T) {
	for mode, want := range map[string]bool{"rcd": true, "systemd": false, "openrc": false, "supervise": false} {
		c := &Control{Mode: mode}
		if got := strings.Contains(render(defaultState(), "main", "", c.env("/c", "127.0.0.1:1")), "\n    daemon\n"); got != want {
			t.Errorf("%s: daemon is %v", mode, got)
		}
	}
}

// A machine that crashes and returns must not leave a change hanging.
func TestLostJobIsSentAgain(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHub(store)
	if err != nil {
		t.Fatal(err)
	}
	h.machines["m"] = &Machine{ID: "m", Group: "main", KeyHash: hashKey("k")}
	h.link("m").report, h.link("m").seen = &Report{}, time.Now()
	srv := httptest.NewServer(h.agentRoutes())
	defer srv.Close()
	call := func(path string, in, out any, wait time.Duration) int {
		b, _ := json.Marshal(in)
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		r, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+path, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer m.k")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}
	for _, kind := range []string{"apply", "update"} {
		done := make(chan error, 1)
		go func() {
			_, err := h.do("m", Job{Kind: kind}, 10*time.Second)
			done <- err
		}()
		var first, second, third Job
		call("/agent/poll", nil, &first, 5*time.Second) // and then the machine crashes
		call("/agent/poll", nil, &second, 500*time.Millisecond)
		call("/agent/poll", nil, &third, 500*time.Millisecond)
		if first.ID == "" || (second.ID == first.ID) != (kind == "apply") || third.ID != "" {
			t.Errorf("%s: sent as %q, %q, %q", kind, first.ID, second.ID, third.ID)
		}
		call("/agent/result/"+first.ID, Result{OK: true}, nil, 5*time.Second)
		if err := <-done; err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

func TestNamesStayInTheirFolder(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"../secrets", "a/b", "..", "", "A"} {
		if _, err := store.applied(id); err == nil {
			t.Errorf("read a file for %q", id)
		}
		if store.setApplied(id, Applied{}) == nil {
			t.Errorf("wrote a file for %q", id)
		}
	}
	for _, id := range []string{"../secrets", "auto_../x", "a/b", ""} {
		if writeCert(store.path("certs"), id, nil) == nil {
			t.Errorf("wrote a certificate for %q", id)
		}
		if store.recordVersion(Version{ID: id}) == nil {
			t.Errorf("wrote a version for %q", id)
		}
	}
	h, err := newHub(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.programFor("x/../../", "y"); err == nil || !strings.Contains(err.Error(), "valid program name") {
		t.Error(err)
	}
	if a, err := store.applied("main"); a != nil || err != nil {
		t.Error("a location without a configuration is fine", err)
	}
}

// Going back to a version from before 0.6.0 is refused while a website has a
// password that version would call damaged.
func TestOldVersionsDontGetNewPasswords(t *testing.T) {
	defer func(v string) { version = v }(version)
	version = "0.6.0"
	const older = "$6$rounds=1000$ab$PjG1Vkf5LHNL84dByLtuSYjVz6Hy575FC7tz8wX4DtJ2WMsZQu0/miZCNEiAa8uwa8QG5xPQJgcyUioQ0Ac/G/"
	// A release for some other system, so that an install that isn't refused
	// stops before it touches the running program.
	other := "hadeck-linux-amd64"
	if runtime.GOOS == "linux" {
		other = "hadeck-freebsd-amd64"
	}
	install := func(saved, inService bool, hash, to string) error {
		t.Helper()
		store, err := openStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		h, err := newHub(store)
		if err != nil {
			t.Fatal(err)
		}
		with, without := fullState(), fullState()
		for _, st := range []*State{&with, &without} {
			for i := range st.Sites {
				if st.Sites[i].ID == "wild" {
					st.Sites[i].ClientCert = false // has its own test
					st.Sites[i].Users = []User{{Name: "ann", Hash: hash}}
					if st == &without {
						st.Sites[i].Users = nil
					}
				}
			}
			if err := st.normalize(); err != nil {
				t.Fatal(err)
			}
		}
		pick := func(yes bool) State {
			if yes {
				return with
			}
			return without
		}
		if err := writeJSON(store.path("state.json"), pick(saved)); err != nil {
			t.Fatal(err)
		}
		if err := store.setApplied("main", Applied{State: pick(inService)}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.storeRelease(bytes.NewReader(releaseFile(to, other, "x", ""))); err != nil {
			t.Fatal(err)
		}
		_, err = h.installRelease()
		return err
	}
	current, err := visitorHash("long enough")
	if err != nil {
		t.Fatal(err)
	}
	refused := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "website passwords") && strings.Contains(err.Error(), "Wild")
	}
	if err := install(true, true, current, "0.5.9"); !refused(err) {
		t.Error("going back with a new password saved and in service:", err)
	}
	if err := install(true, false, current, "0.5.9"); !refused(err) {
		t.Error("going back with a new password saved but not applied:", err)
	}
	if err := install(false, true, current, "0.5.9"); !refused(err) {
		t.Error("going back with a new password still in service:", err)
	}
	// None of these may be refused for the password. They get as far as
	// looking for the controller's program, which the test release lacks.
	passed := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "no program for the controller's system")
	}
	if err := install(false, false, current, "0.5.9"); !passed(err) {
		t.Error("going back after the passwords were removed:", err)
	}
	if err := install(true, true, older, "0.5.9"); !passed(err) {
		t.Error("going back with only older passwords:", err)
	}
	if err := install(true, true, current, "0.6.1"); !passed(err) {
		t.Error("moving to a newer version:", err)
	}
	version = "0.7.0"
	if err := install(true, true, current, "0.6.0"); !passed(err) {
		t.Error("going back to a version that accepts them:", err)
	}
}

// A version from before client certificates would serve those websites to
// anyone, so going back to one is refused while a website asks for them.
func TestOldVersionsDontOpenWebsites(t *testing.T) {
	defer func(v string) { version = v }(version)
	version = "0.7.0"
	other := "hadeck-linux-amd64"
	if runtime.GOOS == "linux" {
		other = "hadeck-freebsd-amd64"
	}
	install := func(saved, inService bool, to string) error {
		t.Helper()
		store, err := openStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		h, err := newHub(store)
		if err != nil {
			t.Fatal(err)
		}
		pick := func(asks bool) State {
			st := fullState()
			for i := range st.Sites {
				st.Sites[i].ClientCert = asks && st.Sites[i].ID == "wild"
			}
			if err := st.normalize(); err != nil {
				t.Fatal(err)
			}
			return st
		}
		if err := writeJSON(store.path("state.json"), pick(saved)); err != nil {
			t.Fatal(err)
		}
		if err := store.setApplied("main", Applied{State: pick(inService)}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.storeRelease(bytes.NewReader(releaseFile(to, other, "x", ""))); err != nil {
			t.Fatal(err)
		}
		_, err = h.installRelease()
		return err
	}
	refused := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "client certificate") && strings.Contains(err.Error(), "Wild")
	}
	passed := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "no program for the controller's system")
	}
	if err := install(true, false, "0.6.0"); !refused(err) {
		t.Error("going back with a website that asks, saved:", err)
	}
	if err := install(false, true, "0.6.0"); !refused(err) {
		t.Error("going back with a website that asks, in service:", err)
	}
	if err := install(false, false, "0.6.0"); !passed(err) {
		t.Error("going back after that was turned off:", err)
	}
	if err := install(true, true, "0.7.1"); !passed(err) {
		t.Error("moving to a newer version:", err)
	}
	version = "0.8.0"
	if err := install(true, true, "0.7.0"); !passed(err) {
		t.Error("going back to a version that asks too:", err)
	}
}

// Different certificates whose names shorten to the same file name must not
// replace each other, while a renewal still replaces what it renews.
func TestCertUploadsDontCollide(t *testing.T) {
	long := "service-with-a-very-long-name.internal."
	for _, pair := range [][2]string{
		{"a-b.example.com", "a.b.example.com"},
		{long + "one.example.com", long + "two.example.com"},
	} {
		dir := t.TempDir()
		var ids, pems []string
		for _, n := range pair {
			p, _ := selfSigned([]string{n}, 10)
			id, err := saveUploaded(dir, string(p), "")
			if err != nil {
				t.Fatal(err)
			}
			ids, pems = append(ids, id), append(pems, string(p))
		}
		if ids[0] == ids[1] {
			t.Fatalf("%s and %s are both stored as %s", pair[0], pair[1], ids[0])
		}
		for i, id := range ids {
			if b, _ := os.ReadFile(filepath.Join(dir, id+".pem")); string(b) != pems[i] {
				t.Errorf("%s is no longer stored as uploaded", pair[i])
			}
		}
		// Renewing either one replaces only that one.
		for i, n := range pair {
			p, _ := selfSigned([]string{n}, 20)
			if id, err := saveUploaded(dir, string(p), ""); err != nil || id != ids[i] {
				t.Errorf("renewing %s stored it as %q, want %q (%v)", n, id, ids[i], err)
			}
		}
		if l := listCerts(dir); len(l) != 2 {
			t.Errorf("%d certificates after renewing, want 2", len(l))
		}
	}
}

func TestCertRenewal(t *testing.T) {
	dir := t.TempDir()
	save := func(names ...string) string {
		t.Helper()
		p, _ := selfSigned(names, 10)
		id, err := saveUploaded(dir, string(p), "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	// A certificate stored by an earlier version keeps its file name when renewed,
	// even with a name added.
	old, _ := selfSigned([]string{"shop.example.com"}, 10)
	if err := writeCert(dir, "shop-example-com", old); err != nil {
		t.Fatal(err)
	}
	if id := save("shop.example.com"); id != "shop-example-com" {
		t.Errorf("renewal stored as %q", id)
	}
	if id := save("Shop.example.com", "www.example.com"); id != "shop-example-com" {
		t.Errorf("renewal with a name added stored as %q", id)
	}
	// One that would drop a name the stored certificate serves is kept apart.
	if id := save("shop.example.com", "api.example.com"); id == "shop-example-com" {
		t.Error("a certificate without www.example.com replaced the one that has it")
	}
	if l := listCerts(dir); len(l) != 2 {
		t.Errorf("%d certificates, want 2", len(l))
	}
	// Certificates issued automatically are never replaced by an upload.
	auto, _ := selfSigned([]string{"auto.example.com"}, 10)
	writeCert(dir, autoPrefix+"site", auto)
	if id := save("auto.example.com"); id != "auto-example-com" {
		t.Errorf("stored as %q", id)
	}
}
