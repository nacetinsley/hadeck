package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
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
	st.Groups[0].ExtraSections = "listen mysql\n    mode tcp\n    bind 127.0.0.1:33060\n    server a 127.0.0.1:3306"
	st.Sites = []Site{
		{ID: "blog", Name: "Bob's \"blog\" # {x}", Domains: []string{"Blog.Example.com.", "www.example.com"}, TLS: "acme", RedirectHTTPS: true, HSTS: true,
			Headers: []Header{{On: "request", Action: "set", Name: "X-Api_Key", Value: `it's "100%" $HOME %[src] \ #`}, {On: "request", Action: "remove", Name: "X-Debug"}, {On: "response", Action: "set", Name: "X-Api_Key", Value: "x"}, {On: "response", Action: "remove", Name: "Server"}},
			Pool:    Pool{Servers: []Server{srv("127.0.0.1", 8001), {Address: "::1", Port: 8002, Backup: true, Weight: 5}}, HealthPath: "/health?x=1&y=2", Sticky: true},
			Paths: []Path{{Path: "/api/", Strip: true, Pool: Pool{Servers: []Server{{Address: "localhost", Port: 9443, TLS: true, TLSVerify: true}}}},
				{Path: "/api/v2.0", Pool: Pool{Servers: []Server{{Address: "10.1.1.1", Port: 443, TLS: true, Disabled: true}}, HostHeader: "in.example.com:8443", CustomLines: "http-request set-header X-A b"}}}},
		{ID: "wild", Name: "Wild", Domains: []string{"*.example.com"}, TLS: "cert", ErrorPage: trickyPage, Allow: []string{"192.168.0.0/16", "::1"}, Users: []User{{Name: "a.b@c", Password: "it's \"$HOME\" #1"}}, LimitRequests: 50, LimitSeconds: 10, Pool: Pool{Servers: []Server{srv("127.0.0.1", 8003)}, Balance: "leastconn"}},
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
		"header action": func(s *State) { s.Sites[0].Headers = []Header{{On: "request", Action: "add", Name: "X-A", Value: "x"}} },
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

// serve runs a real HAProxy with cfg until the test ends, and returns a way to
// ask it for a page as a visitor would.
func serve(t *testing.T, cfg string, addr *net.TCPAddr, headers map[string]string) func(host, path string) (*http.Response, string) {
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
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for _, f := range [][2]string{{"VERSION", ver + "\n"}, {"SHA256SUMS", sum + "  " + name + "\n"}, {name, content}} {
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
