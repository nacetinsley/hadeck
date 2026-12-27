package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// visit sends one request over a connection that may be used again, and returns
// the status and, if the server was reached, the headers it got.
func visit(t *testing.T, c net.Conn, r *bufio.Reader, host, headers string) (int, http.Header) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n%s\r\n", host, headers)
	res, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	got := http.Header{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && res.StatusCode == 200 {
			got[k] = append(got[k], v)
		}
	}
	return res.StatusCode, got
}

func TestVisitorsCantPassForOthers(t *testing.T) {
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, vs := range r.Header {
			for _, v := range vs {
				fmt.Fprintf(w, "%s=%s\n", k, v)
			}
		}
	}))
	defer back.Close()
	pool := Pool{Servers: []Server{srv("127.0.0.1", back.Listener.Addr().(*net.TCPAddr).Port)}}
	start := func(t *testing.T, change func(*State)) func() (net.Conn, *bufio.Reader) {
		st, addr := defaultState(), freePort(t)
		st.Groups[0].HTTPPort, st.Groups[0].HTTPSPort = addr.Port, 1
		st.Sites = []Site{
			{ID: "private", Name: "Private", Groups: []string{"main"}, Domains: []string{"private.test"}, Pool: pool, Allow: []string{"203.0.113.7"}},
			{ID: "open", Name: "Open", Groups: []string{"main"}, Domains: []string{"open.test"}, Pool: pool,
				Headers: []Header{{On: "request", Action: "set", Name: "X-Own_Name", Value: "kept"}, {On: "request", Action: "remove", Name: "Remote-User"}}},
		}
		change(&st)
		if err := st.normalize(); err != nil {
			t.Fatal(err)
		}
		serve(t, render(st, "main", "", RenderEnv{}), addr, nil)("open.test", "/") // waits until it listens
		return func() (net.Conn, *bufio.Reader) {
			c, err := net.Dial("tcp", addr.String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return c, bufio.NewReader(c)
		}
	}
	const friend, stranger = "X-Forwarded-For: 203.0.113.7\r\n", "X-Forwarded-For: 192.0.2.9\r\n"

	t.Run("one connection from a proxy", func(t *testing.T) {
		c, r := start(t, func(st *State) { st.Groups[0].TrustedProxies = []string{"127.0.0.1"} })()
		for i, x := range []struct {
			headers string
			want    int
		}{{friend, 200}, {stranger, 403}, {friend, 200}, {"", 403}, {friend, 200}} {
			code, got := visit(t, c, r, "private.test", x.headers)
			if code != x.want || code == 200 && got.Get("X-Forwarded-For") != "203.0.113.7" {
				t.Errorf("request %d: %d %q", i+1, code, got)
			}
		}
		if _, got := visit(t, c, r, "open.test", stranger+"X-Real-IP: 192.0.2.9\r\n"); got.Get("X-Forwarded-For") != "192.0.2.9" || got.Get("X-Real-Ip") != "192.0.2.9" {
			t.Errorf("the server got %q", got)
		}
	})
	t.Run("not from a proxy", func(t *testing.T) {
		open := start(t, func(st *State) { st.Groups[0].UnknownHost = "site:open" })
		for _, host := range []string{"private.test", "private.test.", "PRIVATE.test.:80"} {
			c, r := open()
			if code, _ := visit(t, c, r, host, friend); code != 403 {
				t.Errorf("%s: %d", host, code)
			}
		}
		c, r := open()
		code, got := visit(t, c, r, "open.test", "Remote-User: a\r\nRemote_User: a\r\nX_Forwarded_For: a\r\nX-Real-IP: a\r\nForwarded: for=a\r\nX-Other: stays\r\n")
		for k := range got {
			if strings.Contains(k, "_") && k != "X-Own_name" || k == "Remote-User" || k == "X-Real-Ip" || k == "Forwarded" {
				t.Errorf("the server got %s", k)
			}
		}
		if code != 200 || got.Get("X-Other") != "stays" || len(got["X-Own_name"]) != 1 {
			t.Errorf("%d %q", code, got)
		}
	})
}

// A body that trickles in is cut off, so a slow sender can't tie up a
// connection for ever; uploading a release is the one body let run long.
func TestSlowRequestBodyIsBounded(t *testing.T) {
	st, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHub(st)
	if err != nil {
		t.Fatal(err)
	}
	s := &WebServer{hub: h, sessions: map[string]time.Time{}, fails: map[string]*loginFails{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A short read timeout stands in for the real one, so the test is quick.
	srv := &http.Server{Handler: s.routes(), ReadTimeout: 300 * time.Millisecond, ReadHeaderTimeout: 300 * time.Millisecond}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()

	// Sign in, so the upload case counts as authenticated.
	code, _ := st.setupCode()
	req, _ := http.NewRequest("POST", "http://"+addr+"/api/setup", strings.NewReader(`{"code":"`+code+`","password":"a good long password"}`))
	req.Header.Set("X-Hadeck", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	var cookie string
	for _, c := range res.Cookies() {
		if c.Name == "hadeck" {
			cookie = c.Value
		}
	}
	if cookie == "" {
		t.Fatal("no session cookie after setup")
	}

	// stall opens a request that promises 40 bytes but sends only a few, then
	// waits for the server. It returns how long the server kept the connection
	// before closing it, or 3s if it was still open.
	stall := func(path, extra string) time.Duration {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nX-Hadeck: 1\r\n%sContent-Length: 40\r\nConnection: close\r\n\r\nhi", path, extra)
		start := time.Now()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		io.ReadAll(c) // returns when the server closes the connection, else on the deadline
		return time.Since(start)
	}

	// An ordinary endpoint: the server gives up near the read timeout.
	if d := stall("/api/login", ""); d > 2*time.Second {
		t.Errorf("a slow body was not cut off: the server waited %v", d)
	}
	// The upload endpoint: the body is allowed to keep coming.
	if d := stall("/api/updates/upload", "Cookie: hadeck="+cookie+"\r\n"); d < 2*time.Second {
		t.Errorf("an upload was cut off after %v; it should be allowed to run long", d)
	}
}

// Whoever was signed in before the password was reset is out for good.
func TestResetEndsSessions(t *testing.T) {
	st, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHub(st)
	if err != nil {
		t.Fatal(err)
	}
	routes := (&WebServer{hub: h, sessions: map[string]time.Time{}, fails: map[string]*loginFails{}}).routes()
	ask := func(method, path, body string, c *http.Cookie) *http.Response {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Hadeck", "1")
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		return w.Result()
	}
	setup := func(password string) *http.Cookie {
		code, _ := st.setupCode()
		res := ask("POST", "/api/setup", `{"code":"`+code+`","password":"`+password+`"}`, nil)
		if res.StatusCode != 200 || len(res.Cookies()) != 1 {
			t.Fatal("setup:", res.StatusCode)
		}
		return res.Cookies()[0]
	}
	old := setup("first password")
	if code := ask("GET", "/api/updates", "", old).StatusCode; code != 200 {
		t.Fatal("before the reset:", code)
	}
	os.Remove(st.path("auth.json")) // what "hadeck reset-password" does
	now := setup("second password")
	if a, b := ask("GET", "/api/updates", "", old).StatusCode, ask("GET", "/api/updates", "", now).StatusCode; a != 401 || b != 200 {
		t.Errorf("after the reset the old session gets %d, the new one %d", a, b)
	}
}
