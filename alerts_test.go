package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWatchlist(t *testing.T) {
	w, now := watchlist{}, time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	const wait, settle = 5 * time.Minute, time.Minute
	see := func(after time.Duration, states map[string]int, fresh, over string) {
		t.Helper()
		now = now.Add(after)
		var s []sight
		for k, v := range states {
			s = append(s, sight{key: k, state: v, title: k + " down", fixed: k + " up"})
		}
		f, o := w.look(now, s, wait, settle)
		if strings.Join(f, " ") != fresh || strings.Join(o, " ") != over {
			t.Fatalf("at %s: got %q and %q, want %q and %q", now.Format("15:04:05"), f, o, fresh, over)
		}
		for _, k := range f {
			w[k].Told = true
		}
		for _, k := range o {
			delete(w, k)
		}
	}
	both := func(a, b int) map[string]int { return map[string]int{"a": a, "b": b} }
	see(0, both(broken, good), "", "")
	see(4*time.Minute, both(good, good), "", "") // a short interruption
	see(time.Second, both(broken, good), "", "")
	see(time.Minute, both(broken, broken), "", "")
	see(3*time.Minute, both(broken, broken), "", "")
	see(time.Minute, both(broken, broken), "a b", "") // b comes along
	see(time.Hour, both(broken, broken), "", "")      // once is enough
	see(0, both(unseen, good), "", "")
	see(time.Hour, both(unseen, broken), "", "") // not seen isn't fixed, and b came back too briefly
	see(time.Minute, both(good, good), "", "")
	see(time.Minute, both(good, good), "", "a b")
	see(time.Hour, both(good, good), "", "")
	see(0, both(broken, broken), "", "")
	see(wait, both(broken, broken), "a b", "")
	see(time.Minute, map[string]int{"b": broken}, "", "") // a was deleted
	see(time.Minute, both(good, broken), "", "")
	see(time.Hour, both(good, broken), "", "")

	// One server listed twice: either being down counts, in any order.
	for _, s := range [][]int{{good, broken}, {broken, good}} {
		w := watchlist{}
		w.look(now, []sight{{key: "x", state: s[0]}, {key: "x", state: s[1]}}, wait, settle)
		if w["x"] == nil || !w["x"].Over.IsZero() {
			t.Error("a server listed twice hides a problem")
		}
	}
}

func TestCompose(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	w := watchlist{
		"1": {Title: "Blog is down", Detail: "No reply", From: "a2", Since: at},
		"2": {Title: "Blog is down", Detail: "No reply", From: "a1", Since: at},
		"3": {Fixed: "Shop is up", Since: at, Over: at.Add(90 * time.Minute), Told: true},
		"4": {Title: "Old", Told: true},
	}
	subject, text := w.compose([]string{"1", "2"}, []string{"3"}, "")
	if subject != "hadeck: Blog is down" {
		t.Error(subject)
	}
	for _, want := range []string{"- Blog is down\n  No reply\n  Since 2 January 2026, 03:04 UTC\n  Seen from a1, a2\n", "- Shop is up\n  It lasted 1 hour 30 minutes.\n", "aren't fixed yet: 1\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if s, _ := w.compose(nil, []string{"3"}, ""); s != "hadeck: Fixed: Shop is up" {
		t.Error(s)
	}
}

func TestSights(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHub(store)
	if err != nil {
		t.Fatal(err)
	}
	st := fullState()
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	if err := store.update(func(x *State) error { *x = st; return nil }); err != nil {
		t.Fatal(err)
	}
	soon, _ := selfSigned([]string{"soon.test"}, 10)
	fine, _ := selfSigned([]string{"fine.test"}, 60)
	if err := store.setApplied("main", Applied{State: st, Certs: map[string]string{"soon": string(soon), "fine": string(fine)}}); err != nil {
		t.Fatal(err)
	}
	h.machines["m"] = &Machine{ID: "m", Name: "one", Group: "main"}
	find := func(now time.Time, prefix string) (int, string) {
		t.Helper()
		all := h.sights(now)
		i := slices.IndexFunc(all, func(s sight) bool { return strings.HasPrefix(s.key, prefix) })
		if i < 0 {
			return -1, ""
		}
		return all[i].state, all[i].title + " / " + all[i].detail
	}
	expect := func(now time.Time, prefix string, state int) {
		t.Helper()
		if got, text := find(now, prefix); got != state {
			t.Errorf("%s is %d, want %d: %s", prefix, got, state, text)
		}
	}
	now := time.Now()
	expect(now, "machine/m", broken)
	expect(now, "haproxy/m", unseen)
	expect(now, "server|blog||127.0.0.1:8001|m", unseen)

	h.link("m").report = &Report{Disk: "ours", Mode: "systemd", Live: LiveStatus{Running: true, Backends: map[string]map[string]ServerStatus{
		"blog": {"s1": {Status: "DOWN", Code: "L4TOUT"}, "s2": {Status: "UP"}}, "hadeck_tcp_db": {"s1": {Status: "DOWN"}}}}}
	h.link("m").seen = now
	expect(now, "machine/m", good)
	expect(now, "haproxy/m", good)
	expect(now, "config/m", unseen) // still catching up
	expect(now, "server|blog||127.0.0.1:8001|m", broken)
	expect(now, "server|blog||::1:8002|m", good)
	expect(now, "server|tcp/db||127.0.0.1:5433|m", broken)
	expect(now, "server|tcp/db||localhost:5432|m", -1) // disabled on purpose
	expect(now, "server|down|", -1)                    // maintenance page
	if _, s := find(now, "server|blog||127.0.0.1:8001|m"); s != `Bob's "blog" # {x}: server 127.0.0.1:8001 is down / No reply` {
		t.Error(s)
	}
	h.link("m").report.Disk = "modified"
	expect(now, "config/m", broken)
	h.link("m").report.Disk = "foreign"
	expect(now, "config/m", -1)
	h.link("m").report.Disk, h.link("m").report.Live = "ours", LiveStatus{}
	expect(now, "haproxy/m", broken)

	expect(now, "expiry/fine", good)
	expect(now.Add(50*24*time.Hour), "expiry/fine", broken)
	expect(now, "expiry/soon", good) // short-lived ones are renewed later
	expect(now.Add(8*24*time.Hour), "expiry/soon", broken)
	expect(now.Add(11*24*time.Hour), "expired/soon", broken)
	expect(now.Add(11*24*time.Hour), "expiry/soon", -1)

	expect(now, "issue/blog", unseen)
	h.acme.state["blog"] = &acmeAttempt{Error: "nope"}
	expect(now, "issue/blog", broken)
	h.acme.state["blog"] = &acmeAttempt{Busy: true}
	expect(now, "issue/blog", unseen)
}

// mailbox is a mail server that asks for a password.
func mailbox(t *testing.T, implicit bool, conf *tls.Config) (int, chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 9)
	serve := func(c net.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		secure := implicit
		if implicit {
			c = tls.Server(c, conf)
		}
		r := bufio.NewReader(c)
		say := func(s string) { fmt.Fprint(c, s+"\r\n") }
		say("220 hi")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimSpace(l)
			verb, rest, _ := strings.Cut(l, " ")
			switch verb {
			case "EHLO":
				if secure {
					say("250-hi\r\n250 AUTH PLAIN")
				} else {
					say("250-hi\r\n250 STARTTLS")
				}
			case "STARTTLS":
				say("220 go")
				c = tls.Server(c, conf)
				r, secure = bufio.NewReader(c), true
			case "AUTH":
				if b, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(rest, "PLAIN ")); string(b) == "\x00me\x00pw" {
					say("235 ok")
				} else {
					say("535 wrong password")
				}
			case "DATA":
				say("354 go")
				var b strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				got <- b.String()
				say("250 ok")
			default:
				say("250 ok")
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestMail(t *testing.T) {
	b, err := selfSigned([]string{"localhost"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(b, b)
	if err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{Certificates: []tls.Certificate{pair}}
	m := MailServer{Server: "localhost", User: "me", From: "from@example.com", To: []string{"a@example.com", "b@example.com"}}
	for _, kind := range []string{"tls", "starttls"} {
		port, got := mailbox(t, kind == "tls", conf)
		m.Port, m.Security = port, kind
		mailRoots = nil
		if err := m.send("pw", "s", "t"); err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Errorf("%s: an unknown certificate was accepted: %v", kind, err)
		}
		mailRoots = x509.NewCertPool()
		mailRoots.AppendCertsFromPEM(b)
		if err := m.send("wrong", "s", "t"); err == nil || !strings.Contains(err.Error(), "wrong password") {
			t.Errorf("%s: %v", kind, err)
		}
		text := "Grüße\n.\n" + strings.Repeat("long ", 300) + "\n"
		if err := m.send("pw", "Größe\r\nBcc: x@example.com", text); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		raw := <-got
		msg, err := mail.ReadMessage(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
		body = []byte(strings.ReplaceAll(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n..\n", "\n.\n"))
		if string(body) != text || msg.Header.Get("Bcc") != "" || msg.Header.Get("To") != "a@example.com, b@example.com" {
			t.Errorf("%s: got %s", kind, raw)
		}
	}
	mailRoots = nil
	m.Security = "tls" // to the STARTTLS port
	if err := m.send("pw", "s", "t"); err == nil || !strings.Contains(err.Error(), "try STARTTLS") {
		t.Error(err)
	}
	for _, x := range []MailServer{{From: "a@b.c\r\nBcc: d@e.f"}, {To: []string{"Name <a@b.c>"}}, {Server: "a b"}, {Security: "none", User: "me"}, {Port: 70000}} {
		if x.normalize() == nil {
			t.Errorf("accepted %+v", x)
		}
	}
}
