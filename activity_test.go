package main

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTotp(t *testing.T) {
	// From RFC 6238, which gives eight digits.
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := totpCode(secret, at/30); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
		for off, ok := range map[int64]bool{-60: false, -30: true, 30: true, 60: false} {
			if at+off > 0 && (totpStep(secret, want, time.Unix(at+off, 0)) > 0) != ok {
				t.Errorf("at %d%+d: accepted is not %v", at, off, ok)
			}
		}
	}
	if totpStep("", "", time.Now()) != 0 || totpStep("", "000000", time.Now()) != 0 {
		t.Error("a missing secret accepts a code")
	}
}

func testWeb(t *testing.T) (*WebServer, func(method, path string, in any) (int, map[string]any), *string) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHub(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.setPassword("correct horse"); err != nil {
		t.Fatal(err)
	}
	s := &WebServer{hub: h, sessions: map[string]time.Time{}, fails: map[string]*loginFails{}}
	routes, cookie := s.routes(), new(string)
	return s, func(method, path string, in any) (int, map[string]any) {
		b, _ := json.Marshal(in)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("X-Hadeck", "1")
		r.AddCookie(&http.Cookie{Name: "hadeck", Value: *cookie})
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		for _, c := range w.Result().Cookies() {
			*cookie = c.Value
		}
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}, cookie
}

func TestTwoFactor(t *testing.T) {
	s, call, cookie := testWeb(t)
	pw := map[string]string{"password": "correct horse"}
	with := func(code string) map[string]string {
		return map[string]string{"password": "correct horse", "code": code}
	}
	want := func(what string, code int, method, path string, in any) map[string]any {
		t.Helper()
		got, out := call(method, path, in)
		if got != code {
			t.Fatalf("%s: %d %v", what, got, out)
		}
		return out
	}
	want("needs a session", 401, "POST", "/api/twofactor/new", pw)
	want("sign in", 200, "POST", "/api/login", pw)
	first := *cookie
	want("needs the password", 403, "POST", "/api/twofactor/new", map[string]string{"password": "wrong"})
	want("nothing offered yet", 400, "POST", "/api/twofactor/on", with("000000"))
	secret := want("start", 200, "POST", "/api/twofactor/new", pw)["secret"].(string)
	want("sign in while unconfirmed", 200, "POST", "/api/login", pw)
	if *cookie == first {
		t.Fatal("an unconfirmed second factor is already needed")
	}
	now := time.Now().Unix() / 30
	wrong := "000000"
	for totpStep(secret, wrong, time.Now()) != 0 || totpStep(secret, wrong, time.Now().Add(30*time.Second)) != 0 {
		wrong = "111111"
	}
	want("wrong code", 400, "POST", "/api/twofactor/on", with(wrong))
	codes := want("right code", 200, "POST", "/api/twofactor/on", with(totpCode(secret, now)))["recovery"].([]any)
	mine := *cookie
	*cookie = first
	want("others are signed out", 401, "GET", "/api/state", nil)
	*cookie = mine
	st := want("state", 200, "GET", "/api/state", nil)
	if st["twoFactor"] != true || len(codes) != 8 || strings.Contains(fmt.Sprint(st), secret) {
		t.Fatal("state is wrong, or gives the secret away")
	}

	*cookie = ""
	if out := want("password alone", 200, "POST", "/api/login", pw); out["needCode"] != true || *cookie != "" {
		t.Fatal("the password alone is enough", out)
	}
	want("wrong password says nothing about codes", 403, "POST", "/api/login", map[string]string{"password": "wrong", "code": totpCode(secret, now+1)})
	want("used code", 403, "POST", "/api/login", with(totpCode(secret, now)))
	want("next code", 200, "POST", "/api/login", with(totpCode(secret, now+1)))
	*cookie = ""
	want("recovery code", 200, "POST", "/api/login", with(strings.ToUpper(codes[0].(string))))
	want("recovery code again", 403, "POST", "/api/login", with(codes[0].(string)))
	want("change password", 200, "POST", "/api/password", map[string]string{"current": "correct horse", "password": "correct horse"})
	if a := s.hub.store.auth(); a.Totp != secret || len(a.Recovery) != 7 {
		t.Fatal("a new password turned the second factor off", a)
	}
	for range 4 { // one wrong code was counted above
		want("guess", 403, "POST", "/api/login", with(wrong))
	}
	want("guessing is slowed down", 429, "POST", "/api/login", with(codes[1].(string)))
	s.second.until = time.Time{}
	for range 5 {
		want("guess", 403, "POST", "/api/login", with(wrong))
	}
	if d := time.Until(s.second.until); d < 90*time.Second {
		t.Error("the wait doesn't grow", d)
	}
	s.second.until = time.Time{}
	want("off needs a code", 403, "POST", "/api/twofactor/off", pw)
	want("off", 200, "POST", "/api/twofactor/off", with(codes[1].(string)))
	*cookie = ""
	want("password is enough again", 200, "POST", "/api/login", pw)
	if *cookie == "" {
		t.Error("not signed in")
	}
}

// The expected hash is of a picture that a QR code reader (zbar) has read back.
func TestQRCode(t *testing.T) {
	qr, err := qrCode("otpauth://totp/hadeck?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=hadeck")
	if err != nil || len(qr) != 33 || hashKey(strings.Join(qr, ""))[:16] != "033bddd0e5d5efba" {
		t.Error(err, len(qr), hashKey(strings.Join(qr, ""))[:16])
	}
	if _, err := qrCode(strings.Repeat("x", 79)); err == nil {
		t.Error("too much text accepted")
	}
}

func TestTraffic(t *testing.T) {
	store, _ := openStore(t.TempDir())
	if err := store.update(func(st *State) error {
		st.Sites = []Site{{ID: "blog", Name: "Blog", Domains: []string{"a.example.com"}, Groups: []string{"main"}, Pool: Pool{Servers: []Server{srv("127.0.0.1", 1)}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	l, now := newTrafficLog(store), time.Unix(1800000000, 0)
	at := func(sec, pid int, disk string, c map[string]Count) {
		l.record("m", &Report{Disk: disk, Live: LiveStatus{Running: true, Pid: pid, Traffic: c}}, now.Add(time.Duration(sec)*time.Second))
	}
	sum := func(site, r string, sec int) (s bucket) {
		_, bars := l.graph(site, r, now.Add(time.Duration(sec)*time.Second))
		for _, b := range bars {
			for i := 1; i < len(b); i++ {
				s[i] += b[i]
			}
		}
		return s
	}
	at(0, 1, "ours", map[string]Count{"blog": {1000, 10, 5, 20}}) // counted before we looked
	at(5, 1, "ours", map[string]Count{"blog": {1010, 11, 7, 30}, "blog__path1": {5, 0, 0, 100}, "other_x": {9, 9, 9, 9}})
	if s := sum("blog", "day", 5); s != (bucket{0, 15, 1, 2, 800}) {
		t.Error("new requests", s)
	}
	at(10, 2, "ours", map[string]Count{"blog": {1012, 0, 0, 10}}) // reloaded, and already past the old count
	at(15, 2, "ours", map[string]Count{"blog": {4, 0, 0, 10}})    // reloaded, with the same process ID
	if s := sum("blog", "week", 15); s[1] != 15+1012+4 {
		t.Error("after reloads", s)
	}
	at(900, 2, "ours", map[string]Count{"blog": {9999, 0, 0, 10}}) // was away
	at(905, 2, "foreign", map[string]Count{"blog": {99999, 0, 0, 10}})
	l.record("new", &Report{Disk: "foreign"}, now.Add(905*time.Second)) // its first configuration comes next
	l.record("new", &Report{Disk: "ours", Live: LiveStatus{Running: true, Pid: 7, Traffic: map[string]Count{"blog": {2, 0, 0, 10}}}}, now.Add(906*time.Second))
	l.record("m", &Report{Disk: "ours", Live: LiveStatus{Running: true}}, now.Add(910*time.Second)) // an older agent
	if s := sum("blog", "day", 910); s[1] != 1033 {
		t.Error("requests with no known time were counted", s)
	}
	if n := l.lastHour(now.Add(20 * time.Minute))["blog"]; n != [2]int64{1033, 2} {
		t.Error("last hour", n)
	}
	if len(l.lastHour(now.Add(2*time.Hour))) != 0 {
		t.Error("the last hour is longer than that")
	}
	l.sites["gone"] = map[string][]bucket{"day": {{1, 1, 1, 1, 1}}}
	l.save()
	l = newTrafficLog(store)
	if s := sum("blog", "day", 910); s[1] != 1033 || l.sites["gone"] != nil {
		t.Error("saved wrong", s, l.sites["gone"])
	}
	if s := sum("blog", "day", 25*3600); s != (bucket{}) {
		t.Error("yesterday is still shown", s)
	}
	var list []bucket
	for i := int64(0); i < 5000; i++ {
		list = addTo(list, 300, 86400, i*300, bucket{0, 1})
	}
	if len(list) != 288 {
		t.Error("old bars are kept", len(list))
	}
	if list = addTo(list, 300, 86400, 4990*300, bucket{0, 1}); list[len(list)-1][0] != 4990*300 || list[len(list)-1][1] != 2 {
		t.Error("clock set back", list[len(list)-1])
	}
}

func TestRequestLog(t *testing.T) {
	const pre = `203.0.113.9:59932 [25/Dec/2026:03:40:49.870] `
	for line, want := range map[string]string{
		pre + `hadeck_web~ blog/s1 0/0/1/0/12 200 73 - - ---- 1/1/0/0/0 0/0 {blog|www.blog.test} "GET /a?token=x HTTP/1.1"`:            "blog 203.0.113.9 www.blog.test GET /a?… 200 12 blog/s1 ",
		pre + `hadeck_web blog__path1/<NOSRV> 0/-1/-1/-1/0 503 0 - - SC-- 1/1/0/0/0 0/0 {blog|blog.test} "GET /down HTTP/1.1"`:         "blog 203.0.113.9 blog.test GET /down 503 0  couldn't connect to a server",
		pre + `hadeck_web~ blog/s2 0/0/0/-1/60000 504 0 - - sH-- 1/1/0/0/0 0/0 {blog|blog.test} "POST http://blog.test/h2?x HTTP/2.0"`: "blog 203.0.113.9 blog.test POST /h2?… 504 60000 blog/s2 the server took too long",
		pre + `hadeck_web blog/s1 0/0/0/-1/5 -1 0 - - CH-- 1/1/0/0/0 0/0 {blog|blog.test} "GET / HTTP/1.1"`:                            "blog 203.0.113.9 blog.test GET / -1 5 blog/s1 the visitor left before it finished",
		`::ffff:10.0.0.1:5 [x] hadeck_web hadeck_web/<NOSRV> 0/-1/-1/-1/0 401 1 - - PR-- 1/1/0/0/0 0/0 {blog|b} "GET /cut-off-here`:    "blog 10.0.0.1 b GET /cut-off-here 401 0  ",
		pre + `hadeck_web hadeck_web/<NOSRV> 0/-1/-1/-1/0 404 0 - - LR-- 1/1/0/0/0 0/0 {|x#7C#7D#7B#22y} "GET /z HTTP/1.1"`:            "",
		pre + `hadeck_web hadeck_web/<NOSRV> -1/-1/-1/-1/0 400 0 - - PR-- 1/1/0/0/0 0/0 "<BADREQ>"`:                                    "",
		`Server blog/s1 is DOWN, reason: Layer4 connection problem`:                                                                    "",
	} {
		site, r, ok := parseLogLine(line)
		got := fmt.Sprint(site, " ", r.Visitor, " ", r.Host, " ", r.Method, " ", r.Path, " ", r.Status, " ", r.Ms, " ", r.Server, " ", r.reason())
		if ok != (want != "") || ok && got != want {
			t.Errorf("%s\n got %q\nwant %q", line, got, want)
		}
	}

	st := fullState()
	st.Groups[0].Requests = true
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	cfg := render(st, "main", "", stdEnv)
	var l requestLog
	l.learn(cfg)
	line := func(server string, status int) string {
		return pre + fmt.Sprintf(`hadeck_web blog/%s 0/0/1/0/12 %d 73 - - ---- 1/1/0/0/0 0/0 {blog|b} "GET / HTTP/1.1"`, server, status)
	}
	l.add(line("s2", 500), time.Now())
	for range 5000 {
		l.add(line("s1", 200), time.Now())
	}
	got := l.of("blog")
	if len(got) != keepRequests+1 || got[0].Server != "127.0.0.1:8001" || got[len(got)-1].Server != "[::1]:8002" {
		t.Error("kept", len(got), got[0].Server, got[len(got)-1].Server)
	}
	st.Groups[0].Requests = false
	off := render(st, "main", "", stdEnv)
	if strings.Contains(off, "capture") || strings.Contains(off, "len 2048") {
		t.Error("requests are logged although it's off")
	}
	if l.learn(off); len(l.of("blog")) != 0 {
		t.Error("turning it off keeps old requests")
	}
}
