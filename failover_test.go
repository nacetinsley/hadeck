package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// twoPlaces is a website served from a main and a backup location.
func twoPlaces() State {
	st := defaultState()
	st.Groups[0].PublicAddress = "203.0.113.5"
	away := newGroup("away", "Away")
	away.PublicAddress = "198.51.100.7"
	st.Groups = append(st.Groups, away)
	st.Sites = []Site{{ID: "shop", Name: "Bob's \"shop\" # {x}", Domains: []string{"example.com", "www.example.com"}, Groups: []string{"main", "away"},
		Pool: Pool{Servers: []Server{srv("127.0.0.1", 8001)}, HealthPath: "/health"}, Failover: Failover{Main: "main", Backup: "away"}}}
	return st
}

func TestFailoverSettings(t *testing.T) {
	st := twoPlaces()
	st.Groups[0].ExtraSections = "global\n" + watchPrefix + `{"site":"x"}` + "\n"
	for i := 0; i < 12; i++ {
		st.Sites[0].Domains = append(st.Sites[0].Domains, "n"+strconv.Itoa(i)+".example.com")
	}
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	if got := watchesIn(render(st, "main", "", stdEnv)); len(got) != 0 {
		t.Errorf("the main location watches, or text the user typed counts: %+v", got)
	}
	cfg := render(st, "away", "", stdEnv)
	got := watchesIn(cfg)
	want := Watch{Site: "shop", Name: st.Sites[0].Name, Domains: st.Sites[0].Domains, Path: "/health", Port: 80,
		MainName: "Main", Main4: "203.0.113.5", HereName: "Away", Here4: "198.51.100.7"}
	if len(got) != 1 || !slices.Equal(got[0].Domains, want.Domains) {
		t.Fatalf("got %+v", got)
	}
	got[0].Domains, want.Domains = nil, nil
	if !reflect.DeepEqual(got, []Watch{want}) {
		t.Errorf("got  %+v\nwant %+v", got[0], want)
	}
	for _, l := range strings.Split(cfg, "\n") {
		if len(l) > 2000 {
			t.Errorf("a line of %d characters", len(l))
		}
	}
	if !intact(cfg, "") {
		t.Error("the configuration doesn't match its own ID")
	}

	// It sits beside the shared address, and both are still found.
	st.Groups[1].SharedAddress, st.Groups[1].PublicAddress6, st.Groups[0].PublicAddress6 = "192.168.1.50", "2001:db8::7", " 2001:DB8::5 "
	st.Sites[0].TLS, st.Sites[0].Failover.Manual = "cert", true
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	both := render(st, "away", "", stdEnv)
	if a, _ := shareIn(both); a != "192.168.1.50" {
		t.Error("the shared address got lost")
	}
	if w := watchesIn(both); len(w) != 1 || !w[0].TLS || w[0].Port != 443 || !w[0].Manual || w[0].Main6 != "2001:db8::5" || w[0].Here6 != "2001:db8::7" {
		t.Errorf("got %+v", w)
	}
	if idOf(both) == idOf(cfg) {
		t.Error("failover settings aren't part of the configuration's identity")
	}
	st.Sites[0].Status = "maintenance"
	if len(watches(st, "away")) != 0 {
		t.Error("a website in maintenance is watched")
	}

	for name, change := range map[string]func(*State){
		"same location twice":   func(s *State) { s.Sites[0].Failover.Backup = "main" },
		"not at that location":  func(s *State) { s.Sites[0].Groups = []string{"main"} },
		"unknown location":      func(s *State) { s.Sites[0].Failover.Backup = "nowhere" },
		"no public address":     func(s *State) { s.Groups[1].PublicAddress = "" },
		"a name as address":     func(s *State) { s.Groups[1].PublicAddress = "example.com" },
		"IPv6 as IPv4":          func(s *State) { s.Groups[1].PublicAddress = "2001:db8::1" },
		"IPv4 as IPv6":          func(s *State) { s.Groups[1].PublicAddress6 = "198.51.100.7" },
		"loopback":              func(s *State) { s.Groups[1].PublicAddress = "127.0.0.1" },
		"address with new line": func(s *State) { s.Groups[1].PublicAddress = "198.51.100.7\n}" },
	} {
		bad := twoPlaces()
		change(&bad)
		if bad.normalize() == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	off := twoPlaces()
	off.Sites[0].Failover = Failover{Backup: "nowhere", Manual: true}
	if err := off.normalize(); err != nil || off.Sites[0].Failover != (Failover{}) {
		t.Errorf("half a choice should mean no failover: %v %+v", err, off.Sites[0].Failover)
	}
}

// fakeCloudflare keeps DNS records and counts what is asked of it.
type fakeCloudflare struct {
	mu      sync.Mutex
	records []cfRecord
	down    bool
	calls   int
	patches []map[string]any
}

func (f *fakeCloudflare) start(t *testing.T) {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": v})
	}
	mux.HandleFunc("GET /zones", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, `{"success":false,"errors":[{"message":"Invalid token"}]}`, 403)
			return
		}
		zones := []cfZone{}
		if n := r.URL.Query().Get("name"); n == "example.com" || n == "" {
			zones = append(zones, cfZone{ID: "z1", Name: "example.com"})
		}
		reply(w, zones)
	})
	// Like a server that doesn't understand the name filter: everything comes back.
	mux.HandleFunc("GET /zones/z1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		reply(w, f.records)
	})
	mux.HandleFunc("PATCH /zones/z1/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		defer f.mu.Unlock()
		for i := range f.records {
			if f.records[i].ID == r.PathValue("id") {
				f.records[i].Content = in["content"].(string)
				f.patches = append(f.patches, in)
				reply(w, f.records[i])
				return
			}
		}
		http.Error(w, `{"success":false,"errors":[{"message":"Record not found"}]}`, 404)
	})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls++
		down := f.down
		f.mu.Unlock()
		if down {
			http.Error(w, "gone", 502)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	t.Setenv("HADECK_CLOUDFLARE_API", s.URL)
}

func (f *fakeCloudflare) content(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.records {
		if r.ID == id {
			return r.Content
		}
	}
	return ""
}

// place is a location's HAProxy as the watcher sees it.
type place struct {
	mu     sync.Mutex
	status int
	seen   []string
	port   int
}

func newPlace(t *testing.T, secure bool) *place {
	p := &place{status: 200}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.seen = append(p.seen, r.Host+r.URL.Path)
		w.WriteHeader(p.status)
	})
	s := httptest.NewUnstartedServer(h)
	if secure {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	p.port, _ = strconv.Atoi(port)
	return p
}

func (p *place) answer(status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status = status
}

func TestWatcher(t *testing.T) {
	cf := &fakeCloudflare{records: []cfRecord{
		{ID: "a", Type: "A", Name: "example.com", Content: "127.0.0.1", TTL: 60},
		{ID: "b", Type: "A", Name: "www.example.com", Content: "127.0.0.1", TTL: 1, Proxied: true},
		{ID: "c", Type: "A", Name: "other.example.com", Content: "192.0.2.9", TTL: 60},
		{ID: "d", Type: "TXT", Name: "example.com", Content: "v=spf1 -all", TTL: 60},
	}}
	cf.start(t)
	main, here := newPlace(t, false), newPlace(t, false)
	w := newWatcher(t.TempDir())
	w.ports = func(bool) int { return main.port }
	plan := Watch{Site: "shop", Name: "Shop", Domains: []string{"example.com", "www.example.com"}, Path: "/health", Port: here.port,
		MainName: "Main", Main4: "127.0.0.1", HereName: "Away", Here4: "127.0.0.2"}
	st := twoPlaces()
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	w.learn(header + "global\n" + watchLines([]Watch{plan}))
	if len(w.plan) != 1 {
		t.Fatal("didn't learn what to watch")
	}
	now := time.Now()
	pass := func(after time.Duration) WatchStatus {
		t.Helper()
		now = now.Add(after)
		w.pass(now)
		return w.status().Sites[0]
	}
	want := func(got WatchStatus, at string, mainOK bool, problem string) {
		t.Helper()
		if got.At != at || got.MainOK != mainOK || !strings.Contains(got.Error, problem) || (problem == "") != (got.Error == "") {
			t.Errorf("got at %q, main ok %v, error %q; want at %q, main ok %v, error with %q", got.At, got.MainOK, got.Error, at, mainOK, problem)
		}
	}

	want(pass(0), "", true, "no Cloudflare token")
	if err := w.setSecrets(FailoverSecrets{Token: "secret"}); err != nil {
		t.Fatal(err)
	}
	if again := newWatcher(filepathDir(w.file)); again.secrets.Token != "secret" || again.status().Secrets != w.status().Secrets || w.status().Secrets == "" {
		t.Error("the token isn't kept over a restart")
	}
	want(pass(time.Minute), "main", true, "")
	if !slices.Contains(main.seen, "example.com/health") {
		t.Errorf("asked the main location for %v", main.seen)
	}

	// A short interruption changes nothing, and Cloudflare isn't even asked.
	asked := cf.calls
	main.answer(503)
	want(pass(10*time.Second), "main", false, "")
	want(pass(40*time.Second), "main", false, "")
	main.answer(404)
	want(pass(10*time.Second), "main", true, "")
	if cf.calls != asked || len(cf.patches) != 0 {
		t.Error("Cloudflare was asked during a short interruption")
	}

	// A long one doesn't either while Cloudflare can't be reached, or while the
	// website doesn't work here.
	main.answer(500)
	want(pass(10*time.Second), "main", false, "")
	cf.down = true
	want(pass(70*time.Second), "main", false, "own connection")
	cf.down = false
	here.answer(503)
	want(pass(40*time.Second), "main", false, "isn't working at Away either")
	if len(cf.patches) != 0 {
		t.Fatal("DNS was changed")
	}

	here.answer(401) // a password prompt is the website working
	got := pass(40 * time.Second)
	want(got, "backup", false, "")
	if got.Since == nil || cf.content("a") != "127.0.0.2" || cf.content("b") != "127.0.0.2" || cf.content("c") != "192.0.2.9" || cf.content("d") != "v=spf1 -all" {
		t.Errorf("after the switch: %+v, %+v", got, cf.records)
	}
	if p := cf.patches[1]; p["type"] != "A" || p["name"] != "www.example.com" || p["ttl"] != float64(1) || p["proxied"] != nil {
		t.Errorf("the record was sent as %v", p)
	}

	// It goes back only after the main location has worked for a while.
	main.answer(200)
	want(pass(10*time.Second), "backup", true, "")
	want(pass(4*time.Minute), "backup", true, "")
	main.answer(502)
	want(pass(10*time.Second), "backup", false, "")
	main.answer(200)
	want(pass(10*time.Second), "backup", true, "")
	want(pass(4*time.Minute), "backup", true, "")
	if len(cf.patches) != 2 {
		t.Fatal("DNS went back too early")
	}
	want(pass(70*time.Second), "main", true, "")
	if cf.content("a") != "127.0.0.1" || cf.content("b") != "127.0.0.1" || len(cf.patches) != 4 {
		t.Errorf("after going back: %+v", cf.records)
	}

	// With "stay until I switch back", it waits for the user.
	plan.Manual = true
	w.learn(header + "global\n" + watchLines([]Watch{plan}))
	main.answer(503)
	pass(10 * time.Second)
	want(pass(70*time.Second), "backup", false, "")
	main.answer(200)
	pass(10 * time.Second)
	got = pass(6 * time.Minute)
	want(got, "backup", true, "")
	if !got.Ready || cf.content("a") != "127.0.0.2" {
		t.Errorf("got %+v", got)
	}
	if err := w.back("shop"); err != nil {
		t.Fatal(err)
	}
	if got := w.status().Sites[0]; got.At != "main" || cf.content("a") != "127.0.0.1" || cf.content("b") != "127.0.0.1" {
		t.Errorf("after switching back: %+v", got)
	}
	if w.back("other") == nil {
		t.Error("switched back a website that isn't watched")
	}

	// A change made by another machine, or by hand, is noticed.
	cf.records[0].Content, cf.records[1].Content = "127.0.0.2", "127.0.0.2"
	want(pass(6*time.Minute), "backup", true, "")

	// Records that point anywhere else are never touched.
	cf.records[0].Content = "192.0.2.1"
	main.answer(503)
	pass(6 * time.Minute)
	want(pass(70*time.Second), "backup", false, "points at 192.0.2.1")
	cf.records[0].Content = "127.0.0.1"
	cf.records = append(cf.records, cfRecord{ID: "e", Type: "A", Name: "example.com", Content: "127.0.0.1"})
	want(pass(time.Minute), "backup", false, "exactly one A record")
	cf.records = cf.records[:4]
	cf.records = append(cf.records, cfRecord{ID: "f", Type: "AAAA", Name: "EXAMPLE.com", Content: "2001:db8::1"})
	before := len(cf.patches)
	want(pass(time.Minute), "backup", false, "IPv6 (AAAA) record")
	if cf.content("a") != "127.0.0.2" || cf.content("f") != "2001:db8::1" || len(cf.patches) != before+1 {
		t.Errorf("with an IPv6 record nobody set up: %+v", cf.records)
	}

	// With an IPv6 address at both locations, those records move too.
	plan.Manual, plan.Main6, plan.Here6 = false, "2001:db8::1", "2001:db8::2"
	w.learn(header + "global\n" + watchLines([]Watch{plan}))
	main.answer(200)
	pass(10 * time.Second)
	want(pass(6*time.Minute), "main", true, "")
	cf.records[4].Content = "2001:DB8:0::1"
	main.answer(503)
	pass(10 * time.Second)
	want(pass(70*time.Second), "backup", false, "")
	if cf.content("a") != "127.0.0.2" || cf.content("f") != "2001:db8::2" {
		t.Errorf("with IPv6: %+v", cf.records)
	}

	// Nothing is left to watch once the website is gone from the configuration.
	w.learn(header + "global\n")
	if len(w.status().Sites) != 0 {
		t.Error("still watching")
	}
	if err := w.setSecrets(FailoverSecrets{}); err != nil || w.status().Secrets != "" || newWatcher(filepathDir(w.file)).secrets.Token != "" {
		t.Error("the token stays on a machine that no longer needs it")
	}
}

func filepathDir(file string) string { return file[:strings.LastIndex(file, "/")] }

func TestAnswers(t *testing.T) {
	plain := newPlace(t, false)
	if !answers(Watch{Domains: []string{"*.example.com"}, Path: "/"}, "127.0.0.1", plain.port) || !slices.Contains(plain.seen, "failover-check.example.com/") {
		t.Errorf("no answer, or the wrong name: %v", plain.seen)
	}
	p := &place{status: 200}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		w.WriteHeader(p.status)
	}))
	defer s.Close()
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	p.port, _ = strconv.Atoi(port)
	w := Watch{Domains: []string{"example.com"}, TLS: true, Path: "/"}
	if answers(w, "127.0.0.1", p.port) {
		t.Error("a certificate nobody trusts counts as an answer")
	}
	probeRoots = x509.NewCertPool()
	probeRoots.AddCert(s.Certificate())
	defer func() { probeRoots = nil }()
	if !answers(w, "127.0.0.1", p.port) {
		t.Error("no answer over HTTPS")
	}
	if answers(Watch{Domains: []string{"other.test"}, TLS: true, Path: "/"}, "127.0.0.1", p.port) {
		t.Error("a certificate for another name counts as an answer")
	}
	p.answer(302)
	if !answers(w, "127.0.0.1", p.port) {
		t.Error("a redirect counts as down")
	}
	p.answer(503)
	if answers(w, "127.0.0.1", p.port) || answers(Watch{Domains: []string{"example.com"}, Path: "/"}, "127.0.0.1", 1) {
		t.Error("an answer where there is none")
	}
}

func TestFailoverOnTheController(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHub(store)
	if err != nil {
		t.Fatal(err)
	}
	st := twoPlaces()
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	if err := store.update(func(x *State) error { *x = st; return nil }); err != nil {
		t.Fatal(err)
	}
	ap := &Applied{State: st}
	for _, g := range []string{"main", "away"} {
		if err := store.setApplied(g, *ap); err != nil {
			t.Fatal(err)
		}
	}
	store.editSecrets(func(x *Secrets) { x.Failover, x.Mail = "secret", "mail password" })

	// Only the backup location gets the token, and nobody the mail password.
	if s := h.secretsFor("main"); s != (FailoverSecrets{}) {
		t.Errorf("the main location gets %+v", s)
	}
	if s := h.secretsFor("away"); s != (FailoverSecrets{Token: "secret"}) {
		t.Errorf("the backup location gets %+v", s)
	}

	h.machines["old"] = &Machine{ID: "old", Name: "old", Group: "away"}
	h.link("old").report, h.link("old").seen = &Report{Disk: "missing", Share: &ShareStatus{}}, time.Now()
	if len(h.behind("away", ap)) != 0 || h.link("old").failMsg != tooOldToWatch {
		t.Error("an older agent was sent a website to watch, which it ignores")
	}
	h.link("old").report = &Report{Disk: "missing", Share: &ShareStatus{}, Failover: &FailoverStatus{}}
	if len(h.behind("away", ap)) != 1 || h.link("old").failMsg != "" {
		t.Error("not caught up after its update")
	}
	h.machines["m"] = &Machine{ID: "m", Name: "main one", Group: "main"}
	h.link("m").report, h.link("m").seen = &Report{Disk: "missing", Share: &ShareStatus{}}, time.Now()
	if len(h.behind("main", ap)) != 1 {
		t.Error("the main location needs the new version too")
	}

	find := func(key string) sight {
		t.Helper()
		all, err := h.sights(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(all, func(s sight) bool { return s.key == key })
		if i < 0 {
			t.Fatalf("nothing about %s", key)
		}
		return all[i]
	}
	if find("failover/shop").state != unseen || find("failover-check/shop").state != unseen {
		t.Error("known before any machine looked")
	}
	h.machines["new"] = &Machine{ID: "new", Name: "new", Group: "away"}
	report := func(id string, s WatchStatus) {
		s.Site = "shop"
		h.link(id).report, h.link(id).seen = &Report{Failover: &FailoverStatus{Sites: []WatchStatus{s}}}, time.Now()
	}
	report("old", WatchStatus{At: "main", MainOK: true})
	report("new", WatchStatus{At: "main", MainOK: true})
	if find("failover/shop").state != good || find("failover-check/shop").state != good {
		t.Error("a problem where there is none")
	}
	// One machine switched, and the other hasn't looked since.
	at := time.Now()
	report("new", WatchStatus{At: "backup", Since: &at})
	s := find("failover/shop")
	if s.state != broken || !s.urgent || s.title != "example.com switched to Away" || s.fixed != "example.com is back at Main" {
		t.Errorf("got %+v", s)
	}
	if v := h.failover()["shop"]; v.At != "backup" || v.Watching != 2 || !v.MainOK {
		t.Errorf("got %+v", v)
	}
	// It is reported at once, not after the usual wait.
	list := watchlist{}
	fresh, _ := list.look(at, []sight{s, {key: "machine/x", state: broken}}, 5*time.Minute, time.Minute)
	if !slices.Equal(fresh, []string{"failover/shop"}) {
		t.Errorf("reported %v", fresh)
	}
	list["failover/shop"].Told = true
	s.state = good
	if _, over := list.look(at.Add(2*time.Minute), []sight{s}, 5*time.Minute, time.Minute); len(over) != 0 {
		t.Log("the first look only notes that it's over")
	}
	if _, over := list.look(at.Add(4*time.Minute), []sight{s}, 5*time.Minute, time.Minute); !slices.Equal(over, []string{"failover/shop"}) {
		t.Errorf("going back wasn't reported: %v", over)
	}
	// Then the first one went back, and the other still says what it saw before.
	later := at.Add(time.Minute)
	report("new", WatchStatus{At: "main", Since: &later, MainOK: true})
	report("old", WatchStatus{At: "backup", Error: "example.com needs exactly one A record at Cloudflare, and has 0"})
	if find("failover/shop").state != good {
		t.Error("the machine that saw the latest change isn't believed")
	}
	if c := find("failover-check/shop"); c.state != broken || c.from != "old" || !strings.Contains(c.detail, "exactly one") {
		t.Errorf("got %+v", c)
	}

	if err := h.switchBack("nothing"); err == nil {
		t.Error("switched back a website without failover")
	}
}

// The agent takes the token and the order to switch back as jobs.
func TestFailoverJobs(t *testing.T) {
	a := testAgent(t)
	if r := a.do(Job{Kind: "failover", Secrets: &FailoverSecrets{Token: "secret"}}); !r.OK {
		t.Fatal(r.Error)
	}
	want := FailoverSecrets{Token: "secret"}.print()
	if got := a.report().Failover; got == nil || got.Secrets != want || strings.Contains(want, "secret") {
		t.Errorf("reports %+v", got)
	}
	if r := a.do(Job{Kind: "return", Site: "shop"}); r.OK || !strings.Contains(r.Error, "doesn't watch") {
		t.Errorf("got %+v", r)
	}
	if r := a.do(Job{Kind: "failover"}); !r.OK || a.report().Failover.Secrets != "" {
		t.Error("the token wasn't taken away")
	}
}

func TestFailoverInTheWebInterface(t *testing.T) {
	cf := &fakeCloudflare{}
	cf.start(t)
	s, call, _ := testWeb(t)
	if code, _ := call("POST", "/api/login", map[string]string{"password": "correct horse"}); code != 200 {
		t.Fatal("couldn't sign in")
	}
	if code, out := call("PUT", "/api/failover-token", map[string]string{"token": "wrong"}); code != 400 || !strings.Contains(out["error"].(string), "Invalid token") {
		t.Errorf("a wrong token: %d %v", code, out)
	}
	if code, out := call("PUT", "/api/failover-token", map[string]string{"token": " secret "}); code != 200 {
		t.Errorf("a good token: %d %v", code, out)
	}
	x := s.hub.store.secrets()
	if x.Failover != "secret" || x.Cloudflare != "" {
		t.Errorf("saved %+v", x)
	}
	_, out := call("GET", "/api/state", nil)
	if out["failoverToken"] != true || strings.Contains(fmt.Sprint(out), "secret") {
		t.Error("the state doesn't say a token is saved, or gives it away")
	}
	if code, _ := call("PUT", "/api/groups/main", Group{Name: "Main", HTTPPort: 80, HTTPSPort: 443, MaxConn: 100, ConnectTimeout: 5, ServerTimeout: 60, TunnelTimeout: 60, PublicAddress: "10.0.0.300"}); code != 400 {
		t.Error("accepted a public address that isn't one")
	}
	if code, out := call("POST", "/api/sites/shop/return", nil); code != 400 || !strings.Contains(out["error"].(string), "Apply") {
		t.Errorf("switching back without failover: %d %v", code, out)
	}
}
