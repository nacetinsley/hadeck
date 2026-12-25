package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A website can be served from two locations. Machines at its backup location
// open it through the main location's public address. When that stops working
// they point the website's DNS records at their own location, and back again
// once the main one has worked for a while. They decide by themselves, so it
// also works when the controller is gone together with the main location.
//
// What to watch travels as comments in haproxy.cfg, like the shared address,
// so testing, undoing and catching up treat it like the rest of the
// configuration. The Cloudflare token is a secret, and is sent apart from it.

// Failover is a website's choice of locations.
type Failover struct {
	Main   string `json:"main"`   // empty: no failover
	Backup string `json:"backup"` // its machines watch the main location
	Manual bool   `json:"manual"` // DNS only goes back when asked
}

// Watch is one website as a machine at its backup location gets it.
type Watch struct {
	Site     string   `json:"site"`
	Name     string   `json:"name"`
	Domains  []string `json:"-"`
	TLS      bool     `json:"tls"`
	Path     string   `json:"path"`
	Port     int      `json:"port"` // where this machine's own HAProxy serves it
	Manual   bool     `json:"manual"`
	MainName string   `json:"mainName"`
	Main4    string   `json:"main4"`
	Main6    string   `json:"main6"` // empty unless both locations have one
	HereName string   `json:"hereName"`
	Here4    string   `json:"here4"`
	Here6    string   `json:"here6"`
}

func publicAddress(s string, v6 bool) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.Is4() == v6 || a.Is4In6() || a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
		if v6 {
			return "", fmt.Errorf("the public IPv6 address must be an address like 2001:db8::1")
		}
		return "", fmt.Errorf("the public address must be an IPv4 address like 203.0.113.5")
	}
	return a.String(), nil
}

// checkFailover is called once every location is known to be valid.
func (st *State) checkFailover(s *Site) error {
	f := &s.Failover
	if f.Main == "" || f.Backup == "" {
		*f = Failover{}
		return nil
	}
	if f.Main == f.Backup {
		return fmt.Errorf("the backup location must be a different one from the main location")
	}
	for _, id := range []string{f.Main, f.Backup} {
		g := st.group(id)
		if g == nil || !slices.Contains(s.Groups, id) {
			return fmt.Errorf("the main and the backup location must both be locations of this website")
		}
		if g.PublicAddress == "" {
			return fmt.Errorf("enter a public address in the settings of %s before using it for failover", g.Name)
		}
	}
	return nil
}

// watches lists the websites a location's machines watch.
func watches(st State, group string) []Watch {
	var out []Watch
	here := st.group(group)
	for _, s := range st.sitesIn(group) {
		main := st.group(s.Failover.Main)
		if s.Failover.Backup != group || s.Status != "live" || main == nil || here == nil {
			continue
		}
		w := Watch{Site: s.ID, Name: s.Name, Domains: s.Domains, TLS: s.TLS != "off", Path: "/", Port: here.HTTPPort,
			Manual: s.Failover.Manual, MainName: main.Name, Main4: main.PublicAddress, HereName: here.Name, Here4: here.PublicAddress}
		if w.TLS {
			w.Port = here.HTTPSPort
		}
		if s.Kind == "proxy" && s.Pool.HealthPath != "" {
			w.Path = s.Pool.HealthPath
		}
		if main.PublicAddress6 != "" && here.PublicAddress6 != "" {
			w.Main6, w.Here6 = main.PublicAddress6, here.PublicAddress6
		}
		out = append(out, w)
	}
	return out
}

const watchPrefix = "    # Failover "

// watchLines writes the watches as comments, in lines HAProxy doesn't find too
// long.
func watchLines(list []Watch) string {
	var b strings.Builder
	for _, w := range list {
		j, _ := json.Marshal(w)
		fmt.Fprintf(&b, "%s%s\n", watchPrefix, j)
		for _, c := range chunk(w.Domains, 5) {
			fmt.Fprintf(&b, "%sdomains %s\n", watchPrefix, strings.Join(c, " "))
		}
	}
	return b.String()
}

// watchesIn reads them back from a configuration hadeck wrote. Like the shared
// address they only count at the very start, where nothing the user typed can
// end up.
func watchesIn(cfg string) []Watch {
	body, ok := strings.CutPrefix(cfg, header)
	if !ok {
		return nil
	}
	if id := idOf(cfg); id != "" {
		body = strings.Replace(body, idPrefix+id+"\n", "", 1)
	}
	body = strings.TrimPrefix(body, reShare.FindString(body))
	body = strings.TrimPrefix(body, "global\n")
	var out []Watch
	for line := range strings.SplitSeq(body, "\n") {
		rest, ok := strings.CutPrefix(line, watchPrefix)
		if !ok {
			break
		}
		if d, ok := strings.CutPrefix(rest, "domains "); ok && len(out) > 0 {
			out[len(out)-1].Domains = append(out[len(out)-1].Domains, strings.Fields(d)...)
			continue
		}
		var w Watch
		if json.Unmarshal([]byte(rest), &w) != nil {
			break
		}
		out = append(out, w)
	}
	return out
}

// ---- Cloudflare's side ----

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`

	zone string
}

// cfZoneFor finds the zone a name belongs to, among those the token can see.
func cfZoneFor(ctx context.Context, token, name string) (cfZone, error) {
	labels := strings.Split(strings.TrimPrefix(name, "*."), ".")
	for i := 0; i < len(labels)-1; i++ {
		var found []cfZone
		if err := cfCall(ctx, token, "GET", "/zones?name="+url.QueryEscape(strings.Join(labels[i:], ".")), nil, &found); err != nil {
			return cfZone{}, err
		}
		if len(found) > 0 {
			return found[0], nil
		}
	}
	return cfZone{}, fmt.Errorf("the Cloudflare token can't see a zone for %s", name)
}

// cfAddresses lists a name's A and AAAA records.
func cfAddresses(ctx context.Context, token, zone, name string) ([]cfRecord, error) {
	var all, out []cfRecord
	// The exact name is asked for in both of the ways the API has known, and
	// checked again here in case it understood neither.
	q := url.QueryEscape(name)
	if err := cfCall(ctx, token, "GET", "/zones/"+zone+"/dns_records?per_page=100&name="+q+"&name.exact="+q, nil, &all); err != nil {
		return nil, err
	}
	for _, r := range all {
		if strings.EqualFold(r.Name, name) && (r.Type == "A" || r.Type == "AAAA") {
			r.zone = zone
			out = append(out, r)
		}
	}
	return out, nil
}

func cfPoint(ctx context.Context, token string, r cfRecord, to string) error {
	return cfCall(ctx, token, "PATCH", "/zones/"+r.zone+"/dns_records/"+r.ID,
		map[string]any{"type": r.Type, "name": r.Name, "ttl": r.TTL, "content": to}, nil)
}

// ---- on the machines ----

// FailoverSecrets is what machines at a backup location need to act alone.
type FailoverSecrets struct {
	Token string `json:"token"`
}

// print tells the controller which secrets a machine has, without telling them.
func (s FailoverSecrets) print() string {
	if s.Token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s.Token))
	return hex.EncodeToString(sum[:8])
}

type FailoverStatus struct {
	Secrets string        `json:"secrets"`
	Sites   []WatchStatus `json:"sites"`
}

type WatchStatus struct {
	Site   string     `json:"site"`
	At     string     `json:"at"`     // main or backup; empty while DNS hasn't been read
	Since  *time.Time `json:"since"`  // when this machine saw DNS change
	MainOK bool       `json:"mainOk"` // the main location answered the last time
	Ready  bool       `json:"ready"`  // the main location works again, and going back waits for the user
	Error  string     `json:"error"`
}

type watched struct {
	WatchStatus
	looked  bool      // DNS has been read since the last change here
	read    time.Time // when Cloudflare was last asked
	problem string    // what the last look at DNS found wrong
	bad     time.Time // since when the main location fails; zero while it works
	fine    time.Time // since when it works
	zones   map[string]string
	working sync.Mutex
}

// Watcher checks the main locations of this machine's websites.
type Watcher struct {
	file string

	// Shortened by tests.
	every     time.Duration
	failFor   time.Duration // how long the main location fails before DNS is switched
	backAfter time.Duration // how long it works before DNS goes back
	ports     func(tls bool) int

	mu      sync.Mutex
	secrets FailoverSecrets
	plan    []Watch
	sites   map[string]*watched
}

func newWatcher(dir string) *Watcher {
	w := &Watcher{file: filepath.Join(dir, "failover.json"), every: 10 * time.Second, failFor: time.Minute,
		backAfter: 5 * time.Minute, sites: map[string]*watched{},
		ports: func(tls bool) int {
			if tls {
				return 443
			}
			return 80
		}}
	readJSON(w.file, &w.secrets)
	if d, err := time.ParseDuration(os.Getenv("HADECK_FAILOVER_MINUTE")); err == nil && d > 0 {
		w.every, w.failFor, w.backAfter = d/6, d, 5*d
	}
	return w
}

func (w *Watcher) setSecrets(s FailoverSecrets) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s.print() == "" {
		if err := os.Remove(w.file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err := writeJSON(w.file, s); err != nil {
		return err
	}
	w.secrets = s
	return nil
}

// learn takes the watches from the configuration that is in service.
func (w *Watcher) learn(cfg string) {
	plan := watchesIn(cfg)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.plan = plan
	for id := range w.sites {
		if !slices.ContainsFunc(plan, func(p Watch) bool { return p.Site == id }) {
			delete(w.sites, id)
		}
	}
	for _, p := range plan {
		if w.sites[p.Site] == nil {
			w.sites[p.Site] = &watched{WatchStatus: WatchStatus{Site: p.Site}, zones: map[string]string{}}
		}
	}
}

func (w *Watcher) status() *FailoverStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := &FailoverStatus{Secrets: w.secrets.print(), Sites: []WatchStatus{}}
	for _, p := range w.plan {
		st.Sites = append(st.Sites, w.sites[p.Site].WatchStatus)
	}
	return st
}

func (w *Watcher) loop() {
	for ; ; time.Sleep(w.every) {
		w.pass(time.Now())
	}
}

// pass looks at every website once.
func (w *Watcher) pass(now time.Time) {
	w.mu.Lock()
	plan, sec := slices.Clone(w.plan), w.secrets
	w.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range plan {
		w.mu.Lock()
		s := w.sites[p.Site]
		w.mu.Unlock()
		if s == nil || !s.working.TryLock() {
			continue
		}
		wg.Go(func() {
			defer s.working.Unlock()
			w.look(p, s, sec, now)
		})
	}
	wg.Wait()
}

var probeRoots *x509.CertPool // nil: the system's; tests add their own

// answers reports whether a website is served at an address. Any answer but a
// server error counts, since a password prompt or a missing page is the
// website working. A certificate that browsers would refuse counts as no
// answer, at the main location and at this one.
func answers(p Watch, addr string, port int) bool {
	scheme := "http"
	if p.TLS {
		scheme = "https"
	}
	host := strings.Replace(p.Domains[0], "*.", "failover-check.", 1)
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(addr, strconv.Itoa(port)))
	}
	cl := &http.Client{Timeout: 8 * time.Second,
		Transport:     &http.Transport{DialContext: dial, DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: host, RootCAs: probeRoots}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest("GET", scheme+"://"+host+p.Path, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "hadeck-failover")
	resp, err := cl.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode < 500
}

// records reads where a website's names point. Each address record must point
// at one of the two locations, so that nothing else is ever changed.
func (s *watched) records(ctx context.Context, p Watch, token string) (main, here []cfRecord, warn string, err error) {
	same := func(a, b string) bool {
		x, e1 := netip.ParseAddr(a)
		y, e2 := netip.ParseAddr(b)
		return e1 == nil && e2 == nil && x == y
	}
	for _, d := range p.Domains {
		zone := s.zones[d]
		if zone == "" {
			z, err := cfZoneFor(ctx, token, d)
			if err != nil {
				return nil, nil, "", err
			}
			zone = z.ID
			s.zones[d] = zone
		}
		list, err := cfAddresses(ctx, token, zone, d)
		if err != nil {
			return nil, nil, "", err
		}
		n := 0
		for _, r := range list {
			at := [2]string{p.Main4, p.Here4}
			if r.Type == "A" {
				n++
			} else if at = [2]string{p.Main6, p.Here6}; p.Main6 == "" {
				warn = fmt.Sprintf("%s also has an IPv6 (AAAA) record at Cloudflare, which stays as it is. Remove it, or give both locations a public IPv6 address", d)
				continue
			}
			switch {
			case same(r.Content, at[0]):
				main = append(main, r)
			case same(r.Content, at[1]):
				here = append(here, r)
			default:
				return nil, nil, "", fmt.Errorf("%s points at %s, which is the public address of neither %s nor %s", d, r.Content, p.MainName, p.HereName)
			}
		}
		if n != 1 {
			return nil, nil, "", fmt.Errorf("%s needs exactly one A record at Cloudflare, and has %d", d, n)
		}
	}
	return main, here, warn, nil
}

func (w *Watcher) set(s *watched, fn func(*WatchStatus)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fn(&s.WatchStatus)
}

// look checks one website, and moves its DNS records if it is time to.
func (w *Watcher) look(p Watch, s *watched, sec FailoverSecrets, now time.Time) {
	ok := answers(p, p.Main4, w.ports(p.TLS))
	if ok {
		if s.fine.IsZero() {
			s.fine = now
		}
		s.bad = time.Time{}
	} else {
		if s.bad.IsZero() {
			s.bad = now
		}
		s.fine = time.Time{}
	}
	leave := !ok && now.Sub(s.bad) >= w.failFor
	back := ok && now.Sub(s.fine) >= w.backAfter
	defer func() {
		w.set(s, func(st *WatchStatus) {
			st.MainOK, st.Error = ok, s.problem
			st.Ready = st.At == "backup" && back && p.Manual
		})
	}()
	if sec.Token == "" {
		s.problem, s.looked = "this machine has no Cloudflare token for failover yet; add one in Settings", false
		return
	}
	// Cloudflare is asked now and then to see where DNS points, and sooner
	// when a change is due or the last look failed.
	wait := 30 * w.every
	if !s.looked || leave && s.At != "backup" || back && s.At == "backup" && !p.Manual {
		wait = 3 * w.every
	}
	if !s.read.IsZero() && now.Sub(s.read) < wait {
		return
	}
	s.read, s.looked = now, false
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	main, here, warn, err := s.records(ctx, p, sec.Token)
	if err != nil {
		s.problem = err.Error()
		if leave {
			s.problem += ". DNS stays as it is, because the trouble may be this location's own connection"
		}
		return
	}
	s.problem, s.looked = warn, true
	at := "main"
	if len(here) > 0 {
		at = "backup"
	}
	w.set(s, func(st *WatchStatus) {
		if st.At != at {
			st.At, st.Since = at, nil
		}
	})
	switch {
	case leave && len(main) > 0:
		if !answers(p, "127.0.0.1", p.Port) {
			s.problem = fmt.Sprintf("%s stopped answering, but the website isn't working at %s either, so DNS stays as it is", p.MainName, p.HereName)
			return
		}
		if err := s.move(ctx, sec.Token, main, p.Here4, p.Here6); err != nil {
			s.problem = err.Error()
			return
		}
		log.Printf("failover: %s stopped answering for %s; DNS now points at %s", p.MainName, p.Domains[0], p.HereName)
		w.moved(s, "backup")
	case back && len(here) > 0 && !p.Manual:
		if err := w.goBack(ctx, p, s, sec, here); err != nil {
			s.problem = err.Error()
		}
	}
}

func (s *watched) move(ctx context.Context, token string, list []cfRecord, to4, to6 string) error {
	for _, r := range list {
		to := to4
		if r.Type == "AAAA" {
			to = to6
		}
		if err := cfPoint(ctx, token, r, to); err != nil {
			s.looked = false
			return err
		}
	}
	return nil
}

func (w *Watcher) moved(s *watched, at string) {
	now := time.Now()
	w.set(s, func(st *WatchStatus) { st.At, st.Since = at, &now })
}

func (w *Watcher) goBack(ctx context.Context, p Watch, s *watched, sec FailoverSecrets, here []cfRecord) error {
	if err := s.move(ctx, sec.Token, here, p.Main4, p.Main6); err != nil {
		return err
	}
	log.Printf("failover: DNS for %s points at %s again", p.Domains[0], p.MainName)
	w.moved(s, "main")
	// A main location that is still failing gets its full time again before
	// DNS leaves it once more.
	s.bad = time.Time{}
	return nil
}

// back points a website's DNS at its main location because the user asked.
func (w *Watcher) back(site string) error {
	w.mu.Lock()
	sec, s := w.secrets, w.sites[site]
	i := slices.IndexFunc(w.plan, func(p Watch) bool { return p.Site == site })
	var p Watch
	if i >= 0 {
		p = w.plan[i]
	}
	w.mu.Unlock()
	if i < 0 || s == nil {
		return errors.New("this machine doesn't watch that website")
	}
	if sec.Token == "" {
		return errors.New("this machine has no Cloudflare token for failover")
	}
	s.working.Lock()
	defer s.working.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, here, _, err := s.records(ctx, p, sec.Token)
	if err != nil {
		return err
	}
	return w.goBack(ctx, p, s, sec, here)
}

// ---- on the controller ----

const tooOldToWatch = "this machine runs an older hadeck that can't switch DNS for failover; update it on the Updates page"

// secretsFor is what a location's machines should hold: nothing, unless they
// watch a website. The controller reports a switch by email itself, so the
// mail password stays here.
func (h *Hub) secretsFor(group string) FailoverSecrets {
	ap, err := h.store.applied(group)
	if err != nil || ap == nil || len(watches(ap.State, group)) == 0 {
		return FailoverSecrets{}
	}
	return FailoverSecrets{Token: h.store.secrets().Failover}
}

// shareSecrets gives machines the secrets they should have, and takes them
// from those that shouldn't.
func (h *Hub) shareSecrets() {
	type need struct {
		id  string
		sec FailoverSecrets
	}
	var todo []need
	want := map[string]FailoverSecrets{}
	h.mu.Lock()
	groups := map[string]bool{}
	for _, m := range h.machines {
		groups[m.Group] = true
	}
	h.mu.Unlock()
	for g := range groups {
		want[g] = h.secretsFor(g)
	}
	h.mu.Lock()
	for id, m := range h.machines {
		l := h.links[id]
		if !h.online(id) || l.report.Failover == nil || l.report.Failover.Secrets == want[m.Group].print() || time.Since(l.secretsTried) < 30*time.Second {
			continue
		}
		l.secretsTried = time.Now()
		todo = append(todo, need{id, want[m.Group]})
	}
	h.mu.Unlock()
	for _, n := range todo {
		go func() {
			if _, err := h.do(n.id, Job{Kind: "failover", Secrets: &n.sec}, 30*time.Second); err != nil {
				log.Printf("sending failover settings to a machine: %v", err)
			}
		}()
	}
}

// FailoverView is what the web interface shows about one website.
type FailoverView struct {
	At       string     `json:"at"` // main, backup, or empty while nobody can tell
	Since    *time.Time `json:"since"`
	MainOK   bool       `json:"mainOk"`
	Ready    bool       `json:"ready"`
	Error    string     `json:"error"`
	From     string     `json:"from"` // the machine that reported the error
	Watching int        `json:"watching"`

	watch Watch
}

// failover sums up what the machines at each backup location report, by
// website.
func (h *Hub) failover() map[string]*FailoverView {
	out := map[string]*FailoverView{}
	h.mu.Lock()
	defer h.mu.Unlock()
	applied := map[string]*Applied{}
	for _, m := range h.sorted() {
		if _, ok := applied[m.Group]; !ok {
			applied[m.Group], _ = h.store.applied(m.Group)
		}
		ap := applied[m.Group]
		if ap == nil {
			continue
		}
		for _, p := range watches(ap.State, m.Group) {
			v := out[p.Site]
			if v == nil {
				v = &FailoverView{watch: p}
				out[p.Site] = v
			}
			if !h.online(m.ID) || h.links[m.ID].report.Failover == nil {
				continue
			}
			for _, s := range h.links[m.ID].report.Failover.Sites {
				if s.Site != p.Site {
					continue
				}
				v.Watching++
				v.MainOK = v.MainOK || s.MainOK
				v.Ready = v.Ready || s.Ready
				if s.Error != "" && v.Error == "" {
					v.Error, v.From = s.Error, m.Name
				}
				// Machines that haven't looked since a change say what was true
				// before it, so the one that saw the latest change is believed.
				if s.At != "" && (v.At == "" || s.Since != nil && (v.Since == nil || s.Since.After(*v.Since))) {
					v.At, v.Since = s.At, s.Since
				}
			}
		}
	}
	return out
}

func failoverSights(views map[string]*FailoverView) []sight {
	out := []sight{}
	for id, v := range views {
		p := v.watch
		name := p.Domains[0]
		moved := sight{key: "failover/" + id, urgent: true, title: name + " switched to " + p.HereName,
			detail: fmt.Sprintf("%s stopped answering for it, so its DNS now points at %s.", p.MainName, p.HereName),
			fixed:  name + " is back at " + p.MainName}
		if p.Manual {
			moved.detail += " It stays there until you choose \"Switch back\" on the website's page."
		}
		check := sight{key: "failover-check/" + id, title: "Failover for " + name + " can't work", detail: v.Error, from: v.From,
			fixed: "Failover for " + name + " works again"}
		if v.Watching > 0 {
			check.state = good
			if v.Error != "" {
				check.state = broken
			}
			switch v.At {
			case "main":
				moved.state = good
			case "backup":
				moved.state = broken
			}
		}
		out = append(out, moved, check)
	}
	return out
}

// switchBack points a website's DNS at its main location again.
func (h *Hub) switchBack(site string) error {
	v := h.failover()[site]
	if v == nil {
		return bad("Failover isn't in service for this website. Apply your changes first.")
	}
	h.mu.Lock()
	var ids []string
	for _, m := range h.sorted() {
		if h.online(m.ID) && h.links[m.ID].report.Failover != nil &&
			slices.ContainsFunc(h.links[m.ID].report.Failover.Sites, func(s WatchStatus) bool { return s.Site == site }) {
			ids = append(ids, m.ID)
		}
	}
	h.mu.Unlock()
	err := error(bad("No machine at %s is connected, so DNS can't be changed from here. Change the record at Cloudflare instead.", v.watch.HereName))
	for _, id := range ids {
		if _, err = h.do(id, Job{Kind: "return", Site: site}, 90*time.Second); err == nil {
			return nil
		}
		err = bad("%s", strings.ToUpper(err.Error()[:1])+err.Error()[1:])
	}
	return err
}
