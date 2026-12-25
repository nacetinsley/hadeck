package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// AlertSettings is saved apart from the draft: it takes effect at once and has
// nothing to do with what the machines run.
type AlertSettings struct {
	On      bool `json:"on"`
	Minutes int  `json:"minutes"` // how long a problem lasts before it's reported
	MailServer
}

// sight is what one pass found about one thing that can go wrong.
type sight struct {
	key    string
	state  int
	title  string // the problem
	detail string
	fixed  string // the same thing, once it's over
	from   string // the machine that noticed, if others may notice it too
	urgent bool   // reported at once
}

const (
	unseen = iota // can't tell right now
	good
	broken
)

// alert is a problem that is being watched. Reported ones are saved, so a
// restart neither repeats them nor forgets to say that they're over.
type alert struct {
	Title  string    `json:"title"`
	Detail string    `json:"detail"`
	Fixed  string    `json:"fixed"`
	From   string    `json:"from"`
	Since  time.Time `json:"since"`
	Over   time.Time `json:"over"` // zero while it lasts
	Due    bool      `json:"due"`  // lasted long enough to report
	Told   bool      `json:"told"`
}

type watchlist map[string]*alert

// look updates the list and returns what to report now: new problems, and ones
// that are over.
func (w watchlist) look(now time.Time, sights []sight, wait, settle time.Duration) (fresh, over []string) {
	present := map[string]bool{}
	for _, s := range sights { // one server can be listed twice; trouble wins
		present[s.key] = present[s.key] || s.state == broken
	}
	for _, s := range sights {
		if present[s.key] && s.state != broken {
			continue
		}
		a := w[s.key]
		switch {
		case s.state == broken:
			if a == nil {
				a = &alert{Since: now}
				w[s.key] = a
			}
			a.Over = time.Time{}
			a.Title, a.Detail, a.Fixed, a.From = s.title, s.detail, s.fixed, s.from
			a.Due = a.Due || s.urgent || now.Sub(a.Since) >= wait
		case a == nil:
		case !a.Due:
			delete(w, s.key)
		case s.state == unseen:
			a.Over = time.Time{}
		case a.Over.IsZero():
			a.Over, a.Fixed = now, s.fixed
		}
	}
	urgentFresh, urgentOver := false, false
	for k, a := range w {
		if _, ok := present[k]; !ok { // deleted or turned off
			delete(w, k)
			continue
		}
		urgentFresh = urgentFresh || a.Due && !a.Told && a.Over.IsZero()
		urgentOver = urgentOver || !a.Over.IsZero() && now.Sub(a.Over) >= settle
	}
	// Machines notice the same event seconds apart. Taking along what is nearly
	// due makes that one email.
	for k, a := range w {
		if a.Over.IsZero() {
			if urgentFresh && !a.Told && (a.Due || now.Sub(a.Since) >= wait/2) {
				a.Due = true
				fresh = append(fresh, k)
			}
		} else if urgentOver && now.Sub(a.Over) >= settle/2 {
			over = append(over, k)
		}
	}
	slices.Sort(fresh)
	slices.Sort(over)
	return fresh, over
}

func lasted(d time.Duration) string {
	m := int(d.Round(time.Minute).Minutes())
	count := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case m < 1:
		return "less than a minute"
	case m < 60:
		return count(m, "minute")
	case m < 48*60:
		if m%60 == 0 {
			return count(m/60, "hour")
		}
		return count(m/60, "hour") + " " + count(m%60, "minute")
	}
	return count(m/60/24, "day")
}

// compose writes one email about everything there is to report.
func (w watchlist) compose(fresh, over []string, hint string) (subject, text string) {
	type entry struct {
		title, more string
		from        []string
	}
	gather := func(keys []string, line func(*alert) (string, string)) []*entry {
		var out []*entry
		for _, k := range keys {
			a := w[k]
			title, more := line(a)
			i := slices.IndexFunc(out, func(e *entry) bool { return e.title == title && e.more == more })
			if i < 0 {
				i = len(out)
				out = append(out, &entry{title: title, more: more})
			}
			if a.From != "" && !slices.Contains(out[i].from, a.From) {
				out[i].from = append(out[i].from, a.From)
			}
		}
		return out
	}
	news := gather(fresh, func(a *alert) (string, string) {
		return a.Title, strings.TrimSpace(a.Detail + "\nSince " + a.Since.Format("2 January 2006, 15:04 MST"))
	})
	done := gather(over, func(a *alert) (string, string) {
		return a.Fixed, "It lasted " + lasted(a.Over.Sub(a.Since)) + "."
	})
	var b strings.Builder
	section := func(name string, list []*entry) {
		if len(list) == 0 {
			return
		}
		fmt.Fprintf(&b, "%s\n\n", name)
		for _, e := range list {
			fmt.Fprintf(&b, "- %s\n", e.title)
			if len(e.from) > 0 {
				slices.Sort(e.from)
				e.more += "\nSeen from " + strings.Join(e.from, ", ")
			}
			fmt.Fprintf(&b, "  %s\n\n", strings.ReplaceAll(e.more, "\n", "\n  "))
		}
	}
	section("New problems", news)
	section("Fixed", done)
	if hint != "" {
		b.WriteString(hint + "\n\n")
	}
	rest := 0
	for k, a := range w {
		if a.Told && a.Over.IsZero() && !slices.Contains(over, k) {
			rest++
		}
	}
	if rest > 0 {
		fmt.Fprintf(&b, "Problems reported earlier that aren't fixed yet: %d\n\n", rest)
	}
	b.WriteString("Sent by hadeck. Change or turn off these emails under Settings.\n")

	switch {
	case len(news) == 1:
		subject = news[0].title
	case len(news) > 1:
		subject = fmt.Sprintf("%d new problems", len(news))
	case len(done) == 1:
		subject = "Fixed: " + done[0].title
	default:
		subject = fmt.Sprintf("%d problems fixed", len(done))
	}
	if r := []rune(subject); len(r) > 150 {
		subject = string(r[:150]) + "..."
	}
	return "hadeck: " + subject, b.String()
}

type alerter struct {
	hub    *Hub
	minute time.Duration // shortened by tests

	saving sync.Mutex // the settings and their password are read and written together

	mu      sync.Mutex
	trouble string // why the last pass couldn't tell what's wrong
	failed  string // why the last email couldn't be sent
	next    time.Time
	tries   int
	saves   int // an email in progress mustn't report on newer settings
}

func newAlerter(h *Hub) *alerter {
	a := &alerter{hub: h, minute: time.Minute}
	if d, err := time.ParseDuration(os.Getenv("HADECK_ALERT_MINUTE")); err == nil && d > 0 {
		a.minute = d
	}
	return a
}

func (s *Store) alertSettings() (AlertSettings, error) {
	a := AlertSettings{Minutes: 5, MailServer: MailServer{Port: 465, Security: "tls", To: []string{}}}
	err := readJSON(s.path("alerts.json"), &a)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return a, err
}

// mailPassword picks the password for the given settings: a newly typed one, or
// the saved one, which is only ever sent to the server it was saved for.
func (a *alerter) mailPassword(in AlertSettings, typed string) (string, error) {
	if in.User == "" || typed != "" {
		return typed, nil
	}
	x := a.hub.store.secrets()
	if x.Mail != "" && x.MailFor != in.account() {
		return "", bad("Enter the password again, because the mail server's details changed")
	}
	return x.Mail, nil
}

func (a *alerter) prepare(in *AlertSettings, typed string, needAll bool) (string, error) {
	if err := in.MailServer.normalize(); err != nil {
		return "", err
	}
	if in.Minutes < 1 || in.Minutes > 1440 {
		return "", bad("Choose how long to wait, from 1 minute to a day")
	}
	if hasControl(typed, false) {
		return "", bad("That is not a valid password")
	}
	pw, err := a.mailPassword(*in, typed)
	if err != nil {
		return "", err
	}
	if needAll {
		err = in.complete(pw)
	}
	return pw, err
}

func (a *alerter) save(in AlertSettings, typed string) error {
	a.saving.Lock()
	defer a.saving.Unlock()
	pw, err := a.prepare(&in, typed, in.On)
	if err != nil {
		return err
	}
	if in.User == "" {
		pw = ""
	}
	if err := a.hub.store.editSecrets(func(x *Secrets) { x.Mail, x.MailFor = pw, in.account() }); err != nil {
		return err
	}
	if err := writeJSON(a.hub.store.path("alerts.json"), in); err != nil {
		return err
	}
	a.mu.Lock()
	a.trouble, a.failed, a.next, a.tries = "", "", time.Time{}, 0
	a.saves++
	a.mu.Unlock()
	return nil
}

func (a *alerter) test(in AlertSettings, typed string) error {
	pw, err := a.prepare(&in, typed, true)
	if err != nil {
		return err
	}
	if err := in.send(pw, "hadeck: test email", "Email from hadeck works. This is where alerts will arrive.\n"); err != nil {
		return bad("%s", strings.ToUpper(err.Error()[:1])+err.Error()[1:])
	}
	return nil
}

// status is what the web interface shows. It never includes the password.
func (a *alerter) status() any {
	a.mu.Lock()
	defer a.mu.Unlock()
	set, _ := a.hub.store.alertSettings()
	failed := a.trouble
	if failed == "" {
		failed = a.failed
	}
	return struct {
		AlertSettings
		HasPassword bool   `json:"hasPassword"`
		Failed      string `json:"failed"`
	}{set, a.hub.store.secrets().Mail != "", failed}
}

func (a *alerter) loop() {
	list := watchlist{}
	file := a.hub.store.path("alerts-open.json")
	readJSON(file, &list)
	saved := ""
	for ; ; time.Sleep(min(10*time.Second, a.minute)) {
		a.saving.Lock()
		set, err := a.hub.store.alertSettings()
		pw, pwErr := a.mailPassword(set, "")
		a.mu.Lock()
		saves := a.saves
		a.mu.Unlock()
		a.saving.Unlock()
		if err != nil {
			a.note(err)
			continue
		}
		if !set.On {
			a.note(nil)
			if len(list) > 0 || saved != "" {
				list, saved = watchlist{}, ""
				os.Remove(file)
			}
			continue
		}
		now := time.Now()
		sights, err := a.hub.sights(now)
		a.note(err)
		if err != nil {
			continue // what can't be read isn't fixed
		}
		fresh, over := list.look(now, sights, time.Duration(set.Minutes)*a.minute, a.minute)
		if len(fresh)+len(over) > 0 && a.ready(now) {
			subject, text := list.compose(fresh, over, networkHint(sights))
			err := pwErr
			if err == nil {
				err = set.send(pw, subject, text)
			}
			a.sent(err, saves)
			if err == nil || errors.As(err, new(refused)) {
				for _, k := range fresh {
					list[k].Told = true
				}
				for _, k := range over {
					delete(list, k)
				}
			}
		}
		keep := watchlist{}
		for k, x := range list {
			if x.Due {
				keep[k] = x
			}
		}
		if s := fmt.Sprint(keep.key()); s != saved {
			if err := writeJSON(file, keep); err != nil {
				log.Printf("saving alerts: %v", err)
			} else {
				saved = s
			}
		}
	}
}

// key changes whenever the saved list should be written again.
func (w watchlist) key() []string {
	out := []string{}
	for k, a := range w {
		out = append(out, fmt.Sprint(k, a.Since.Unix(), a.Told))
	}
	slices.Sort(out)
	return out
}

func (a *alerter) ready(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return !now.Before(a.next)
}

// note remembers why a pass couldn't look, for the Settings page.
func (a *alerter) note(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if text != "" && text != a.trouble {
		log.Printf("looking for problems to report: %v", err)
	}
	a.trouble = text
}

func (a *alerter) sent(err error, saves int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if saves != a.saves {
		return
	}
	if err == nil {
		a.failed, a.next, a.tries = "", time.Time{}, 0
		return
	}
	log.Printf("sending an alert: %v", err)
	a.failed = err.Error()
	if errors.As(err, new(refused)) { // the others have it
		a.next, a.tries = time.Time{}, 0
		return
	}
	a.next = time.Now().Add(a.minute << min(a.tries, 4)) // 1 to 16 minutes
	a.tries++
}

func networkHint(sights []sight) string {
	all, gone := 0, 0
	for _, s := range sights {
		if strings.HasPrefix(s.key, "machine/") {
			all++
			if s.state == broken {
				gone++
			}
		}
	}
	if all > 1 && gone == all {
		return "No machine is connected, so the cause may be the controller's own network."
	}
	return ""
}

// sights looks at everything that can be alerted about.
func (h *Hub) sights(now time.Time) ([]sight, error) {
	out := []sight{}
	add := func(s sight) { out = append(out, s) }
	is := func(bad bool) int {
		if bad {
			return broken
		}
		return good
	}
	st, err := h.store.load()
	if err != nil {
		return nil, err
	}
	place := func(id string) string {
		if g := st.group(id); g != nil {
			return g.Name
		}
		return id
	}
	machines := h.machineStatus()
	for _, m := range machines {
		name := m.Name + " at " + place(m.Group)
		offline := m.State == "offline"
		add(sight{key: "machine/" + m.ID, state: is(offline), title: name + " isn't connected to the controller",
			detail: "Its websites may still be working. Its servers can't be checked until it's back.",
			fixed:  name + " is connected again"})

		run := sight{key: "haproxy/" + m.ID, title: "HAProxy isn't running on " + name,
			detail: "Nothing is being served from this machine.", fixed: "HAProxy is running again on " + name}
		cfg := sight{key: "config/" + m.ID, title: name + " isn't running the latest configuration", detail: m.Error,
			fixed: name + " is running the latest configuration again"}
		switch {
		case m.State == "idle" || m.Disk == "foreign":
			continue // not in use yet
		case offline:
		case m.State == "current" || m.State == "stopped":
			run.state, cfg.state = is(m.State == "stopped"), good
		default:
			if m.Mode != "none" && m.Mode != "command" {
				run.state = is(!m.Live.Running)
			}
			if m.State == "takeover" {
				cfg.state = broken
				cfg.detail = "Its haproxy.cfg was changed outside hadeck. Changes and renewed certificates don't reach it until you confirm replacing the file on the Locations page."
			} else if m.State == "failed" {
				cfg.state = broken
			}
		}
		add(run)
		add(cfg)
	}

	out = append(out, shareSights(machines, place)...)
	out = append(out, failoverSights(h.failover())...)

	// Names come from what is in service, which can differ from the draft.
	names, expiring := map[string]string{}, map[string]CertInfo{}
	attempts, certs := h.acme.snapshot(), listCerts(h.store.path("certs"))
	seen := map[string]bool{}
	for _, g := range st.Groups {
		ap, err := h.store.applied(g.ID)
		if err != nil {
			return nil, err
		}
		if ap == nil {
			continue
		}
		for _, x := range ap.State.servicesIn(g.ID) {
			names["tcp/"+x.ID] = x.Name
		}
		for _, site := range ap.State.sitesIn(g.ID) {
			names[site.ID] = site.Name
			if !site.auto() || site.Status == "off" || seen[site.ID] {
				continue
			}
			seen[site.ID] = true
			s := sight{key: "issue/" + site.ID, title: "No new certificate for " + site.Name, fixed: "Got a new certificate for " + site.Name}
			if !needsCert(site, certs) {
				s.state = good
			} else if a, ok := attempts[site.ID]; ok && !a.Busy && a.Error != "" {
				s.state, s.detail = broken, a.Error
			}
			add(s)
		}
		for id, text := range ap.Certs {
			leaf, err := parseLeaf([]byte(text))
			if err != nil {
				continue
			}
			c := CertInfo{ID: id, Domains: leaf.DNSNames, Issued: leaf.NotBefore, Expires: leaf.NotAfter, Auto: strings.HasPrefix(id, autoPrefix)}
			if len(c.Domains) == 0 {
				c.Domains = []string{leaf.Subject.CommonName}
			}
			if old, ok := expiring[id]; !ok || c.Expires.Before(old.Expires) {
				expiring[id] = c
			}
		}
	}
	for id, c := range expiring {
		left, date, domains := c.Expires.Sub(now), c.Expires.Local().Format("2 January 2006"), strings.Join(c.Domains, ", ")
		if n := len(c.Domains) - 3; n > 0 {
			domains = fmt.Sprintf("%s and %d more", strings.Join(c.Domains[:3], ", "), n)
		}
		s := sight{key: "expiry/" + id, title: "The certificate for " + domains + " expires on " + date,
			fixed: "The certificate for " + domains + " was renewed until " + date}
		s.detail = "Add its replacement on the Certificates page, delete this one there, then apply."
		if c.Auto {
			s.detail = "hadeck renews it by itself, but hasn't managed to. The Certificates page shows why."
		}
		// Renewal starts with a third of the life left, so this means trouble.
		s.state = is(left < min(14*24*time.Hour, c.Expires.Sub(c.Issued)/4))
		if left > 0 {
			add(s)
		}
		// Reported again once it has expired, even if the warning was.
		s.key, s.title, s.state = "expired/"+id, "The certificate for "+domains+" expired on "+date, is(left <= 0)
		add(s)
	}

	for _, e := range h.servers(true) {
		if e.Status == "off" {
			continue
		}
		name := strings.TrimSpace(names[e.site] + " " + e.Path)
		s := sight{key: strings.Join([]string{"server", e.site, e.Path, e.Server, e.machine}, "|"), from: e.Machine + " at " + place(e.Group),
			title: name + ": server " + e.Server + " is down", fixed: name + ": server " + e.Server + " is up again"}
		if e.Detail != "" {
			s.detail = strings.ToUpper(e.Detail[:1]) + e.Detail[1:]
		}
		s.state = map[string]int{"up": good, "down": broken}[e.Status]
		add(s)
	}
	return out, nil
}

// shareSights checks that exactly one machine has each shared address.
func shareSights(machines []MachineStatus, place func(string) string) []sight {
	type group struct {
		addr           string
		holders        []string
		online, silent int // connected, with and without a shared address, and not
	}
	groups, order := map[string]*group{}, []string{}
	out := []sight{}
	for _, m := range machines {
		g := groups[m.Group]
		if g == nil {
			g = &group{}
			groups[m.Group] = g
			order = append(order, m.Group)
		}
		if m.State == "offline" {
			g.silent++
			out = append(out, sight{key: "keepalived/" + m.ID}) // can't tell
			continue
		}
		g.online++
		if m.Share == nil || m.Share.Address == "" {
			continue
		}
		g.addr = m.Share.Address
		if m.Share.Holds {
			g.holders = append(g.holders, m.Name)
		}
		s := sight{key: "keepalived/" + m.ID, state: good, title: "keepalived isn't running on " + m.Name + " at " + place(m.Group),
			detail: "This machine can't take over the shared address " + g.addr + ".", fixed: "keepalived is running again on " + m.Name + " at " + place(m.Group)}
		if m.Share.Error != "" {
			s.state = broken
		}
		out = append(out, s)
	}
	for _, id := range order {
		g := groups[id]
		if g.addr == "" {
			if g.online == 0 { // nobody is connected to tell
				out = append(out, sight{key: "share/" + id})
			}
			continue
		}
		s := sight{key: "share/" + id, state: good, fixed: "One machine at " + place(id) + " has the shared address " + g.addr + " again"}
		switch {
		case len(g.holders) > 1:
			s.state, s.title = broken, "Several machines at "+place(id)+" use the shared address "+g.addr+" at once"
			s.detail = strings.Join(g.holders, ", ") + " can't hear each other. Check that the network lets VRRP (IP protocol 112, to 224.0.0.18) through between them."
		case len(g.holders) == 0 && g.silent > 0:
			s.state = unseen // a machine that isn't connected may have it
		case len(g.holders) == 0:
			s.state, s.title = broken, "No machine at "+place(id)+" has the shared address "+g.addr
			s.detail = "Visitors who use this address can't reach your websites."
		}
		out = append(out, s)
	}
	return out
}
