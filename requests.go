package main

import (
	"errors"
	"log"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Request is one visit, as HAProxy logged it. Agents keep the latest in memory;
// the controller only asks for them when someone looks.
type Request struct {
	Time    time.Time `json:"time"`
	Visitor string    `json:"visitor"`
	Host    string    `json:"host"`
	Method  string    `json:"method"`
	Path    string    `json:"path"`
	Status  int       `json:"status"`
	Ms      int       `json:"ms"`
	Server  string    `json:"server"` // empty: HAProxy answered by itself
	End     string    `json:"end"`    // HAProxy's code for how it ended, if not normally
	Machine string    `json:"machine"`
	Why     string    `json:"why"`
}

func (r Request) failed() bool { return r.Status >= 400 || r.Status < 100 }

// reason says in plain words what went wrong between HAProxy and the server.
func (r Request) reason() string {
	if len(r.End) < 2 {
		return ""
	}
	switch {
	case r.End[0] == 'C' || r.End[0] == 'c':
		return "the visitor left before it finished"
	case r.End[:2] == "SC":
		return "couldn't connect to a server"
	case r.End[0] == 's' && r.End[1] == 'C':
		return "connecting to the server took too long"
	case r.End[0] == 's':
		return "the server took too long"
	case r.End[0] == 'S':
		return "the server broke off the connection"
	case r.End[:2] == "PH":
		return "the server's answer wasn't valid"
	}
	return ""
}

// HAProxy's "option httplog" format, with the website and host captured.
var reLogLine = regexp.MustCompile(`^(\S+):\d+ \[[^\]]+\] hadeck_web~? (\S+)/(\S+) [-+\d]+/[-+\d]+/[-+\d]+/[-+\d]+/\+?(-?\d+) (-?\d+) \S+ \S+ \S+ (\S)(\S)\S\S \S+ \S+ \{([^|}]*)\|([^|}]*)\}.*? "([A-Za-z]+) (\S+)`)

func parseLogLine(line string) (site string, r Request, ok bool) {
	m := reLogLine.FindStringSubmatch(line)
	if m == nil || !reID.MatchString(m[8]) {
		return "", r, false
	}
	r = Request{Visitor: strings.TrimPrefix(m[1], "::ffff:"), Host: m[9], Method: m[10], Path: m[11]}
	r.Ms, _ = strconv.Atoi(m[4])
	r.Status, _ = strconv.Atoi(m[5])
	if m[3] != "<NOSRV>" {
		r.Server = m[2] + "/" + m[3]
	}
	if m[6]+m[7] != "--" {
		r.End = m[6] + m[7]
	}
	// HTTP/2 requests are logged with the whole address.
	if _, rest, ok := strings.Cut(r.Path, "://"); ok && !strings.HasPrefix(r.Path, "/") {
		_, p, _ := strings.Cut(rest, "/")
		r.Path = "/" + p
	}
	// What follows a question mark can hold passwords and tokens.
	if p, _, ok := strings.Cut(r.Path, "?"); ok {
		r.Path = p + "?…"
	}
	if len(r.Path) > 500 {
		r.Path = strings.ToValidUTF8(r.Path[:500], "") + "…"
	}
	return m[8], r, true
}

const (
	keepRequests = 200 // per website
	keepFailures = 100 // more, so a busy website's failures aren't pushed out
	keepSites    = 1000
)

type requestLog struct {
	mu      sync.Mutex
	sites   map[string]*[2][]Request // the latest that worked, and that failed
	servers map[string]string        // addresses, by backend and server name
}

func (l *requestLog) add(line string, now time.Time) {
	site, r, ok := parseLogLine(line)
	if !ok {
		return
	}
	r.Time = now
	l.mu.Lock()
	defer l.mu.Unlock()
	if r.Server != "" {
		r.Server = l.servers[r.Server]
	}
	if l.sites[site] == nil {
		if len(l.sites) >= keepSites {
			return
		}
		if l.sites == nil {
			l.sites = map[string]*[2][]Request{}
		}
		l.sites[site] = &[2][]Request{}
	}
	i, limit := 0, keepRequests
	if r.failed() {
		i, limit = 1, keepFailures
	}
	list := append(l.sites[site][i], r)
	if len(list) >= 2*limit { // rarely, so adding stays cheap
		list = slices.Clone(list[len(list)-limit:])
	}
	l.sites[site][i] = list
}

func (l *requestLog) of(site string) []Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []Request{}
	if s := l.sites[site]; s != nil {
		out = append(out, s[0][max(0, len(s[0])-keepRequests):]...)
		out = append(out, s[1][max(0, len(s[1])-keepFailures):]...)
	}
	return out
}

// learn notes which address each server in a configuration has. If it no longer
// records requests, the ones kept so far are dropped.
func (l *requestLog) learn(cfg string) {
	servers, backend := map[string]string{}, ""
	for _, line := range strings.Split(cfg, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && (f[0] == "backend" || f[0] == "listen") {
			backend = f[1]
		} else if len(f) >= 3 && f[0] == "server" {
			servers[backend+"/"+f[1]] = f[2]
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.servers = servers
	if !strings.Contains(cfg, captureSite) {
		l.sites = nil
	}
}

// listen receives HAProxy's log, over UDP on the port that also answers
// certificate challenges.
func (l *requestLog) listen(addr string) {
	c, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Printf("agent: can't record recent requests: %v", err)
		return
	}
	buf := make([]byte, 64<<10)
	for {
		n, _, err := c.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		l.add(string(buf[:n]), time.Now())
	}
}

// ---- controller ----

type RequestSource struct {
	Machine string `json:"machine"`
	Group   string `json:"group"`
	Note    string `json:"note"` // why it has nothing to show
	Off     bool   `json:"off"`  // its location doesn't record requests
}

// requests collects a website's latest visits from every machine serving it.
func (h *Hub) requests(site string) ([]Request, []RequestSource, error) {
	h.reqMu.Lock() // so people reloading the page can't fill up a machine's queue
	defer h.reqMu.Unlock()
	type ask struct {
		id string
		at int
	}
	var asks []ask
	src := []RequestSource{}
	h.mu.Lock()
	machines := h.sorted()
	online := map[string]bool{}
	for _, m := range machines {
		online[m.ID] = h.online(m.ID)
	}
	names, groups := map[string]string{}, map[string]string{}
	for _, m := range machines {
		names[m.ID], groups[m.ID] = m.Name, m.Group
	}
	h.mu.Unlock()
	for _, m := range machines {
		ap, err := h.store.applied(groups[m.ID])
		if err != nil {
			return nil, nil, err
		}
		if ap == nil || !slices.ContainsFunc(ap.State.sitesIn(groups[m.ID]), func(s Site) bool { return s.ID == site && s.Status != "off" }) {
			continue
		}
		s := RequestSource{Machine: names[m.ID], Group: groups[m.ID]}
		if g := ap.State.group(s.Group); g == nil || !g.Requests {
			s.Off = true
		} else if !online[m.ID] {
			s.Note = "isn't connected"
		} else {
			asks = append(asks, ask{m.ID, len(src)})
		}
		src = append(src, s)
	}
	var wg sync.WaitGroup
	got := make([][]Request, len(asks))
	for i, a := range asks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := h.do(a.id, Job{Kind: "requests", Site: site}, 8*time.Second)
			if err != nil {
				src[a.at].Note = "didn't answer: " + err.Error()
				return
			}
			for _, r := range res.Requests {
				r.Machine, r.Why = src[a.at].Machine, r.reason()
				got[i] = append(got[i], r)
			}
		}()
	}
	wg.Wait()
	all := append([]Request{}, slices.Concat(got...)...)
	slices.SortStableFunc(all, func(a, b Request) int { return b.Time.Compare(a.Time) })
	return all, src, nil
}
