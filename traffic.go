package main

import (
	"log"
	"strings"
	"sync"
	"time"
)

// Count is what HAProxy counted for one backend since it started.
type Count struct {
	Requests int `json:"n"`
	Refused  int `json:"r"`  // 4xx answers
	Errors   int `json:"e"`  // 5xx answers
	Time     int `json:"ms"` // average until the server's answer, over its latest requests
}

// bucket is one bar of the graph: start time, requests, 4xx, 5xx, and the sum
// of the response times.
type bucket [5]int64

var ranges = map[string]struct{ step, span int64 }{
	"day":  {5 * 60, 24 * 3600},
	"week": {3600, 7 * 24 * 3600},
}

// trafficLog adds up what the machines report, per website.
type trafficLog struct {
	store *Store
	mu    sync.Mutex
	last  map[string]counted             // by machine
	sites map[string]map[string][]bucket // by website, then range
	dirty bool
}

type counted struct {
	pid    int
	at     time.Time
	counts map[string]Count
}

func newTrafficLog(s *Store) *trafficLog {
	t := &trafficLog{store: s, last: map[string]counted{}}
	readJSON(s.path("traffic.json"), &t.sites)
	if t.sites == nil {
		t.sites = map[string]map[string][]bucket{}
	}
	return t
}

// record takes a machine's running totals and keeps what's new in them.
func (t *trafficLog) record(machine string, rep *Report, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	live := rep.Live
	if rep.Disk != "ours" {
		// The counts start with the first configuration hadeck puts there.
		t.last[machine] = counted{pid: -1, at: now}
		return
	}
	if !live.Running || live.Traffic == nil {
		return
	}
	prev, ok := t.last[machine]
	t.last[machine] = counted{live.Pid, now, live.Traffic}
	// After a gap there's no telling when the requests came in.
	if !ok || now.Sub(prev.at) > 2*time.Minute || now.Before(prev.at) {
		return
	}
	for name, c := range live.Traffic {
		was := prev.counts[name]
		if live.Pid != prev.pid || c.Requests < was.Requests || c.Refused < was.Refused || c.Errors < was.Errors {
			was = Count{} // HAProxy was reloaded and counts from zero
		}
		n := int64(c.Requests - was.Requests)
		id, _, _ := strings.Cut(name, "__")
		if n <= 0 || !reID.MatchString(id) {
			continue
		}
		if t.sites[id] == nil {
			t.sites[id] = map[string][]bucket{}
		}
		for k, r := range ranges {
			t.sites[id][k] = addTo(t.sites[id][k], r.step, r.span, now.Unix(),
				bucket{0, n, int64(c.Refused - was.Refused), int64(c.Errors - was.Errors), n * int64(max(c.Time, 0))})
		}
		t.dirty = true
	}
}

func addTo(list []bucket, step, span, now int64, b bucket) []bucket {
	b[0] = now - now%step
	for len(list) > 0 && list[0][0] <= now-span {
		list = list[1:]
	}
	for len(list) > 0 && list[len(list)-1][0] > b[0] { // the clock was set back
		list = list[:len(list)-1]
	}
	if len(list) == 0 || list[len(list)-1][0] < b[0] {
		return append(list, b)
	}
	end := &list[len(list)-1]
	for i := 1; i < len(b); i++ {
		end[i] += b[i]
	}
	return list
}

// graph returns every bar of a range, empty ones included.
func (t *trafficLog) graph(site, name string, now time.Time) (int64, []bucket) {
	r := ranges[name]
	t.mu.Lock()
	defer t.mu.Unlock()
	n := r.span / r.step
	first := now.Unix() - now.Unix()%r.step - (n-1)*r.step
	out := make([]bucket, n)
	for i := range out {
		out[i][0] = first + int64(i)*r.step
	}
	for _, b := range t.sites[site][name] {
		if i := (b[0] - first) / r.step; b[0] >= first && i < n {
			out[i] = b
		}
	}
	return r.step, out
}

// lastHour sums up each website's requests and server errors.
func (t *trafficLog) lastHour(now time.Time) map[string][2]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string][2]int64{}
	for id, s := range t.sites {
		var sum [2]int64
		for _, b := range s["day"] {
			if b[0] > now.Unix()-3600 && b[0] <= now.Unix() {
				sum[0] += b[1]
				sum[1] += b[3]
			}
		}
		if sum[0] > 0 {
			out[id] = sum
		}
	}
	return out
}

func (t *trafficLog) save() {
	st, err := t.store.load()
	if err != nil {
		return
	}
	keep := map[string]bool{}
	for _, s := range st.Sites {
		keep[s.ID] = true
	}
	for _, g := range st.Groups {
		if ap, err := t.store.applied(g.ID); err == nil && ap != nil {
			for _, s := range ap.State.Sites {
				keep[s.ID] = true
			}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for id := range t.sites {
		if !keep[id] {
			delete(t.sites, id)
			t.dirty = true
		}
	}
	if !t.dirty {
		return
	}
	if err := writeJSON(t.store.path("traffic.json"), t.sites); err != nil {
		log.Printf("saving traffic: %v", err)
		return
	}
	t.dirty = false
}

func (t *trafficLog) loop() {
	for {
		time.Sleep(5 * time.Minute)
		t.save()
	}
}
