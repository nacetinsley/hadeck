package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	onlineFor = 20 * time.Second
	joinLife  = time.Hour
	pollHold  = 25 * time.Second
	jobTime   = 3 * time.Minute
)

// Machine is one enrolled HAProxy machine.
type Machine struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Group   string    `json:"group"`
	KeyHash string    `json:"keyHash"`
	Joined  time.Time `json:"joined"`
}

// link is the live side of a machine; it isn't saved.
type link struct {
	report   *Report
	seen     time.Time
	jobs     chan *pending
	stopPoll context.CancelFunc
	failed   string // config ID that last failed here, so it isn't retried forever
	failMsg  string
	failOut  string

	updating  bool
	updFailed string

	secretsTried time.Time
}

type pending struct {
	job    Job
	result chan Result
	gone   context.Context
	again  bool // was sent a second time
}

// Rollout is progress shown while a location changes, and its outcome after.
type Rollout struct {
	Active   bool          `json:"active"`
	Step     string        `json:"step"`
	Error    string        `json:"error"`
	Output   string        `json:"output"`
	Finished time.Time     `json:"finished"`
	Machines []RolloutStep `json:"machines"`
}

type RolloutStep struct {
	ID    string `json:"id"`
	State string `json:"state"` // waiting, testing, applying, done, failed, undone, offline
}

// Hub is the controller: it knows the machines and drives changes to them.
type Hub struct {
	store     *Store
	acme      *acmeManager
	alerts    *alerter
	traffic   *trafficLog
	agentPort string
	certPrint string // fingerprint of the agent port's certificate

	mu       sync.Mutex
	machines map[string]*Machine
	links    map[string]*link
	joins    map[string]joinToken // by hash of the secret
	waiting  map[string]*pending  // jobs handed out, by job ID
	rollouts map[string]*Rollout
	locks    map[string]*sync.Mutex // one change per location at a time
	updMu    sync.Mutex             // guards updates.json
	relMu    sync.Mutex             // guards the stored release
	reqMu    sync.Mutex             // one look at recent requests at a time
}

type joinToken struct {
	group   string
	expires time.Time
}

func newHub(s *Store) (*Hub, error) {
	h := &Hub{store: s, machines: map[string]*Machine{}, links: map[string]*link{}, joins: map[string]joinToken{},
		waiting: map[string]*pending{}, rollouts: map[string]*Rollout{}, locks: map[string]*sync.Mutex{}}
	h.acme = newAcme(h)
	h.alerts = newAlerter(h)
	h.traffic = newTrafficLog(s)
	var list []*Machine
	if err := readJSON(s.path("machines.json"), &list); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, m := range list {
		h.machines[m.ID] = m
	}
	return h, nil
}

func hashKey(k string) string {
	s := sha256.Sum256([]byte(k))
	return hex.EncodeToString(s[:])
}

// save must be called with h.mu held.
func (h *Hub) save() error {
	return writeJSON(h.store.path("machines.json"), h.sorted())
}

func (h *Hub) sorted() []*Machine {
	list := []*Machine{}
	for _, m := range h.machines {
		list = append(list, m)
	}
	slices.SortFunc(list, func(a, b *Machine) int { return strings.Compare(a.Name+a.ID, b.Name+b.ID) })
	return list
}

func (h *Hub) link(id string) *link {
	l := h.links[id]
	if l == nil {
		l = &link{jobs: make(chan *pending, 16)}
		h.links[id] = l
	}
	return l
}

func (h *Hub) online(id string) bool {
	l := h.links[id]
	return l != nil && l.report != nil && time.Since(l.seen) < onlineFor
}

func (h *Hub) groupHasMachines(g string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, m := range h.machines {
		if m.Group == g {
			return true
		}
	}
	return false
}

func (h *Hub) editMachine(id string, fn func(*Machine)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.machines[id]
	if m == nil {
		return httpError{404, "That machine no longer exists"}
	}
	fn(m)
	if l := h.links[id]; l != nil {
		l.failed = ""
	}
	return h.save()
}

// moveMachine renames a machine or gives it to another location.
func (h *Hub) moveMachine(id, name, group string) error {
	move := func() error { return h.editMachine(id, func(m *Machine) { m.Name, m.Group = name, group }) }
	h.mu.Lock()
	m := h.machines[id]
	moves := m != nil && m.Group != group
	h.mu.Unlock()
	if ap, err := h.store.applied(group); err != nil {
		return err
	} else if !moves || ap != nil { // it gets a new configuration there
		return move()
	}
	return h.giveUpAddress(id, move)
}

func (h *Hub) removeMachine(id string) error {
	return h.giveUpAddress(id, func() error { return h.forget(id) })
}

// giveUpAddress takes the shared address out of a machine's configuration before
// it stops following its location. It would keep the address otherwise, and
// visitors would stay on a machine that no longer gets any changes.
func (h *Hub) giveUpAddress(id string, then func() error) error {
	h.mu.Lock()
	m := h.machines[id]
	if m == nil {
		h.mu.Unlock()
		return httpError{404, "That machine no longer exists"}
	}
	name, group := m.Name, m.Group
	h.mu.Unlock()
	l := h.lock(group)
	l.Lock()
	defer l.Unlock()
	h.mu.Lock()
	var rep *Report
	if h.online(id) {
		rep = h.links[id].report
	}
	h.mu.Unlock()
	if rep == nil || rep.Share == nil || rep.Share.Address == "" {
		return then()
	}
	ap, err := h.store.applied(group)
	if err != nil {
		return err
	}
	if ap != nil {
		without := *ap
		without.State.Groups = slices.Clone(ap.State.Groups)
		without.State.group(group).SharedAddress = ""
		if _, err := h.do(id, Job{Kind: "apply", Bundle: bundleFor(&without, group, rep.Env)}, jobTime); err != nil {
			return bad("%s couldn't give up the shared address: %s", name, err)
		}
	}
	return then()
}

func (h *Hub) forget(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.machines[id] == nil {
		return httpError{404, "That machine no longer exists"}
	}
	delete(h.machines, id)
	if l := h.links[id]; l != nil && l.stopPoll != nil {
		l.stopPoll()
	}
	delete(h.links, id)
	return h.save()
}

func (h *Hub) newJoin(group string) string {
	secret := randomHex(20)
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, j := range h.joins {
		if time.Now().After(j.expires) {
			delete(h.joins, k)
		}
	}
	h.joins[hashKey(secret)] = joinToken{group, time.Now().Add(joinLife)}
	return h.certPrint + "." + secret
}

// ---- the port agents connect to ----

func (h *Hub) agentRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/join", func(w http.ResponseWriter, r *http.Request) {
		v, err := h.join(r)
		reply(w, v, err)
	})
	as := func(p string, f func(http.ResponseWriter, *http.Request, string)) {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			id := h.identify(r)
			if id == "" {
				reply(w, nil, httpError{401, "this machine is not known to the controller; it may have been removed"})
				return
			}
			f(w, r, id)
		})
	}
	as("POST /agent/status", func(w http.ResponseWriter, r *http.Request, id string) {
		var rep Report
		err := body(r, &rep)
		if err == nil {
			h.mu.Lock()
			l := h.link(id)
			l.report, l.seen = &rep, time.Now()
			h.mu.Unlock()
			h.traffic.record(id, &rep, time.Now())
		}
		reply(w, nil, err)
	})
	as("POST /agent/poll", h.poll)
	as("POST /agent/program", func(w http.ResponseWriter, r *http.Request, _ string) {
		var in struct{ OS, Arch string }
		err := body(r, &in)
		var b []byte
		if err == nil {
			b, _, err = h.programFor(in.OS, in.Arch)
		}
		if err != nil {
			reply(w, nil, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(b)
	})
	as("POST /agent/result/{job}", func(w http.ResponseWriter, r *http.Request, id string) {
		var res Result
		if err := body(r, &res); err != nil {
			reply(w, nil, err)
			return
		}
		h.mu.Lock()
		if res.Report != nil {
			l := h.link(id)
			l.report, l.seen = res.Report, time.Now()
		}
		// Job IDs start with the machine's own ID, so one machine can't answer
		// for another.
		p := h.waiting[r.PathValue("job")]
		if !strings.HasPrefix(r.PathValue("job"), id+"-") {
			p = nil
		}
		delete(h.waiting, r.PathValue("job"))
		h.mu.Unlock()
		if p != nil {
			p.result <- res
		}
		reply(w, nil, nil)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
		mux.ServeHTTP(w, r)
	})
}

func (h *Hub) identify(r *http.Request) string {
	id, key, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.machines[id]
	if m == nil || subtle.ConstantTimeCompare([]byte(hashKey(key)), []byte(m.KeyHash)) != 1 {
		return ""
	}
	return id
}

func (h *Hub) join(r *http.Request) (any, error) {
	var in struct{ Secret, Hostname string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	k := hashKey(in.Secret)
	j, ok := h.joins[k]
	delete(h.joins, k)
	if !ok || time.Now().After(j.expires) {
		return nil, httpError{403, "the join token was already used or has expired; create a new one"}
	}
	name := in.Hostname
	if name == "" || len(name) > 80 || hasControl(name, false) {
		name = "New machine"
	}
	key := randomHex(32)
	m := &Machine{ID: randomHex(6), Name: name, Group: j.group, KeyHash: hashKey(key), Joined: time.Now()}
	h.machines[m.ID] = m
	if err := h.save(); err != nil {
		delete(h.machines, m.ID)
		return nil, err
	}
	log.Printf("machine %s joined location %s", name, j.group)
	return map[string]string{"id": m.ID, "key": key}, nil
}

// poll holds an agent's request open until there is work for it.
func (h *Hub) poll(w http.ResponseWriter, r *http.Request, id string) {
	// Go only notices that a caller hung up once the request is read to the end.
	io.Copy(io.Discard, r.Body)
	ctx, cancel := context.WithTimeout(r.Context(), pollHold)
	defer cancel()
	h.mu.Lock()
	l := h.link(id)
	if l.stopPoll != nil {
		l.stopPoll() // an older request may be a dead connection
	}
	l.stopPoll = cancel
	// An agent only asks for work when it has none. A job it still owes us went
	// to a connection that had died, or was lost in a crash, so send it again,
	// once. Repeating an update could undo what the first one did.
	for _, p := range h.waiting {
		if strings.HasPrefix(p.job.ID, id+"-") && !p.again && p.job.Kind != "update" && p.gone.Err() == nil {
			p.again = true
			h.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(p.job)
			return
		}
	}
	h.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			w.WriteHeader(http.StatusNoContent)
			return
		case p := <-l.jobs:
			if p.gone.Err() != nil {
				continue // nobody is waiting for this any more
			}
			if ctx.Err() != nil { // both were ready; leave the job for the next poll
				l.jobs <- p
				w.WriteHeader(http.StatusNoContent)
				return
			}
			h.mu.Lock()
			h.waiting[p.job.ID] = p
			h.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(p.job)
			return
		}
	}
}

// do gives a machine a job and waits for the outcome.
func (h *Hub) do(id string, job Job, limit time.Duration) (Result, error) {
	job.ID = id + "-" + randomHex(8)
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	p := &pending{job: job, result: make(chan Result, 1), gone: ctx}
	h.mu.Lock()
	l := h.link(id)
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.waiting, job.ID)
		h.mu.Unlock()
	}()
	select {
	case l.jobs <- p:
	default:
		return Result{}, errors.New("the machine is not responding")
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case res := <-p.result:
			if !res.OK {
				return res, errors.New(res.Error)
			}
			return res, nil
		case <-tick.C:
			h.mu.Lock()
			up := h.online(id)
			h.mu.Unlock()
			if !up {
				return Result{}, errors.New("the machine disconnected")
			}
		case <-ctx.Done():
			return Result{}, errors.New("the machine did not finish in time")
		}
	}
}

// sendTokens gives every connected machine at these locations the current
// certificate challenge answers, and returns how many confirmed.
func (h *Hub) sendTokens(groups []string, tokens map[string]string) int {
	h.mu.Lock()
	var ids []string
	for id, m := range h.machines {
		if slices.Contains(groups, m.Group) && h.online(id) {
			ids = append(ids, id)
		}
	}
	h.mu.Unlock()
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for _, id := range ids {
		wg.Go(func() {
			if _, err := h.do(id, Job{Kind: "tokens", Tokens: tokens}, 30*time.Second); err == nil {
				mu.Lock()
				n++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return n
}

// ---- changing what a location runs ----

func bundleFor(a *Applied, group string, env RenderEnv) Bundle {
	cfg := render(a.State, group, certPrint(a.Certs), env)
	b := Bundle{ID: idOf(cfg), Cfg: cfg, Certs: a.Certs}
	if env.ClientCADir != "" {
		b.ClientCA = clientCAFor(a.State, group)
	}
	return b
}

func (h *Hub) lock(group string) *sync.Mutex {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.locks[group] == nil {
		h.locks[group] = &sync.Mutex{}
	}
	return h.locks[group]
}

func (h *Hub) progress(group string, fn func(*Rollout)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fn(h.rollouts[group])
}

func (r *Rollout) set(id, state string) {
	for i := range r.Machines {
		if r.Machines[i].ID == id {
			r.Machines[i].State = state
		}
	}
}

const tooOldForClientCerts = "this machine runs an older hadeck that can't ask for client certificates; update it on the Updates page"

const tooOldToShare = "this machine runs an older hadeck that can't share an address; update it on the Updates page"

// tooOld says why a machine's hadeck can't do what its location now asks of
// it. It would accept the configuration and ignore that part.
func tooOld(ap *Applied, group string, rep *Report) string {
	switch {
	case ap.State.group(group).SharedAddress != "" && rep.Share == nil:
		return tooOldToShare
	case rep.Failover == nil && len(watches(ap.State, group)) > 0:
		return tooOldToWatch
	case clientCAFor(ap.State, group) != "" && rep.Env.ClientCADir == "":
		return tooOldForClientCerts // it would turn away everyone who needs a certificate
	}
	return ""
}

type target struct {
	id, name string
	bundle   Bundle
	takeover bool
}

// applyDraft starts putting the draft into service at the given locations and
// returns; progress is in the rollouts.
func (h *Hub) applyDraft(groups []string, note string, takeover []string) error {
	st, err := h.store.load()
	if err != nil {
		return err
	}
	if err := st.normalize(); err != nil {
		return bad("%s", err)
	}
	groups = cleanList(groups, false)
	if len(groups) == 0 {
		return bad("Choose at least one location")
	}
	next := map[string]Applied{}
	for _, g := range groups {
		if st.group(g) == nil {
			return bad("That location no longer exists")
		}
		certs, err := h.store.certsFor(st, g)
		if err != nil {
			return err
		}
		next[g] = Applied{Time: time.Now(), Note: note, State: st, Certs: certs}
	}
	h.mu.Lock()
	for _, g := range groups {
		if r := h.rollouts[g]; r != nil && r.Active {
			h.mu.Unlock()
			return bad("%s is still being updated. Wait for that to finish.", st.group(g).Name)
		}
	}
	for _, g := range groups {
		h.rollouts[g] = &Rollout{Active: true, Step: "Waiting to start", Machines: []RolloutStep{}}
	}
	h.mu.Unlock()

	go func() {
		var wg sync.WaitGroup
		var mu sync.Mutex
		done := []string{}
		for _, g := range groups {
			wg.Go(func() {
				l := h.lock(g)
				l.Lock()
				defer l.Unlock()
				if h.rollout(g, next[g], takeover) == nil {
					mu.Lock()
					done = append(done, g)
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if len(done) > 0 {
			slices.Sort(done)
			if err := h.store.recordVersion(Version{ID: newID(), Time: time.Now(), Note: note, Groups: done, State: st}); err != nil {
				log.Printf("saving history: %v", err)
			}
			h.acme.wake()
		}
	}()
	return nil
}

// rollout tests a new state on every connected machine of a location, then
// switches them one at a time. If any fails, those already switched go back, so
// a location's machines never stay different from each other.
// The location's lock must be held.
func (h *Hub) rollout(group string, next Applied, takeover []string) (err error) {
	output := ""
	defer func() {
		h.progress(group, func(r *Rollout) {
			r.Active, r.Finished, r.Output, r.Step = false, time.Now(), output, ""
			if err != nil {
				r.Error = err.Error()
			}
		})
	}()
	var targets []target
	h.mu.Lock()
	ro := &Rollout{Active: true, Step: "Testing", Machines: []RolloutStep{}}
	for _, m := range h.sorted() {
		if m.Group != group {
			continue
		}
		if !h.online(m.ID) {
			ro.Machines = append(ro.Machines, RolloutStep{m.ID, "offline"})
			continue
		}
		rep := h.links[m.ID].report
		if g := next.State.group(group); g.SharedAddress != "" && rep.Share == nil {
			err = fmt.Errorf("%s runs an older hadeck that can't share an address. Update it on the Updates page first", m.Name)
		}
		if clientCAFor(next.State, group) != "" && rep.Env.ClientCADir == "" {
			err = fmt.Errorf("%s runs an older hadeck that can't ask for client certificates. Update it on the Updates page first", m.Name)
		}
		t := target{m.ID, m.Name, bundleFor(&next, group, rep.Env), slices.Contains(takeover, m.ID)}
		targets = append(targets, t)
		ro.Machines = append(ro.Machines, RolloutStep{m.ID, "testing"})
		if (rep.Disk == "foreign" || rep.Disk == "modified") && !t.takeover {
			err = fmt.Errorf("%s has a configuration hadeck didn't write. Confirm replacing it, then apply again", m.Name)
		}
	}
	h.rollouts[group] = ro
	total := len(ro.Machines)
	h.mu.Unlock()
	if err != nil {
		return err
	}
	if total > 0 && len(targets) == 0 {
		return errors.New("no machine at this location is connected")
	}

	type outcome struct {
		t   target
		res Result
		err error
	}
	results := make(chan outcome, len(targets))
	for _, t := range targets {
		go func() {
			res, err := h.do(t.id, Job{Kind: "check", Bundle: t.bundle}, jobTime)
			results <- outcome{t, res, err}
		}()
	}
	for range targets {
		o := <-results
		h.progress(group, func(r *Rollout) {
			if o.err != nil {
				r.set(o.t.id, "failed")
			} else {
				r.set(o.t.id, "waiting")
			}
		})
		if o.err != nil && err == nil {
			err, output = fmt.Errorf("%s: %w. Nothing was changed", o.t.name, o.err), o.res.Output
		}
	}
	if err != nil {
		return err
	}

	for i, t := range targets {
		h.progress(group, func(r *Rollout) { r.Step = "Updating " + t.name; r.set(t.id, "applying") })
		res, e := h.do(t.id, Job{Kind: "apply", Bundle: t.bundle, Takeover: t.takeover}, jobTime)
		if e == nil {
			h.progress(group, func(r *Rollout) { r.set(t.id, "done") })
			continue
		}
		output = res.Output
		h.progress(group, func(r *Rollout) { r.set(t.id, "failed"); r.Step = "Undoing" })
		msg := "The previous configuration is back in service"
		for j := i - 1; j >= 0; j-- {
			if _, ue := h.do(targets[j].id, Job{Kind: "rollback", Bundle: Bundle{ID: targets[j].bundle.ID}}, jobTime); ue != nil {
				msg = fmt.Sprintf("Undoing the change on %s also failed: %v", targets[j].name, ue)
			} else {
				h.progress(group, func(r *Rollout) { r.set(targets[j].id, "undone") })
			}
		}
		return fmt.Errorf("%s: %w. %s", t.name, e, msg)
	}
	return h.store.setApplied(group, next)
}

// refreshAutoCert puts a newly issued certificate into service at a location,
// leaving unapplied edits alone.
func (h *Hub) refreshAutoCert(group, site string) error {
	l := h.lock(group)
	l.Lock()
	defer l.Unlock()
	ap, err := h.store.applied(group)
	if err != nil || ap == nil {
		return err
	}
	certs, err := h.store.certsFor(ap.State, group)
	if err != nil {
		return err
	}
	id := autoPrefix + site
	if certs[id] == "" || certs[id] == ap.Certs[id] {
		return nil
	}
	if ap.Certs == nil {
		ap.Certs = map[string]string{}
	}
	ap.Certs[id] = certs[id]
	h.mu.Lock()
	h.rollouts[group] = &Rollout{Active: true, Step: "Installing a certificate", Machines: []RolloutStep{}}
	h.mu.Unlock()
	return h.rollout(group, *ap, nil)
}

// reconcile brings machines that were offline, or have just joined, up to what
// their location runs.
func (h *Hub) reconcile() {
	h.mu.Lock()
	groups := map[string]bool{}
	for id, m := range h.machines {
		if h.online(id) {
			groups[m.Group] = true
		}
	}
	h.mu.Unlock()
	for g := range groups {
		l := h.lock(g)
		if !l.TryLock() {
			continue
		}
		go func() {
			defer l.Unlock()
			ap, err := h.store.applied(g)
			if err != nil || ap == nil {
				return
			}
			for _, t := range h.behind(g, ap) {
				res, err := h.do(t.id, Job{Kind: "apply", Bundle: t.bundle, Takeover: t.takeover}, jobTime)
				h.mu.Lock()
				if k := h.links[t.id]; k != nil && err != nil {
					k.failed, k.failMsg, k.failOut = t.bundle.ID, err.Error(), res.Output
				}
				h.mu.Unlock()
				if err != nil {
					log.Printf("catching up %s: %v", t.name, err)
				} else {
					log.Printf("%s is up to date", t.name)
				}
			}
		}()
	}
}

func (h *Hub) behind(group string, ap *Applied) []target {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []target
	for _, m := range h.sorted() {
		if m.Group != group || !h.online(m.ID) {
			continue
		}
		l := h.links[m.ID]
		if l.report.Disk != "ours" && l.report.Disk != "missing" {
			continue // needs the user's decision
		}
		b := bundleFor(ap, group, l.report.Env)
		if old := tooOld(ap, group, l.report); old != "" {
			l.failed, l.failMsg, l.failOut = b.ID, old, ""
			continue
		} else if l.failMsg == tooOldToShare || l.failMsg == tooOldToWatch || l.failMsg == tooOldForClientCerts {
			l.failed, l.failMsg = "", ""
		}
		if l.report.Running != b.ID && l.failed != b.ID {
			out = append(out, target{m.ID, m.Name, b, false})
		}
	}
	return out
}

// retry applies the location's current config to one machine again, for
// instance to confirm replacing a hand-written config.
func (h *Hub) retry(id string, takeover bool) error {
	h.mu.Lock()
	m := h.machines[id]
	if m == nil {
		h.mu.Unlock()
		return httpError{404, "That machine no longer exists"}
	}
	group, up := m.Group, h.online(id)
	h.mu.Unlock()
	if !up {
		return bad("%s is not connected", m.Name)
	}
	l := h.lock(group)
	l.Lock()
	defer l.Unlock()
	ap, err := h.store.applied(group)
	if err != nil {
		return err
	}
	if ap == nil {
		return bad("Nothing has been applied to this location yet. Review and apply your changes instead.")
	}
	h.mu.Lock()
	rep := h.link(id).report
	h.mu.Unlock()
	if old := tooOld(ap, group, rep); old != "" {
		return bad("%s: %s", m.Name, old)
	}
	b := bundleFor(ap, group, rep.Env)
	res, err := h.do(id, Job{Kind: "apply", Bundle: b, Takeover: takeover}, jobTime)
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.link(id)
	if err != nil {
		k.failed, k.failMsg, k.failOut = b.ID, err.Error(), res.Output
		return bad("%s: %s", m.Name, err)
	}
	k.failed = ""
	return nil
}

func (h *Hub) loop() {
	for {
		h.reconcile()
		h.shareSecrets()
		time.Sleep(3 * time.Second)
	}
}

// ---- what the web interface shows ----

type GroupStatus struct {
	Pending   bool       `json:"pending"`
	AppliedAt *time.Time `json:"appliedAt"`
	Rollout   *Rollout   `json:"rollout"`
}

func (h *Hub) groupStatus(st State) (map[string]GroupStatus, error) {
	out := map[string]GroupStatus{}
	for _, g := range st.Groups {
		ap, err := h.store.applied(g.ID)
		if err != nil {
			return nil, err
		}
		s := GroupStatus{}
		if ap == nil {
			s.Pending = len(st.sitesIn(g.ID)) > 0 || len(st.servicesIn(g.ID)) > 0 || h.groupHasMachines(g.ID)
		} else {
			certs, err := h.store.certsFor(st, g.ID)
			if err != nil {
				return nil, err
			}
			next := Applied{State: st, Certs: certs}
			s.AppliedAt = &ap.Time
			s.Pending = bundleFor(&next, g.ID, stdEnv).ID != bundleFor(ap, g.ID, stdEnv).ID ||
				st.Settings != ap.State.Settings && slices.ContainsFunc(st.sitesIn(g.ID), func(s Site) bool { return s.auto() })
		}
		h.mu.Lock()
		if r := h.rollouts[g.ID]; r != nil {
			c := *r
			c.Machines = slices.Clone(r.Machines)
			s.Rollout = &c
		}
		h.mu.Unlock()
		out[g.ID] = s
	}
	return out, nil
}

type MachineStatus struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Group    string       `json:"group"`
	State    string       `json:"state"` // current, behind, failed, takeover, stopped, idle, offline
	Error    string       `json:"error"`
	Output   string       `json:"output"`
	Seen     *time.Time   `json:"seen"`
	Version  string       `json:"version"`
	Platform string       `json:"platform"`
	Mode     string       `json:"mode"`
	Config   string       `json:"config"`
	CanCheck bool         `json:"canCheck"`
	Disk     string       `json:"disk"`
	Share    *ShareStatus `json:"share"`
	Live     LiveStatus   `json:"live"`
	HTTP3    string       `json:"http3"` // yes, limited, no; empty: its hadeck is too old to say
	HTTP3Why string       `json:"http3Why"`
}

func (h *Hub) machineStatus() []MachineStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []MachineStatus{}
	applied := map[string]*Applied{}
	for _, m := range h.sorted() {
		s := MachineStatus{ID: m.ID, Name: m.Name, Group: m.Group, State: "offline"}
		if l := h.links[m.ID]; l != nil && l.report != nil {
			r := l.report
			seen := l.seen
			s.Seen, s.Version, s.Platform, s.Mode, s.Config = &seen, r.Version, r.OS+"/"+r.Arch, r.Mode, r.Config
			s.CanCheck, s.Disk, s.Live, s.Share = r.CanCheck, r.Disk, r.Live, r.Share
			s.HTTP3, s.HTTP3Why = r.Env.QUIC, r.HTTP3Why
			s.Live.Backends, s.Live.Traffic = nil, nil
			if _, ok := applied[m.Group]; !ok {
				applied[m.Group], _ = h.store.applied(m.Group)
			}
			if h.online(m.ID) {
				ap := applied[m.Group]
				id := ""
				if ap != nil {
					id = bundleFor(ap, m.Group, r.Env).ID
				}
				switch {
				case r.Disk == "foreign" || r.Disk == "modified":
					s.State = "takeover"
				case ap == nil:
					s.State = "idle"
				case r.Running == id && (r.Live.Running || r.Mode == "none" || r.Mode == "command"):
					s.State = "current"
				case r.Running == id:
					s.State = "stopped"
				case l.failed == id:
					s.State, s.Error, s.Output = "failed", l.failMsg, l.failOut
				default:
					s.State = "behind"
				}
			}
		}
		out = append(out, s)
	}
	return out
}

type ServerHealth struct {
	Group   string `json:"group"`
	Machine string `json:"machine"`
	Path    string `json:"path"`
	Server  string `json:"server"`
	Own     bool   `json:"own"`    // only this location uses it
	Status  string `json:"status"` // up, down, off, unknown
	Detail  string `json:"detail"`

	site, machine string // IDs
}

// health maps each website in service to how every machine sees its servers.
func (h *Hub) health() map[string][]ServerHealth {
	out := map[string][]ServerHealth{}
	for _, e := range h.servers() {
		out[e.site] = append(out[e.site], e)
	}
	return out
}

// servers lists every server as each machine that uses it sees it. That includes
// machines that can't say at the moment: a server that nobody can ask about is
// neither up nor down.
func (h *Hub) servers() []ServerHealth {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []ServerHealth{}
	applied := map[string]*Applied{}
	for _, m := range h.sorted() {
		var live LiveStatus
		if h.online(m.ID) {
			live = h.links[m.ID].report.Live
		}
		if _, ok := applied[m.Group]; !ok {
			applied[m.Group], _ = h.store.applied(m.Group)
		}
		ap := applied[m.Group]
		if ap == nil {
			continue
		}
		// Servers are known by their position, which another configuration may
		// give to a different one.
		if h.online(m.ID) {
			if r := h.links[m.ID].report; r.Running != bundleFor(ap, m.Group, r.Env).ID {
				live.Backends = nil
			}
		}
		add := func(key, backend, path string, p Pool) {
			for i, s := range p.Servers {
				if !s.at(m.Group) {
					continue
				}
				v, ok := live.Backends[backend][fmt.Sprintf("s%d", i+1)]
				e := ServerHealth{site: key, machine: m.ID, Group: m.Group, Machine: m.Name, Path: path,
					Server: fmt.Sprintf("%s:%d", s.Address, s.Port), Own: s.Group != "", Status: "unknown", Detail: v.Check}
				switch {
				case !ok:
					if s.Disabled {
						e.Status = "off"
					}
				case strings.HasPrefix(v.Status, "UP") || v.Status == "no check":
					e.Status = "up"
				case strings.HasPrefix(v.Status, "DOWN"):
					e.Status, e.Detail = "down", v.reason()
				case strings.HasPrefix(v.Status, "MAINT"):
					e.Status = "off"
					if !s.Disabled { // for example, its name doesn't resolve
						e.Status, e.Detail = "down", "its name can't be looked up"
					}
				}
				out = append(out, e)
			}
		}
		for _, site := range ap.State.sitesIn(m.Group) {
			if site.Status != "live" || site.Kind != "proxy" {
				continue
			}
			add(site.ID, site.ID, "", site.Pool)
			for i, p := range site.Paths {
				add(site.ID, fmt.Sprintf("%s__path%d", site.ID, i+1), p.Path, p.Pool)
			}
		}
		for _, x := range ap.State.servicesIn(m.Group) {
			if x.Status == "live" {
				add("tcp/"+x.ID, "hadeck_tcp_"+x.ID, "", x.Pool)
			}
		}
	}
	return out
}

type ReviewMachine struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Online  bool   `json:"online"`
	Disk    string `json:"disk"`
	DiskCfg string `json:"diskCfg"`
}

type Review struct {
	Group    string          `json:"group"`
	Name     string          `json:"name"`
	Current  string          `json:"current"`
	Next     string          `json:"next"`
	Changes  []string        `json:"changes"`
	Certs    []string        `json:"certs"` // certificates added, replaced or removed
	Machines []ReviewMachine `json:"machines"`
}

// describe sums up in words what applying would change at a location.
func describe(ap *Applied, st State, g Group) []string {
	out := []string{}
	old := map[string]Site{}
	if ap != nil {
		for _, s := range ap.State.sitesIn(g.ID) {
			old[s.ID] = s
		}
		if was := ap.State.group(g.ID); was != nil && !reflect.DeepEqual(*was, g) {
			out = append(out, "Changes the settings of this location")
		}
	}
	for _, s := range st.sitesIn(g.ID) {
		was, ok := old[s.ID]
		delete(old, s.ID)
		was.Groups = s.Groups // other locations don't matter here
		if !ok {
			out = append(out, "Adds "+s.Domains[0])
		} else if !reflect.DeepEqual(was, s) {
			out = append(out, "Changes "+s.Domains[0])
		}
	}
	for _, s := range old {
		out = append(out, "Removes "+s.Domains[0])
	}
	oldSvc := map[string]Service{}
	if ap != nil {
		for _, s := range ap.State.servicesIn(g.ID) {
			oldSvc[s.ID] = s
		}
	}
	for _, s := range st.servicesIn(g.ID) {
		was, ok := oldSvc[s.ID]
		delete(oldSvc, s.ID)
		was.Groups = s.Groups
		if !ok {
			out = append(out, "Adds service "+s.Name)
		} else if !reflect.DeepEqual(was, s) {
			out = append(out, "Changes service "+s.Name)
		}
	}
	for _, s := range oldSvc {
		out = append(out, "Removes service "+s.Name)
	}
	if ap != nil && len(out) == 0 && watchLines(watches(ap.State, g.ID)) != watchLines(watches(st, g.ID)) {
		out = append(out, "Changes what this location watches for failover")
	}
	slices.Sort(out)
	return out
}

// review compares the draft with what's in service at each location that would
// change.
func (h *Hub) review() ([]Review, error) {
	st, err := h.store.load()
	if err != nil {
		return nil, err
	}
	status, err := h.groupStatus(st)
	if err != nil {
		return nil, err
	}
	out := []Review{}
	for _, g := range st.Groups {
		if !status[g.ID].Pending {
			continue
		}
		rv := Review{Group: g.ID, Name: g.Name, Certs: []string{}, Machines: []ReviewMachine{}}
		env := stdEnv
		h.mu.Lock()
		for _, m := range h.sorted() {
			if m.Group != g.ID {
				continue
			}
			x := ReviewMachine{ID: m.ID, Name: m.Name, Online: h.online(m.ID)}
			if x.Online {
				r := h.links[m.ID].report
				env, x.Disk, x.DiskCfg = r.Env, r.Disk, r.DiskCfg
			}
			rv.Machines = append(rv.Machines, x)
		}
		h.mu.Unlock()
		certs, err := h.store.certsFor(st, g.ID)
		if err != nil {
			return nil, err
		}
		ap, err := h.store.applied(g.ID)
		if err != nil {
			return nil, err
		}
		old := map[string]string{}
		if ap != nil {
			rv.Current, old = bundleFor(ap, g.ID, env).Cfg, ap.Certs
		}
		rv.Changes = describe(ap, st, g)
		rv.Next = bundleFor(&Applied{State: st, Certs: certs}, g.ID, env).Cfg
		for id, pem := range certs {
			if old[id] == "" {
				rv.Certs = append(rv.Certs, "Adds "+id)
			} else if old[id] != pem {
				rv.Certs = append(rv.Certs, "Replaces "+id)
			}
		}
		for id := range old {
			if certs[id] == "" {
				rv.Certs = append(rv.Certs, "Removes "+id)
			}
		}
		slices.Sort(rv.Certs)
		out = append(out, rv)
	}
	return out, nil
}
