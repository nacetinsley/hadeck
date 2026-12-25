package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ---- messages between controller and agent ----

// Bundle is everything one machine needs to run.
type Bundle struct {
	ID    string            `json:"id"`
	Cfg   string            `json:"cfg"`
	Certs map[string]string `json:"certs"`
	// PEM of the authorities that sign client certificates, when the config asks for them.
	ClientCA string `json:"clientCa,omitempty"`
}

type Job struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"` // check, apply, rollback, tokens, update, requests, failover, return
	Bundle   Bundle            `json:"bundle"`
	Takeover bool              `json:"takeover"`
	Tokens   map[string]string `json:"tokens"`
	Version  string            `json:"version"`
	SHA256   string            `json:"sha256"`
	Site     string            `json:"site"`
	Secrets  *FailoverSecrets  `json:"secrets,omitempty"`
}

type Result struct {
	OK     bool    `json:"ok"`
	Error  string  `json:"error"`
	Output string  `json:"output"`
	Report *Report `json:"report"`

	Requests []Request `json:"requests,omitempty"`
}

type Report struct {
	Hostname string     `json:"hostname"`
	Version  string     `json:"version"`
	OS       string     `json:"os"`
	Arch     string     `json:"arch"`
	Mode     string     `json:"mode"`
	CanCheck bool       `json:"canCheck"`
	Config   string     `json:"config"`
	Env      RenderEnv  `json:"env"`
	Disk     string     `json:"disk"` // missing, ours, foreign, modified
	DiskCfg  string     `json:"diskCfg"`
	Running  string     `json:"running"` // ID of the config on disk
	Live     LiveStatus `json:"live"`

	Share    *ShareStatus    `json:"share"`    // nil: this agent is too old for it
	Failover *FailoverStatus `json:"failover"` // the same

	HTTP3Why string `json:"http3Why"` // why HAProxy here can't serve HTTP/3, when Env.QUIC is "no"

	CanUpdate  bool   `json:"canUpdate"`
	UpdateNote string `json:"updateNote"` // why the last update was undone
}

type credentials struct {
	Address     string `json:"address"`
	Fingerprint string `json:"fingerprint"`
	ID          string `json:"id"`
	Key         string `json:"key"`
}

// ---- the agent ----

type Agent struct {
	dir      string
	ctl      *Control
	share    *Sharer
	watch    *Watcher
	acmeAddr string
	cred     credentials
	shared   bool       // runs inside the controller's process
	mu       sync.Mutex // one change at a time

	tokMu  sync.Mutex
	tokens map[string]string

	requests requestLog
}

func newAgent(o options) *Agent {
	for _, d := range []string{"", "certs", "backups"} {
		if err := os.MkdirAll(filepath.Join(o.data, d), 0o700); err != nil {
			log.Fatalf("data directory: %v", err)
		}
	}
	a := &Agent{dir: o.data, acmeAddr: o.acmeAddr, ctl: &Control{Mode: o.mode, Bin: o.bin, Config: o.config,
		Socket: filepath.Join(o.data, "haproxy.sock"), ReloadCmd: o.reloadCmd, CheckCmd: o.checkCmd}}
	a.share = newSharer(o.mode, o.data)
	a.watch = newWatcher(o.data)
	// Shown to visitors when no certificate matches; HAProxy also needs at
	// least one to open the HTTPS port.
	if err := ensureSelfSigned(a.path("certs", "_default.pem"), []string{"hadeck.invalid"}); err != nil {
		log.Fatal(err)
	}
	return a
}

func (a *Agent) path(p ...string) string { return filepath.Join(append([]string{a.dir}, p...)...) }

// pinnedClient trusts exactly one certificate: the controller's, identified by
// the fingerprint in the join token.
func pinnedClient(fingerprint string) *http.Client {
	return &http.Client{Transport: &pinned{fingerprint: fingerprint}}
}

type pinned struct {
	fingerprint string

	mu   sync.Mutex
	sure *http.Transport // trusts the controller's certificate, once it's known
}

func (p *pinned) RoundTrip(req *http.Request) (*http.Response, error) {
	t, err := p.transport(req)
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return t.RoundTrip(req)
}

// transport learns the certificate from a connection that trusts nothing, and
// so fails before anything is sent. If its fingerprint is right, it becomes the
// only one the real connections trust.
func (p *pinned) transport(req *http.Request) (*http.Transport, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sure != nil {
		return p.sure, nil
	}
	probe, err := http.NewRequestWithContext(req.Context(), "GET", "https://"+req.URL.Host+"/", nil)
	if err != nil {
		return nil, err
	}
	resp, err := trusting(&tls.Config{RootCAs: x509.NewCertPool()}).RoundTrip(probe)
	if err == nil {
		resp.Body.Close()
		return nil, errors.New("the controller's certificate was not checked")
	}
	var unknown *tls.CertificateVerificationError
	if !errors.As(err, &unknown) || len(unknown.UnverifiedCertificates) == 0 {
		return nil, err
	}
	cert := unknown.UnverifiedCertificates[0]
	sum := sha256.Sum256(cert.Raw)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.fingerprint)) != 1 || len(cert.DNSNames) == 0 {
		return nil, errors.New("this is not the controller that issued the join token")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	p.sure = trusting(&tls.Config{RootCAs: roots, ServerName: cert.DNSNames[0],
		// It stays valid for as long as the controller lives, and on machines
		// whose clock is wrong.
		Time: func() time.Time { return cert.NotBefore.Add(time.Minute) }})
	return p.sure, nil
}

func trusting(c *tls.Config) *http.Transport {
	c.MinVersion = tls.VersionTLS13
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     c,
	}
}

type statusError struct {
	code int
	msg  string
}

func (e statusError) Error() string { return e.msg }

func (c credentials) call(ctx context.Context, cl *http.Client, path string, in, out any) (int, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+c.Address+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.ID+"."+c.Key)
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		json.Unmarshal(body, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return resp.StatusCode, statusError{resp.StatusCode, e.Error}
	}
	if out != nil && resp.StatusCode == 200 {
		err = json.Unmarshal(body, out)
	}
	return resp.StatusCode, err
}

// joinController exchanges a one-time token for this machine's own key.
func joinController(dir, address, token string) error {
	fp, secret, ok := strings.Cut(token, ".")
	if !ok || len(fp) != 64 {
		return errors.New("that is not a complete join token")
	}
	if !strings.Contains(address, ":") {
		address += ":8444"
	}
	host, _ := os.Hostname()
	c := credentials{Address: address, Fingerprint: fp}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var out struct{ ID, Key string }
	if _, err := c.call(ctx, pinnedClient(fp), "/agent/join", map[string]string{"secret": secret, "hostname": host}, &out); err != nil {
		return fmt.Errorf("could not join %s: %w", address, err)
	}
	c.ID, c.Key = out.ID, out.Key
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(dir, "agent.json"), c)
}

// runAgent works until the process ends. HAProxy itself never depends on the
// controller being reachable.
func (a *Agent) run(acmeListen string) error {
	if err := readJSON(a.path("agent.json"), &a.cred); err != nil {
		return fmt.Errorf("this machine has not joined a controller yet: %w", err)
	}
	log.Printf("agent: managing %s (%s mode), controller %s", a.ctl.Config, a.ctl.Mode, a.cred.Address)
	if a.ctl.Mode == "supervise" {
		if err := a.ctl.startSupervised(); err != nil {
			return err
		}
		go a.share.supervise()
	}
	go a.settleShare()
	a.mu.Lock()
	if kind, cur := a.diskState(); kind == "ours" {
		a.requests.learn(cur)
		a.watch.learn(cur)
	}
	a.mu.Unlock()
	go a.watch.loop()
	go a.requests.listen(acmeListen)
	if ln, err := net.Listen("tcp", acmeListen); err != nil {
		log.Printf("agent: can't answer certificate checks: %v", err)
	} else {
		go http.Serve(ln, http.HandlerFunc(a.serveToken))
	}
	cl := pinnedClient(a.cred.Fingerprint)
	proved := func() {}
	if !a.shared {
		// An agent that can't reach its controller could never be fixed from
		// there, so reaching it is what a new version has to prove.
		proved = guardUpdate(a.dir, patience(agentPatience))
	}
	var once sync.Once
	go func() {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			_, err := a.cred.call(ctx, cl, "/agent/status", a.report(), nil)
			cancel()
			if err == nil {
				once.Do(proved)
			}
			time.Sleep(5 * time.Second)
		}
	}()
	up := true
	for {
		var job Job
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		code, err := a.cred.call(ctx, cl, "/agent/poll", nil, &job)
		cancel()
		if err != nil {
			if up {
				log.Printf("agent: controller unreachable, still serving websites: %v", err)
			}
			up = false
			if code == 401 {
				time.Sleep(30 * time.Second)
			}
			time.Sleep(3 * time.Second)
			continue
		}
		if !up {
			log.Print("agent: controller connection is back")
			up = true
		}
		if code != 200 {
			continue
		}
		res := a.do(job)
		if job.Kind != "tokens" && job.Kind != "requests" {
			rep := a.report()
			res.Report = &rep
		}
		for i := 0; i < 5; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			_, err := a.cred.call(ctx, cl, "/agent/result/"+job.ID, res, nil)
			cancel()
			if err == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if job.Kind == "update" && res.OK {
			return restartSelf()
		}
	}
}

// settleShare makes keepalived match haproxy.cfg after a start. They can differ
// if the machine crashed between the two, or if an older hadeck, which ignores
// the shared address, wrote the file.
func (a *Agent) settleShare() {
	last := ""
	for {
		a.mu.Lock()
		var err error
		if kind, cur := a.diskState(); kind == "ours" {
			err = a.share.apply(cur)
		}
		a.mu.Unlock()
		if err == nil {
			return
		}
		if err.Error() != last {
			last = err.Error()
			log.Printf("agent: setting up the shared address: %v", err)
		}
		time.Sleep(30 * time.Second)
	}
}

func (a *Agent) serveToken(w http.ResponseWriter, r *http.Request) {
	a.tokMu.Lock()
	v, ok := a.tokens[r.URL.Path]
	a.tokMu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, v)
}

func (a *Agent) report() Report {
	host, _ := os.Hostname()
	r := Report{Hostname: host, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Mode: a.ctl.Mode,
		CanCheck: a.ctl.canCheck(), Config: a.ctl.Config, Env: a.ctl.env(a.path("certs"), a.acmeAddr), Live: a.ctl.status()}
	r.Env.QUIC, r.HTTP3Why = a.ctl.quic(a.dir, r.Env.DefaultCert)
	r.CanUpdate = !a.shared && updateBlocker() == ""
	if b, err := os.ReadFile(failPath(a.dir)); err == nil && !a.shared {
		r.UpdateNote = string(b)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	kind, cur := a.diskState()
	r.Disk = kind
	addr := a.share.configured()
	if kind == "ours" {
		addr, _ = shareIn(cur)
	}
	r.Share = a.share.status(addr)
	r.Failover = a.watch.status()
	switch kind {
	case "ours":
		r.Running = idOf(cur)
	case "foreign", "modified":
		if len(cur) > 1<<20 {
			cur = cur[:1<<20]
		}
		r.DiskCfg = cur
	}
	return r
}

func (a *Agent) readCerts() map[string]string {
	out := map[string]string{}
	for _, c := range listCerts(a.path("certs")) {
		if b, err := os.ReadFile(a.path("certs", c.ID+".pem")); err == nil {
			out[c.ID] = string(b)
		}
	}
	return out
}

func writeCerts(dir string, certs map[string]string) error {
	for id, pem := range certs {
		if err := writeCert(dir, id, []byte(pem)); err != nil {
			return err
		}
	}
	for _, c := range listCerts(dir) {
		if _, keep := certs[c.ID]; !keep {
			if err := os.Remove(filepath.Join(dir, c.ID+".pem")); err != nil {
				return err
			}
		}
	}
	return nil
}

// diskState says who last wrote the live config file: "missing", "ours",
// "foreign" (never managed by hadeck) or "modified" (edited since).
func (a *Agent) diskState() (string, string) {
	b, err := os.ReadFile(a.ctl.Config)
	if errors.Is(err, os.ErrNotExist) {
		return "missing", ""
	}
	if err != nil {
		return "foreign", "Could not read " + a.ctl.Config + ": " + err.Error()
	}
	cur := string(b)
	if !strings.HasPrefix(cur, marker) {
		return "foreign", cur
	}
	if !intact(cur, certPrint(a.readCerts())) || !a.caIntact(cur) {
		return "modified", cur
	}
	return "ours", cur
}

// caIntact reports whether the client certificate authorities a config names
// are in place as they were sent.
func (a *Agent) caIntact(cfg string) bool {
	return a.caMatches(cfg, readCA(a.path("client-ca")))
}

// caMatches reports whether ca is what a config trusts, going by the file it names.
func (a *Agent) caMatches(cfg, ca string) bool {
	_, rest, found := strings.Cut(cfg, a.path("client-ca")+"/")
	if !found {
		return true
	}
	return ca != "" && strings.HasPrefix(rest, caFile(ca))
}

func (a *Agent) do(j Job) Result {
	fail := func(err error, out string) Result { return Result{Error: err.Error(), Output: out} }
	switch j.Kind {
	case "tokens":
		a.tokMu.Lock()
		a.tokens = j.Tokens
		a.tokMu.Unlock()
		return Result{OK: true}
	case "requests":
		return Result{OK: true, Requests: a.requests.of(j.Site)}
	case "failover":
		if j.Secrets == nil {
			j.Secrets = &FailoverSecrets{}
		}
		if err := a.watch.setSecrets(*j.Secrets); err != nil {
			return fail(err, "")
		}
		return Result{OK: true}
	case "return":
		if err := a.watch.back(j.Site); err != nil {
			return fail(err, "")
		}
		return Result{OK: true}
	case "update":
		if err := a.update(j); err != nil {
			return fail(err, "")
		}
		log.Printf("agent: updating from %s to %s", version, j.Version)
		return Result{OK: true}
	case "check":
		a.mu.Lock()
		defer a.mu.Unlock()
		if _, err := a.share.plan(j.Bundle.Cfg); err != nil {
			return fail(err, "")
		}
		if out, err := a.check(j.Bundle); err != nil {
			return fail(errors.New("HAProxy rejected this configuration"), out)
		} else {
			return Result{OK: true, Output: out}
		}
	case "apply":
		a.mu.Lock()
		defer a.mu.Unlock()
		out, err := a.apply(j.Bundle, j.Takeover)
		if err != nil {
			log.Printf("agent: apply failed: %v", err)
			return fail(err, out)
		}
		log.Printf("agent: now running %s", j.Bundle.ID)
		return Result{OK: true, Output: out}
	case "rollback":
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.rollback(j.Bundle.ID); err != nil {
			return fail(err, "")
		}
		log.Printf("agent: rolled back from %s", j.Bundle.ID)
		return Result{OK: true}
	}
	return fail(fmt.Errorf("this agent is too old for %q; update hadeck here", j.Kind), "")
}

// check tests a bundle in a scratch directory with its own certificates.
func (a *Agent) check(b Bundle) (string, error) {
	dir := a.path("candidate")
	os.RemoveAll(dir)
	defer os.RemoveAll(dir)
	certs := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certs, 0o700); err != nil {
		return err.Error(), err
	}
	def, err := os.ReadFile(a.path("certs", "_default.pem"))
	if err == nil {
		err = writeFile(filepath.Join(certs, "_default.pem"), def, 0o600)
	}
	if err == nil {
		err = writeCerts(certs, b.Certs)
	}
	if err == nil {
		err = writeCA(filepath.Join(dir, "client-ca"), b.ClientCA)
	}
	file := filepath.Join(dir, "haproxy.cfg")
	if err == nil {
		cfg := strings.ReplaceAll(b.Cfg, a.path("certs"), certs)
		cfg = strings.ReplaceAll(cfg, a.path("client-ca")+"/", filepath.Join(dir, "client-ca")+"/")
		err = writeFile(file, []byte(cfg), 0o600)
	}
	if err != nil {
		return err.Error(), err
	}
	return a.ctl.check(file)
}

// snapshot is what was in place before the last apply.
type snapshot struct {
	For    string            `json:"for"` // ID of the config that replaced it
	Exists bool              `json:"exists"`
	Cfg    string            `json:"cfg"`
	Certs  map[string]string `json:"certs"`
	CA     string            `json:"ca,omitempty"` // client certificate authorities
}

func (a *Agent) apply(b Bundle, takeover bool) (string, error) {
	if !strings.HasPrefix(b.Cfg, header) || idOf(b.Cfg) != b.ID || !intact(b.Cfg, certPrint(b.Certs)) || !a.caMatches(b.Cfg, b.ClientCA) {
		return "", errors.New("the configuration arrived damaged")
	}
	if _, err := a.share.plan(b.Cfg); err != nil {
		return "", err
	}
	kind, old := a.diskState()
	if (kind == "foreign" || kind == "modified") && !takeover {
		return "", errors.New("this machine has a configuration hadeck didn't write; confirm replacing it first")
	}
	if out, err := a.check(b); err != nil {
		return out, errors.New("HAProxy rejected this configuration")
	}
	if kind == "foreign" || kind == "modified" {
		name := "haproxy-" + time.Now().Format("20060102-150405") + ".cfg"
		if err := writeFile(a.path("backups", name), []byte(old), 0o600); err != nil {
			return "", fmt.Errorf("could not back up the existing configuration: %w", err)
		}
	}
	prev := snapshot{For: b.ID, Exists: kind != "missing", Cfg: old, Certs: a.readCerts(), CA: readCA(a.path("client-ca"))}
	if kind != "ours" || idOf(old) != b.ID {
		if err := writeJSON(a.path("previous.json"), prev); err != nil {
			return "", err
		}
	}
	out, err := a.install(b.Cfg, b.Certs, b.ClientCA)
	if err == nil {
		err = a.ctl.confirm(b.ID)
	}
	if err != nil {
		if e := a.restore(prev); e != nil {
			return out, fmt.Errorf("%w. Putting the previous configuration back also failed: %v", err, e)
		}
		return out, err
	}
	return out, nil
}

func (a *Agent) install(cfg string, certs map[string]string, ca string) (string, error) {
	if err := writeCerts(a.path("certs"), certs); err != nil {
		return "", err
	}
	if err := writeCA(a.path("client-ca"), ca); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(a.ctl.Config), 0o755); err != nil {
		return "", err
	}
	// It can hold password hashes. HAProxy reads it before giving up root.
	if err := writeFile(a.ctl.Config, []byte(cfg), 0o600); err != nil {
		return "", err
	}
	a.requests.learn(cfg)
	a.watch.learn(cfg)
	out, err := a.ctl.reload()
	if err == nil {
		err = a.share.apply(cfg)
	}
	return out, err
}

func (a *Agent) restore(s snapshot) error {
	if !s.Exists {
		os.Remove(a.ctl.Config)
		a.ctl.halt()
		a.watch.learn("")
		if err := a.share.apply(""); err != nil {
			return err
		}
		if err := writeCA(a.path("client-ca"), s.CA); err != nil {
			return err
		}
		return writeCerts(a.path("certs"), s.Certs)
	}
	if _, err := a.install(s.Cfg, s.Certs, s.CA); err != nil {
		return err
	}
	if id := idOf(s.Cfg); id != "" {
		return a.ctl.confirm(id)
	}
	return nil
}

// rollback undoes the apply of one specific config, and does nothing if that
// config isn't the one in place.
func (a *Agent) rollback(id string) error {
	if kind, cur := a.diskState(); kind != "ours" || idOf(cur) != id {
		return nil
	}
	var s snapshot
	if err := readJSON(a.path("previous.json"), &s); err != nil {
		return err
	}
	if s.For != id {
		return errors.New("the previous configuration is no longer saved here")
	}
	return a.restore(s)
}
