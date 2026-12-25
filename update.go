package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRepo = "nacetinsley/hadeck"
	maxProgram  = 100 << 20 // one program
	maxRelease  = 300 << 20 // a release file
)

var (
	reVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	reProgram = regexp.MustCompile(`^hadeck-[a-z0-9]+-[a-z0-9]+(\.exe)?$`)
	reRepo    = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)
)

func programName(goos, arch string) string {
	n := "hadeck-" + goos + "-" + arch
	if goos == "windows" {
		n += ".exe"
	}
	return n
}

func newer(a, b string) bool {
	if !reVersion.MatchString(a) || !reVersion.MatchString(b) {
		return false
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}

// How long a new version has to prove itself. Tests shorten these at build time.
var controllerPatience, agentPatience = "1m", "2m"

func patience(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 2 * time.Minute
	}
	return d
}

// runningProgram reads the program this process was started from. On Linux that
// works even after the file has been replaced.
func runningProgram() ([]byte, error) {
	if b, err := os.ReadFile("/proc/self/exe"); err == nil {
		return b, nil
	}
	exe, err := program()
	if err != nil {
		return nil, err
	}
	return os.ReadFile(exe)
}

// ---- replacing the running program ----

// Asked once, at the start: FreeBSD can't say any more after an update or a
// second "hadeck install" has replaced the file.
var programPath, programErr = os.Executable()

func program() (string, error) { return programPath, programErr }

// updateBlocker says why this copy can't replace itself, or "".
func updateBlocker() string {
	exe, err := program()
	if err == nil {
		if p, e := filepath.EvalSymlinks(exe); e == nil {
			exe = p
		}
	}
	switch m := detectMode(); {
	case err != nil || exe != binPath || (m != "systemd" && m != "openrc" && m != "rcd"):
		return "it wasn't set up with \"hadeck install\""
	case os.Geteuid() != 0:
		return "it doesn't run as root"
	}
	return ""
}

// updateMark exists from the moment a new program is put in place until it has
// proved itself. It is how a program that can't do its job gets undone.
type updateMark struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Starts  int    `json:"starts"`
	HasPrev bool   `json:"hasPrev"`
}

// settle accepts the running version. Starting the next update does that too:
// otherwise a late acceptance would remove the next update's mark.
var settle = func() {}

func markPath(dir string) string { return filepath.Join(dir, "update.json") }
func prevPath(dir string) string { return filepath.Join(dir, "previous-program") }
func failPath(dir string) string { return filepath.Join(dir, "update-failed.txt") }

// replaceProgram checks that the new program runs here and is what it claims
// to be, keeps the current one, and swaps them. The caller restarts.
func replaceProgram(dir, want string, program []byte) error {
	if b := updateBlocker(); b != "" {
		return errors.New("hadeck can't update itself here: " + b)
	}
	tmp := binPath + ".new"
	defer os.Remove(tmp)
	os.Remove(tmp)
	if err := os.WriteFile(tmp, program, 0o755); err != nil {
		return err
	}
	out, err := run(20*time.Second, tmp, "version")
	if err != nil {
		return fmt.Errorf("the new program doesn't run on this machine: %v %s", err, out)
	}
	if out != "hadeck "+want+" "+runtime.GOOS+"/"+runtime.GOARCH {
		return fmt.Errorf("the new program says it is %q, not version %s", out, want)
	}
	// Not the installed file: when controller and agent share a machine, the
	// first to update has already replaced that.
	cur, err := runningProgram()
	if err != nil {
		return err
	}
	settle()
	mark := updateMark{From: version, To: want, HasPrev: !bytes.Equal(cur, program)}
	if mark.HasPrev {
		if err := writeFile(prevPath(dir), cur, 0o700); err != nil {
			return err
		}
	}
	os.Remove(failPath(dir))
	if err := writeJSON(markPath(dir), mark); err != nil {
		return err
	}
	if err := os.Rename(tmp, binPath); err != nil {
		os.Remove(markPath(dir))
		return err
	}
	return nil
}

// guardUpdate runs first thing after every start. If a new program keeps
// failing to start, or doesn't prove itself in time, the previous one returns.
// The result is called once it has proved itself.
func guardUpdate(dir string, patience time.Duration) (proved func()) {
	var m updateMark
	if readJSON(markPath(dir), &m) != nil {
		return func() {}
	}
	undo := func(why string) {
		os.Remove(markPath(dir))
		msg := fmt.Sprintf("Version %s %s", m.To, why)
		log.Print(msg)
		if !m.HasPrev {
			writeFile(failPath(dir), []byte(msg+"."), 0o600)
			return
		}
		b, err := os.ReadFile(prevPath(dir))
		if err == nil {
			err = writeFile(binPath, b, 0o755)
		}
		if err != nil {
			log.Printf("could not go back to version %s: %v", m.From, err)
			return
		}
		writeFile(failPath(dir), []byte(msg+", so version "+m.From+" was put back."), 0o600)
		log.Printf("going back to version %s", m.From)
		if err := restartSelf(); err != nil {
			log.Fatal(err)
		}
	}
	if m.Starts++; m.Starts > 3 {
		undo("kept failing to start")
		return func() {}
	}
	writeJSON(markPath(dir), m)
	t := time.AfterFunc(patience, func() { undo("started but didn't work properly") })
	var once sync.Once
	settle = func() {
		once.Do(func() {
			if t.Stop() {
				os.Remove(markPath(dir))
				os.Remove(prevPath(dir))
				log.Printf("now running version %s", version)
			}
		})
	}
	return settle
}

// ---- agent side ----

func (a *Agent) update(j Job) error {
	if a.shared {
		return errors.New("this agent is part of the controller and updates with it")
	}
	if b := updateBlocker(); b != "" {
		return errors.New("hadeck can't update itself here: " + b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	in, _ := json.Marshal(map[string]string{"os": runtime.GOOS, "arch": runtime.GOARCH})
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+a.cred.Address+"/agent/program", bytes.NewReader(in))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.cred.ID+"."+a.cred.Key)
	resp, err := pinnedClient(a.cred.Fingerprint).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("the controller refused the download with status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxProgram))
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != j.SHA256 {
		return errors.New("the download arrived damaged")
	}
	return replaceProgram(a.dir, j.Version, b)
}

// ---- controller side ----

// Release is the set of programs the controller can hand out.
type Release struct {
	Version string            `json:"version"`
	Files   map[string]string `json:"files"` // name to SHA-256
}

type updateState struct {
	Repo    string    `json:"repo"`
	Latest  string    `json:"latest"`
	Checked time.Time `json:"checked"`
	Error   string    `json:"error"`
	Wanted  string    `json:"wanted"` // version machines were told to run
}

func (h *Hub) release() *Release {
	var r Release
	if readJSON(h.store.path("program", "release.json"), &r) != nil {
		return nil
	}
	return &r
}

func (h *Hub) updateState() updateState {
	u := updateState{}
	readJSON(h.store.path("updates.json"), &u)
	if u.Repo == "" {
		u.Repo = defaultRepo
	}
	return u
}

func (h *Hub) editUpdateState(fn func(*updateState)) error {
	h.updMu.Lock()
	defer h.updMu.Unlock()
	u := h.updateState()
	fn(&u)
	return writeJSON(h.store.path("updates.json"), u)
}

// storeRelease unpacks a release file and makes it the one on offer.
func (h *Hub) storeRelease(r io.Reader) (*Release, error) {
	h.relMu.Lock()
	defer h.relMu.Unlock()
	tmp := h.store.path("program.new")
	os.RemoveAll(tmp)
	defer os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return nil, err
	}
	rel, err := unpackRelease(r, tmp)
	if err != nil {
		return nil, err
	}
	if err := writeJSON(filepath.Join(tmp, "release.json"), rel); err != nil {
		return nil, err
	}
	dir := h.store.path("program")
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	return rel, os.Rename(tmp, dir)
}

func unpackRelease(r io.Reader, dir string) (*Release, error) {
	notOurs := bad("That isn't a hadeck release file. It should be named like hadeck-1.2.3.tar.gz.")
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, notOurs
	}
	rel := &Release{Files: map[string]string{}}
	text := map[string]string{}
	t := tar.NewReader(io.LimitReader(gz, maxRelease))
	for {
		f, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, bad("The release file is damaged or incomplete")
		}
		if f.Typeflag != tar.TypeReg {
			continue
		}
		switch name := f.Name; {
		case name == "VERSION" || name == "SHA256SUMS" || name == "SIGNATURE":
			b, err := io.ReadAll(io.LimitReader(t, 64<<10))
			if err != nil {
				return nil, bad("The release file is damaged or incomplete")
			}
			text[name] = string(b)
		case reProgram.MatchString(name):
			if f.Size > maxProgram {
				return nil, notOurs
			}
			out, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return nil, err
			}
			sum := sha256.New()
			_, err = io.Copy(io.MultiWriter(out, sum), t)
			if e := out.Close(); err == nil {
				err = e
			}
			if err != nil {
				return nil, bad("The release file is damaged or incomplete")
			}
			rel.Files[name] = hex.EncodeToString(sum.Sum(nil))
		}
	}
	rel.Version = strings.TrimSpace(text["VERSION"])
	if !reVersion.MatchString(rel.Version) || len(rel.Files) == 0 {
		return nil, notOurs
	}
	if text["SIGNATURE"] == "" {
		return nil, bad("This release isn't signed, so there is no telling who made it. It was not added.")
	}
	if !signed(rel.Version, text["SHA256SUMS"], text["SIGNATURE"]) {
		return nil, bad("This release isn't signed by the makers of this hadeck. It was not added.")
	}
	// Only what was signed counts, so the checksums are read after that check.
	sums := map[string]string{}
	for _, l := range strings.Split(text["SHA256SUMS"], "\n") {
		if p := strings.Fields(l); len(p) == 2 {
			sums[strings.TrimPrefix(p[1], "*")] = p[0]
		}
	}
	for name, sum := range rel.Files {
		if sums[name] != sum {
			return nil, bad("The release file is damaged: %s doesn't match its checksum", name)
		}
	}
	return rel, nil
}

// programFor returns the program matching the controller's own version, from
// the stored release or, for machines like this one, the controller itself.
func (h *Hub) programFor(goos, arch string) ([]byte, string, error) {
	h.relMu.Lock()
	defer h.relMu.Unlock()
	name := programName(goos, arch)
	if !reProgram.MatchString(name) {
		return nil, "", fmt.Errorf("%q is not a valid program name", name)
	}
	if r := h.release(); r != nil && r.Version == version && r.Files[name] != "" {
		b, err := os.ReadFile(h.store.path("program", name))
		return b, r.Files[name], err
	}
	if goos == runtime.GOOS && arch == runtime.GOARCH {
		b, err := runningProgram()
		sum := sha256.Sum256(b)
		return b, hex.EncodeToString(sum[:]), err
	}
	return nil, "", fmt.Errorf("the controller has no version %s program for %s/%s; add the release file on the Updates page", version, goos, arch)
}

func githubAPI() string { return env("GITHUB_API", "https://api.github.com") }

func (h *Hub) github(ctx context.Context, url, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "hadeck")
	if t := h.store.secrets().GitHub; t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach GitHub: %w", err)
	}
	if resp.StatusCode == 200 {
		return resp, nil
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case 401:
		return nil, errors.New("GitHub didn't accept the token; it may have expired")
	case 404:
		return nil, errors.New("GitHub shows no release there. The project may have none yet, or it is private and needs a token that can read it")
	case 403, 429:
		return nil, errors.New("GitHub refused; the token may lack access, or the hourly limit was reached")
	}
	return nil, fmt.Errorf("GitHub replied with status %d", resp.StatusCode)
}

// latestRelease asks GitHub for the newest version and where to download it.
func (h *Hub) latestRelease(ctx context.Context) (ver, url string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := h.github(ctx, githubAPI()+"/repos/"+h.updateState().Repo+"/releases/latest", "application/vnd.github+json")
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var r struct {
		Tag    string `json:"tag_name"`
		Assets []struct{ Name, URL string }
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return "", "", errors.New("GitHub's reply made no sense")
	}
	ver = strings.TrimPrefix(r.Tag, "v")
	for _, a := range r.Assets {
		if a.Name == "hadeck-"+ver+".tar.gz" && reVersion.MatchString(ver) {
			return ver, a.URL, nil
		}
	}
	return "", "", fmt.Errorf("the latest GitHub release, %q, has no hadeck release file", r.Tag)
}

func (h *Hub) checkGitHub(ctx context.Context) error {
	ver, _, err := h.latestRelease(ctx)
	return h.editUpdateState(func(u *updateState) {
		u.Checked, u.Error = time.Now(), ""
		if err != nil {
			u.Error = err.Error()
		} else {
			u.Latest = ver
		}
	})
}

func (h *Hub) downloadLatest(ctx context.Context) error {
	ver, url, err := h.latestRelease(ctx)
	if err != nil {
		return bad("%s", err)
	}
	if r := h.release(); r != nil && r.Version == ver {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	resp, err := h.github(ctx, url, "application/octet-stream")
	if err != nil {
		return bad("%s", err)
	}
	defer resp.Body.Close()
	rel, err := h.storeRelease(io.LimitReader(resp.Body, maxRelease))
	if err != nil {
		return err
	}
	if rel.Version != ver {
		return bad("The release file on GitHub is version %s, not %s", rel.Version, ver)
	}
	return nil
}

// installRelease puts the stored release in place of the running controller.
// Machines follow once the new controller is up.
func (h *Hub) installRelease() (restart bool, err error) {
	rel := h.release()
	if rel == nil {
		return false, bad("There is no release to install yet")
	}
	h.mu.Lock()
	for _, r := range h.rollouts {
		if r.Active {
			h.mu.Unlock()
			return false, bad("Changes are being applied right now. Update when that's done.")
		}
	}
	h.mu.Unlock()
	if newer(version, rel.Version) {
		shares, err := h.sharesAddress()
		if err != nil {
			return false, err
		}
		if shares {
			return false, bad("Version %s is older, and may not know about shared addresses. Clear them under Locations and apply first, or nobody will have them.", rel.Version)
		}
	}
	if newer(bcryptSince, rel.Version) {
		sites, err := h.bcryptSites()
		if err != nil {
			return false, err
		}
		if len(sites) > 0 {
			return false, bad("Version %s is older, and doesn't accept the website passwords saved for %s. Remove them and apply first, then enter them again after going back.", rel.Version, strings.Join(sites, ", "))
		}
	}
	if newer(clientCertSince, rel.Version) {
		sites, err := h.sitesWhere(func(s Site) bool { return s.ClientCert })
		if err != nil {
			return false, err
		}
		if len(sites) > 0 {
			return false, bad("Version %s is older, and would let everyone visit %s, which only people with a client certificate may now. Turn that off and apply first, or protect them another way.", rel.Version, strings.Join(sites, ", "))
		}
	}
	if rel.Version != version {
		name := programName(runtime.GOOS, runtime.GOARCH)
		if rel.Files[name] == "" {
			return false, bad("This release has no program for the controller's system (%s/%s)", runtime.GOOS, runtime.GOARCH)
		}
		b, err := os.ReadFile(h.store.path("program", name))
		if err != nil {
			return false, err
		}
		if err := replaceProgram(h.store.dir, rel.Version, b); err != nil {
			return false, bad("%s", strings.ToUpper(err.Error()[:1])+err.Error()[1:])
		}
	}
	return rel.Version != version, h.wantMachines(rel.Version)
}

// sharesAddress: whether any location has a shared address in service.
func (h *Hub) sharesAddress() (bool, error) {
	st, err := h.store.load()
	if err != nil {
		return false, err
	}
	for _, g := range st.Groups {
		ap, err := h.store.applied(g.ID)
		if err != nil {
			return false, err
		}
		if ap != nil && ap.State.group(g.ID).SharedAddress != "" {
			return true, nil
		}
	}
	return false, nil
}

// bcryptSince is the first version that accepts website passwords stored as
// bcrypt hashes. Older ones call them damaged.
const bcryptSince = "0.6.0"

// bcryptSites names the websites with a password older versions don't accept,
// whether it is saved or in service.
func (h *Hub) bcryptSites() ([]string, error) {
	return h.sitesWhere(func(site Site) bool {
		return slices.ContainsFunc(site.Users, func(u User) bool { return strings.HasPrefix(u.Hash, "$2") })
	})
}

// clientCertSince is the first version that can ask visitors for a client
// certificate. Older ones would serve those websites to anyone.
const clientCertSince = "0.7.0"

// sitesWhere names the websites something is true of, saved or in service.
func (h *Hub) sitesWhere(is func(Site) bool) ([]string, error) {
	st, err := h.store.load()
	if err != nil {
		return nil, err
	}
	states := []State{st}
	for _, g := range st.Groups {
		ap, err := h.store.applied(g.ID)
		if err != nil {
			return nil, err
		}
		if ap != nil {
			states = append(states, ap.State)
		}
	}
	var names []string
	for _, s := range states {
		for _, site := range s.Sites {
			if is(site) && !slices.Contains(names, site.Name) {
				names = append(names, site.Name)
			}
		}
	}
	return names, nil
}

// wantMachines tells machines to move to a version, including ones that are
// offline now and come back later.
func (h *Hub) wantMachines(v string) error {
	h.mu.Lock()
	for _, l := range h.links {
		l.updFailed = ""
	}
	h.mu.Unlock()
	return h.editUpdateState(func(u *updateState) { u.Wanted = v })
}

// updateMachines moves connected machines to the controller's version, one at
// a time. It stops at the first failure so a bad release can't spread.
func (h *Hub) updateMachines() {
	if h.updateState().Wanted != version {
		return
	}
	type todo struct{ id, name, group, os, arch string }
	var next *todo
	h.mu.Lock()
	for _, m := range h.sorted() {
		l := h.links[m.ID]
		if l != nil && l.updFailed != "" {
			h.mu.Unlock()
			return
		}
		if next == nil && h.online(m.ID) && l.report.CanUpdate && l.report.Version != version {
			next = &todo{m.ID, m.Name, m.Group, l.report.OS, l.report.Arch}
		}
	}
	if next != nil {
		h.links[next.id].updating = true
	}
	h.mu.Unlock()
	if next == nil {
		return
	}
	lk := h.lock(next.group) // never during a configuration change
	lk.Lock()
	defer lk.Unlock()
	_, sum, err := h.programFor(next.os, next.arch)
	if err == nil {
		_, err = h.do(next.id, Job{Kind: "update", Version: version, SHA256: sum}, 6*time.Minute)
	}
	if err == nil {
		err = errors.New("it didn't come back with the new version")
		for end := time.Now().Add(4 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
			h.mu.Lock()
			l := h.link(next.id)
			ok, note := h.online(next.id) && l.report.Version == version, ""
			if l.report != nil {
				note = l.report.UpdateNote
			}
			h.mu.Unlock()
			if ok {
				err = nil
				break
			}
			if note != "" {
				err = errors.New(note)
				break
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.link(next.id)
	l.updating = false
	if err != nil {
		l.updFailed = err.Error()
		log.Printf("updating %s: %v", next.name, err)
	} else {
		log.Printf("%s now runs version %s", next.name, version)
	}
}

func (h *Hub) updateLoop() {
	for {
		h.updateMachines()
		// Nothing is sent to GitHub until someone asks for a first check.
		if t := h.updateState().Checked; !t.IsZero() && time.Since(t) > 24*time.Hour {
			h.checkGitHub(context.Background())
		}
		time.Sleep(3 * time.Second)
	}
}

type machineUpdate struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Group   string `json:"group"`
	Version string `json:"version"`
	State   string `json:"state"` // current, waiting, updating, failed, outdated, manual, offline
	Error   string `json:"error"`
}

func (h *Hub) updateInfo() map[string]any {
	u := h.updateState()
	ms := []machineUpdate{}
	h.mu.Lock()
	for _, m := range h.sorted() {
		x := machineUpdate{ID: m.ID, Name: m.Name, Group: m.Group, State: "offline"}
		l := h.links[m.ID]
		if l != nil && l.report != nil {
			x.Version = l.report.Version
		}
		switch {
		case l != nil && l.updating:
			x.State = "updating"
		case l != nil && l.updFailed != "":
			x.State, x.Error = "failed", l.updFailed
		case !h.online(m.ID):
		case x.Version == version:
			x.State = "current"
		case !l.report.CanUpdate:
			x.State = "manual"
		case u.Wanted == version:
			x.State = "waiting"
		default:
			x.State = "outdated"
		}
		ms = append(ms, x)
	}
	h.mu.Unlock()
	failed, _ := os.ReadFile(failPath(h.store.dir))
	have := ""
	if r := h.release(); r != nil {
		have = r.Version
	}
	return map[string]any{"version": version, "blocker": updateBlocker(), "failed": string(failed), "have": have,
		"repo": u.Repo, "token": h.store.secrets().GitHub != "", "latest": u.Latest, "checked": u.Checked, "checkError": u.Error,
		"platform": runtime.GOOS + "/" + runtime.GOARCH, "machines": ms}
}

// updateRoutes adds the web interface's side.
func (s *WebServer) updateRoutes(auth func(string, handler)) {
	h := s.hub
	auth("GET /api/updates", func(*http.Request) (any, error) { return h.updateInfo(), nil })
	auth("PUT /api/updates/github", func(r *http.Request) (any, error) {
		var in struct {
			Repo   string
			Token  string
			Forget bool
		}
		if err := body(r, &in); err != nil {
			return nil, err
		}
		in.Repo, in.Token = strings.TrimSpace(in.Repo), strings.TrimSpace(in.Token)
		if !reRepo.MatchString(in.Repo) {
			return nil, bad("Write the project as owner/name")
		}
		if hasControl(in.Token, false) {
			return nil, bad("That is not a valid token")
		}
		err := h.store.editSecrets(func(x *Secrets) {
			if in.Token != "" || in.Forget {
				x.GitHub = in.Token
			}
		})
		if err == nil {
			err = h.editUpdateState(func(u *updateState) { u.Repo, u.Latest, u.Error = in.Repo, "", "" })
		}
		if err != nil || in.Forget {
			return nil, err
		}
		return nil, h.checkGitHub(r.Context())
	})
	auth("POST /api/updates/check", func(r *http.Request) (any, error) { return nil, h.checkGitHub(r.Context()) })
	auth("POST /api/updates/download", func(r *http.Request) (any, error) { return nil, h.downloadLatest(r.Context()) })
	auth("POST /api/updates/upload", func(r *http.Request) (any, error) {
		rel, err := h.storeRelease(r.Body)
		if err != nil {
			return nil, err
		}
		return map[string]string{"version": rel.Version}, nil
	})
	auth("POST /api/updates/install", func(r *http.Request) (any, error) {
		restart, err := h.installRelease()
		if err != nil {
			return nil, err
		}
		if restart {
			if err := s.saveSessions(); err != nil {
				log.Printf("keeping people signed in: %v", err)
			}
			h.traffic.save()
			time.AfterFunc(700*time.Millisecond, func() { // let this reply out first
				if err := restartSelf(); err != nil {
					log.Fatal(err) // the service manager starts the new program
				}
			})
		}
		return map[string]bool{"restart": restart}, nil
	})
	auth("POST /api/updates/machines", func(*http.Request) (any, error) { return nil, h.wantMachines(version) })
}

// saveSessions keeps people signed in across a restart for an update. Only
// hashes are written, and the file is removed as soon as it's read.
func (s *WebServer) saveSessions() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeJSON(s.hub.store.path("sessions.json"), s.sessions)
}

func (s *WebServer) loadSessions() {
	p := s.hub.store.path("sessions.json")
	readJSON(p, &s.sessions)
	os.Remove(p)
	if s.sessions == nil {
		s.sessions = map[string]time.Time{}
	}
}
