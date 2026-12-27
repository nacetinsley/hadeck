package main

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

const sessionLife = 12 * time.Hour

// readTimeout bounds how long a whole request, body included, may take to
// arrive. ReadHeaderTimeout alone leaves the body able to trickle in forever,
// so a slow sender could tie up connections. Uploading a release is the one
// request that is meant to be large and slow, so guard gives it longer.
const readTimeout = 30 * time.Second

type WebServer struct {
	hub      *Hub
	secure   bool
	mu       sync.Mutex
	sessions map[string]time.Time // by hash of the cookie
	fails    map[string]*loginFails
	hashMu   sync.Mutex // one password hash at a time; also guards second
	second   secondFactor
}

type loginFails struct {
	n     int
	until time.Time
}

type httpError struct {
	code int
	msg  string
}

func (e httpError) Error() string { return e.msg }

func bad(format string, a ...any) error { return httpError{400, fmt.Sprintf(format, a...)} }

type handler func(r *http.Request) (any, error)

func (s *WebServer) routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServerFS(static))

	open := func(p string, h func(http.ResponseWriter, *http.Request) (any, error)) {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			v, err := h(w, r)
			reply(w, v, err)
		})
	}
	auth := func(p string, h handler) {
		open(p, func(w http.ResponseWriter, r *http.Request) (any, error) {
			if !s.authed(r) {
				return nil, httpError{401, "Sign in to continue"}
			}
			return h(r)
		})
	}

	open("GET /api/session", func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return map[string]any{"setup": s.hub.store.needsSetup(), "authed": s.authed(r)}, nil
	})
	open("POST /api/setup", s.setup)
	open("POST /api/login", s.login)
	open("POST /api/logout", func(w http.ResponseWriter, r *http.Request) (any, error) {
		if c, err := r.Cookie("hadeck"); err == nil {
			s.mu.Lock()
			delete(s.sessions, hashKey(c.Value))
			s.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: "hadeck", Path: "/", MaxAge: -1, HttpOnly: true,
			Secure: s.secure, SameSite: http.SameSiteStrictMode})
		return nil, nil
	})
	open("POST /api/password", func(w http.ResponseWriter, r *http.Request) (any, error) {
		if !s.authed(r) {
			return nil, httpError{401, "Sign in to continue"}
		}
		var in struct{ Current, Password string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		if err := s.tryPassword(r, in.Current); err != nil {
			return nil, err
		}
		if err := s.hub.store.setPassword(in.Password); err != nil {
			return nil, bad("%s", err)
		}
		s.signOutOthers(w)
		return nil, nil
	})
	s.twoFactorRoutes(open)

	auth("GET /api/state", s.state)
	auth("PUT /api/settings", func(r *http.Request) (any, error) {
		var in Settings
		if err := body(r, &in); err != nil {
			return nil, err
		}
		return nil, s.edit(func(st *State) error { st.Settings = in; return nil })
	})
	alertForm := func(use func(AlertSettings, string) error) handler {
		return func(r *http.Request) (any, error) {
			var in struct {
				AlertSettings
				Password string
			}
			if err := body(r, &in); err != nil {
				return nil, err
			}
			return nil, use(in.AlertSettings, in.Password)
		}
	}
	auth("PUT /api/alerts", alertForm(s.hub.alerts.save))
	auth("POST /api/alerts/test", alertForm(s.hub.alerts.test))
	auth("PUT /api/cloudflare", func(r *http.Request) (any, error) {
		var in struct{ Token string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		in.Token = strings.TrimSpace(in.Token)
		zones := []string{}
		if in.Token != "" {
			if hasControl(in.Token, false) {
				return nil, bad("That is not a valid token")
			}
			var err error
			if zones, err = cloudflareZones(r.Context(), in.Token); err != nil {
				return nil, bad("%s", err)
			}
			if len(zones) == 0 {
				return nil, bad("That token works but can't see any domains. Give it Zone: Read and DNS: Edit for the domains you need.")
			}
		}
		return map[string]any{"zones": zones}, s.hub.store.editSecrets(func(x *Secrets) { x.Cloudflare = in.Token })
	})

	auth("PUT /api/failover-token", func(r *http.Request) (any, error) {
		var in struct{ Token string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		in.Token = strings.TrimSpace(in.Token)
		zones := []string{}
		if in.Token != "" {
			if hasControl(in.Token, false) {
				return nil, bad("That is not a valid token")
			}
			var err error
			if zones, err = cloudflareZones(r.Context(), in.Token); err != nil {
				return nil, bad("%s", err)
			}
			if len(zones) == 0 {
				return nil, bad("That token works but can't see any domains. Give it Zone: Read and DNS: Edit for the domains that use failover.")
			}
		}
		return map[string]any{"zones": zones}, s.hub.store.editSecrets(func(x *Secrets) { x.Failover = in.Token })
	})
	auth("POST /api/sites/{id}/return", func(r *http.Request) (any, error) {
		return nil, s.hub.switchBack(r.PathValue("id"))
	})

	auth("POST /api/groups", func(r *http.Request) (any, error) {
		var in struct{ Name string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		id := ""
		err := s.edit(func(st *State) error {
			id = freeID(in.Name, func(id string) bool {
				// A deleted location's saved state must not leak into a new one.
				path, err := s.hub.store.appliedPath(id)
				if err == nil {
					_, err = os.Stat(path)
				}
				return st.group(id) != nil || err == nil
			})
			st.Groups = append(st.Groups, newGroup(id, in.Name))
			return nil
		})
		return map[string]string{"id": id}, err
	})
	auth("PUT /api/groups/{id}", func(r *http.Request) (any, error) {
		var in Group
		if err := body(r, &in); err != nil {
			return nil, err
		}
		return nil, s.edit(func(st *State) error {
			g := st.group(r.PathValue("id"))
			if g == nil {
				return httpError{404, "That location no longer exists"}
			}
			in.ID = g.ID
			*g = in
			return nil
		})
	})
	auth("DELETE /api/groups/{id}", func(r *http.Request) (any, error) {
		id := r.PathValue("id")
		if s.hub.groupHasMachines(id) {
			return nil, bad("Move or remove this location's machines first")
		}
		err := s.edit(func(st *State) error {
			if st.group(id) == nil {
				return httpError{404, "That location no longer exists"}
			}
			if n := len(st.sitesIn(id)); n > 0 {
				return bad("%d websites still use this location. Move or delete them first.", n)
			}
			if n := len(st.servicesIn(id)); n > 0 {
				return bad("%d services still use this location. Move or delete them first.", n)
			}
			st.Groups = slices.DeleteFunc(st.Groups, func(g Group) bool { return g.ID == id })
			return nil
		})
		if err != nil {
			return nil, err
		}
		path, err := s.hub.store.appliedPath(id)
		if err == nil {
			os.Remove(path)
		}
		return nil, err
	})

	auth("POST /api/join", func(r *http.Request) (any, error) {
		var in struct{ Group string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		st, err := s.hub.store.load()
		if err != nil {
			return nil, err
		}
		if st.group(in.Group) == nil {
			return nil, bad("Choose a location for the machine")
		}
		return map[string]any{"token": s.hub.newJoin(in.Group), "minutes": int(joinLife.Minutes())}, nil
	})
	auth("PUT /api/machines/{id}", func(r *http.Request) (any, error) {
		var in struct{ Name, Group string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		in.Name = strings.TrimSpace(in.Name)
		if in.Name == "" || len(in.Name) > 80 || hasControl(in.Name, false) {
			return nil, bad("Give the machine a name of up to 80 characters")
		}
		st, err := s.hub.store.load()
		if err != nil {
			return nil, err
		}
		if st.group(in.Group) == nil {
			return nil, bad("That location no longer exists")
		}
		return nil, s.hub.moveMachine(r.PathValue("id"), in.Name, in.Group)
	})
	auth("DELETE /api/machines/{id}", func(r *http.Request) (any, error) {
		return nil, s.hub.removeMachine(r.PathValue("id"))
	})
	auth("POST /api/machines/{id}/retry", func(r *http.Request) (any, error) {
		var in struct{ Takeover bool }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		return nil, s.hub.retry(r.PathValue("id"), in.Takeover)
	})
	auth("POST /api/sites", func(r *http.Request) (any, error) {
		var in Site
		if err := body(r, &in); err != nil {
			return nil, err
		}
		err := s.edit(func(st *State) error {
			in.ID = freeID(in.Name, func(id string) bool { return findSite(st, id) >= 0 })
			st.Sites = append(st.Sites, in)
			return nil
		})
		return map[string]string{"id": in.ID}, err
	})
	auth("PUT /api/sites/{id}", func(r *http.Request) (any, error) {
		var in Site
		if err := body(r, &in); err != nil {
			return nil, err
		}
		return nil, s.edit(func(st *State) error {
			i := findSite(st, r.PathValue("id"))
			if i < 0 {
				return httpError{404, "That website no longer exists"}
			}
			in.ID = st.Sites[i].ID
			st.Sites[i] = in
			return nil
		})
	})
	auth("DELETE /api/sites/{id}", func(r *http.Request) (any, error) {
		return nil, s.edit(func(st *State) error {
			i := findSite(st, r.PathValue("id"))
			if i < 0 {
				return httpError{404, "That website no longer exists"}
			}
			st.Sites = append(st.Sites[:i], st.Sites[i+1:]...)
			return nil
		})
	})
	auth("POST /api/discard", func(r *http.Request) (any, error) {
		ids := s.hub.store.historyIDs()
		if len(ids) == 0 {
			return nil, bad("Nothing has been applied yet, so there is nothing to go back to")
		}
		h, err := s.hub.store.history(ids[0])
		if err != nil {
			return nil, err
		}
		return nil, s.restoreState(h.State)
	})
	auth("POST /api/import", func(r *http.Request) (any, error) {
		in := defaultState()
		if err := body(r, &in); err != nil {
			return nil, err
		}
		return nil, s.restoreState(in)
	})

	auth("POST /api/services", func(r *http.Request) (any, error) {
		var in Service
		if err := body(r, &in); err != nil {
			return nil, err
		}
		err := s.edit(func(st *State) error {
			in.ID = freeID(in.Name, func(id string) bool { return findService(st, id) >= 0 })
			st.Services = append(st.Services, in)
			return nil
		})
		return map[string]string{"id": in.ID}, err
	})
	auth("PUT /api/services/{id}", func(r *http.Request) (any, error) {
		var in Service
		if err := body(r, &in); err != nil {
			return nil, err
		}
		return nil, s.edit(func(st *State) error {
			i := findService(st, r.PathValue("id"))
			if i < 0 {
				return httpError{404, "That service no longer exists"}
			}
			in.ID = st.Services[i].ID
			st.Services[i] = in
			return nil
		})
	})
	auth("DELETE /api/services/{id}", func(r *http.Request) (any, error) {
		return nil, s.edit(func(st *State) error {
			i := findService(st, r.PathValue("id"))
			if i < 0 {
				return httpError{404, "That service no longer exists"}
			}
			st.Services = slices.Delete(st.Services, i, i+1)
			return nil
		})
	})

	auth("GET /api/review", func(*http.Request) (any, error) { return s.hub.review() })
	auth("POST /api/apply", func(r *http.Request) (any, error) {
		var in struct {
			Note     string
			Groups   []string
			Takeover []string
		}
		if err := body(r, &in); err != nil {
			return nil, err
		}
		if len(in.Note) > 200 {
			return nil, bad("Keep the note under 200 characters")
		}
		return nil, s.hub.applyDraft(in.Groups, in.Note, in.Takeover)
	})

	auth("GET /api/history", func(*http.Request) (any, error) {
		list := []map[string]any{}
		for _, id := range s.hub.store.historyIDs() {
			if h, err := s.hub.store.history(id); err == nil {
				list = append(list, map[string]any{"id": id, "time": h.Time, "note": h.Note, "groups": h.Groups, "sites": len(h.State.Sites), "services": len(h.State.Services)})
			}
		}
		return list, nil
	})
	auth("GET /api/history/{id}", func(r *http.Request) (any, error) {
		h, err := s.hub.store.history(r.PathValue("id"))
		if err != nil {
			return nil, httpError{404, "That version no longer exists"}
		}
		return h, nil
	})
	auth("POST /api/history/{id}/restore", func(r *http.Request) (any, error) {
		h, err := s.hub.store.history(r.PathValue("id"))
		if err != nil {
			return nil, httpError{404, "That version no longer exists"}
		}
		return nil, s.restoreState(h.State)
	})

	certDir := s.hub.store.path("certs")
	auth("POST /api/certs", func(r *http.Request) (any, error) {
		var in struct{ Cert, Key string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		id, err := saveUploaded(certDir, in.Cert, in.Key)
		if err != nil {
			return nil, bad("%s", err)
		}
		return map[string]string{"id": id}, nil
	})
	auth("POST /api/certs/selfsigned", func(r *http.Request) (any, error) {
		var in struct{ Domains []string }
		if err := body(r, &in); err != nil {
			return nil, err
		}
		names := cleanList(in.Domains, true)
		if len(names) == 0 {
			return nil, bad("Add at least one domain")
		}
		for _, n := range names {
			if !validHostname(strings.TrimPrefix(n, "*.")) {
				return nil, bad("%q is not a valid domain", n)
			}
		}
		b, err := selfSigned(names, 825)
		if err != nil {
			return nil, err
		}
		id, err := saveUploaded(certDir, string(b), "")
		return map[string]string{"id": id}, err
	})
	auth("DELETE /api/certs/{id}", func(r *http.Request) (any, error) {
		id := r.PathValue("id")
		if !reCertID.MatchString(id) {
			return nil, httpError{404, "No such certificate"}
		}
		if err := os.Remove(s.hub.store.path("certs", id+".pem")); errors.Is(err, fs.ErrNotExist) {
			return nil, httpError{404, "No such certificate"}
		} else if err != nil {
			return nil, err
		}
		return nil, nil
	})
	auth("POST /api/acme/{id}", func(r *http.Request) (any, error) {
		s.hub.acme.retry(r.PathValue("id"))
		return nil, nil
	})
	auth("GET /api/traffic/{id}", func(r *http.Request) (any, error) {
		name := r.URL.Query().Get("range")
		if _, ok := ranges[name]; !ok {
			return nil, bad("That time range isn't available")
		}
		step, bars := s.hub.traffic.graph(r.PathValue("id"), name, time.Now())
		return map[string]any{"step": step, "bars": bars}, nil
	})
	auth("GET /api/requests/{id}", func(r *http.Request) (any, error) {
		list, from, err := s.hub.requests(r.PathValue("id"))
		return map[string]any{"requests": list, "machines": from}, err
	})
	s.updateRoutes(auth)
	return s.guard(mux)
}

func findService(st *State, id string) int {
	return slices.IndexFunc(st.Services, func(s Service) bool { return s.ID == id })
}

func findSite(st *State, id string) int {
	for i := range st.Sites {
		if st.Sites[i].ID == id {
			return i
		}
	}
	return -1
}

// edit saves a change to the draft; validation problems are the user's to fix.
func (s *WebServer) edit(fn func(*State) error) error {
	err := s.hub.store.update(fn)
	var he httpError
	var pe *fs.PathError
	if err == nil || errors.As(err, &he) || errors.As(err, &pe) {
		return err
	}
	m := err.Error()
	return bad("%s", strings.ToUpper(m[:1])+m[1:])
}

// restoreState replaces the draft, but keeps locations that have machines, which
// an older version or an import may not know about.
func (s *WebServer) restoreState(in State) error {
	return s.edit(func(st *State) error {
		for _, g := range st.Groups {
			if in.group(g.ID) == nil && s.hub.groupHasMachines(g.ID) {
				in.Groups = append(in.Groups, g)
			}
		}
		*st = in
		return nil
	})
}

func freeID(name string, taken func(string) bool) string {
	base := slug(name)
	id := base
	for n := 2; taken(id); n++ {
		id = fmt.Sprintf("%s-%d", base, n)
	}
	return id
}

func (s *WebServer) state(*http.Request) (any, error) {
	st, err := s.hub.store.load()
	if err != nil {
		return nil, err
	}
	groups, err := s.hub.groupStatus(st)
	if err != nil {
		return nil, err
	}
	latest := s.hub.updateState().Latest
	if r := s.hub.release(); r != nil && (latest == "" || newer(r.Version, latest)) {
		latest = r.Version
	}
	if !newer(latest, version) {
		latest = ""
	}
	auth := s.hub.store.auth()
	return map[string]any{
		"twoFactor": auth.Totp != "", "recoveryLeft": len(auth.Recovery), "traffic": s.hub.traffic.lastHour(time.Now()),
		"state": st, "groups": groups, "machines": s.hub.machineStatus(), "health": s.hub.health(),
		"certs": listCerts(s.hub.store.path("certs")), "acme": s.hub.acme.snapshot(),
		"cloudflare": s.hub.store.secrets().Cloudflare != "",
		"failover":   s.hub.failover(), "failoverToken": s.hub.store.secrets().Failover != "", "agentPort": s.hub.agentPort, "alerts": s.hub.alerts.status(),
		"canDiscard": len(s.hub.store.historyIDs()) > 0, "version": version, "latest": latest,
	}, nil
}

// guard adds security headers, limits body size, and refuses state-changing
// requests that other websites could have caused.
func (s *WebServer) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-cache")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
			// Browsers won't send a custom header cross-site without permission.
			if r.Method != http.MethodGet && r.Header.Get("X-Hadeck") == "" {
				reply(w, nil, httpError{403, "Missing X-Hadeck header"})
				return
			}
		}
		limit := int64(4 << 20)
		if r.URL.Path == "/api/updates/upload" && s.authed(r) {
			limit = maxRelease
			// A release is large and may take a while, so lift the read timeout
			// that bounds every other body.
			http.NewResponseController(w).SetReadDeadline(time.Time{})
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

func body(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return bad("Could not read the request: %s", err)
	}
	return nil
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	code := 200
	if err != nil {
		code = 500
		out := map[string]string{"error": err.Error()}
		var he httpError
		switch {
		case errors.As(err, &he):
			code = he.code
		default:
			log.Print(err)
		}
		v = out
	}
	if v == nil {
		v = map[string]bool{"ok": true}
	}
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// ---- sessions ----

func (s *WebServer) authed(r *http.Request) bool {
	c, err := r.Cookie("hadeck")
	if err != nil || s.hub.store.needsSetup() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[hashKey(c.Value)]
	if !ok || time.Now().After(exp) {
		delete(s.sessions, hashKey(c.Value))
		return false
	}
	s.sessions[hashKey(c.Value)] = time.Now().Add(sessionLife)
	return true
}

func (s *WebServer) startSession(w http.ResponseWriter) {
	id := randomHex(32)
	s.mu.Lock()
	for k, exp := range s.sessions {
		if time.Now().After(exp) {
			delete(s.sessions, k)
		}
	}
	s.sessions[hashKey(id)] = time.Now().Add(sessionLife)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "hadeck", Value: id, Path: "/", HttpOnly: true,
		Secure: s.secure, SameSite: http.SameSiteStrictMode})
}

// limited runs a secret check, locking an address out for a minute after five
// wrong tries.
func (s *WebServer) limited(r *http.Request, wrong string, check func() bool) error {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.hashMu.Lock()
	defer s.hashMu.Unlock()
	s.mu.Lock()
	if len(s.fails) > 10000 {
		s.fails = map[string]*loginFails{}
	}
	f := s.fails[ip]
	if f == nil {
		f = &loginFails{}
		s.fails[ip] = f
	}
	locked := time.Now().Before(f.until)
	s.mu.Unlock()
	if locked {
		return httpError{429, "Too many wrong tries. Wait a minute, then try again."}
	}
	ok := check()
	s.mu.Lock()
	defer s.mu.Unlock()
	if ok {
		delete(s.fails, ip)
		return nil
	}
	if f.n++; f.n >= 5 {
		f.n, f.until = 0, time.Now().Add(time.Minute)
	}
	return httpError{403, wrong}
}

func (s *WebServer) tryPassword(r *http.Request, pw string) error {
	return s.limited(r, "That password is not right", func() bool { return s.hub.store.checkPassword(pw) })
}

func (s *WebServer) login(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Password, Code string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	if err := s.tryPassword(r, in.Password); err != nil {
		return nil, err
	}
	if s.hub.store.auth().Totp != "" {
		if cleanCode(in.Code) == "" {
			return map[string]bool{"needCode": true}, nil
		}
		if err := s.tryCode(in.Code); err != nil {
			return nil, err
		}
	}
	s.startSession(w)
	return nil, nil
}

func (s *WebServer) setup(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct{ Code, Password string }
	if err := body(r, &in); err != nil {
		return nil, err
	}
	err := s.limited(r, "That setup code is not right", func() bool {
		code, err := s.hub.store.setupCode()
		return err == nil && s.hub.store.needsSetup() && strings.EqualFold(strings.TrimSpace(in.Code), code)
	})
	if err != nil {
		return nil, err
	}
	if err := s.hub.store.setPassword(in.Password); err != nil {
		return nil, bad("%s", strings.ToUpper(err.Error()[:1])+err.Error()[1:])
	}
	// Someone signed in before "hadeck reset-password" must not stay signed in.
	s.signOutOthers(w)
	return nil, nil
}
