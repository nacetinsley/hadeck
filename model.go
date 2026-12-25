package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// State is everything the user edits. It is the draft; what each location is
// actually meant to run is stored separately when it's applied.
type State struct {
	Settings Settings  `json:"settings"`
	Groups   []Group   `json:"groups"`
	Sites    []Site    `json:"sites"`
	Services []Service `json:"services"`
}

type Settings struct {
	AcmeEmail     string `json:"acmeEmail"`
	AcmeAgree     bool   `json:"acmeAgree"`
	AcmeDirectory string `json:"acmeDirectory"`
}

// Group is a location: one or more HAProxy machines with identical config.
type Group struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	HTTPPort       int      `json:"httpPort"`
	HTTPSPort      int      `json:"httpsPort"`
	IPv6           bool     `json:"ipv6"`
	MaxConn        int      `json:"maxConn"`
	ConnectTimeout int      `json:"connectTimeout"` // seconds
	ServerTimeout  int      `json:"serverTimeout"`
	TunnelTimeout  int      `json:"tunnelTimeout"`
	UnknownHost    string   `json:"unknownHost"` // "404", "drop" or "site:<id>"
	TrustedProxies []string `json:"trustedProxies"`
	SharedAddress  string   `json:"sharedAddress"` // empty: each machine only has its own
	PublicAddress  string   `json:"publicAddress"` // where visitors reach this location; needed for failover
	PublicAddress6 string   `json:"publicAddress6"`
	ExtraSections  string   `json:"extraSections"`
	Requests       bool     `json:"requests"`  // machines remember recent requests
	HTTP3          bool     `json:"http3"`     // also serve HTTPS websites over HTTP/3, where HAProxy can
	ClientCAs      string   `json:"clientCAs"` // PEM: whoever signs the client certificates accepted here
}

type Site struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Status        string   `json:"status"` // live, maintenance, off
	Kind          string   `json:"kind"`   // proxy, redirect
	Groups        []string `json:"groups"`
	Domains       []string `json:"domains"`
	TLS           string   `json:"tls"` // off, cert, acme (HTTP challenge), acme-dns
	RedirectHTTPS bool     `json:"redirectHttps"`
	HSTS          bool     `json:"hsts"`
	Allow         []string `json:"allow"`
	Users         []User   `json:"users"`         // empty: no password needed
	LimitRequests int      `json:"limitRequests"` // per visitor address; 0: no limit
	LimitSeconds  int      `json:"limitSeconds"`
	ClientCert    bool     `json:"clientCert"` // only visitors with a client certificate the location accepts

	RedirectTo   string `json:"redirectTo"`
	RedirectKeep bool   `json:"redirectKeep"`
	RedirectCode int    `json:"redirectCode"`

	Pool  Pool   `json:"pool"`
	Paths []Path `json:"paths"`

	Headers []Header `json:"headers"`

	// The person's own HTML. Empty: hadeck's page, and HAProxy's.
	MaintenancePage string   `json:"maintenancePage"`
	ErrorPage       string   `json:"errorPage"` // when no server gives an answer
	Failover        Failover `json:"failover"`
}

// Header sets or removes one header, on requests to the servers or on
// answers to visitors. Value is plain text, never an HAProxy expression.
type Header struct {
	On     string `json:"on"`     // request, response
	Action string `json:"action"` // set, remove
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// User may open a password-protected website. Password only ever arrives from
// the form: normalize turns it into Hash and forgets it.
type User struct {
	Name     string `json:"name"`
	Password string `json:"password,omitempty"`
	Hash     string `json:"hash"`
}

type Path struct {
	Path  string `json:"path"`
	Strip bool   `json:"strip"`
	Pool  Pool   `json:"pool"`
}

type Pool struct {
	Servers     []Server `json:"servers"`
	Balance     string   `json:"balance"`
	Sticky      bool     `json:"sticky"`
	HealthPath  string   `json:"healthPath"` // empty: TCP connect check
	HostHeader  string   `json:"hostHeader"` // empty: pass the visitor's Host through
	CustomLines string   `json:"customLines"`
}

type Server struct {
	Address   string `json:"address"`
	Port      int    `json:"port"`
	TLS       bool   `json:"tls"`
	TLSVerify bool   `json:"tlsVerify"`
	Weight    int    `json:"weight"`
	Backup    bool   `json:"backup"`
	Disabled  bool   `json:"disabled"`
	// Group is the only location that uses and checks this server. Empty: every
	// location of the website or service does. Left out of the JSON then, so that
	// a website saved before this existed doesn't look changed.
	Group string `json:"group,omitempty"`
}

func (s Server) at(group string) bool { return s.Group == "" || s.Group == group }

const letsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

func newGroup(id, name string) Group {
	return Group{ID: id, Name: name, HTTPPort: 80, HTTPSPort: 443, MaxConn: 4000,
		ConnectTimeout: 5, ServerTimeout: 60, TunnelTimeout: 3600,
		UnknownHost: "404", TrustedProxies: []string{}}
}

func defaultState() State {
	return State{Sites: []Site{}, Services: []Service{}, Groups: []Group{newGroup("main", "Main")},
		Settings: Settings{AcmeDirectory: letsEncrypt}}
}

func (st *State) group(id string) *Group {
	for i := range st.Groups {
		if st.Groups[i].ID == id {
			return &st.Groups[i]
		}
	}
	return nil
}

func (st *State) sitesIn(group string) []Site {
	out := []Site{}
	for _, s := range st.Sites {
		if slices.Contains(s.Groups, group) {
			out = append(out, s)
		}
	}
	return out
}

func (s *Site) auto() bool { return s.TLS == "acme" || s.TLS == "acme-dns" }

var (
	reID     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$`)
	reLabel  = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$`)
	rePath   = regexp.MustCompile(`^/[A-Za-z0-9/_.~-]*$`)
	reEmail  = regexp.MustCompile(`^[^\s@"'\\]+@[^\s@"'\\]+$`)
	reHeader = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	reUser   = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,64}$`)
	// bcrypt, or SHA-512 from before 0.6.0.
	reHash   = regexp.MustCompile(`^(\$2a\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$6\$rounds=[0-9]{4,6}\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86})$`)
	reNonID  = regexp.MustCompile(`[^a-z0-9]+`)
	balances = map[string]bool{"roundrobin": true, "leastconn": true, "source": true, "first": true}
	// Words that open a new HAProxy section; not allowed inside a backend.
	sections = map[string]bool{"global": true, "defaults": true, "frontend": true, "backend": true, "listen": true,
		"userlist": true, "peers": true, "resolvers": true, "mailers": true, "program": true, "cache": true,
		"http-errors": true, "ring": true, "log-forward": true, "fcgi-app": true, "crt-store": true, "traces": true,
		"acme": true, "log-profile": true, ".if": true, ".elif": true, ".else": true, ".endif": true}
)

func slug(s string) string {
	s = strings.Trim(reNonID.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 32 {
		s = strings.Trim(s[:32], "-")
	}
	if s == "" {
		s = "site"
	}
	return s
}

func validHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !reLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func hasControl(s string, allowNewline bool) bool {
	for _, r := range s {
		if (r < 32 && !(allowNewline && (r == '\n' || r == '\t'))) || r == 127 {
			return true
		}
	}
	return false
}

func cleanList(in []string, lower bool) []string {
	out, seen := []string{}, map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if lower {
			s = strings.TrimSuffix(strings.ToLower(s), ".")
		}
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func checkNets(list []string, what string) error {
	for _, s := range list {
		if _, err := netip.ParsePrefix(s); err == nil {
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			continue
		}
		return fmt.Errorf("%s: %q is not an IP address or range like 192.168.1.0/24", what, s)
	}
	return nil
}

func inRange(v, lo, hi int, what string) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be between %d and %d", what, lo, hi)
	}
	return nil
}

// normalize cleans the state in place and reports the first problem found.
// Every value that reaches the generated config passes through here, so nothing
// a form field contains can add directives of its own.
func (st *State) normalize() error {
	s := &st.Settings
	s.AcmeEmail = strings.TrimSpace(s.AcmeEmail)
	s.AcmeDirectory = strings.TrimSpace(s.AcmeDirectory)
	if s.AcmeDirectory == "" {
		s.AcmeDirectory = letsEncrypt
	}
	if s.AcmeEmail != "" && !reEmail.MatchString(s.AcmeEmail) {
		return fmt.Errorf("certificate contact email is not a valid address")
	}
	if u, err := url.Parse(s.AcmeDirectory); err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("ACME directory must be an https:// URL")
	}
	if len(st.Groups) == 0 {
		return fmt.Errorf("keep at least one location")
	}
	groups := map[string]bool{}
	for i := range st.Groups {
		g := &st.Groups[i]
		if err := g.normalize(); err != nil {
			return fmt.Errorf("%s: %w", g.Name, err)
		}
		if groups[g.ID] {
			return fmt.Errorf("two locations share the ID %q", g.ID)
		}
		groups[g.ID] = true
	}

	if st.Sites == nil {
		st.Sites = []Site{}
	}
	ids, owner := map[string]bool{}, map[string]string{}
	for i := range st.Sites {
		site := &st.Sites[i]
		if err := site.normalize(); err != nil {
			return fmt.Errorf("%s: %w", site.label(), err)
		}
		if ids[site.ID] {
			return fmt.Errorf("two websites share the ID %q", site.ID)
		}
		ids[site.ID] = true
		for _, g := range site.Groups {
			if !groups[g] {
				return fmt.Errorf("%s: location %q no longer exists", site.label(), g)
			}
			if site.ClientCert && st.group(g).ClientCAs == "" {
				return fmt.Errorf("%s asks for a client certificate, but %s doesn't know which ones to accept; add the certificate authorities in the location's settings first", site.label(), st.group(g).Name)
			}
		}
		if err := st.checkFailover(site); err != nil {
			return fmt.Errorf("%s: %w", site.label(), err)
		}
		for _, g := range site.Groups {
			if site.Status == "off" {
				continue
			}
			for _, d := range site.Domains {
				if o, dup := owner[g+" "+d]; dup {
					return fmt.Errorf("%s: %s is already used by %s in %s", site.label(), d, o, st.group(g).Name)
				}
				owner[g+" "+d] = site.label()
			}
		}
		if site.Kind != "proxy" {
			continue
		}
		if err := st.checkPlaces(site.Pool, site.Groups); err != nil {
			return fmt.Errorf("%s: %w", site.label(), err)
		}
		for _, p := range site.Paths {
			if err := st.checkPlaces(p.Pool, site.Groups); err != nil {
				return fmt.Errorf("%s: path %s: %w", site.label(), p.Path, err)
			}
		}
	}
	for _, g := range st.Groups {
		if id, ok := strings.CutPrefix(g.UnknownHost, "site:"); ok &&
			!slices.ContainsFunc(st.sitesIn(g.ID), func(s Site) bool { return s.ID == id }) {
			return fmt.Errorf("%s sends unknown domains to a website that isn't there any more; change that in the location's settings first", g.Name)
		}
	}
	return st.normalizeServices()
}

// checkPlaces makes sure that every server is used somewhere, and that every
// location has a server to use. It is called once the locations are known to
// exist.
func (st *State) checkPlaces(p Pool, groups []string) error {
	for _, s := range p.Servers {
		if s.Group != "" && !slices.Contains(groups, s.Group) {
			name := s.Group
			if g := st.group(s.Group); g != nil {
				name = g.Name
			}
			return fmt.Errorf("server %s is set to be used only at %s, which isn't one of the locations chosen", s.Address, name)
		}
	}
	for _, id := range groups {
		if !slices.ContainsFunc(p.Servers, func(s Server) bool { return s.at(id) }) {
			return fmt.Errorf("%s has no server to use; add one for it, or take that location off", st.group(id).Name)
		}
	}
	return nil
}

func (g *Group) normalize() error {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" || len(g.Name) > 80 || hasControl(g.Name, false) {
		return fmt.Errorf("give the location a name of up to 80 characters")
	}
	if !reID.MatchString(g.ID) {
		return fmt.Errorf("location ID %q is not valid", g.ID)
	}
	g.TrustedProxies = cleanList(g.TrustedProxies, false)
	g.ExtraSections = strings.ReplaceAll(g.ExtraSections, "\r\n", "\n")
	for _, e := range []error{
		inRange(g.HTTPPort, 1, 65535, "HTTP port"),
		inRange(g.HTTPSPort, 1, 65535, "HTTPS port"),
		inRange(g.MaxConn, 10, 1000000, "maximum connections"),
		inRange(g.ConnectTimeout, 1, 300, "connect timeout"),
		inRange(g.ServerTimeout, 1, 86400, "response timeout"),
		inRange(g.TunnelTimeout, 1, 604800, "WebSocket timeout"),
		checkNets(g.TrustedProxies, "trusted proxies"),
	} {
		if e != nil {
			return e
		}
	}
	if g.SharedAddress = strings.TrimSpace(g.SharedAddress); g.SharedAddress != "" {
		a, err := netip.ParseAddr(g.SharedAddress)
		if err != nil || !a.Is4() || a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
			return fmt.Errorf("the shared address must be an IPv4 address like 192.168.1.50")
		}
		g.SharedAddress = a.String()
	}
	var err error
	if g.PublicAddress, err = publicAddress(g.PublicAddress, false); err != nil {
		return err
	}
	if g.PublicAddress6, err = publicAddress(g.PublicAddress6, true); err != nil {
		return err
	}
	if g.ClientCAs, err = cleanCAs(g.ClientCAs); err != nil {
		return err
	}
	if g.HTTPPort == g.HTTPSPort {
		return fmt.Errorf("HTTP and HTTPS need different ports")
	}
	if hasControl(g.ExtraSections, true) {
		return fmt.Errorf("extra configuration contains control characters")
	}
	if g.UnknownHost == "" {
		g.UnknownHost = "404"
	}
	if g.UnknownHost != "404" && g.UnknownHost != "drop" && !strings.HasPrefix(g.UnknownHost, "site:") {
		return fmt.Errorf("unknown-domain action is not valid")
	}
	return nil
}

func (s *Site) label() string {
	if s.Name != "" {
		return s.Name
	}
	return s.ID
}

func (s *Site) normalize() error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" || len(s.Name) > 80 || hasControl(s.Name, false) {
		return fmt.Errorf("give the website a name of up to 80 characters")
	}
	if !reID.MatchString(s.ID) {
		return fmt.Errorf("site ID %q is not valid", s.ID)
	}
	if s.Status == "" {
		s.Status = "live"
	}
	if s.Status != "live" && s.Status != "maintenance" && s.Status != "off" {
		return fmt.Errorf("status %q is not valid", s.Status)
	}
	if s.TLS == "" {
		s.TLS = "off"
	}
	if s.TLS != "off" && s.TLS != "cert" && !s.auto() {
		return fmt.Errorf("HTTPS mode %q is not valid", s.TLS)
	}
	s.Groups = cleanList(s.Groups, false)
	if len(s.Groups) == 0 {
		return fmt.Errorf("choose at least one location")
	}
	s.Domains = cleanList(s.Domains, true)
	if len(s.Domains) == 0 {
		return fmt.Errorf("add at least one domain")
	}
	for _, d := range s.Domains {
		bare := strings.TrimPrefix(d, "*.")
		if !validHostname(bare) {
			return fmt.Errorf("%q is not a valid domain", d)
		}
		if s.auto() {
			if bare != d && s.TLS == "acme" {
				return fmt.Errorf("the HTTP method can't issue a certificate for %s; choose the Cloudflare DNS method", d)
			}
			if !strings.Contains(bare, ".") || net.ParseIP(d) != nil {
				return fmt.Errorf("automatic certificates need a public domain, not %q", d)
			}
		}
	}
	s.Allow = cleanList(s.Allow, false)
	if err := checkNets(s.Allow, "Allowed addresses"); err != nil {
		return err
	}
	if err := cleanPage(&s.MaintenancePage, "the maintenance page"); err != nil {
		return err
	}
	if err := cleanPage(&s.ErrorPage, "the error page"); err != nil {
		return err
	}
	switch s.Kind {
	case "redirect":
		s.ErrorPage = "" // it has no servers that could fail
		s.RedirectTo = strings.TrimSpace(s.RedirectTo)
		u, err := url.Parse(s.RedirectTo)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
			strings.ContainsAny(s.RedirectTo, " \"'\\%{}$#") || hasControl(s.RedirectTo, false) {
			return fmt.Errorf("redirect target must be a plain http:// or https:// address")
		}
		if s.RedirectCode == 0 {
			s.RedirectCode = 302
		}
		if s.RedirectCode != 301 && s.RedirectCode != 302 && s.RedirectCode != 307 && s.RedirectCode != 308 {
			return fmt.Errorf("redirect code must be 301, 302, 307 or 308")
		}
		s.Pool.normalizeEmpty()
		s.Paths = []Path{}
		s.Users, s.LimitRequests, s.LimitSeconds, s.ClientCert = []User{}, 0, 0, false
		s.Headers = nil
	case "", "proxy":
		s.Kind = "proxy"
		if err := s.normalizeHeaders(); err != nil {
			return err
		}
		if err := s.normalizeProtection(); err != nil {
			return err
		}
		if err := s.Pool.normalize(); err != nil {
			return err
		}
		if s.Paths == nil {
			s.Paths = []Path{}
		}
		seen := map[string]bool{}
		for i := range s.Paths {
			p := &s.Paths[i]
			p.Path = strings.TrimRight(strings.TrimSpace(p.Path), "/")
			if p.Path == "" || !rePath.MatchString(p.Path) {
				return fmt.Errorf("path rules need a path like /api")
			}
			if seen[p.Path] {
				return fmt.Errorf("path %s is listed twice", p.Path)
			}
			seen[p.Path] = true
			if err := p.Pool.normalize(); err != nil {
				return fmt.Errorf("path %s: %w", p.Path, err)
			}
		}
	default:
		return fmt.Errorf("site type %q is not valid", s.Kind)
	}
	return nil
}

// Headers that hadeck or HAProxy sets, or that say how a message is sent.
// Changing those by hand breaks connections or misleads the servers.
var ownHeaders = map[string]string{
	"host":            `use "Host name to send" under More options instead`,
	"x-forwarded-for": "HAProxy adds it after these rules, so it can't be changed here",
	"content-length":  "", "transfer-encoding": "", "connection": "", "keep-alive": "", "upgrade": "", "te": "", "trailer": "", "proxy-connection": "",
}

func (s *Site) normalizeHeaders() error {
	if len(s.Headers) == 0 {
		// As in a website saved before there were headers, so that the review
		// doesn't call it changed.
		s.Headers = nil
	}
	seen := map[string]bool{}
	for i := range s.Headers {
		h := &s.Headers[i]
		h.Name, h.Value = strings.TrimSpace(h.Name), strings.TrimSpace(h.Value)
		if !reHeader.MatchString(h.Name) {
			return fmt.Errorf("header names can use letters, digits, - and _, like X-Frame-Options, not %q", h.Name)
		}
		if h.On != "request" && h.On != "response" {
			return fmt.Errorf("header %s must be for requests or for answers", h.Name)
		}
		key := strings.ToLower(h.Name)
		if why, own := ownHeaders[key]; own {
			if why == "" {
				why = "it says how the message itself is sent"
			}
			return fmt.Errorf("the header %s can't be changed: %s", h.Name, why)
		}
		if seen[h.On+" "+key] {
			return fmt.Errorf("the header %s is listed twice", h.Name)
		}
		seen[h.On+" "+key] = true
		switch h.Action {
		case "remove":
			h.Value = ""
		case "set":
			if h.Value == "" {
				return fmt.Errorf("enter a value for the header %s, or remove it instead", h.Name)
			}
			if len(h.Value) > 2000 || !utf8.ValidString(h.Value) || hasControl(h.Value, false) {
				return fmt.Errorf("the value of the header %s must be one line of up to 2000 characters", h.Name)
			}
		default:
			return fmt.Errorf("header %s must be set or removed", h.Name)
		}
	}
	return nil
}

// clientCAFor returns the certificate authorities a location's machines need
// as a file: none unless a website there asks for client certificates.
func clientCAFor(st State, group string) string {
	for _, s := range st.sitesIn(group) {
		if s.ClientCert && s.Status != "off" {
			return st.group(group).ClientCAs
		}
	}
	return ""
}

// maxPage is the most a page of the person's own can hold, in bytes. HAProxy
// answers from one buffer of 16 kB, headers included, and quietly sends an
// empty page when one doesn't fit.
const maxPage = 10000

func cleanPage(page *string, what string) error {
	p := strings.TrimSpace(strings.ReplaceAll(*page, "\r\n", "\n"))
	if !utf8.ValidString(p) || hasControl(p, true) {
		return fmt.Errorf("%s must be HTML as plain text, without control characters", what)
	}
	if len(p) > maxPage {
		return fmt.Errorf("%s is %d bytes, and can be %d at most; link to large images and styles instead of including them", what, len(p), maxPage)
	}
	*page = p
	return nil
}

func (s *Site) normalizeProtection() error {
	if s.ClientCert && s.TLS == "off" {
		return fmt.Errorf("client certificates need HTTPS; choose a certificate for the website first")
	}
	if s.Users == nil {
		s.Users = []User{}
	}
	names := map[string]bool{}
	for i := range s.Users {
		u := &s.Users[i]
		u.Name = strings.TrimSpace(u.Name)
		if !reUser.MatchString(u.Name) {
			return fmt.Errorf("sign-in names can use letters, digits and . _ @ + -")
		}
		if names[u.Name] {
			return fmt.Errorf("the sign-in name %s is listed twice", u.Name)
		}
		names[u.Name] = true
		if u.Password != "" {
			if len(u.Password) < 8 || len(u.Password) > 72 || hasControl(u.Password, false) {
				return fmt.Errorf("the password for %s must be 8 to 72 characters", u.Name)
			}
			h, err := visitorHash(u.Password)
			if err != nil {
				return err
			}
			u.Hash, u.Password = h, ""
		}
		if u.Hash == "" {
			return fmt.Errorf("enter a password for %s", u.Name)
		}
		if !reHash.MatchString(u.Hash) {
			return fmt.Errorf("the saved password for %s is damaged; enter it again", u.Name)
		}
	}
	if s.LimitRequests == 0 {
		s.LimitSeconds = 0
		return nil
	}
	if err := inRange(s.LimitRequests, 1, 1000000, "requests per visitor"); err != nil {
		return err
	}
	return inRange(s.LimitSeconds, 1, 3600, "seconds for the request limit")
}

func (p *Pool) normalizeEmpty() {
	if p.Servers == nil {
		p.Servers = []Server{}
	}
	if p.Balance == "" {
		p.Balance = "roundrobin"
	}
}

func (p *Pool) normalize() error {
	p.normalizeEmpty()
	if !balances[p.Balance] {
		return fmt.Errorf("balancing method %q is not valid", p.Balance)
	}
	if len(p.Servers) == 0 {
		return fmt.Errorf("add at least one server")
	}
	for i := range p.Servers {
		s := &p.Servers[i]
		s.Address = strings.Trim(strings.TrimSpace(s.Address), "[]")
		if _, err := netip.ParseAddr(s.Address); err != nil || strings.Contains(s.Address, "%") {
			s.Address = strings.ToLower(s.Address)
			if !validHostname(s.Address) {
				return fmt.Errorf("%q is not a valid server address", s.Address)
			}
		}
		if err := inRange(s.Port, 1, 65535, "Port for "+s.Address); err != nil {
			return err
		}
		if s.Weight == 0 {
			s.Weight = 100
		}
		if err := inRange(s.Weight, 1, 256, "Weight for "+s.Address); err != nil {
			return err
		}
	}
	p.HealthPath = strings.TrimSpace(p.HealthPath)
	if p.HealthPath != "" && !regexp.MustCompile(`^/[A-Za-z0-9/_.~?=&-]*$`).MatchString(p.HealthPath) {
		return fmt.Errorf("health check path must look like /health")
	}
	p.HostHeader = strings.ToLower(strings.TrimSpace(p.HostHeader))
	if p.HostHeader != "" {
		h := p.HostHeader
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		if !validHostname(h) || !regexp.MustCompile(`^[a-z0-9_.-]+(:[0-9]{1,5})?$`).MatchString(p.HostHeader) {
			return fmt.Errorf("host header %q is not valid", p.HostHeader)
		}
	}
	p.CustomLines = strings.TrimSpace(strings.ReplaceAll(p.CustomLines, "\r\n", "\n"))
	if hasControl(p.CustomLines, true) {
		return fmt.Errorf("custom directives contain control characters")
	}
	for _, l := range strings.Split(p.CustomLines, "\n") {
		if f := strings.Fields(l); len(f) > 0 && sections[strings.Trim(f[0], `"'\`)] {
			return fmt.Errorf("custom directives can't start a new %q section; use the location's extra configuration", f[0])
		}
	}
	return nil
}

// followsDNS reports whether HAProxy should keep looking a server's name up
// while running. Its resolver ignores the search domains that make short names
// work, so those are looked up at each reload instead, except where the DNS
// server itself knows them, as in Docker networks.
func followsDNS(address string, env RenderEnv) bool {
	_, err := netip.ParseAddr(address)
	return err != nil && (strings.Contains(address, ".") || env.ShortDNS)
}

func (p *Pool) usesDNS(env RenderEnv, group string) bool {
	for _, s := range p.Servers {
		if s.at(group) && followsDNS(s.Address, env) {
			return true
		}
	}
	return false
}
