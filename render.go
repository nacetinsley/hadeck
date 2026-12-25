package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

const marker = "# Managed by hadeck."

// RenderEnv is what the config needs to know about the machine it runs on.
// Each agent reports its own.
type RenderEnv struct {
	CertDir     string `json:"certDir"` // directory HAProxy loads certificates from
	DefaultCert string `json:"defaultCert"`
	Socket      string `json:"socket"` // admin socket path; empty disables it
	User        string `json:"user"`   // empty: keep the user HAProxy was started as
	Group       string `json:"group"`
	Chroot      string `json:"chroot"`
	LogTarget   string `json:"logTarget"`
	Daemon      bool   `json:"daemon"`      // HAProxy must put itself in the background
	CAFile      string `json:"caFile"`      // trusted authorities, where HAProxy can't find the system's
	ShortDNS    bool   `json:"shortDns"`    // the DNS server knows names without dots
	AcmeAddr    string `json:"acmeAddr"`    // where HAProxy reaches the agent's challenge responder
	QUIC        string `json:"quic"`        // whether HAProxy can serve HTTP/3: yes, limited, no; empty: the agent is too old to say
	ClientCADir string `json:"clientCaDir"` // where client certificate authorities are kept; empty: the agent is too old
}

// stdEnv stands in for a machine when only the content matters.
var stdEnv = RenderEnv{CertDir: "/var/lib/hadeck-agent/certs", DefaultCert: "/var/lib/hadeck-agent/certs/_default.pem",
	Socket: "/var/lib/hadeck-agent/haproxy.sock", User: "haproxy", Group: "haproxy", AcmeAddr: "127.0.0.1:8405",
	ClientCADir: "/var/lib/hadeck-agent/client-ca", QUIC: "yes"}

// quote wraps a value for HAProxy's config parser.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func onSite(id string) string { return "{ var(txn.site) -m str " + id + " }" }

func render(st State, groupID, certPrint string, env RenderEnv) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	s := *st.group(groupID)

	var sites []Site
	tls, acme, dns := false, false, false
	for _, site := range st.sitesIn(groupID) {
		if site.Status == "off" {
			continue
		}
		sites = append(sites, site)
		tls = tls || site.TLS != "off"
		acme = acme || site.TLS == "acme"
		if site.Kind == "proxy" && site.Status == "live" {
			dns = dns || site.Pool.usesDNS(env, groupID)
			for i := range site.Paths {
				dns = dns || site.Paths[i].Pool.usesDNS(env, groupID)
			}
		}
	}

	for _, x := range st.servicesIn(groupID) {
		dns = dns || x.Status == "live" && x.Pool.usesDNS(env, groupID)
	}

	w("global")
	if s.SharedAddress != "" {
		b.WriteString(shareLine(s.SharedAddress, s.HTTPPort) + "\n")
	}
	b.WriteString(watchLines(watches(st, groupID)))
	if env.LogTarget != "" {
		w("    log %s", env.LogTarget)
	}
	if s.Requests {
		w("    log %s len 2048 format raw local0 info", env.AcmeAddr)
	}
	// HTTP/3 only where this machine's HAProxy can serve it. The others at the
	// location carry on with HTTP/2.
	h3 := s.HTTP3 && tls && (env.QUIC == "yes" || env.QUIC == "limited")
	if h3 && env.QUIC == "limited" {
		w("    limited-quic")
	}
	w("    maxconn %d", s.MaxConn)
	if env.Daemon {
		w("    daemon")
	}
	if env.User != "" {
		w("    user %s", env.User)
	}
	if env.Group != "" {
		w("    group %s", env.Group)
	}
	if env.Chroot != "" {
		w("    chroot %s", quote(env.Chroot))
	}
	if env.Socket != "" {
		w("    stats socket %s mode 600 level admin expose-fd listeners", quote(env.Socket))
	}
	w("    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets")
	w("    ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305")
	w("")
	w("defaults")
	w("    mode http")
	logs := env.LogTarget != "" || s.Requests
	if logs {
		w("    log global")
		w("    option httplog")
		w("    option dontlognull")
	}
	w("    # Many apps read X_Name and X-Name as the same header, so a visitor could")
	w("    # get around the rules for the second one with the first")
	w("    option http-restrict-req-hdr-names delete")
	w("    option redispatch")
	w("    retries 3")
	w("    timeout connect %ds", s.ConnectTimeout)
	w("    timeout client %ds", s.ServerTimeout)
	w("    timeout server %ds", s.ServerTimeout)
	w("    timeout tunnel %ds", s.TunnelTimeout)
	w("    timeout http-request 10s")
	w("    timeout http-keep-alive 10s")
	w("    timeout queue 30s")
	w("")
	if dns {
		w("resolvers system")
		w("    parse-resolv-conf")
		w("    hold valid 10s")
		w("    # Keep the last known address when a lookup fails. Without this, servers")
		w("    # named only in /etc/hosts are dropped shortly after starting.")
		for _, k := range []string{"nx", "refused", "timeout", "other"} {
			w("    hold %s 20d", k)
		}
		w("")
	}

	for _, site := range sites {
		if site.Status == "live" && len(site.Users) > 0 {
			w("userlist hadeck_users_%s", site.ID)
			for _, u := range site.Users {
				w("    user %s password %s", u.Name, quote(u.Hash))
			}
			w("")
		}
	}

	// Client certificates are asked for on the whole HTTPS port, because that
	// happens before HAProxy knows the website. Nobody has to send one, and a
	// bad one doesn't end the connection: only the websites that need one
	// check it, further down. So the others stay open to everyone.
	askCert := ""
	if ca := clientCAFor(st, groupID); ca != "" && env.ClientCADir != "" {
		askCert = " ca-file " + quote(env.ClientCADir+"/"+caFile(ca)) + " verify optional ca-ignore-err all crt-ignore-err all"
	}

	w("frontend hadeck_web")
	addrs := []string{"*"}
	suffix := ""
	if s.IPv6 {
		addrs, suffix = []string{"[::]"}, " v4v6"
	}
	for _, a := range addrs {
		w("    bind %s:%d%s", a, s.HTTPPort, suffix)
		if tls {
			// The default comes first so visitors with no matching certificate get it.
			certs := "crt " + quote(env.DefaultCert) + " crt " + quote(env.CertDir)
			w("    bind %s:%d%s ssl %s alpn h2,http/1.1%s", a, s.HTTPSPort, suffix, certs, askCert)
			if h3 {
				// The same port over UDP. An IPv6 UDP socket can't answer IPv4
				// visitors from the address they wrote to, so each gets its own.
				w("    bind quic4@*:%d ssl %s alpn h3%s", s.HTTPSPort, certs, askCert)
				if s.IPv6 {
					w("    bind quic6@[::]:%d v6only ssl %s alpn h3%s", s.HTTPSPort, certs, askCert)
				}
			}
		}
	}
	if h3 {
		w("    # Tells browsers that came over HTTPS they can switch to HTTP/3")
		w("    http-after-response set-header Alt-Svc 'h3=\":%d\"; ma=86400' if { ssl_fc }", s.HTTPSPort)
	}
	w("")
	if len(s.TrustedProxies) > 0 {
		w("    # Visitor address as reported by proxies in front of this one")
		for _, c := range chunk(s.TrustedProxies, 20) {
			w("    acl trusted_proxy src %s", strings.Join(c, " "))
		}
		// A proxy sends many visitors over one connection, and HAProxy 2.4 keeps
		// the address set for one request for those after it. So whom the
		// connection comes from is noted when it opens, and every request starts
		// from that.
		w("    tcp-request session set-var(sess.trusted) bool(true) if trusted_proxy")
		w("    tcp-request session set-var(sess.peer) src")
		w("    http-request set-src var(sess.peer) if { var(sess.trusted) -m bool }")
		w("    http-request set-src req.hdr_ip(X-Forwarded-For,-1) if { var(sess.trusted) -m bool } { req.hdr(X-Forwarded-For) -m found }")
		w("    http-request set-header X-Forwarded-Proto %%[ssl_fc,iif(https,http)] unless { var(sess.trusted) -m bool } { req.hdr(X-Forwarded-Proto) -m found }")
		w("    http-request del-header X-Real-IP unless { var(sess.trusted) -m bool }")
		w("    http-request del-header Forwarded unless { var(sess.trusted) -m bool }")
	} else {
		w("    http-request del-header X-Real-IP")
		w("    http-request del-header Forwarded")
		w("    http-request set-header X-Forwarded-Proto %%[ssl_fc,iif(https,http)]")
	}
	w("    http-request del-header X-Forwarded-For")
	w("    http-request set-header X-Forwarded-Host %%[req.hdr(host)]")
	w("    option forwardfor")
	w("")

	// HAProxy runs all http-request rules before any use_backend; keep the file
	// in that order too.
	var routes []string
	route := func(f string, x ...any) { routes = append(routes, fmt.Sprintf(f, x...)) }
	if len(sites) > 0 {
		w("    # Which site is this request for? Exact names win, then the longest wildcard.")
		w("    # A final dot doesn't change which name it is.")
		w("    http-request set-var(txn.host) req.hdr(host),field(1,:),lower,regsub([.]+$,)")
		type wild struct{ suffix, id string }
		var wilds []wild
		for _, site := range sites {
			for _, d := range site.Domains {
				if strings.HasPrefix(d, "*.") {
					wilds = append(wilds, wild{d[1:], site.ID})
				} else {
					w("    http-request set-var(txn.site) str(%s) if { var(txn.host) -m str %s }", site.ID, d)
				}
			}
		}
		sort.SliceStable(wilds, func(i, j int) bool { return len(wilds[i].suffix) > len(wilds[j].suffix) })
		for _, x := range wilds {
			w("    http-request set-var(txn.site) str(%s) if !{ var(txn.site) -m found } { var(txn.host) -m end %s }", x.id, x.suffix)
		}
	}
	if id, ok := strings.CutPrefix(s.UnknownHost, "site:"); ok {
		for _, site := range sites {
			if site.ID == id {
				w("    http-request set-var(txn.site) str(%s) if !{ var(txn.site) -m found }", id)
			}
		}
	}
	if s.Requests && len(sites) > 0 {
		w("    # For the list of recent requests")
		w("%s", captureSite)
		w("    http-request capture var(txn.host) len 100")
	}
	if s.UnknownHost == "drop" {
		w("    http-request silent-drop if !{ var(txn.site) -m found }")
	} else {
		w("    http-request return status 404 content-type text/plain string \"No site is configured for this address.\" if !{ var(txn.site) -m found }")
	}

	notAcme := ""
	if acme {
		w("")
		w("    # Certificate challenges are answered by hadeck")
		for _, site := range sites {
			if site.TLS == "acme" {
				w("    http-request set-var(txn.acme) bool(true) if %s { path_beg /.well-known/acme-challenge/ }", onSite(site.ID))
			}
		}
		route("    use_backend hadeck_acme if { var(txn.acme) -m bool }")
		notAcme = " !{ var(txn.acme) -m bool }"
	}

	for _, site := range sites {
		on := onSite(site.ID)
		if len(site.Allow) > 0 || site.TLS != "off" || site.Kind == "redirect" || site.Status == "maintenance" || len(site.Users) > 0 || site.LimitRequests > 0 || site.ClientCert {
			w("")
			w("    # %s", site.Name)
		}
		if len(site.Allow) > 0 {
			for _, c := range chunk(site.Allow, 20) {
				w("    acl allow_%s src %s", site.ID, strings.Join(c, " "))
			}
			w("    http-request deny deny_status 403 if %s !allow_%s%s", on, site.ID, notAcme)
		}
		if site.TLS != "off" && site.RedirectHTTPS {
			port := ""
			if s.HTTPSPort != 443 {
				port = fmt.Sprintf(":%d", s.HTTPSPort)
			}
			w("    http-request redirect location https://%%[var(txn.host)]%s%%[pathq] code 301 if %s !{ ssl_fc }%s", port, on, notAcme)
		}
		if site.TLS != "off" && site.HSTS {
			w("    http-response set-header Strict-Transport-Security \"max-age=31536000\" if %s { ssl_fc }", on)
		}
		if site.Status == "maintenance" {
			page, kind := standardPage, "text/html"
			if site.MaintenancePage != "" {
				page, kind = pageString(site.MaintenancePage), htmlType
			}
			w("    http-request return status 503 content-type %s string %s hdr Retry-After 300 hdr Cache-Control no-store if %s%s", kind, page, on, notAcme)
			continue
		}
		if site.Kind == "redirect" {
			loc := site.RedirectTo
			if site.RedirectKeep {
				loc = strings.TrimRight(loc, "/") + "%[pathq]"
			}
			w("    http-request redirect location %s code %d if %s%s", loc, site.RedirectCode, on, notAcme)
			continue
		}
		if site.ClientCert {
			// ssl_c_verify also holds for a connection that resumes an earlier one.
			w("    http-request return status 403 content-type text/plain string \"This website needs a client certificate.\" hdr Cache-Control no-store if %s !{ ssl_c_used }%s", on, notAcme)
			w("    http-request return status 403 content-type text/plain string \"Your client certificate was not accepted. It may have expired, or come from an authority this website doesn't know.\" hdr Cache-Control no-store if %s !{ ssl_c_verify 0 }%s", on, notAcme)
		}
		if site.LimitRequests > 0 {
			// Before the password, so guessing is limited too. An IPv6 visitor
			// usually has a whole /64 to pick addresses from. The first rule
			// also takes IPv4 addresses that an IPv6 socket reports as IPv6.
			w("    http-request track-sc2 src table hadeck_limit_%s if %s { src 0.0.0.0/0 }%s", site.ID, on, notAcme)
			w("    http-request track-sc2 src,ipmask(32,64) table hadeck_limit_%s if %s !{ src 0.0.0.0/0 }%s", site.ID, on, notAcme)
			w("    http-request return status 429 content-type text/plain string \"Too many requests. Try again shortly.\" hdr Retry-After %d hdr Cache-Control no-store if %s { sc_http_req_rate(2,hadeck_limit_%s) gt %d }%s", site.LimitSeconds, on, site.ID, site.LimitRequests, notAcme)
		}
		if len(site.Users) > 0 {
			w("    http-request auth realm %s if %s !{ http_auth(hadeck_users_%s) }%s", site.ID, on, site.ID, notAcme)
			w("    http-request del-header Authorization if %s", on)
		}
		for _, i := range pathOrder(site.Paths) {
			p := site.Paths[i].Path
			route("    use_backend %s__path%d if %s { path %s }", site.ID, i+1, on, p)
			route("    use_backend %s__path%d if %s { path_beg %s/ }", site.ID, i+1, on, p)
		}
		route("    use_backend %s if %s", site.ID, on)
	}

	if len(routes) > 0 {
		w("")
		w("%s", strings.Join(routes, "\n"))
	}

	if acme {
		w("")
		w("backend hadeck_acme")
		w("    server hadeck %s", env.AcmeAddr)
	}
	for _, site := range sites {
		if site.Status != "live" || site.Kind != "proxy" {
			continue
		}
		if site.LimitRequests > 0 {
			w("")
			w("# Recent visitors to %s", site.Name)
			w("backend hadeck_limit_%s", site.ID)
			w("    stick-table type ipv6 size 100k expire %ds store http_req_rate(%ds)", site.LimitSeconds, site.LimitSeconds)
		}
		renderPool(w, env, groupID, site.ID, site, site.Pool, nil)
		for i := range site.Paths {
			renderPool(w, env, groupID, fmt.Sprintf("%s__path%d", site.ID, i+1), site, site.Paths[i].Pool, &site.Paths[i])
		}
	}
	for _, x := range st.servicesIn(groupID) {
		if x.Status == "live" {
			renderService(w, env, groupID, x, s.IPv6, logs)
		}
	}
	if x := strings.TrimSpace(s.ExtraSections); x != "" {
		w("")
		w("# Extra configuration for this location")
		w("%s", x)
	}

	body := b.String()
	// HAProxy reports this back over its socket, which is how we confirm that a
	// reload really switched to this exact config and set of certificates.
	id := configID(body, certPrint)
	body = strings.Replace(body, "global\n", "global\n"+idPrefix+id+"\n", 1)
	return header + body
}

const (
	// What visitors see during maintenance unless the website has a page of its own.
	standardPage = "\"<!doctype html><meta name=viewport content='width=device-width'><title>Down for maintenance</title><body style='font:18px system-ui;max-width:32em;margin:20vh auto;padding:0 1em'><h1>Down for maintenance</h1><p>This site will be back soon.</p>\""
	htmlType     = "\"text/html; charset=utf-8\""
	header       = marker + " Edits made here are replaced the next time you apply changes.\n\n"
	idPrefix     = "    description hadeck-"
	captureSite  = "    http-request capture var(txn.site) len 40"
)

// idOf returns the ID embedded in a generated config, or "" if there is none.
func idOf(cfg string) string {
	_, rest, _ := strings.Cut(cfg, idPrefix)
	id, _, _ := strings.Cut(rest, "\n")
	return id
}

// intact reports whether a generated config is exactly as hadeck wrote it.
func intact(cfg, certPrint string) bool {
	id := idOf(cfg)
	body, ok := strings.CutPrefix(cfg, header)
	return ok && id != "" && configID(strings.Replace(body, idPrefix+id+"\n", "", 1), certPrint) == id
}

// pageString writes a page of the person's own as one string in HAProxy's
// config, so no machine needs a file for it. Inside double quotes HAProxy
// gives a meaning to the quote, the backslash and the dollar sign only.
func pageString(page string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(page); i++ {
		switch c := page[i]; {
		case c == '\n':
			b.WriteString(`\n`)
		case c < 32 || c == 127 || c == '"' || c == '\\' || c == '$':
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func configID(body, certPrint string) string {
	h := sha256.Sum256([]byte(body + "\x00" + certPrint))
	return hex.EncodeToString(h[:8])
}

func renderPool(w func(string, ...any), env RenderEnv, group, name string, site Site, p Pool, path *Path) {
	w("")
	if path == nil {
		w("# %s", site.Name)
	} else {
		w("# %s, %s", site.Name, path.Path)
	}
	w("backend %s", name)
	w("    balance %s", p.Balance)
	if path != nil && path.Strip {
		re := strings.ReplaceAll(path.Path, ".", `\.`)
		w("    http-request replace-path '^%s/?(.*)$' '/\\1'", re)
	}
	firstHost := strings.TrimPrefix(site.Domains[0], "*.")
	checkHost := firstHost
	if p.HostHeader != "" {
		checkHost = p.HostHeader
		w("    http-request set-header Host %s", p.HostHeader)
	}
	if p.HealthPath != "" {
		w("    option httpchk")
		w("    http-check send meth GET uri %s ver HTTP/1.1 hdr Host %s", p.HealthPath, checkHost)
		w("    http-check expect status 200-399")
	}
	if p.Sticky {
		w("    cookie HADECK insert indirect nocache httponly")
	}
	if slices.ContainsFunc(site.Headers, func(h Header) bool {
		return h.On == "request" && h.Action == "set" && strings.Contains(h.Name, "_")
	}) {
		// The option in the defaults works last, and would drop this one too.
		w("    http-request del-header [^A-Za-z0-9-] -m reg")
		w("    option http-restrict-req-hdr-names preserve")
	}
	for _, h := range site.Headers {
		// Answers are changed last of all, so that HAProxy's own, such as an
		// error page, get the headers too.
		rule := "http-request"
		if h.On == "response" {
			rule = "http-after-response"
		}
		if h.Action == "remove" {
			w("    %s del-header %s", rule, h.Name)
		} else {
			// The value is a format string to HAProxy, where % starts an expression.
			w("    %s set-header %s %s", rule, h.Name, quote(strings.ReplaceAll(h.Value, "%", "%%")))
		}
	}
	if site.ErrorPage != "" {
		// Only what HAProxy answers by itself. A server's own errors pass through.
		for _, code := range []int{502, 503, 504} {
			w("    http-error status %d content-type %s string %s hdr Cache-Control no-store", code, htmlType, pageString(site.ErrorPage))
		}
	}
	writeCustom(w, p)
	w("    default-server check inter 5s fall 3 rise 2")
	for i, s := range p.Servers {
		if !s.at(group) {
			continue
		}
		line := serverLine(env, i, s)
		if s.TLS {
			// Name to present to, and expect from, the server.
			sni := "req.hdr(host),field(1,:)"
			check := firstHost
			if p.HostHeader != "" {
				check = strings.Split(p.HostHeader, ":")[0]
				sni = "str(" + check + ")"
			} else if s.isName() && s.TLSVerify {
				check = s.Address
				sni = "str(" + check + ")"
			}
			if s.TLSVerify {
				cas := "@system-ca"
				if env.CAFile != "" {
					cas = quote(env.CAFile)
				}
				line += " ssl verify required ca-file " + cas
			} else {
				line += " ssl verify none"
			}
			line += " sni " + sni + " check-sni " + check
		}
		if p.Sticky {
			line += fmt.Sprintf(" cookie s%d", i+1)
		}
		w("%s", line+serverState(s))
	}
}

func writeCustom(w func(string, ...any), p Pool) {
	for _, l := range strings.Split(p.CustomLines, "\n") {
		if strings.TrimSpace(l) != "" {
			w("    %s", strings.TrimSpace(l))
		}
	}
}

func (s Server) isName() bool {
	_, err := netip.ParseAddr(s.Address)
	return err != nil
}

// serverLine starts a server's line; serverState ends it.
func serverLine(env RenderEnv, i int, s Server) string {
	addr := s.Address
	if ip, err := netip.ParseAddr(addr); err == nil && ip.Is6() {
		addr = "[" + addr + "]"
	}
	line := fmt.Sprintf("    server s%d %s:%d weight %d", i+1, addr, s.Port, s.Weight)
	if s.isName() {
		if followsDNS(s.Address, env) {
			line += " resolvers system resolve-prefer ipv4 resolve-opts allow-dup-ip"
		}
		line += " init-addr last,libc,none"
	}
	return line
}

func serverState(s Server) string {
	line := ""
	if s.Backup {
		line += " backup"
	}
	if s.Disabled {
		line += " disabled"
	}
	return line
}

// pathOrder returns path indexes, longest path first, so /api/v2 beats /api.
func pathOrder(p []Path) []int {
	idx := make([]int, len(p))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return len(p[idx[a]].Path) > len(p[idx[b]].Path) })
	return idx
}

func chunk(in []string, n int) [][]string {
	var out [][]string
	for len(in) > n {
		out, in = append(out, in[:n]), in[n:]
	}
	return append(out, in)
}
