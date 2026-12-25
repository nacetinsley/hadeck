package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Control is how hadeck talks to HAProxy on this machine.
type Control struct {
	Mode      string // systemd, openrc, rcd, supervise, command, none
	Bin       string // haproxy binary, empty if not found
	Config    string
	Socket    string
	ReloadCmd string
	CheckCmd  string

	quicMu                      sync.Mutex // guards what quic remembers
	quicFor, quicIs, quicWhyNot string

	mu   sync.Mutex // guards the supervised process
	proc *exec.Cmd
	stop bool
}

func detectMode() string {
	if runtime.GOOS == "windows" {
		return "none"
	}
	if st, err := os.Stat("/run/systemd/system"); err == nil && st.IsDir() {
		return "systemd"
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		if _, err := os.Stat("/run/openrc/softlevel"); err == nil {
			return "openrc"
		}
	}
	if runtime.GOOS == "freebsd" {
		return "rcd"
	}
	if findHAProxy() != "" {
		return "supervise"
	}
	return "none"
}

func findHAProxy() string {
	if p, err := exec.LookPath("haproxy"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/haproxy", "/usr/local/sbin/haproxy", "/opt/homebrew/bin/haproxy", "/usr/local/bin/haproxy"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if ctx.Err() != nil {
		err = fmt.Errorf("%s did not finish within %s", name, timeout)
	}
	return strings.TrimSpace(string(out)), err
}

func runLine(line, file string) (string, error) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return "", errors.New("command is empty")
	}
	for i := range f {
		f[i] = strings.ReplaceAll(f[i], "{file}", file)
	}
	return run(30*time.Second, f[0], f[1:]...)
}

func (c *Control) canCheck() bool { return c.CheckCmd != "" || c.Bin != "" }

// check asks HAProxy itself whether it would accept a config file.
func (c *Control) check(file string) (string, error) {
	if c.CheckCmd != "" {
		return runLine(c.CheckCmd, file)
	}
	if c.Bin == "" {
		return "HAProxy is not installed here, so this configuration was not tested.", nil
	}
	return run(30*time.Second, c.Bin, "-c", "-f", file)
}

// quic asks HAProxy whether it can serve HTTP/3, which runs on QUIC. Not every
// build can: "yes", "limited" (only with the limited-quic setting, for builds
// whose TLS library has no QUIC of its own), or "no" and why. A listener is
// tried instead of reading the version, since it's the build that decides.
// The answer is kept until the program changes. dir is for the trial config,
// where HAProxy can read it, and cert any certificate it can load.
func (c *Control) quic(dir, cert string) (is, whyNot string) {
	c.quicMu.Lock()
	defer c.quicMu.Unlock()
	key := c.Bin + " " + c.CheckCmd
	if st, err := os.Stat(c.Bin); err == nil {
		key += fmt.Sprint(" ", st.Size(), st.ModTime().UnixNano())
	}
	if c.quicFor == key && c.quicIs != "" {
		return c.quicIs, c.quicWhyNot
	}
	c.quicFor = key
	c.quicIs, c.quicWhyNot = c.tryQUIC(dir, cert)
	return c.quicIs, c.quicWhyNot
}

func (c *Control) tryQUIC(dir, cert string) (string, string) {
	if !c.canCheck() {
		return "no", "hadeck can't find the haproxy program on this machine, so it can't ask whether it supports HTTP/3"
	}
	file := filepath.Join(dir, "http3-trial.cfg")
	defer os.Remove(file)
	var said string
	for _, try := range []struct{ is, global string }{{"yes", ""}, {"limited", "    limited-quic\n"}} {
		cfg := "global\n" + try.global + "defaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n" +
			"frontend trial\n    bind quic4@127.0.0.1:1 ssl crt " + quote(cert) + " alpn h3\n"
		if err := writeFile(file, []byte(cfg), 0o600); err != nil {
			return "no", "hadeck couldn't write a trial configuration: " + err.Error()
		}
		out, err := c.check(file)
		if err == nil {
			return try.is, ""
		}
		if said == "" {
			said = firstAlert(out)
		}
	}
	name := "HAProxy"
	features := ""
	if c.Bin != "" {
		features, _ = run(10*time.Second, c.Bin, "-vv")
		if f := strings.Fields(features); len(f) > 2 && f[1] == "version" {
			name += " " + strings.SplitN(f[2], "-", 2)[0]
		}
	}
	if features != "" && !strings.Contains(features, "+QUIC") {
		return "no", name + " on this machine was built without QUIC, which HTTP/3 needs. Install a build that lists +QUIC when you run haproxy -vv"
	}
	return "no", name + " on this machine doesn't accept an HTTP/3 listener: " + said
}

// firstAlert picks what HAProxy said was wrong out of everything it printed.
func firstAlert(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if _, msg, ok := strings.Cut(l, "[ALERT]"); ok && !strings.Contains(msg, "Fatal errors found") && !strings.Contains(msg, "Error(s) found") {
			if i := strings.LastIndex(msg, "] : "); i >= 0 {
				msg = msg[i+4:]
			} else if _, m, ok := strings.Cut(msg, " : config : "); ok {
				msg = m
			}
			return strings.TrimSpace(msg)
		}
	}
	if len(out) > 300 {
		out = out[:300]
	}
	return strings.TrimSpace(out)
}

func (c *Control) reload() (string, error) {
	switch c.Mode {
	case "systemd":
		out, err := run(60*time.Second, "systemctl", "reload-or-restart", "haproxy")
		if err != nil {
			log, _ := run(10*time.Second, "journalctl", "-u", "haproxy", "-n", "15", "--no-pager", "-o", "cat")
			out = strings.TrimSpace(out + "\n" + log)
		}
		return out, err
	case "openrc":
		if _, err := run(10*time.Second, "rc-service", "haproxy", "status"); err != nil {
			return run(60*time.Second, "rc-service", "haproxy", "restart")
		}
		return run(60*time.Second, "rc-service", "haproxy", "reload")
	case "rcd":
		if _, err := run(10*time.Second, "service", "haproxy", "onestatus"); err != nil {
			return run(60*time.Second, "service", "haproxy", "onestart")
		}
		return run(60*time.Second, "service", "haproxy", "onereload")
	case "supervise":
		return "", c.superviseReload()
	case "command":
		return runLine(c.ReloadCmd, c.Config)
	}
	return "", nil
}

// halt stops HAProxy when there is no configuration left for it to run.
func (c *Control) halt() {
	switch c.Mode {
	case "systemd":
		run(30*time.Second, "systemctl", "stop", "haproxy")
	case "openrc":
		run(30*time.Second, "rc-service", "haproxy", "stop")
	case "rcd":
		run(30*time.Second, "service", "haproxy", "onestop")
	case "supervise":
		c.superviseStop()
	}
}

// confirm waits until HAProxy reports it is running the config with this ID.
func (c *Control) confirm(id string) error {
	if c.Mode == "none" {
		return nil
	}
	var last string
	var err error
	for i := 0; i < 40; i++ {
		last, err = c.ask("show info")
		if err == nil && strings.Contains(last, "hadeck-"+id) {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		if c.Mode == "command" {
			return nil // may be running somewhere its socket can't be reached from
		}
		return fmt.Errorf("HAProxy did not come up with the new configuration (%v)", err)
	}
	return errors.New("HAProxy kept running its previous configuration; a port may already be in use")
}

// ask sends one command to HAProxy's admin socket.
func (c *Control) ask(cmd string) (string, error) {
	conn, err := net.DialTimeout("unix", c.Socket, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 8<<20))
	return string(b), err
}

type ServerStatus struct {
	Status   string `json:"status"`
	Check    string `json:"check"`    // HAProxy's own words
	Code     string `json:"code"`     // for example L4CON
	HTTPCode int    `json:"httpCode"` // answer to an HTTP health check
	Sessions int    `json:"sessions"`
	Requests int    `json:"requests"`
	Since    int    `json:"since"`
}

// reason says in plain words why a health check failed. Agents older than
// the controller send no code, so their message is passed on as it is.
func (s ServerStatus) reason() string {
	switch s.Code {
	case "L4CON", "SOCKERR":
		m := strings.ToLower(s.Check)
		for _, known := range []string{"connection refused", "no route to host", "network is unreachable", "connection reset"} {
			if strings.Contains(m, known) {
				return known
			}
		}
		return "can't connect"
	case "L4TOUT":
		return "no reply"
	case "L6TOUT", "L6RSP":
		return "HTTPS connection to it failed"
	case "L7TOUT":
		return "health check page took too long"
	case "L7STS":
		return fmt.Sprintf("health check page returned %d", s.HTTPCode)
	case "L7RSP":
		return "health check page gave an invalid answer"
	}
	return s.Check
}

type LiveStatus struct {
	Running  bool                               `json:"running"`
	Version  string                             `json:"version"`
	Uptime   int                                `json:"uptime"`
	Conns    int                                `json:"conns"`
	Rate     int                                `json:"rate"`
	Backends map[string]map[string]ServerStatus `json:"backends"`
	Pid      int                                `json:"pid"`
	Traffic  map[string]Count                   `json:"traffic"` // nil: this agent is too old for it
}

func (c *Control) status() LiveStatus {
	ls := LiveStatus{Backends: map[string]map[string]ServerStatus{}}
	info, err := c.ask("show info")
	if err != nil {
		return ls
	}
	ls.Running = true
	for _, l := range strings.Split(info, "\n") {
		k, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "Version":
			ls.Version = v
		case "Pid":
			ls.Pid, _ = strconv.Atoi(v)
		case "Uptime_sec":
			ls.Uptime, _ = strconv.Atoi(v)
		case "CurrConns":
			ls.Conns, _ = strconv.Atoi(v)
		case "SessRate":
			ls.Rate, _ = strconv.Atoi(v)
		}
	}
	stat, err := c.ask("show stat")
	if err != nil {
		return ls
	}
	r := csv.NewReader(bytes.NewReader([]byte(strings.TrimPrefix(stat, "# "))))
	r.FieldsPerRecord = -1
	rows, _ := r.ReadAll()
	if len(rows) == 0 {
		return ls
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	ls.Traffic = map[string]Count{}
	for _, row := range rows[1:] {
		get := func(k string) string {
			if i, ok := col[k]; ok && i < len(row) {
				return row[i]
			}
			return ""
		}
		num := func(k string) int { n, _ := strconv.Atoi(get(k)); return n }
		sv := get("svname")
		be := get("pxname")
		if sv == "BACKEND" && !strings.HasPrefix(be, "hadeck_") {
			c := Count{Refused: num("hrsp_4xx"), Errors: num("hrsp_5xx"), Time: num("rtime")}
			c.Requests = c.Refused + c.Errors + num("hrsp_1xx") + num("hrsp_2xx") + num("hrsp_3xx") + num("hrsp_other")
			ls.Traffic[be] = c
		}
		if sv == "FRONTEND" || sv == "BACKEND" || sv == "" {
			continue
		}
		if ls.Backends[be] == nil {
			ls.Backends[be] = map[string]ServerStatus{}
		}
		check := get("last_chk")
		if check == "" {
			check = get("check_desc")
		}
		ls.Backends[be][sv] = ServerStatus{Status: get("status"), Check: check,
			Code: strings.TrimPrefix(get("check_status"), "* "), HTTPCode: num("check_code"),
			Sessions: num("scur"), Requests: num("stot"), Since: num("lastchg")}
	}
	return ls
}

// freebsdCAs finds the trusted certificate authorities, which HAProxy from
// FreeBSD's packages doesn't by itself. The last one is a directory of the base
// system.
func freebsdCAs() string {
	for _, p := range []string{"/etc/ssl/cert.pem", "/usr/local/etc/ssl/cert.pem", "/usr/local/share/certs/ca-root-nss.crt", "/usr/share/certs/trusted"} {
		if st, err := os.Stat(p); err == nil && st.Size() > 0 {
			return p
		}
	}
	return ""
}

// env describes this machine to the controller, which renders config for it.
func (c *Control) env(certDir, acmeAddr string) RenderEnv {
	e := RenderEnv{CertDir: certDir, DefaultCert: filepath.Join(certDir, "_default.pem"), Socket: c.Socket, AcmeAddr: acmeAddr,
		ClientCADir: filepath.Join(filepath.Dir(certDir), "client-ca")}
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		e.ShortDNS = strings.Contains(string(b), "nameserver 127.0.0.11\n")
	}
	if runtime.GOOS == "windows" {
		e.Socket = ""
	}
	// FreeBSD's service starts HAProxy without asking it to go to the background.
	e.Daemon = c.Mode == "rcd"
	if runtime.GOOS == "freebsd" {
		e.CAFile = freebsdCAs()
	}
	switch c.Mode {
	case "systemd", "supervise":
		e.LogTarget = "stdout format raw local0"
	default:
		if _, err := os.Stat("/dev/log"); err == nil {
			e.LogTarget = "/dev/log local0"
		}
	}
	if os.Geteuid() == 0 {
		for _, name := range []string{"haproxy", "www", "nobody"} {
			u, err := user.Lookup(name)
			if err != nil {
				continue
			}
			e.User = name
			if g, err := user.LookupGroupId(u.Gid); err == nil {
				e.Group = g.Name
			}
			break
		}
		if st, err := os.Stat("/var/lib/haproxy"); err == nil && st.IsDir() {
			e.Chroot = "/var/lib/haproxy"
		}
	}
	return e
}
