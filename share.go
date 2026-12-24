package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Machines at one location can share an address. keepalived gives it to one of
// them, and to another when that one, or its HAProxy, stops working.
//
// The address travels as a comment in haproxy.cfg, so testing, undoing and
// catching up treat it like the rest of the configuration. Each machine works
// out its own network details.

func shareLine(addr string, port int) string {
	return fmt.Sprintf("    # Shared address %s, checked on port %d", addr, port)
}

var reShare = regexp.MustCompile(`^global\n    # Shared address ([0-9.]+), checked on port ([0-9]+)\n`)

// shareIn finds the shared address in a configuration hadeck wrote. Only the
// very start counts, where nothing the user typed can end up.
func shareIn(cfg string) (addr string, port int) {
	body, ok := strings.CutPrefix(cfg, header)
	if !ok {
		return "", 0
	}
	if id := idOf(cfg); id != "" {
		body = strings.Replace(body, idPrefix+id+"\n", "", 1)
	}
	if m := reShare.FindStringSubmatch(body); m != nil {
		port, _ = strconv.Atoi(m[2])
		return m[1], port
	}
	return "", 0
}

type ShareStatus struct {
	Address string `json:"address"` // empty: none is set up here
	Holds   bool   `json:"holds"`
	Error   string `json:"error"`
}

// Sharer runs keepalived on this machine.
type Sharer struct {
	mode string
	conf string

	mu   sync.Mutex // guards the supervised process
	proc *exec.Cmd
	stop bool
}

const (
	shareMarker = "# Managed by hadeck. Edits made here are replaced.\n"
	checkBegin  = "    # begin check\n"
	checkEnd    = "    # end check\n"
)

func newSharer(mode, dir string) *Sharer {
	s := &Sharer{mode: mode, conf: "/etc/keepalived/keepalived.conf"}
	if mode == "supervise" {
		s.conf = filepath.Join(dir, "keepalived.conf")
	}
	return s
}

func findKeepalived() string {
	if p, err := exec.LookPath("keepalived"); err == nil {
		return p
	}
	if _, err := os.Stat("/usr/sbin/keepalived"); err == nil {
		return "/usr/sbin/keepalived"
	}
	return ""
}

// netAdmin reads whether a process may manage network addresses. Without that,
// keepalived would still claim the address and keep it from the other machines.
func netAdmin(status string) bool {
	_, rest, ok := strings.Cut(status, "\nCapEff:")
	line, _, _ := strings.Cut(rest, "\n")
	caps, err := strconv.ParseUint(strings.TrimSpace(line), 16, 64)
	return !ok || err != nil || caps&(1<<12) != 0
}

func (s *Sharer) allowed() bool {
	b, _ := os.ReadFile("/proc/self/status")
	return s.mode != "supervise" || netAdmin(string(b))
}

func holdsAddress(addr string) bool {
	list, _ := net.InterfaceAddrs()
	return slices.ContainsFunc(list, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		return ok && n.IP.String() == addr
	})
}

// networkFor finds the interface whose network the address belongs to, or the
// smallest such network if there are several.
func networkFor(addr string) (name string, bits int, err error) {
	ip := net.ParseIP(addr)
	list, err := net.Interfaces()
	if err != nil {
		return "", 0, err
	}
	for _, i := range list {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil || n.IP.Equal(ip) || !n.Contains(ip) {
				continue
			}
			if b, _ := n.Mask.Size(); b < 31 && b > bits {
				name, bits = i.Name, b
			}
		}
	}
	if name != "" {
		return name, bits, nil
	}
	return "", 0, fmt.Errorf("the shared address %s isn't in any network this machine is on", addr)
}

func keepalivedConf(addr string, port int, iface string, bits int, program string) string {
	// The number only has to differ from other keepalived groups on the same
	// network, so take it from the address.
	router := int(net.ParseIP(addr).To4()[3])
	if router == 0 {
		router = 255
	}
	// All machines are equal, and one that comes back doesn't take the address
	// again, so visitors are interrupted once and not twice.
	return shareMarker + fmt.Sprintf(`global_defs {
    script_user nobody
    enable_script_security
}
vrrp_script hadeck_haproxy {
    script "%s alive %d"
    interval 2
    timeout 2
    fall 2
    rise 2
}
vrrp_instance hadeck {
    state BACKUP
    nopreempt
    interface %s
    virtual_router_id %d
    priority 100
    advert_int 1
    virtual_ipaddress {
        %s/%d dev %s
    }
%s    track_script {
        hadeck_haproxy
    }
%s}
`, program, port, iface, router, addr, bits, iface, checkBegin, checkEnd)
}

func (s *Sharer) current() (cfg string, ours bool) {
	b, err := os.ReadFile(s.conf)
	return string(b), err == nil && strings.HasPrefix(string(b), shareMarker)
}

// plan works out keepalived's configuration for a new haproxy.cfg, or says why
// this machine can't share the address. It is empty if there is none to share.
func (s *Sharer) plan(cfg string) (string, error) {
	addr, port := shareIn(cfg)
	if addr == "" {
		return "", nil
	}
	if s.mode != "systemd" && s.mode != "openrc" && s.mode != "supervise" {
		return "", errors.New("a shared address needs Linux with systemd or OpenRC, or the Docker image")
	}
	if !s.allowed() {
		return "", errors.New("this container may not manage network addresses; start it again with --cap-add NET_ADMIN")
	}
	if findKeepalived() == "" {
		how := "install keepalived there"
		for _, m := range [][2]string{{"apt-get", "apt install keepalived"}, {"apk", "apk add keepalived"}, {"dnf", "dnf install keepalived"}} {
			if _, err := exec.LookPath(m[0]); err == nil {
				how = "run \"" + m[1] + "\" there as root"
				break
			}
		}
		return "", fmt.Errorf("the shared address needs keepalived; %s, then apply again", how)
	}
	old, ours := s.current()
	if old != "" && !ours {
		return "", fmt.Errorf("%s was not written by hadeck; move it away first if this machine should use the shared address", s.conf)
	}
	if holdsAddress(addr) && !strings.Contains(old, " "+addr+"/") {
		return "", fmt.Errorf("%s already belongs to this machine; choose an address nothing else uses", addr)
	}
	iface, bits, err := networkFor(addr)
	if err != nil {
		return "", err
	}
	self, err := program()
	if err != nil {
		return "", err
	}
	return keepalivedConf(addr, port, iface, bits, self), nil
}

// apply makes keepalived match a haproxy.cfg that was just put in service.
func (s *Sharer) apply(cfg string) error {
	want, err := s.plan(cfg)
	if err != nil {
		return err
	}
	old, ours := s.current()
	if want == "" {
		if ours {
			return s.remove()
		}
		return nil
	}
	if want == old && s.running() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.conf), 0o755); err != nil {
		return err
	}
	if err := writeFile(s.conf, []byte(want), 0o644); err != nil {
		return err
	}
	if err := s.check(); err != nil {
		return err
	}
	if out, err := s.reload(); err != nil {
		return fmt.Errorf("keepalived did not start: %w %s", err, out)
	}
	for range 25 {
		if s.running() {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("keepalived did not start; it may not be allowed to manage network addresses here")
}

// check asks keepalived itself. Version 2.2 ends its test with a signal whether
// or not the file is good, but always says what is wrong with a bad one.
func (s *Sharer) check() error {
	out, err := run(20*time.Second, findKeepalived(), "-t", "-f", s.conf)
	var ee *exec.ExitError
	if err == nil || out == "" && errors.As(err, &ee) && ee.ExitCode() == -1 {
		return nil
	}
	return fmt.Errorf("keepalived rejected its configuration: %w %s", err, out)
}

func (s *Sharer) remove() error {
	mode := s.mode
	if findKeepalived() == "" {
		mode = "" // it was uninstalled, so there is nothing to stop
	}
	switch mode {
	case "systemd":
		if out, err := run(30*time.Second, "systemctl", "disable", "--now", "keepalived"); err != nil {
			return fmt.Errorf("stopping keepalived: %w %s", err, out)
		}
	case "openrc":
		run(10*time.Second, "rc-update", "del", "keepalived", "default")
		if out, err := run(30*time.Second, "rc-service", "keepalived", "stop"); err != nil {
			return fmt.Errorf("stopping keepalived: %w %s", err, out)
		}
	}
	err := os.Remove(s.conf)
	if s.mode == "supervise" {
		s.signal(syscall.SIGTERM)
	}
	return err
}

func (s *Sharer) reload() (string, error) {
	switch s.mode {
	case "systemd":
		if out, err := run(30*time.Second, "systemctl", "enable", "keepalived"); err != nil {
			return out, err
		}
		return run(30*time.Second, "systemctl", "reload-or-restart", "keepalived")
	case "openrc":
		run(10*time.Second, "rc-update", "add", "keepalived", "default")
		if !s.running() {
			return run(30*time.Second, "rc-service", "keepalived", "restart")
		}
		return run(30*time.Second, "rc-service", "keepalived", "reload")
	}
	s.signal(syscall.SIGHUP) // or the loop starts it
	return "", nil
}

func (s *Sharer) running() bool {
	var err error
	switch s.mode {
	case "systemd":
		_, err = run(10*time.Second, "systemctl", "is-active", "--quiet", "keepalived")
	case "openrc":
		_, err = run(10*time.Second, "rc-service", "keepalived", "status")
	default:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.proc != nil
	}
	return err == nil
}

var reAddress = regexp.MustCompile(`(?m)^        ([0-9.]+)/[0-9]+ dev `)

// configured is the address keepalived was last set up with.
func (s *Sharer) configured() string {
	if cfg, ours := s.current(); ours {
		if m := reAddress.FindStringSubmatch(cfg); m != nil {
			return m[1]
		}
	}
	return ""
}

func (s *Sharer) status(addr string) *ShareStatus {
	st := &ShareStatus{Address: addr}
	if addr == "" {
		return st
	}
	st.Holds = holdsAddress(st.Address)
	if !s.running() {
		st.Error = "keepalived isn't running"
	}
	return st
}

func (s *Sharer) signal(sig os.Signal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proc != nil {
		s.proc.Process.Signal(sig)
	}
}

// supervise keeps keepalived running as a child, whenever there is a
// configuration for it.
func (s *Sharer) supervise() {
	for {
		s.mu.Lock()
		if s.stop {
			s.mu.Unlock()
			return
		}
		_, ours := s.current()
		bin := findKeepalived()
		if !ours || bin == "" || !s.allowed() {
			s.mu.Unlock()
			time.Sleep(200 * time.Millisecond)
			continue
		}
		pids := []string{}
		for _, f := range []string{"-p", "-r", "-c"} {
			file := s.conf + f + ".pid"
			os.Remove(file) // left over from before a restart
			pids = append(pids, f, file)
		}
		cmd := exec.Command(bin, append([]string{"-n", "-l", "-P", "-f", s.conf}, pids...)...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		err := cmd.Start()
		if err == nil {
			s.proc = cmd
		}
		s.mu.Unlock()
		if err == nil {
			err = cmd.Wait()
		}
		s.mu.Lock()
		s.proc = nil
		stopping := s.stop
		s.mu.Unlock()
		if stopping {
			return
		}
		if _, ours := s.current(); ours {
			log.Printf("keepalived stopped (%v); starting it again", err)
		}
		time.Sleep(time.Second)
	}
}

// halt gives the address up properly, so another machine takes over at once.
func (s *Sharer) halt() {
	s.mu.Lock()
	s.stop = true
	s.mu.Unlock()
	s.signal(syscall.SIGTERM)
	for range 30 {
		if s.mode != "supervise" || !s.running() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// leave lets keepalived carry on after hadeck is uninstalled. It can't watch
// HAProxy any more, because the program that does the checking is gone.
func (s *Sharer) leave() bool {
	cfg, ours := s.current()
	if !ours {
		return false
	}
	head, rest, _ := strings.Cut(cfg, checkBegin)
	_, tail, _ := strings.Cut(rest, checkEnd)
	if err := writeFile(s.conf, []byte(head+tail), 0o644); err != nil {
		log.Print(err)
	}
	if out, err := s.reload(); err != nil {
		log.Printf("reloading keepalived: %v %s", err, out)
	}
	return true
}

// alive is what keepalived runs to see whether HAProxy accepts visitors.
func alive(port string) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 1500*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
