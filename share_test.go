package main

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSharedAddress(t *testing.T) {
	st := fullState()
	st.Groups[0].ExtraSections = "global\n    # Shared address 10.9.9.9, checked on port 1\n"
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	if a, _ := shareIn(render(st, "main", "", stdEnv)); a != "" {
		t.Errorf("text the user typed set a shared address: %s", a)
	}
	plain := render(st, "main", "", stdEnv)
	st.Groups[0].SharedAddress = " 192.168.1.50 "
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	cfg := render(st, "main", "", stdEnv)
	if a, p := shareIn(cfg); a != "192.168.1.50" || p != st.Groups[0].HTTPPort {
		t.Errorf("got %s port %d", a, p)
	}
	if idOf(cfg) == idOf(plain) || !intact(cfg, "") {
		t.Error("the shared address isn't part of the configuration's identity")
	}
	for _, x := range []string{"192.168.1.0/24", "::1", "127.0.0.1", "0.0.0.0", "224.0.0.18", "host", "1.2.3.4\n}"} {
		st.Groups[0].SharedAddress = x
		if st.normalize() == nil {
			t.Errorf("accepted %q", x)
		}
	}
}

func TestNetAdmin(t *testing.T) {
	for caps, want := range map[string]bool{"00000000a80425fb": false, "00000000a80435fb": true, "000001ffffffffff": true} {
		if netAdmin("Name:\thadeck\nCapEff:\t"+caps+"\nCapBnd:\t0\n") != want {
			t.Error(caps)
		}
	}
}

func TestOldAgentsDontGetASharedAddress(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHub(store)
	if err != nil {
		t.Fatal(err)
	}
	st := fullState()
	st.Groups[0].SharedAddress = "192.168.1.50"
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	h.machines["m"] = &Machine{ID: "m", Group: "main"}
	h.link("m").report, h.link("m").seen = &Report{Disk: "missing"}, time.Now()
	ap := &Applied{State: st}
	if len(h.behind("main", ap)) != 0 || h.link("m").failMsg != tooOldToShare {
		t.Error("an older agent was sent a shared address it ignores")
	}
	h.link("m").report = &Report{Disk: "missing", Share: &ShareStatus{}}
	if len(h.behind("main", ap)) != 0 || h.link("m").failMsg != tooOldForClientCerts {
		t.Error("an older agent was sent websites that need client certificates, which it can't check")
	}
	h.link("m").report = &Report{Disk: "missing", Share: &ShareStatus{}, Env: RenderEnv{ClientCADir: "/x"}}
	if b := h.behind("main", ap); len(b) != 1 || b[0].bundle.ClientCA != st.Groups[0].ClientCAs || !strings.Contains(b[0].bundle.Cfg, "ca-file '/x/"+caFile(b[0].bundle.ClientCA)+"' verify optional") {
		t.Error("not caught up after its update")
	}
}

func TestKeepalived(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	conf := keepalivedConf("192.168.1.50", 80, "eth0", 24, self)
	s := &Sharer{mode: "none", conf: t.TempDir() + "/keepalived.conf"}
	os.WriteFile(s.conf, []byte(conf), 0o644)
	if a := s.configured(); a != "192.168.1.50" {
		t.Errorf("read the address as %q", a)
	}
	if bin := findKeepalived(); bin != "" {
		if err := s.check(); err != nil {
			t.Errorf("%v\n%s", err, conf)
		}
		os.WriteFile(s.conf, []byte(strings.Replace(conf, "nopreempt", "nonsense", 1)), 0o644)
		if s.check() == nil {
			t.Error("a bad configuration was accepted")
		}
		os.WriteFile(s.conf, []byte(conf), 0o644)
	} else {
		t.Log("keepalived isn't installed; its own test was skipped")
	}
	s.mode = "supervise"
	if !s.leave() {
		t.Fatal("its own configuration wasn't recognised")
	}
	left, ours := s.current()
	if !ours || strings.Contains(left, "track_script") || !strings.Contains(left, "192.168.1.50/24") || strings.Count(left, "{") != strings.Count(left, "}") {
		t.Errorf("after uninstalling:\n%s", left)
	}

	os.WriteFile(s.conf, []byte("vrrp_instance mine {}"), 0o644)
	if s.leave() {
		t.Error("touched a configuration hadeck didn't write")
	}
	if err := s.apply(""); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(s.conf); string(b) != "vrrp_instance mine {}" {
		t.Error("removed a configuration hadeck didn't write")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	up := alive(port)
	ln.Close()
	if !up || alive(port) {
		t.Error("the check doesn't notice whether the port is open")
	}
}

func TestShareSights(t *testing.T) {
	m := func(name, state string, holds bool, err string) MachineStatus {
		return MachineStatus{ID: name, Name: name, Group: "main", State: state, Share: &ShareStatus{Address: "10.0.0.9", Holds: holds, Error: err}}
	}
	check := func(want int, ms ...MachineStatus) {
		t.Helper()
		for _, s := range shareSights(ms, func(s string) string { return s }) {
			if strings.HasPrefix(s.key, "share/") {
				if s.state != want {
					t.Errorf("got %d, want %d: %s", s.state, want, s.title)
				}
				return
			}
		}
		if want != -1 {
			t.Error("nothing about the shared address")
		}
	}
	check(good, m("a", "current", true, ""), m("b", "current", false, ""))
	check(good, m("a", "offline", true, ""), m("b", "current", true, ""))
	check(broken, m("a", "current", true, ""), m("b", "current", true, ""))
	check(broken, m("a", "current", false, ""), m("b", "current", false, ""))
	check(unseen, m("a", "offline", true, ""), m("b", "current", false, ""))
	check(unseen, m("a", "offline", true, ""), m("b", "offline", false, "")) // still open, if it was reported
	if s := shareSights([]MachineStatus{m("a", "offline", false, "")}, func(s string) string { return s }); s[0].key != "keepalived/a" || s[0].state != unseen {
		t.Error("restarting a machine forgets that keepalived was down")
	}
	check(-1, MachineStatus{ID: "a", Group: "main", State: "current"}) // an older agent
	if s := shareSights([]MachineStatus{m("a", "current", true, "keepalived isn't running")}, func(s string) string { return s }); s[0].key != "keepalived/a" || s[0].state != broken {
		t.Error("keepalived being down goes unnoticed")
	}
}
