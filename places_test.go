package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestServersOfOneLocation(t *testing.T) {
	st := twoPlaces()
	own := []Server{{Address: "172.28.0.12", Port: 18003, Group: "main"}, {Address: "nas.lan", Port: 18003, Group: "away"}}
	st.Sites[0].Pool.Servers = own
	st.Sites[0].Pool.Sticky = true
	st.Sites[0].Paths = []Path{{Path: "/api", Pool: Pool{Servers: append([]Server{srv("10.0.0.9", 80)}, own...)}}}
	st.Services = []Service{{ID: "db", Name: "DB", Groups: []string{"main", "away"}, Port: 5432, Pool: Pool{Servers: append([]Server{}, own...)}}}
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	here, there := render(st, "main", "", stdEnv), render(st, "away", "", stdEnv)
	if n := strings.Count(here, " 172.28.0.12:18003 "); n != 3 || strings.Contains(here, "nas.lan") || strings.Contains(here, "resolvers") {
		t.Errorf("main has its own server %d times, or something of the other's:\n%s", n, here)
	}
	// Positions stay the same, so a visitor's cookie means one server everywhere.
	if n := strings.Count(there, "server s2 nas.lan:18003 "); n != 2 || strings.Contains(there, "172.28.0.12") || !strings.Contains(there, "cookie s2") {
		t.Errorf("away has its own server %d times, or something of the other's:\n%s", n, there)
	}
	if strings.Count(here, "10.0.0.9:80") != 1 || strings.Count(there, "10.0.0.9:80") != 1 {
		t.Error("a server for every location is missing from one")
	}

	for want, change := range map[string]func(*State){
		"Away has no server to use": func(s *State) { s.Sites[0].Pool.Servers = own[:1] },
		"path /api: Away has no":    func(s *State) { s.Sites[0].Paths[0].Pool.Servers = own[:1] },
		"DB: Main has no server":    func(s *State) { s.Services[0].Pool.Servers = own[1:] },
		"only at Away, which isn't": func(s *State) { s.Sites[0].Groups, s.Sites[0].Failover = []string{"main"}, Failover{} },
		"only at gone, which isn't": func(s *State) {
			s.Sites[0].Pool.Servers = []Server{srv("a", 1), {Address: "b", Port: 1, Group: "gone"}}
		},
		"DB: server nas.lan is set ": func(s *State) { s.Services[0].Groups = []string{"main"} },
	} {
		var c State
		j, _ := json.Marshal(st)
		if err := json.Unmarshal(j, &c); err != nil {
			t.Fatal(err)
		}
		change(&c)
		if err := c.normalize(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}

	// As saved by earlier versions.
	if j, _ := json.Marshal(srv("a", 1)); strings.Contains(string(j), "group") {
		t.Errorf("a server for every location looks changed: %s", j)
	}
}

func TestEachMachineAnswersForItsServers(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHub(store)
	if err != nil {
		t.Fatal(err)
	}
	h.machines["a"] = &Machine{ID: "a", Name: "haproxy", Group: "main"}
	h.machines["b"] = &Machine{ID: "b", Name: "proxy", Group: "away"}
	put := func(own bool) {
		st := twoPlaces()
		st.Sites[0].Pool.Servers = []Server{srv("172.28.0.12", 18003), srv("192.168.1.246", 18003)}
		if own {
			st.Sites[0].Pool.Servers[0].Group, st.Sites[0].Pool.Servers[1].Group = "away", "main"
		}
		if err := st.normalize(); err != nil {
			t.Fatal(err)
		}
		if err := store.update(func(x *State) error { *x = st; return nil }); err != nil {
			t.Fatal(err)
		}
		for _, g := range []string{"main", "away"} {
			if err := store.setApplied(g, Applied{State: st}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Each machine reaches only the server at its own location.
	report := func(id, group string, servers map[string]ServerStatus) {
		ap, _ := store.applied(group)
		h.link(id).report = &Report{Disk: "ours", Mode: "systemd", Running: bundleFor(ap, group, RenderEnv{}).ID,
			Live: LiveStatus{Running: true, Backends: map[string]map[string]ServerStatus{"shop": servers}}}
		h.link(id).seen = time.Now()
	}
	sees := func(what, want string) {
		t.Helper()
		var got []string
		for _, e := range h.health()["shop"] {
			got = append(got, e.Machine+" "+e.Server+" "+e.Status)
		}
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("%s: got %s, want %s", what, s, want)
		}
	}
	broke := func(what string, want int) {
		t.Helper()
		all, err := h.sights(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range all {
			if strings.HasPrefix(s.key, "server|") && s.state == broken {
				n++
			}
		}
		if n != want {
			t.Errorf("%s: %d servers to report, want %d", what, n, want)
		}
	}
	up, down := ServerStatus{Status: "UP"}, ServerStatus{Status: "DOWN", Code: "L4TOUT"}

	put(false)
	report("a", "main", map[string]ServerStatus{"s1": down, "s2": up})
	report("b", "away", map[string]ServerStatus{"s1": up, "s2": down})
	sees("without locations", "haproxy 172.28.0.12:18003 down, haproxy 192.168.1.246:18003 up, proxy 172.28.0.12:18003 up, proxy 192.168.1.246:18003 down")

	put(true)
	report("a", "main", map[string]ServerStatus{"s2": up})
	report("b", "away", map[string]ServerStatus{"s1": up})
	sees("each its own", "haproxy 192.168.1.246:18003 up, proxy 172.28.0.12:18003 up")
	broke("each its own", 0)
	report("b", "away", map[string]ServerStatus{"s1": down})
	sees("one really down", "haproxy 192.168.1.246:18003 up, proxy 172.28.0.12:18003 down")
	broke("one really down", 1)
	h.link("b").seen = time.Time{}
	h.link("b").report = nil
	sees("one machine offline", "haproxy 192.168.1.246:18003 up, proxy 172.28.0.12:18003 unknown")
	broke("one machine offline", 0)
}
