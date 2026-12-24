package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const binPath = "/usr/local/bin/hadeck"

// Templates; NAME is hadeck or hadeck-agent, ROLE is controller or agent.
const systemdUnit = `[Unit]
Description=hadeck ROLE for HAProxy
Wants=network-online.target
After=network-online.target

[Service]
EnvironmentFile=-/etc/default/NAME
ExecStart=/usr/local/bin/hadeck ROLE
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
`

const openrcScript = `#!/sbin/openrc-run
name="NAME"
description="hadeck ROLE for HAProxy"
supervisor=supervise-daemon
command=/usr/local/bin/hadeck
command_args="ROLE"
output_log=/var/log/NAME.log
error_log=/var/log/NAME.log

depend() {
	need net
	after firewall
}
`

const rcdScript = `#!/bin/sh
# PROVIDE: RCVAR
# REQUIRE: LOGIN NETWORKING
# KEYWORD: shutdown
. /etc/rc.subr
name=RCVAR
rcvar=RCVAR_enable
load_rc_config $name
: ${RCVAR_enable:=NO}
pidfile=/var/run/NAME.pid
command=/usr/sbin/daemon
command_args="-r -P ${pidfile} -o /var/log/NAME.log /usr/local/bin/hadeck ROLE"
run_rc_command "$1"
`

// service writes and starts one of hadeck's services. Existing option files
// are kept, so installing again is how to upgrade.
func service(mode, role, options string) {
	name := "hadeck"
	if role == "agent" {
		name = "hadeck-agent"
	}
	fill := strings.NewReplacer("NAME", name, "ROLE", role, "RCVAR", strings.ReplaceAll(name, "-", "_")).Replace
	conf := func(path, content string) {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			must(writeFile(path, []byte("# Options for hadeck; see \"hadeck "+role+" -h\"\n"+content), 0o644))
		}
	}
	switch mode {
	case "systemd":
		conf("/etc/default/"+name, options)
		must(writeFile("/etc/systemd/system/"+name+".service", []byte(fill(systemdUnit)), 0o644))
		must(step("systemctl", "daemon-reload"))
		must(step("systemctl", "enable", name))
		must(step("systemctl", "restart", name))
	case "openrc":
		if options != "" {
			options = "export " + options
		}
		conf("/etc/conf.d/"+name, options)
		must(writeFile("/etc/init.d/"+name, []byte(fill(openrcScript)), 0o755))
		must(step("rc-update", "add", name, "default"))
		must(step("rc-service", name, "restart"))
	case "rcd":
		rc := strings.ReplaceAll(name, "-", "_")
		must(writeFile("/usr/local/etc/rc.d/"+rc, []byte(fill(rcdScript)), 0o755))
		must(step("sysrc", rc+"_enable=YES"))
		if options != "" {
			must(step("sysrc", rc+"_env="+strings.TrimSpace(options)))
		}
		must(step("service", rc, "restart"))
	}
}

func step(name string, args ...string) error {
	fmt.Println("+", name, args)
	c := exec.Command(name, args...)
	c.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

func must(err error) {
	if err != nil {
		log.Fatalf("install stopped: %v", err)
	}
}

func installHAProxy() error {
	for _, m := range [][]string{
		{"apt-get", "install", "-y", "haproxy", "ca-certificates"},
		{"apk", "add", "haproxy", "ca-certificates"},
		{"dnf", "install", "-y", "haproxy"},
		{"yum", "install", "-y", "haproxy"},
		{"zypper", "--non-interactive", "install", "haproxy"},
		{"pacman", "-S", "--noconfirm", "haproxy"},
		{"pkg", "install", "-y", "haproxy"},
	} {
		if _, err := exec.LookPath(m[0]); err != nil {
			continue
		}
		if m[0] == "apt-get" {
			if err := step("apt-get", "update"); err != nil {
				return err
			}
		}
		return step(m[0], m[1:]...)
	}
	return fmt.Errorf("no supported package manager found; install haproxy yourself, then run this again")
}

const installUsage = `usage:
  hadeck install controller [-listen :8443]
  hadeck install agent ADDRESS TOKEN      (copy this from "Connect a machine")
  hadeck install agent                    (upgrade a machine that has joined)`

func dataDir(role string) string {
	d := "/var/lib/hadeck"
	if runtime.GOOS == "freebsd" {
		d = "/var/db/hadeck"
	}
	if role == "agent" {
		d += "-agent"
	}
	return d
}

func install(args []string) {
	if len(args) == 0 || (args[0] != "controller" && args[0] != "agent") {
		log.Fatal(installUsage)
	}
	role := args[0]
	f := flag.NewFlagSet("hadeck install "+role, flag.ExitOnError)
	listen := ":8443"
	if role == "controller" {
		f.StringVar(&listen, "listen", listen, "address for the web interface")
	}
	f.Parse(args[1:])
	if n := f.NArg(); (role == "controller" && n != 0) || (role == "agent" && n != 0 && n != 2) {
		log.Fatal(installUsage)
	}
	_, port, err := net.SplitHostPort(listen)
	must(err)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		log.Fatalf("\"hadeck install\" supports Linux and FreeBSD. Here, run \"hadeck %s\" directly.", role)
	}
	if os.Geteuid() != 0 {
		log.Fatal("run this as root")
	}
	mode := detectMode()
	if mode != "systemd" && mode != "openrc" && mode != "rcd" {
		log.Fatalf("no systemd, OpenRC or rc.d found here. Run \"hadeck %s\" from your own startup script instead.", role)
	}
	data := dataDir(role)
	if role == "agent" {
		// Join first: it is quick, and a mistyped token shouldn't leave a
		// half-installed machine.
		_, err := os.Stat(filepath.Join(data, "agent.json"))
		if f.NArg() == 2 {
			must(joinController(data, f.Arg(0), f.Arg(1)))
		} else if err != nil {
			log.Fatal(installUsage)
		}
		if findHAProxy() == "" {
			must(installHAProxy())
		}
		if mode == "openrc" {
			must(step("rc-update", "add", "haproxy", "default"))
		} else if mode == "rcd" {
			must(step("sysrc", "haproxy_enable=YES"))
		} else {
			must(step("systemctl", "enable", "haproxy"))
		}
	}

	self, err := os.Executable()
	must(err)
	if self, err = filepath.EvalSymlinks(self); err == nil && self != binPath {
		b, err := os.ReadFile(self)
		must(err)
		must(os.MkdirAll(filepath.Dir(binPath), 0o755))
		must(writeFile(binPath, b, 0o755))
	}
	if role == "agent" {
		service(mode, role, "")
		fmt.Println("\nThis machine is connected. Manage it from the controller's web interface.")
		return
	}

	st, err := openStore(data)
	must(err)
	code := ""
	if st.needsSetup() {
		code, err = st.setupCode()
		must(err)
	}
	service(mode, role, "HADECK_LISTEN="+listen+"\n")
	host := "localhost"
	for _, n := range machineNames() {
		if ip := net.ParseIP(n); ip != nil && ip.To4() != nil && !ip.IsLoopback() {
			host = n
			break
		}
	}
	fmt.Printf("\nhadeck is running: https://%s\n", net.JoinHostPort(host, port))
	fmt.Println("Your browser will warn about the self-signed certificate the first time.")
	if code != "" {
		fmt.Println("Setup code:", code)
	}
}

func uninstall() {
	if os.Geteuid() != 0 {
		log.Fatal("run this as root")
	}
	for _, name := range []string{"hadeck", "hadeck-agent"} {
		rc := strings.ReplaceAll(name, "-", "_")
		file, stop := "", [][]string{}
		switch detectMode() {
		case "systemd":
			file, stop = "/etc/systemd/system/"+name+".service", [][]string{{"systemctl", "disable", "--now", name}}
		case "openrc":
			file, stop = "/etc/init.d/"+name, [][]string{{"rc-service", name, "stop"}, {"rc-update", "del", name}}
		case "rcd":
			file, stop = "/usr/local/etc/rc.d/"+rc, [][]string{{"service", rc, "stop"}}
		default:
			log.Fatal("no service manager found here")
		}
		if _, err := os.Stat(file); err != nil {
			continue
		}
		for _, c := range stop {
			step(c[0], c[1:]...)
		}
		os.Remove(file)
	}
	if newSharer(detectMode(), "").leave() {
		fmt.Println("keepalived keeps running too, but no longer checks HAProxy. The shared address only moves if the whole machine stops.")
	}
	os.Remove(binPath)
	fmt.Println("hadeck's services are removed. HAProxy keeps running with its current configuration.")
	fmt.Println("Data is kept in " + dataDir("controller") + " and " + dataDir("agent") + ". HAProxy uses the certificates in the second one.")
}
