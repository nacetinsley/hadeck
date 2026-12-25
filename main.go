// hadeck runs many websites across many HAProxy machines from one web interface.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

var version = "dev"

//go:embed LICENSE
var license string

//go:embed THIRD-PARTY-LICENSES
var thirdParty string

const usage = `hadeck %s: run many websites across many HAProxy machines

  hadeck controller              run the web interface that manages everything
  hadeck agent                   run beside HAProxy on a machine that has joined
  hadeck join ADDRESS TOKEN      connect this machine to a controller
  hadeck install controller      install the controller as a service
  hadeck install agent ADDRESS TOKEN
                                 install HAProxy and the agent, and join
  hadeck uninstall               remove hadeck's services; keeps data and HAProxy
  hadeck reset-password          forget the password and print a new setup code
  hadeck version
  hadeck licenses                show the licenses of hadeck and what it contains

Run "hadeck controller -h" or "hadeck agent -h" for options. Each option can
also be set as an environment variable, for example HADECK_LISTEN=:9000.
`

type options struct {
	listen, agentListen, data, config, mode, bin, reloadCmd, checkCmd, acmeListen, acmeAddr string
	http, withAgent                                                                         bool
	rest                                                                                    []string
}

func env(k, def string) string {
	if v := os.Getenv("HADECK_" + k); v != "" {
		return v
	}
	return def
}

func parseOptions(cmd string, args []string) options {
	data, cfg := "/var/lib/hadeck", "/etc/haproxy/haproxy.cfg"
	if runtime.GOOS == "freebsd" {
		data, cfg = "/var/db/hadeck", "/usr/local/etc/haproxy.conf"
	} else if runtime.GOOS == "windows" || runtime.GOOS == "darwin" || os.Geteuid() != 0 {
		if d, err := os.UserConfigDir(); err == nil {
			data = filepath.Join(d, "hadeck")
		} else {
			data = "hadeck-data"
		}
		cfg = ""
	}
	isAgent := cmd == "agent" || cmd == "join"
	if isAgent {
		data += "-agent"
	}
	var o options
	f := flag.NewFlagSet("hadeck "+cmd, flag.ExitOnError)
	if !isAgent {
		f.StringVar(&o.listen, "listen", env("LISTEN", ":8443"), "address for the web interface")
		f.StringVar(&o.agentListen, "agent-listen", env("AGENT_LISTEN", ":8444"), "address agents connect to")
		f.BoolVar(&o.http, "http", env("HTTP", "") == "1", "serve the web interface without HTTPS")
		f.BoolVar(&o.withAgent, "with-agent", env("WITH_AGENT", "") == "1", "also manage HAProxy on this machine")
	}
	f.StringVar(&o.data, "data", env("DATA", data), "directory for hadeck's own files")
	f.StringVar(&o.config, "config", env("CONFIG", cfg), "HAProxy configuration file to manage (default for this user: haproxy.cfg in the data directory)")
	f.StringVar(&o.mode, "mode", env("MODE", "auto"), "how HAProxy is run: auto, systemd, openrc, rcd, supervise, command, none")
	f.StringVar(&o.bin, "haproxy", env("HAPROXY", ""), "path to the haproxy program")
	f.StringVar(&o.reloadCmd, "reload-cmd", env("RELOAD_CMD", ""), "command that reloads HAProxy (command mode; {file} is the config path)")
	f.StringVar(&o.checkCmd, "check-cmd", env("CHECK_CMD", ""), "command that tests a config ({file} is its path)")
	f.StringVar(&o.acmeListen, "acme-listen", env("ACME_LISTEN", "127.0.0.1:8405"), "address that answers certificate challenges")
	f.StringVar(&o.acmeAddr, "acme-addr", env("ACME_ADDR", ""), "where HAProxy reaches -acme-listen, if different")
	f.Parse(args)
	o.rest = f.Args()
	abs, err := filepath.Abs(o.data)
	if err != nil {
		log.Fatal(err)
	}
	o.data = abs
	if o.config == "" {
		o.config = filepath.Join(o.data, "haproxy.cfg")
	}
	if o.config, err = filepath.Abs(o.config); err != nil {
		log.Fatal(err)
	}
	if o.reloadCmd != "" && o.mode == "auto" {
		o.mode = "command"
	}
	if o.mode == "auto" {
		o.mode = detectMode()
	}
	switch o.mode {
	case "systemd", "openrc", "rcd", "supervise", "none":
	case "command":
		if o.reloadCmd == "" {
			log.Fatal("command mode needs -reload-cmd")
		}
	default:
		log.Fatalf("unknown mode %q", o.mode)
	}
	if o.bin == "" {
		o.bin = findHAProxy()
	}
	if o.acmeAddr == "" {
		o.acmeAddr = o.acmeListen
	}
	if _, _, err := net.SplitHostPort(o.acmeAddr); err != nil {
		log.Fatalf("-acme-addr: %v", err)
	}
	return o
}

func openHub(o options) *Hub {
	st, err := openStore(o.data)
	if err != nil {
		log.Fatalf("data directory: %v", err)
	}
	h, err := newHub(st)
	if err != nil {
		log.Fatal(err)
	}
	return h
}

func main() {
	log.SetFlags(0)
	cmd, args := "help", os.Args[1:]
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "controller":
		controller(parseOptions(cmd, args))
	case "agent":
		o := parseOptions(cmd, args)
		a := newAgent(o)
		go func() { log.Fatal(a.run(o.acmeListen)) }()
		waitForStop()
		a.share.halt()
		a.ctl.stopSupervised()
	case "join":
		o := parseOptions(cmd, args)
		if len(o.rest) != 2 {
			log.Fatal("usage: hadeck join ADDRESS TOKEN")
		}
		if err := joinController(o.data, o.rest[0], o.rest[1]); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Joined. Start \"hadeck agent\" to begin.")
	case "alive": // run by keepalived
		if len(args) != 1 || !alive(args[0]) {
			os.Exit(1)
		}
	case "signing-key": // these two are for making releases; see release.sh
		if len(args) != 1 {
			log.Fatal("usage: hadeck signing-key NEW-KEY-FILE")
		}
		pub, err := newSigningKey(args[0])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(pub)
	case "sign":
		if len(args) != 2 {
			log.Fatal("usage: hadeck sign KEY-FILE RELEASE-FILE")
		}
		if err := signRelease(args[0], args[1]); err != nil {
			log.Fatal(err)
		}
	case "install":
		install(args)
	case "uninstall":
		uninstall()
	case "reset-password":
		s, err := openStore(parseOptions(cmd, args).data)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.Remove(s.path("auth.json")); err != nil && !os.IsNotExist(err) {
			log.Fatal(err)
		}
		code, err := s.setupCode()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("Open the web interface and choose a new password with this setup code:", code)
	case "licenses":
		fmt.Printf("%s\n%s", license, thirdParty)
	case "version":
		fmt.Println("hadeck", version, runtime.GOOS+"/"+runtime.GOARCH)
	default:
		fmt.Printf(usage, version)
		if cmd != "help" && cmd != "-h" && cmd != "--help" {
			os.Exit(2)
		}
	}
}

func waitForStop() {
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGTERM)
	<-done
}

func controller(o options) {
	hub := openHub(o)
	st := hub.store
	log.Printf("hadeck %s controller, data in %s", version, o.data)
	proved := guardUpdate(o.data, patience(controllerPatience))

	// This certificate's fingerprint is inside every join token, so it must
	// stay the same for the life of the controller.
	agentPEM := st.path("agent-port.pem")
	if err := ensureSelfSigned(agentPEM, []string{"hadeck-controller"}); err != nil {
		log.Fatal(err)
	}
	b, err := os.ReadFile(agentPEM)
	if err != nil {
		log.Fatal(err)
	}
	leaf, err := parseLeaf(b)
	if err != nil {
		log.Fatal(err)
	}
	sum := sha256.Sum256(leaf.Raw)
	hub.certPrint = hex.EncodeToString(sum[:])

	quiet := log.New(io.Discard, "", 0) // handshake noise from scanners and self-signed warnings
	agentLn, err := net.Listen("tcp", o.agentListen)
	if err != nil {
		log.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(agentLn.Addr().String())
	hub.agentPort = port
	agentSrv := &http.Server{Handler: hub.agentRoutes(), ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ErrorLog: quiet}
	go func() { log.Fatal(agentSrv.ServeTLS(agentLn, agentPEM, agentPEM)) }()
	log.Printf("agents connect on %s", o.agentListen)
	go hub.loop()
	go hub.acme.loop()
	go hub.updateLoop()
	go hub.alerts.loop()
	go hub.traffic.loop()

	var local *Agent
	if o.withAgent {
		ao := o
		ao.data = st.path("agent")
		if o.config == st.path("haproxy.cfg") {
			ao.config = filepath.Join(ao.data, "haproxy.cfg")
		}
		local = newAgent(ao)
		local.shared = true
		if _, err := os.Stat(local.path("agent.json")); err != nil {
			if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
				host = "127.0.0.1"
			}
			s, err := st.load()
			if err != nil {
				log.Fatal(err)
			}
			if err := joinController(ao.data, net.JoinHostPort(host, port), hub.newJoin(s.Groups[0].ID)); err != nil {
				log.Fatal(err)
			}
		}
		go func() { log.Fatal(local.run(o.acmeListen)) }()
	}

	if st.needsSetup() {
		code, err := st.setupCode()
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("setup code for choosing the admin password: %s", code)
	}
	s := &WebServer{hub: hub, secure: !o.http, sessions: map[string]time.Time{}, fails: map[string]*loginFails{}}
	s.loadSessions()
	srv := &http.Server{Addr: o.listen, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ErrorLog: quiet}
	go func() {
		if o.http {
			log.Printf("web interface on http://%s", o.listen)
			log.Fatal(srv.ListenAndServe())
		}
		pem := st.path("ui.pem")
		if err := ensureSelfSigned(pem, machineNames()); err != nil {
			log.Fatal(err)
		}
		log.Printf("web interface on https://%s", o.listen)
		log.Fatal(srv.ListenAndServeTLS(pem, pem))
	}()
	time.AfterFunc(5*time.Second, proved) // both ports are open and nothing has failed
	waitForStop()
	hub.traffic.save()
	if local != nil {
		local.share.halt()
		local.ctl.stopSupervised()
	}
}
