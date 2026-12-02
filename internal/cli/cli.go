// Package cli implements the lanlens command line, shared by the headless and desktop binaries.
package cli

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/mstras/lanlens/internal/agent"
	"github.com/mstras/lanlens/internal/auth"
	"github.com/mstras/lanlens/internal/core"
	"github.com/mstras/lanlens/internal/env"
	"github.com/mstras/lanlens/internal/ha"
	"github.com/mstras/lanlens/internal/hub"
	"github.com/mstras/lanlens/internal/local"
	"github.com/mstras/lanlens/internal/mcp"
	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/mqtt"
	"github.com/mstras/lanlens/internal/store"
	"github.com/mstras/lanlens/internal/svc"
	"github.com/mstras/lanlens/internal/web"
)

var version = "dev"

// Main runs the CLI with os.Args.
func Main(v string) {
	version = v
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	cmd, args := "agent", os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "hub":
		runHub()
	case "agent":
		runAgent(args)
	case "service":
		runService(args)
	case "version":
		fmt.Println("lanlens", version)
	default:
		fmt.Fprintln(os.Stderr, "usage: lanlens [hub | agent [--hub URL --token T] | service install|uninstall|status | version]")
		os.Exit(2)
	}
}

func onSignal(f func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	f()
	os.Exit(0)
}

func runHub() {
	dir := env.Str("DATA_DIR", "/data")
	st, err := store.Open(filepath.Join(dir, "hub-state.json"))
	if err != nil {
		log.Fatal(err)
	}
	cfg := env.Engine()
	cfg.Role, cfg.Version = "hub", version
	eng := core.New(cfg, st)
	h := hub.New(eng)
	authSvc := auth.New(st)
	authSvc.Bootstrap(env.Str("ADMIN_USER", env.Str("AUTH_USER", "")), env.Str("ADMIN_PASSWORD", env.Str("AUTH_PASS", "")))
	apiMux := http.NewServeMux()
	authSvc.Routes(apiMux)
	authSvc.TokenRoutes(apiMux)
	apiMux.Handle("/api/", eng.Handler())
	api := authSvc.Middleware(apiMux)
	h.API = api // tunnelled requests from agents get the same login check

	if env.Bool("LOCAL_SCAN", true) {
		const localID = "local"
		eng.EnsureSite(localID, env.Str("SITE_NAME", "Home"), true)
		r := &local.Runner{Scanner: env.Scanner(), Interval: env.Interval(), Passive: env.Bool("PASSIVE", true),
			SimFile: os.Getenv("LANLENS_SIMULATE"), Net: env.NetMonitor()}
		r.OnSweep = func(sw model.Sweep) { eng.ApplySweep(localID, sw) }
		h.LocalSite, h.LocalExec = localID, r.Exec
		r.Start()
	}
	eng.Run()

	mux := http.NewServeMux()
	h.Routes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"app":"lanlens","role":"hub"}`)
	})
	mux.Handle("/api/", api)
	mux.Handle("/mcp", authSvc.Require(&mcp.Server{API: apiMux, Version: version}))

	if u := env.Str("MQTT_URL", ""); u != "" {
		(&ha.Publisher{E: eng, C: &mqtt.Client{URL: u}, Discovery: env.Str("MQTT_DISCOVERY_PREFIX", "homeassistant"),
			Base: env.Str("MQTT_BASE_TOPIC", "lanlens"), HomeSite: env.Str("HA_HOME_SITE", "local")}).Start()
	}
	mux.Handle("/", web.Static())

	handler := web.Guard(mux, false)
	addr := ":" + env.Str("PORT", "8484")
	log.Printf("lanlens hub %s listening on %s (data in %s)", version, addr, dir)
	authSvc.LogSetupHint()
	go onSignal(func() { _ = st.Save() })
	log.Fatal(http.ListenAndServe(addr, handler))
}

func runAgent(args []string) {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	hubURL := fs.String("hub", "", "hub URL, e.g. https://lanlens.example.com")
	token := fs.String("token", "", "one-time enrollment token from the hub's Sites page")
	name := fs.String("name", "", "site name (defaults to the name given on the hub)")
	listen := fs.String("listen", env.Str("LISTEN", "127.0.0.1:8484"), "address for the local app/API")
	dir := fs.String("data", env.Str("DATA_DIR", ""), "data directory (default: system dir as root, user dir otherwise)")
	_ = fs.Parse(args)

	rt, err := agent.Start(agent.Options{Dir: *dir, Version: version, Interval: env.Interval(), Scanner: env.Scanner(),
		SimFile: os.Getenv("LANLENS_SIMULATE"), Net: env.NetMonitor(), Engine: env.Engine()})
	if err != nil {
		log.Fatal(err)
	}
	if *hubURL != "" && *token != "" {
		if err := rt.Connect(*hubURL, *token, *name); err != nil {
			log.Fatalf("enroll: %v", err)
		}
		log.Printf("enrolled with %s", *hubURL)
	}
	host := *listen
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	loop := host == "127.0.0.1" || host == "localhost" || host == "[::1]"
	log.Printf("lanlens agent %s: app at http://%s", version, *listen)
	go onSignal(rt.Close)
	log.Fatal(http.ListenAndServe(*listen, rt.Handler(loop)))
}

func runService(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: lanlens service install [--import DIR] | uninstall | status")
		os.Exit(2)
	}
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("install", flag.ExitOnError)
		imp := fs.String("import", "", "copy agent.json / agent-state.json from this directory (e.g. the desktop app's)")
		_ = fs.Parse(args[1:])
		sys := agent.SystemDir()
		if err := os.MkdirAll(sys, 0o755); err != nil {
			log.Fatal(err)
		}
		if *imp != "" {
			for _, f := range []string{"agent.json", "agent-state.json"} {
				if b, err := os.ReadFile(filepath.Join(*imp, f)); err == nil {
					if err := os.WriteFile(filepath.Join(sys, f), b, 0o600); err != nil {
						log.Fatal(err)
					}
				}
			}
		}
		exe, _ := os.Executable()
		if err := svc.Install(exe, []string{"--data", sys}); err != nil {
			log.Fatal(err)
		}
		fmt.Println("LANLens agent installed as a background service (app at http://127.0.0.1:8484).")
	case "uninstall":
		if err := svc.Uninstall(); err != nil {
			log.Fatal(err)
		}
		fmt.Println("LANLens background service removed.")
	case "status":
		fmt.Println("installed:", svc.Installed())
	}
}
