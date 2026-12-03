//go:build desktop

// Command lanlens-desktop is the LANLens app for macOS, Windows and Linux: a native window
// around the same UI. It scans the network it's on, and once linked to a hub it shows and
// controls every site. With arguments it behaves like the CLI (that's how the background
// service runs it: `LANLens agent --data …`).
package main

import (
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"time"

	webview "github.com/webview/webview_go"

	"github.com/mstras/lanlens/internal/agent"
	"github.com/mstras/lanlens/internal/cli"
	"github.com/mstras/lanlens/internal/env"
	"github.com/mstras/lanlens/internal/svc"
)

var version = "dev"

const addr = "127.0.0.1:8484"

func init() { runtime.LockOSThread() } // GUI toolkits want the main thread

// serviceRunning reports whether a LANLens agent (the background service) already serves addr.
func serviceRunning() bool {
	c := http.Client{Timeout: 700 * time.Millisecond}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

func main() {
	if len(os.Args) > 1 {
		cli.Main(version)
		return
	}
	url := "http://" + addr + "/"
	var srv *http.Server
	var rt *agent.Runtime
	waitForHandover()
	if !serviceRunning() {
		dir := agent.UserDir()
		var err error
		rt, err = agent.Start(agent.Options{
			Dir: dir, Version: version, Interval: env.Interval(), Scanner: env.Scanner(), Engine: env.Engine(), Net: env.NetMonitor(),
			ServiceInstalled: svc.Installed,
			InstallService: func() error {
				exe, err := os.Executable()
				if err != nil {
					return err
				}
				_ = rt.Eng.S.Save()
				defer svc.Forget()
				if err := svc.InstallElevated(exe, "--import", dir); err != nil {
					return errors.New("background scanner was not installed: " + err.Error())
				}
				// hand the port over to the service; the page reloads onto it
				go func() {
					time.Sleep(500 * time.Millisecond)
					rt.Close()
					if srv != nil {
						_ = srv.Close()
					}
				}()
				return nil
			},
		})
		if err != nil {
			log.Fatal(err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil { // something else owns 8484
			ln, err = net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				log.Fatal(err)
			}
		}
		url = "http://" + ln.Addr().String() + "/"
		srv = &http.Server{Handler: rt.Handler(true)}
		go func() { _ = srv.Serve(ln) }()
	}

	w := webview.New(false)
	defer w.Destroy()
	w.SetTitle("LANLens")
	w.SetSize(1320, 860, webview.HintNone)
	setWindowIcon(w.Window())

	// Updates: the page polls these and shows a banner when a newer release is out.
	up := newUpdater(version)
	_ = w.Bind("lanlensUpdateCheck", up.Check)
	_ = w.Bind("lanlensUpdateInstall", up.Install)
	_ = w.Bind("lanlensOpenURL", openURL)
	_ = w.Bind("lanlensReveal", func(p string) { reveal(p) })
	_ = w.Bind("lanlensRestart", func() error {
		// Start the new copy (it waits for the UI port), then free the port and quit.
		if err := relaunch(); err != nil {
			return err
		}
		go func() {
			time.Sleep(150 * time.Millisecond)
			if rt != nil { // save before the new copy loads the same data
				rt.Close()
				rt = nil
			}
			if srv != nil {
				_ = srv.Close()
			}
			w.Dispatch(w.Terminate)
		}()
		return nil
	})
	w.Navigate(url)
	w.Run()
	if rt != nil {
		rt.Close()
	}
}
