// Command lanlens is the LANLens hub (Docker) and headless agent (Mac/Windows/Linux).
//
//	lanlens hub                         run the hub (env-configured; see README)
//	lanlens agent [--hub URL --token T] run an agent and its local web app on 127.0.0.1:8484
//	lanlens service install|uninstall   run the agent in the background at boot (admin)
//	lanlens version
package main

import "github.com/mstras/lanlens/internal/cli"

var version = "dev"

func main() { cli.Main(version) }
