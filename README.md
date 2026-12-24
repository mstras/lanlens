# 🔭 LANLens

A self-hosted, multi-site Fing replacement. Install the app at each location (your apartment, your office) and see and control **every** network from any of them, with a hub on your server tying them together.

```
            ┌───────────────── Hub (Docker on your server) ──────────────┐
            │  all sites · people · history · AI identification · alerts │
            │  + built-in agent for the network it runs on               │
            └───────────────▲────────────────────────────▲───────────────┘
                            │ wss (outbound only)        │
                 ┌──────────┴─────────┐       ┌──────────┴─────────┐
                 │ LANLens app        │       │ LANLens app        │
                 │ (Office Mac/PC)    │       │ (any other site)   │
                 └────────────────────┘       └────────────────────┘
```

- **Every agent is a full app.** It scans its own network and, once linked, shows all sites. Its UI requests are tunnelled to the hub over the agent's WebSocket, so only one path needs to be reachable.
- **Commands go to the right place.** Ping, port scan and Wake-on-LAN on an office device run on the office agent, even when you click from home.
- **Offline-tolerant.** If the hub is unreachable, an agent keeps scanning and shows its own network with the names and owners it last received. It queues up to ~1 hour of sweeps and replays them when the hub comes back.
- **People follow you between sites.** "Alex · at Office", with arrive/leave events and alerts. Phones and watches outrank laptops, and a person stays at a site as long as any of their devices is still there, so location doesn't flap.
- **The same device at two sites** (your laptop) inherits its name, type and owner. Phones use a different private MAC on each Wi-Fi network, so assign those once per site.

## Screenshots

**Overview**: each site drawn as a lens, with the router in the middle and network gear, people's devices and everything else on rings around it. Alongside: internet health, who's where, security and the latest events.

![Overview of every site](docs/screenshots/overview.png)

**Every device across every site in one list**, from the app at any location:

![Devices across all sites](docs/screenshots/devices.png)

<details><summary>Light mode</summary>

![Overview in light mode](docs/screenshots/overview-light.png)
![Devices in light mode](docs/screenshots/devices-light.png)

</details>

| AI identification and per-device tools | People and where they are |
|---|---|
| ![Device detail with AI identification](docs/screenshots/device-detail.png) | ![People placed at sites](docs/screenshots/people.png) |

| Internet health | Security checks |
|---|---|
| ![Internet health per site](docs/screenshots/internet.png) | ![Security findings and score](docs/screenshots/security.png) |

**Sites**: health of each location, and one-time tokens for adding new ones:

![Sites](docs/screenshots/sites.png)

<sub>Screenshots use a simulated demo network (`LANLENS_SIMULATE`).</sub>

## Features

ARP discovery (raw sockets when privileged, unprivileged fallback otherwise) · offline OUI vendor database · reverse DNS via your router · mDNS/Bonjour and UPnP/SSDP fingerprinting · TCP port scan with banners and HTTP titles · ping · Wake-on-LAN · device types · AI identification (make, model, OS, software) via Gemini, OpenAI, Anthropic or Ollama · people and location with time at each site · alerts · activity timeline · saved views · CSV export · light/dark mode.

- **Internet health:** every site checks its connection each minute and runs a speed test every few hours. You get uptime (24h/7d/30d), an outage history, speed graphs, and your ISP and public IP. Outages are alerted when they start, and again with their length once the connection is back.
- **Security checks:** daily, per site, with a score. They flag risky open ports (Telnet, unauthenticated Docker/ADB/Redis, FTP, RDP, VNC, TR-069…), port forwards apps opened on the router through UPnP, DNS tampering and ISP typo-redirection, and a router admin page without HTTPS. New high-severity findings are alerted.
- **Camera check:** one click, e.g. on a rental's Wi-Fi. It lists devices that look like cameras (type, RTSP/RTMP ports, camera vendors, camera services), and can port-scan the rest first.
- **Integrations:** API tokens, a read-only **MCP server** for AI assistants, **Home Assistant** via MQTT auto-discovery, and **webhooks** for every event.

## 1. Hub

```bash
docker compose up -d        # see docker-compose.yml
```

`network_mode: host` + `NET_RAW` let the hub's built-in agent scan the apartment LAN. Set `SITE_NAME` (e.g. `Apartment`).

### Expose it through a reverse proxy
Publish `http://<server-ip>:8484` through your reverse proxy (e.g. as `lanlens.example.com`). If the proxy adds SSO, keep it on for the UI, but **add a bypass rule for the path `/api/agent/*`**. Agents authenticate there with their own per-agent keys, and that path is the only one they use.

## 2. Add a site

In the hub UI open **Sites → + Add site**, name it (e.g. `Office`) and copy the one-time token. Then, at that location, do one of:

- **Installing on Windows**: run `LANLens-Setup-windows-amd64.exe` from the release. It installs for your user only (no admin prompt) into `%LOCALAPPDATA%\Programs\LANLens` and adds LANLens to the Start menu and to Settings → Apps for uninstalling. It can also add a desktop shortcut and open LANLens when you sign in. `LANLens-Desktop-windows-amd64.exe` is the same app as a single portable file.
- **Desktop app** (Mac/Windows/Linux): open LANLens and click **Not linked to a hub** at the bottom of the sidebar, then paste the hub URL and token.
- **Updates**: the desktop app checks GitHub for a new release when it opens and every 6 hours. When there is one, a banner offers **Update now**, which downloads it, checks its checksum, swaps it in place and restarts LANLens. If the app's folder isn't writable, the new version is saved to Downloads instead. You can also check from **Settings → App updates**.
- **Headless** (a Pi, a NUC, a server):
  ```bash
  lanlens agent --hub https://lanlens.example.com --token lle_…
  sudo lanlens service install        # keep it running at boot
  ```

The token is exchanged for a long-lived agent key and can't be reused. Removing a site revokes its agent.

### Scan quality and admin rights
| OS | App (no admin) | Background service |
|---|---|---|
| macOS | ARP-cache mode: works, but devices that leave are noticed more slowly | BPF raw ARP (LaunchDaemon, root) |
| Windows | `SendARP` API: full quality, no driver needed | Scheduled task as SYSTEM, runs before login |
| Linux | ARP-cache mode | Raw ARP via systemd with `CAP_NET_RAW` |

The app shows a **"Limited scan mode → Install background scanner"** banner. Clicking it asks for your password or UAC once, copies the app's link and history into the service, and from then on the window talks to the service at `127.0.0.1:8484`.

## Signing in

The hub requires an account. On first start it logs a one-time setup code:

```
auth: no accounts yet. Open the hub and create the first one with setup code 3DA8AF-2F46FB …
```

Open the hub, enter a username, a password and that code. You can also set `ADMIN_USER` / `ADMIN_PASSWORD` to create the first account automatically. Add more accounts under **Settings → Accounts**, as **Admin** or **View only**.

Desktop apps linked to the hub sign in with the same accounts. The sign-in goes through the agent's tunnel, so the app can't show other sites without one. An unlinked app shows only its own network and has no sign-in.

Sessions last 30 days (HttpOnly cookies), and passwords are hashed with PBKDF2-SHA256. Failed sign-ins are rate-limited.

## Integrations

**API tokens.** Create them under **Settings → API tokens** (view-only or admin) and send `Authorization: Bearer llt_…`.

**MCP server.** `https://<hub>/mcp` (Streamable HTTP, read-only). Add it to an AI assistant as a remote MCP server with a view-only token. Tools: `list_sites`, `list_devices`, `get_device`, `who_is_home`, `recent_events`, `internet_status`, `security_findings`.

**Home Assistant.** Set `MQTT_URL` (e.g. `mqtt://user:pass@homeassistant.local:1883`). With MQTT discovery on, you get:
- a `device_tracker` per person (`home` on the hub's site, the site name elsewhere, `not_home` when away)
- a tracker per *watched* device
- per site: internet connectivity, latency, download/upload speed and devices online

**Webhooks.** `WEBHOOK_URLS=https://…` POSTs every event as JSON, with the device, person and site resolved.

## Configuration (environment)

| Variable | Default | |
|---|---|---|
| `PORT` / `LISTEN` | `8484` / `127.0.0.1:8484` | Hub port / agent listen address. Agents stay loopback-only unless you change it |
| `SITE_NAME` | `Home` | Name of the hub's own network |
| `LOCAL_SCAN` | `true` | Set to `false` for a hub that only aggregates |
| `SCAN_INTERVAL` | `120` | Seconds between sweeps |
| `SCAN_SUBNETS` | auto | Comma-separated CIDRs |
| `OFFLINE_AFTER` | `3` | Missed sweeps before a device is offline |
| `ARP_TIMEOUT` / `ARP_RETRIES` | `2` / `2` | |
| `DNS_SERVER` | gateway | For reverse lookups |
| `PERSON_AWAY_AFTER` | `900` | Seconds unseen before someone is "away" |
| `AI_PROVIDER` | — | `gemini`, `openai`, `anthropic`, `ollama` |
| `AI_API_KEY` / `AI_MODEL` / `AI_BASE_URL` | | Default models: `gemini-3.5-flash-lite`, `claude-haiku-5-5`, `gpt-5-mini`, `qwen3:8b` |
| `AI_AUTO_IDENTIFY` / `AI_AUTO_DELAY` / `AI_AUTO_PER_CYCLE` | `true` / `600` / `3` | Auto-identify new devices once passive evidence has arrived |
| `AI_AUTO_PORTSCAN` | `true` | Quick port scan before identifying |
| `AI_MIN_CONFIDENCE` | `0.5` | Below this, results are shown but not applied |
| `ALERT_URLS` | — | Comma-separated, see below |
| `ALERT_ON_NEW` / `ALERT_ON_WATCHED` / `ALERT_ON_PERSON` / `ALERT_ON_IP_CHANGE` | `true`/`true`/`true`/`false` | |
| `EVENT_RETENTION_DAYS` | `90` | |
| `NET_MONITOR` / `NET_CHECK_INTERVAL` | `true` / `60` | Internet reachability check (seconds) |
| `SPEEDTEST_INTERVAL_HOURS` / `SPEEDTEST_URL` | `6` / Cloudflare | Scheduled speed tests (`0` = only on demand) |
| `SECURITY_CHECK_HOURS` | `24` | Automatic security check per site (`0` = only on demand) |
| `WEBHOOK_URLS` | — | Comma-separated; every event is POSTed as JSON |
| `MQTT_URL` | — | `mqtt://` or `mqtts://` broker for Home Assistant |
| `MQTT_DISCOVERY_PREFIX` / `MQTT_BASE_TOPIC` | `homeassistant` / `lanlens` | |
| `HA_HOME_SITE` | `local` | Site (id or name) that counts as `home` in Home Assistant |
| `ADMIN_USER` / `ADMIN_PASSWORD` | — | Create the first account on startup (only if none exist). Otherwise use the setup code from the log |
| `LANLENS_SIMULATE` | — | Path to a JSON file describing a fake network (demos and testing) |

AI and alerts run on the hub for all sites, so agents need no keys. A standalone agent (never linked) can use them itself.

### Alert URLs
`https://chat.googleapis.com/v1/spaces/…` or `gchat://SPACE/KEY/TOKEN` (Google Chat) · Discord / Slack webhook URLs · `ntfy://ntfy.sh/topic` · `gotify://host/TOKEN` · `pushover://USER@TOKEN` · `webhook+https://host/path` (generic JSON) · `smtp://user:pass@smtp.gmail.com:587/?from=a@x&to=b@y`

## Security
- Agent ↔ hub: outbound WebSocket. Each agent gets a random key (only its SHA-256 is stored), revocable by removing the site.
- Only fingerprint data (the MAC **prefix**, hostnames, mDNS/UPnP records, port banners) is sent to the AI provider. Use `ollama` to keep everything local.
- The hub's UI and API require signing in, and tunnelled requests from desktop apps get the same check.
- The local app API listens on loopback, rejects foreign `Host` headers (DNS rebinding), and requires an `X-LANLens` header on writes (CSRF).

## Building

```bash
go build ./cmd/lanlens                                   # CLI: hub + headless agent, CGO-free
CGO_ENABLED=1 go build -tags desktop ./cmd/lanlens-desktop  # desktop app (needs a native WebView)
```

`.github/workflows/release.yml` builds the GHCR image (amd64/arm64), CLI binaries for 7 platforms, a universal macOS `LANLens.app`, a Windows installer plus portable `LANLens.exe`, and a Linux GTK build. To release: bump `VERSION`, add `docs/releases/vX.Y.Z.md`, and push to `main`. The workflow tags the version and publishes the release.

macOS builds are ad-hoc signed. The first launch needs right-click → Open, unless you add a Developer ID certificate and notarization to the workflow.

## License

Copyright © 2026 Michael Strasser. All rights reserved. The source code is published for viewing only: it may not be used, copied, modified, hosted or redistributed without written permission. See [LICENSE](LICENSE). Versions released before December 23, 2026 were published under the MIT license. Bundled fonts and icons keep their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
