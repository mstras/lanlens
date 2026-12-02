// Package mcp is a read-only Model Context Protocol server (Streamable HTTP, JSON responses)
// so AI assistants can ask LANLens who's home, what's on a network, and what changed.
package mcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
)

type Server struct {
	API     http.Handler // the authenticated JSON API (called internally)
	Version string
}

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

func schema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

var siteArg = str("Site id or name (omit for all sites)")

var tools = []tool{
	{Name: "list_sites", Description: "List monitored networks (sites) with agent status, internet status and device counts.", InputSchema: schema(map[string]any{})},
	{Name: "list_devices", Description: "List devices, optionally filtered by site, status and a search query (name, IP, MAC, vendor, model, owner).",
		InputSchema: schema(map[string]any{"site": siteArg, "status": map[string]any{"type": "string", "enum": []string{"all", "online", "offline", "new"}},
			"query": str("Text to search for"), "limit": map[string]any{"type": "integer", "description": "Max results (default 100)"}})},
	{Name: "get_device", Description: "Full details for one device: identification, open ports, owner and recent history.",
		InputSchema: schema(map[string]any{"site": str("Site id or name"), "mac": str("MAC address")}, "site", "mac")},
	{Name: "who_is_home", Description: "List people, where each one is right now, and time spent at each site today.", InputSchema: schema(map[string]any{})},
	{Name: "recent_events", Description: "Recent activity: new devices, devices going on/offline, arrivals, internet outages, security checks.",
		InputSchema: schema(map[string]any{"site": siteArg, "kind": str("Event kind, e.g. new, online, offline, arrived, left, internet_down"),
			"limit": map[string]any{"type": "integer", "description": "Max events (default 50)"}})},
	{Name: "internet_status", Description: "Internet connectivity, uptime, recent outages and speed tests per site.", InputSchema: schema(map[string]any{"site": siteArg})},
	{Name: "security_findings", Description: "Security score and findings (risky open ports, UPnP port forwards, DNS tampering) per site.", InputSchema: schema(map[string]any{"site": siteArg})},
}

func (s *Server) get(r *http.Request, path string) (any, error) {
	req := httptest.NewRequest("GET", path, nil).WithContext(r.Context())
	rec := httptest.NewRecorder()
	s.API.ServeHTTP(rec, req)
	if rec.Code != 200 {
		return nil, fmt.Errorf("%s: %s", path, strings.TrimSpace(rec.Body.String()))
	}
	var v any
	return v, json.Unmarshal(rec.Body.Bytes(), &v)
}

// resolveSite accepts a site id or a (case-insensitive) name.
func (s *Server) resolveSite(r *http.Request, v string) (string, error) {
	if v == "" {
		return "", nil
	}
	st, err := s.get(r, "/api/status")
	if err != nil {
		return "", err
	}
	for _, x := range st.(map[string]any)["sites"].([]any) {
		m := x.(map[string]any)
		if m["id"] == v || strings.EqualFold(fmt.Sprint(m["name"]), v) {
			return fmt.Sprint(m["id"]), nil
		}
	}
	return "", fmt.Errorf("no site named %q", v)
}

func pick(m map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil && v != "" {
			out[k] = v
		}
	}
	return out
}

func (s *Server) call(r *http.Request, name string, args map[string]any) (any, error) {
	arg := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	num := func(k string, def int) int {
		if f, ok := args[k].(float64); ok && f > 0 {
			return int(f)
		}
		return def
	}
	site, err := s.resolveSite(r, arg("site"))
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	if site != "" {
		q.Set("site", site)
	}
	switch name {
	case "list_sites":
		st, err := s.get(r, "/api/status")
		if err != nil {
			return nil, err
		}
		devs, _ := s.get(r, "/api/devices")
		var out []any
		for _, x := range st.(map[string]any)["sites"].([]any) {
			m := x.(map[string]any)
			total, on := 0, 0
			for _, d := range devs.([]any) {
				dm := d.(map[string]any)
				if dm["site"] == m["id"] {
					total++
					if dm["online"] == true && dm["site_fresh"] == true {
						on++
					}
				}
			}
			o := pick(m, "id", "name", "fresh", "networks", "gateway", "host", "os", "net", "last_scan")
			o["devices_total"], o["devices_online"] = total, on
			out = append(out, o)
		}
		return out, nil
	case "list_devices":
		v, err := s.get(r, "/api/devices?"+q.Encode())
		if err != nil {
			return nil, err
		}
		status, query, limit := arg("status"), strings.ToLower(arg("query")), num("limit", 100)
		var out []any
		for _, x := range v.([]any) {
			d := x.(map[string]any)
			on := d["online"] == true && d["site_fresh"] == true
			if (status == "online" && !on) || (status == "offline" && on) || (status == "new" && d["known"] == true) {
				continue
			}
			o := pick(d, "site_name", "mac", "ip", "name", "ai_name", "hostname", "vendor", "make", "model", "ai_os", "type", "ai_type",
				"auto_type", "owner_id", "known", "watched", "last_seen")
			o["online"] = on
			if query != "" {
				b, _ := json.Marshal(o)
				if !strings.Contains(strings.ToLower(string(b)), query) {
					continue
				}
			}
			if len(out) < limit {
				out = append(out, o)
			}
		}
		return map[string]any{"count": len(out), "devices": out}, nil
	case "get_device":
		if site == "" || arg("mac") == "" {
			return nil, fmt.Errorf("site and mac are required")
		}
		return s.get(r, "/api/devices/"+url.PathEscape(site)+"/"+url.PathEscape(strings.ToLower(arg("mac"))))
	case "who_is_home":
		v, err := s.get(r, "/api/people")
		if err != nil {
			return nil, err
		}
		var out []any
		for _, x := range v.([]any) {
			p := x.(map[string]any)
			o := pick(p, "name", "site_name", "last_seen", "device_count", "online_count", "time_today")
			if o["site_name"] == nil {
				o["where"] = "away"
			}
			out = append(out, o)
		}
		return out, nil
	case "recent_events":
		q.Set("limit", fmt.Sprint(num("limit", 50)))
		if k := arg("kind"); k != "" {
			q.Set("kind", k)
		}
		return s.get(r, "/api/events?"+q.Encode())
	case "internet_status":
		return s.get(r, "/api/internet?"+q.Encode())
	case "security_findings":
		return s.get(r, "/api/security?"+q.Encode())
	}
	return nil, fmt.Errorf("unknown tool %q", name)
}

func reply(w http.ResponseWriter, id json.RawMessage, result any, rpcErr map[string]any) {
	out := map[string]any{"jsonrpc": "2.0", "id": id}
	if rpcErr != nil {
		out["error"] = rpcErr
	} else {
		out["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "LANLens MCP endpoint: POST JSON-RPC here", http.StatusMethodNotAllowed)
		return
	}
	var req rpcReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		reply(w, nil, nil, map[string]any{"code": -32700, "message": "parse error"})
		return
	}
	if len(req.ID) == 0 { // notification (e.g. notifications/initialized)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		pv := p.ProtocolVersion
		if pv == "" {
			pv = "2025-06-18"
		}
		reply(w, req.ID, map[string]any{"protocolVersion": pv, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo":   map[string]any{"name": "lanlens", "version": s.Version},
			"instructions": "Read-only access to a LANLens multi-site network monitor: sites, devices, people's locations, events, internet health and security findings."}, nil)
	case "ping":
		reply(w, req.ID, map[string]any{}, nil)
	case "tools/list":
		list := make([]tool, len(tools))
		for i, t := range tools {
			t.Annotations = map[string]any{"readOnlyHint": true}
			list[i] = t
		}
		reply(w, req.ID, map[string]any{"tools": list}, nil)
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &p)
		res, err := s.call(r, p.Name, p.Arguments)
		if err != nil {
			reply(w, req.ID, map[string]any{"isError": true, "content": []any{map[string]string{"type": "text", "text": err.Error()}}}, nil)
			return
		}
		b, _ := json.Marshal(res)
		reply(w, req.ID, map[string]any{"content": []any{map[string]string{"type": "text", "text": string(b)}}}, nil)
	default:
		reply(w, req.ID, nil, map[string]any{"code": -32601, "message": "method not found: " + req.Method})
	}
}
