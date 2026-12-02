// Package hub aggregates sites: it enrolls agents, receives their sweeps over WebSockets,
// relays commands to them, and answers API calls tunnelled from any agent's app.
package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/mstras/lanlens/internal/core"
	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/proto"
)

type Hub struct {
	E         *core.Engine
	LocalSite string
	LocalExec func(model.Job) (json.RawMessage, error)
	API       http.Handler // the full API (for tunnelled requests)

	mu    sync.Mutex
	conns map[string]*conn
}

type conn struct {
	site    string
	ws      *websocket.Conn
	nextID  atomic.Int64
	mu      sync.Mutex
	pending map[int64]chan proto.Msg
}

func (c *conn) send(ctx context.Context, m proto.Msg) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return wsjson.Write(ctx, c.ws, m)
}

func New(e *core.Engine) *Hub {
	h := &Hub{E: e, conns: map[string]*conn{}}
	e.Exec = h.Exec
	e.CreateSite = h.createSite
	e.DeleteSite = func(id string) {
		h.mu.Lock()
		if c := h.conns[id]; c != nil {
			c.ws.Close(websocket.StatusNormalClosure, "site removed")
		}
		h.mu.Unlock()
	}
	return h
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashKey(k string) string {
	s := sha256.Sum256([]byte(k))
	return hex.EncodeToString(s[:])
}

func (h *Hub) createSite(name string) (*model.Site, string, error) {
	tok := "lle_" + randHex(12)
	st := &model.Site{ID: randHex(4), Name: name, EnrollTok: tok, Created: model.Now()}
	h.E.S.Lock()
	h.E.S.Sites[st.ID] = st
	h.E.S.Touch()
	h.E.S.Unlock()
	return st, tok, nil
}

// Exec runs a job on the site's machine: locally for the hub's own network, else via the agent link.
func (h *Hub) Exec(site string, job model.Job) (json.RawMessage, error) {
	if site == h.LocalSite && h.LocalExec != nil {
		return h.LocalExec(job)
	}
	h.mu.Lock()
	c := h.conns[site]
	h.mu.Unlock()
	if c == nil {
		return nil, errors.New("that site's agent is not connected")
	}
	id := c.nextID.Add(1)
	ch := make(chan proto.Msg, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.pending, id); c.mu.Unlock() }()
	if err := c.send(context.Background(), proto.Msg{T: "job", ID: id, Job: &job}); err != nil {
		return nil, err
	}
	timeout := 30 * time.Second
	switch job.Kind {
	case "portscan":
		timeout = 10 * time.Minute
	case "speedtest", "secscan":
		timeout = 2 * time.Minute
	}
	select {
	case m := <-ch:
		if m.Err != "" {
			return nil, errors.New(m.Err)
		}
		return m.Data, nil
	case <-time.After(timeout):
		return nil, errors.New("agent did not answer in time")
	}
}

// Routes adds /api/agent/enroll and /api/agent/ws.
func (h *Hub) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/agent/enroll", h.enroll)
	mux.HandleFunc("GET /api/agent/ws", h.serveWS)
}

func (h *Hub) enroll(w http.ResponseWriter, r *http.Request) {
	var req proto.EnrollReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token == "" {
		http.Error(w, "bad request", 400)
		return
	}
	h.E.S.Lock()
	var st *model.Site
	for _, s := range h.E.S.Sites {
		if s.EnrollTok != "" && s.EnrollTok == req.Token {
			st = s
		}
	}
	if st == nil {
		h.E.S.Unlock()
		http.Error(w, "invalid or already-used enrollment token", 403)
		return
	}
	key := "llk_" + randHex(24)
	st.KeyHash, st.EnrollTok, st.Host, st.OS = hashKey(key), "", req.Host, req.OS
	h.E.S.Touch()
	resp := proto.EnrollResp{SiteID: st.ID, Name: st.Name, Key: key}
	h.E.S.Unlock()
	_ = h.E.S.Save()
	log.Printf("hub: site %q enrolled from %s", resp.Name, req.Host)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *Hub) siteForKey(r *http.Request) *model.Site {
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if key == "" {
		return nil
	}
	kh := hashKey(key)
	h.E.S.RLock()
	defer h.E.S.RUnlock()
	for _, s := range h.E.S.Sites {
		if s.KeyHash != "" && s.KeyHash == kh {
			return s
		}
	}
	return nil
}

func (h *Hub) serveWS(w http.ResponseWriter, r *http.Request) {
	st := h.siteForKey(r)
	if st == nil {
		http.Error(w, "unknown agent key", 401)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(proto.ReadLimit)
	c := &conn{site: st.ID, ws: ws, pending: map[int64]chan proto.Msg{}}
	h.mu.Lock()
	if old := h.conns[st.ID]; old != nil {
		old.ws.Close(websocket.StatusPolicyViolation, "replaced by a newer connection")
	}
	h.conns[st.ID] = c
	h.mu.Unlock()
	h.setConnected(st.ID, true)
	log.Printf("hub: agent for %q connected", st.Name)

	ctx, cancel := context.WithCancel(r.Context())
	defer func() {
		cancel()
		h.mu.Lock()
		if h.conns[st.ID] == c {
			delete(h.conns, st.ID)
			h.setConnected(st.ID, false)
			log.Printf("hub: agent for %q disconnected", st.Name)
		}
		h.mu.Unlock()
		ws.CloseNow()
	}()
	go func() { // keepalive + periodic meta refresh
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		n := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pc := context.WithTimeout(ctx, 20*time.Second)
				err := ws.Ping(pctx)
				pc()
				if err != nil {
					cancel()
					return
				}
				if n++; n%10 == 0 {
					_ = c.send(ctx, proto.Msg{T: "meta", Meta: h.meta(st.ID)})
				}
			}
		}
	}()
	_ = c.send(ctx, proto.Msg{T: "welcome", Data: json.RawMessage(fmt.Sprintf(`{"site_id":%q}`, st.ID))})
	_ = c.send(ctx, proto.Msg{T: "meta", Meta: h.meta(st.ID)})

	for {
		var m proto.Msg
		if err := wsjson.Read(ctx, ws, &m); err != nil {
			return
		}
		switch m.T {
		case "hello":
			if m.Hello != nil {
				h.E.S.Lock()
				if s := h.E.S.Sites[st.ID]; s != nil {
					s.Version, s.OS, s.Host, s.Networks, s.Interval, s.Limited =
						m.Hello.Version, m.Hello.OS, m.Hello.Host, m.Hello.Networks, m.Hello.Interval, m.Hello.Limited
					s.LastSeen = model.Now()
					h.E.S.Touch()
				}
				h.E.S.Unlock()
			}
		case "sweep":
			if m.Sweep != nil {
				h.E.ApplySweep(st.ID, *m.Sweep)
			}
		case "job_result":
			c.mu.Lock()
			ch := c.pending[m.ID]
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		case "http":
			go func(m proto.Msg) {
				req := httptest.NewRequest(m.Method, m.Path, strings.NewReader(m.Body))
				req.Header.Set("Content-Type", "application/json")
				for _, k := range []string{"Cookie", "X-LANLens"} {
					if v := m.Headers[k]; v != "" {
						req.Header.Set(k, v)
					}
				}
				req.RemoteAddr = "agent-" + c.site + ":0" // per-site login throttling
				rec := httptest.NewRecorder()
				h.API.ServeHTTP(rec, req) // same login check as direct browser requests
				_ = c.send(ctx, proto.Msg{T: "http_resp", ID: m.ID, Status: rec.Code,
					CType: rec.Header().Get("Content-Type"), Body: rec.Body.String(),
					SetCookie: rec.Header().Values("Set-Cookie")})
			}(m)
		}
	}
}

func (h *Hub) setConnected(id string, on bool) {
	h.E.S.Lock()
	if s := h.E.S.Sites[id]; s != nil {
		s.Connected = on
		s.LastSeen = model.Now()
	}
	h.E.S.Unlock()
}

func (h *Hub) meta(site string) *proto.Meta {
	h.E.S.RLock()
	defer h.E.S.RUnlock()
	m := &proto.Meta{}
	if s := h.E.S.Sites[site]; s != nil {
		m.SiteName = s.Name
	}
	for _, d := range h.E.S.Devices {
		if d.Site == site {
			cp := *d
			cp.Evidence, cp.Ports = nil, nil
			m.Devices = append(m.Devices, cp)
		}
	}
	for _, p := range h.E.S.People {
		m.People = append(m.People, *p)
	}
	return m
}
