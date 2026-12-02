package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/proto"
)

const maxQueue = 30 // ~1 hour of sweeps at the default interval

type Uplink struct {
	HubURL  string
	Key     string
	Hello   func() proto.Hello
	OnJob   func(model.Job) (json.RawMessage, error)
	OnMeta  func(*proto.Meta)
	OnReset func() // reconnect: resend full evidence

	mu        sync.Mutex
	ws        *websocket.Conn
	queue     []model.Sweep
	nextID    atomic.Int64
	pending   map[int64]chan proto.Msg
	lastErr   string
	connected atomic.Bool
	since     float64
	stop      chan struct{}
}

func wsURL(hub string) string {
	u := strings.TrimRight(hub, "/")
	u = strings.Replace(u, "https://", "wss://", 1)
	u = strings.Replace(u, "http://", "ws://", 1)
	return u + "/api/agent/ws"
}

func (u *Uplink) Status() map[string]any {
	u.mu.Lock()
	defer u.mu.Unlock()
	return map[string]any{"connected": u.connected.Load(), "hub_url": u.HubURL, "error": u.lastErr,
		"since": u.since, "queued": len(u.queue)}
}

func (u *Uplink) Connected() bool { return u.connected.Load() }

func (u *Uplink) Start() {
	u.pending = map[int64]chan proto.Msg{}
	u.stop = make(chan struct{})
	go func() {
		backoff := 2 * time.Second
		for {
			select {
			case <-u.stop:
				return
			default:
			}
			began := time.Now()
			err := u.session()
			u.connected.Store(false)
			if time.Since(began) > 30*time.Second {
				backoff = 2 * time.Second // the link was healthy; reconnect quickly
			}
			u.mu.Lock()
			if err != nil {
				u.lastErr = err.Error()
			}
			u.ws = nil
			u.mu.Unlock()
			select {
			case <-u.stop:
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 30*time.Second)
		}
	}()
}

func (u *Uplink) Stop() {
	select {
	case <-u.stop:
	default:
		close(u.stop)
	}
	u.mu.Lock()
	if u.ws != nil {
		u.ws.Close(websocket.StatusNormalClosure, "agent stopping")
	}
	u.mu.Unlock()
}

func (u *Uplink) write(ctx context.Context, m proto.Msg) error {
	u.mu.Lock()
	ws := u.ws
	u.mu.Unlock()
	if ws == nil {
		return errors.New("not connected")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return wsjson.Write(ctx, ws, m)
}

func (u *Uplink) session() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, wsURL(u.HubURL), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + u.Key}},
	})
	if err != nil {
		if resp != nil && resp.StatusCode == 401 {
			return errors.New("hub rejected this agent's key (was the site removed?)")
		}
		if resp != nil && resp.StatusCode >= 300 {
			return fmt.Errorf("hub answered HTTP %d (if it sits behind an SSO proxy, let /api/agent/* bypass login)", resp.StatusCode)
		}
		return err
	}
	ws.SetReadLimit(proto.ReadLimit)
	u.mu.Lock()
	u.ws, u.lastErr, u.since = ws, "", model.Now()
	u.mu.Unlock()
	defer ws.CloseNow()
	u.connected.Store(true)
	log.Printf("agent: connected to hub %s", u.HubURL)
	if u.OnReset != nil {
		u.OnReset()
	}
	hello := u.Hello()
	if err := u.write(ctx, proto.Msg{T: "hello", Hello: &hello}); err != nil {
		return err
	}
	u.mu.Lock()
	q := u.queue
	u.queue = nil
	u.mu.Unlock()
	for i := range q {
		if err := u.write(ctx, proto.Msg{T: "sweep", Sweep: &q[i]}); err != nil {
			return err
		}
	}
	for {
		var m proto.Msg
		if err := wsjson.Read(ctx, ws, &m); err != nil {
			return err
		}
		switch m.T {
		case "job":
			go func(m proto.Msg) {
				out := proto.Msg{T: "job_result", ID: m.ID}
				if data, err := u.OnJob(*m.Job); err != nil {
					out.Err = err.Error()
				} else {
					out.OK, out.Data = true, data
				}
				_ = u.write(ctx, out)
			}(m)
		case "meta":
			if u.OnMeta != nil && m.Meta != nil {
				u.OnMeta(m.Meta)
			}
		case "http_resp":
			u.mu.Lock()
			ch := u.pending[m.ID]
			u.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		}
	}
}

// SendSweep streams a sweep, queueing it while the hub is unreachable.
func (u *Uplink) SendSweep(sw model.Sweep) {
	if u.connected.Load() {
		if err := u.write(context.Background(), proto.Msg{T: "sweep", Sweep: &sw}); err == nil {
			return
		}
	}
	u.mu.Lock()
	u.queue = append(u.queue, sw)
	if len(u.queue) > maxQueue {
		u.queue = u.queue[len(u.queue)-maxQueue:]
	}
	u.mu.Unlock()
}

// Tunnel forwards an API request to the hub over the WebSocket and writes the hub's response.
func (u *Uplink) Tunnel(w http.ResponseWriter, r *http.Request) error {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	id := u.nextID.Add(1)
	ch := make(chan proto.Msg, 1)
	u.mu.Lock()
	u.pending[id] = ch
	u.mu.Unlock()
	defer func() { u.mu.Lock(); delete(u.pending, id); u.mu.Unlock() }()
	hdr := map[string]string{}
	for _, k := range []string{"Cookie", "X-LANLens"} {
		if v := r.Header.Get(k); v != "" {
			hdr[k] = v
		}
	}
	if err := u.write(r.Context(), proto.Msg{T: "http", ID: id, Method: r.Method, Path: r.URL.RequestURI(), Body: string(body), Headers: hdr}); err != nil {
		return err
	}
	select {
	case m := <-ch:
		if m.CType != "" {
			w.Header().Set("Content-Type", m.CType)
		}
		for _, c := range m.SetCookie {
			w.Header().Add("Set-Cookie", c)
		}
		if strings.HasPrefix(m.CType, "text/csv") {
			w.Header().Set("Content-Disposition", "attachment; filename=lanlens-devices.csv")
		}
		w.WriteHeader(m.Status)
		_, _ = io.WriteString(w, m.Body)
		return nil
	case <-time.After(60 * time.Second):
		return errors.New("hub did not answer in time")
	case <-r.Context().Done():
		return r.Context().Err()
	}
}

// Enroll exchanges a one-time token for an agent key.
func Enroll(hubURL, token, name string) (proto.EnrollResp, error) {
	host, _ := os.Hostname()
	b, _ := json.Marshal(proto.EnrollReq{Token: strings.TrimSpace(token), Name: name, Host: host, OS: runtime.GOOS})
	cl := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("hub redirected to a login page; let /api/agent/* bypass your proxy's SSO")
	}}
	resp, err := cl.Post(strings.TrimRight(hubURL, "/")+"/api/agent/enroll",
		"application/json", strings.NewReader(string(b)))
	var out proto.EnrollResp
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return out, fmt.Errorf("hub: %s", strings.TrimSpace(string(msg)))
	}
	return out, json.NewDecoder(resp.Body).Decode(&out)
}
