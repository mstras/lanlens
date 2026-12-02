package fp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mstras/lanlens/internal/model"
)

// NetMonitor watches a site's internet connection: a reachability probe every Interval,
// outages (two failed probes in a row), and scheduled speed tests.
type NetMonitor struct {
	Interval   time.Duration          // probe interval (default 60s)
	SpeedEvery time.Duration          // scheduled speed test interval (0 = never)
	SpeedURL   string                 // Cloudflare-compatible speed endpoint (default https://speed.cloudflare.com)
	Targets    []string               // TCP endpoints that prove internet reachability
	Probe      func() (bool, float64) // optional override (simulation)
	Speed      func() (model.SpeedTest, error)

	mu        sync.Mutex
	status    model.NetStatus
	fails     int
	firstFail float64
	outages   []model.Outage
	speeds    []model.SpeedTest
	testing   atomic.Bool
}

func (n *NetMonitor) defaults() {
	if n.Interval == 0 {
		n.Interval = time.Minute
	}
	if n.SpeedURL == "" {
		n.SpeedURL = "https://speed.cloudflare.com"
	}
	if len(n.Targets) == 0 {
		n.Targets = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443", "208.67.222.222:443"}
	}
}

func (n *NetMonitor) Run() {
	n.defaults()
	lastSpeed := time.Now().Add(-n.SpeedEvery + 3*time.Minute) // first test a few minutes after start
	for {
		n.Check()
		if n.SpeedEvery > 0 && time.Since(lastSpeed) >= n.SpeedEvery {
			lastSpeed = time.Now()
			if st, err := n.SpeedTest(); err == nil || st.Error != "" {
				n.mu.Lock()
				n.speeds = append(n.speeds, st)
				n.mu.Unlock()
			}
		}
		time.Sleep(n.Interval)
	}
}

func (n *NetMonitor) probe() (bool, float64) {
	if n.Probe != nil {
		return n.Probe()
	}
	type res struct {
		ok bool
		ms float64
	}
	ch := make(chan res, len(n.Targets))
	for _, t := range n.Targets {
		go func(t string) {
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", t, 3*time.Second)
			if err != nil {
				ch <- res{}
				return
			}
			c.Close()
			ch <- res{true, float64(time.Since(t0).Microseconds()) / 1000}
		}(t)
	}
	best := -1.0
	for range n.Targets {
		r := <-ch
		if r.ok && (best < 0 || r.ms < best) {
			best = r.ms
		}
	}
	return best >= 0, best
}

// Check runs one reachability probe and updates state; two consecutive failures = outage.
func (n *NetMonitor) Check() {
	n.defaults()
	ok, ms := n.probe()
	now := model.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.status.Checked = now
	if ok {
		if n.status.Known && !n.status.Up {
			n.outages = append(n.outages, model.Outage{Start: n.status.Since, End: now})
		}
		if !n.status.Known || !n.status.Up {
			n.status.Since = now
		}
		n.status.Known, n.status.Up, n.fails = true, true, 0
		v := float64(int(ms*10)) / 10
		n.status.LatencyMs = &v
		return
	}
	n.fails++
	if n.fails == 1 {
		n.firstFail = now
	}
	if n.fails >= 2 && (!n.status.Known || n.status.Up) {
		n.status.Known, n.status.Up, n.status.Since, n.status.LatencyMs = true, false, n.firstFail, nil
	}
}

// Drain returns the current status plus outages and speed tests finished since the last call.
func (n *NetMonitor) Drain() (*model.NetStatus, []model.Outage, []model.SpeedTest) {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.status
	o, s := n.outages, n.speeds
	n.outages, n.speeds = nil, nil
	if !st.Known {
		return nil, o, s
	}
	return &st, o, s
}

// SpeedTest measures latency, download and upload against a Cloudflare-style endpoint.
func (n *NetMonitor) SpeedTest() (model.SpeedTest, error) {
	n.defaults()
	if !n.testing.CompareAndSwap(false, true) {
		return model.SpeedTest{}, errors.New("a speed test is already running")
	}
	defer n.testing.Store(false)
	if n.Speed != nil {
		st, err := n.Speed()
		st.TS = model.Now()
		return st, err
	}
	st := model.SpeedTest{TS: model.Now(), Server: n.SpeedURL}
	cl := &http.Client{Timeout: 30 * time.Second}
	base := strings.TrimRight(n.SpeedURL, "/")

	// ISP + public IP
	if resp, err := cl.Get(base + "/meta"); err == nil {
		var meta map[string]any
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&meta)
		resp.Body.Close()
		if v, ok := meta["clientIp"].(string); ok {
			st.PublicIP = v
		}
		if v, ok := meta["asOrganization"].(string); ok {
			st.ISP = v
		}
		if v, ok := meta["colo"].(string); ok {
			st.Server = "Cloudflare " + v
		}
	}
	// latency: best of 5 tiny requests
	best := -1.0
	for i := 0; i < 5; i++ {
		t0 := time.Now()
		resp, err := cl.Get(base + "/__down?bytes=0")
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if ms := float64(time.Since(t0).Microseconds()) / 1000; best < 0 || ms < best {
			best = ms
		}
	}
	if best < 0 {
		st.Error = "speed test server unreachable"
		return st, errors.New(st.Error)
	}
	st.LatencyMs = float64(int(best*10)) / 10
	st.DownMbps = measure(8*time.Second, func(ctx context.Context) int64 {
		req, _ := http.NewRequestWithContext(ctx, "GET", base+"/__down?bytes=25000000", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		n, _ := io.Copy(io.Discard, resp.Body)
		return n
	})
	st.UpMbps = measure(8*time.Second, func(ctx context.Context) int64 {
		const size = 8 << 20
		body := &zeroReader{left: size}
		req, _ := http.NewRequestWithContext(ctx, "POST", base+"/__up", body)
		req.ContentLength = size
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return size - body.left
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return size - body.left
	})
	n.mu.Lock()
	n.status.ISP, n.status.PublicIP = st.ISP, st.PublicIP
	n.mu.Unlock()
	if st.DownMbps == 0 && st.UpMbps == 0 {
		st.Error = "transfer failed"
		return st, fmt.Errorf("speed test: %s", st.Error)
	}
	return st, nil
}

// measure runs 4 parallel transfer loops for d and returns Mbit/s.
func measure(d time.Duration, transfer func(ctx context.Context) int64) float64 {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	var total atomic.Int64
	var wg sync.WaitGroup
	t0 := time.Now()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				total.Add(transfer(ctx))
			}
		}()
	}
	wg.Wait()
	secs := time.Since(t0).Seconds()
	if secs <= 0 {
		return 0
	}
	return float64(int(float64(total.Load())*8/secs/1e6*10)) / 10
}

// zeroReader streams n zero bytes and counts what was consumed (for partial uploads).
type zeroReader struct{ left int64 }

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.left <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > z.left {
		n = z.left
	}
	clear(p[:n])
	z.left -= n
	return int(n), nil
}
