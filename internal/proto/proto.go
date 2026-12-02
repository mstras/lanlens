// Package proto defines messages exchanged between agents and the hub over a WebSocket.
//
// agent → hub: hello, sweep, job_result, http (API tunnel request)
// hub → agent: welcome, meta, job, http_resp
package proto

import (
	"encoding/json"

	"github.com/mstras/lanlens/internal/model"
)

const ReadLimit = 32 << 20

type Hello struct {
	Version  string   `json:"version"`
	OS       string   `json:"os"`
	Host     string   `json:"host"`
	Name     string   `json:"name,omitempty"`
	Networks []string `json:"networks,omitempty"`
	Interval int      `json:"interval"`
	Limited  bool     `json:"limited"`
}

// Meta carries hub-owned fields (names, owners, AI results) back to an agent for offline display.
type Meta struct {
	SiteName string         `json:"site_name"`
	Devices  []model.Device `json:"devices"`
	People   []model.Person `json:"people"`
	Sites    []model.Site   `json:"sites"`
}

type Msg struct {
	T     string          `json:"t"`
	ID    int64           `json:"id,omitempty"`
	Hello *Hello          `json:"hello,omitempty"`
	Sweep *model.Sweep    `json:"sweep,omitempty"`
	Job   *model.Job      `json:"job,omitempty"`
	Meta  *Meta           `json:"meta,omitempty"`
	OK    bool            `json:"ok,omitempty"`
	Err   string          `json:"err,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`

	// API tunnel
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Body   string `json:"body,omitempty"`
	Status int    `json:"status,omitempty"`
	CType  string `json:"ctype,omitempty"`

	// Tunnelled headers: the browser's Cookie on the way in, Set-Cookie on the way out,
	// so the desktop app signs in with hub accounts.
	Headers   map[string]string `json:"headers,omitempty"`
	SetCookie []string          `json:"set_cookie,omitempty"`
}

type EnrollReq struct {
	Token string `json:"token"`
	Name  string `json:"name,omitempty"`
	Host  string `json:"host,omitempty"`
	OS    string `json:"os,omitempty"`
}

type EnrollResp struct {
	SiteID string `json:"site_id"`
	Name   string `json:"name"`
	Key    string `json:"key"`
}
