// Package model holds the data types shared by the hub, agents and the web API.
package model

import "time"

func Now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

type Port struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Service string `json:"service,omitempty"`
	Product string `json:"product,omitempty"`
}

type Device struct {
	Site       string  `json:"site"`
	MAC        string  `json:"mac"`
	IP         string  `json:"ip"`
	Hostname   string  `json:"hostname,omitempty"`
	Vendor     string  `json:"vendor,omitempty"`
	Randomized bool    `json:"randomized"`
	IsSelf     bool    `json:"is_self"`
	IsGateway  bool    `json:"is_gateway"`
	Online     bool    `json:"online"`
	Missed     int     `json:"missed"`
	FirstSeen  float64 `json:"first_seen"`
	LastSeen   float64 `json:"last_seen"`
	AutoType   string  `json:"auto_type"`
	NameCheck  float64 `json:"name_checked,omitempty"`

	// user-editable
	Name     string `json:"name,omitempty"`
	Type     string `json:"type,omitempty"`
	Notes    string `json:"notes,omitempty"`
	Known    bool   `json:"known"`
	Watched  bool   `json:"watched"`
	OwnerID  int    `json:"owner_id,omitempty"`
	Presence *bool  `json:"presence"`

	// active scanning
	OSGuess      string         `json:"os_guess,omitempty"`
	Ports        []Port         `json:"ports"`
	PortsScanned float64        `json:"ports_scanned,omitempty"`
	Evidence     map[string]any `json:"evidence,omitempty"`

	// AI identification
	Make         string   `json:"make,omitempty"`
	Model        string   `json:"model,omitempty"`
	Software     string   `json:"software,omitempty"`
	AIType       string   `json:"ai_type,omitempty"`
	AIName       string   `json:"ai_name,omitempty"`
	AIOS         string   `json:"ai_os,omitempty"`
	AIConfidence *float64 `json:"ai_confidence"`
	AIReason     string   `json:"ai_reason,omitempty"`
	AIChecked    float64  `json:"ai_checked,omitempty"`
	AIError      string   `json:"ai_error,omitempty"`
}

// EffectiveType mirrors the UI: user type > confident AI type > heuristic.
func (d *Device) EffectiveType() string {
	if d.Type != "" {
		return d.Type
	}
	if d.AIType != "" {
		return d.AIType
	}
	if d.AutoType != "" {
		return d.AutoType
	}
	return "unknown"
}

func (d *Device) Label() string {
	for _, s := range []string{d.Name, d.AIName, d.Hostname, d.Vendor} {
		if s != "" {
			return s
		}
	}
	return d.MAC
}

type Event struct {
	ID       int64   `json:"id"`
	TS       float64 `json:"ts"`
	Site     string  `json:"site"`
	MAC      string  `json:"mac,omitempty"`
	Kind     string  `json:"kind"`
	Detail   string  `json:"detail,omitempty"`
	PersonID int     `json:"person_id,omitempty"`
}

type Person struct {
	ID      int     `json:"id"`
	Name    string  `json:"name"`
	Emoji   string  `json:"emoji,omitempty"`
	Color   string  `json:"color,omitempty"`
	Notify  bool    `json:"notify"`
	SiteID  string  `json:"site_id"` // where they are now ("" = away / unknown)
	Changed float64 `json:"changed,omitempty"`
}

type ScanInfo struct {
	TS       float64 `json:"ts"`
	Duration float64 `json:"duration"`
	Found    int     `json:"found"`
	Error    string  `json:"error,omitempty"`
}

type Site struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Local     bool      `json:"local"`              // scanned by this process
	KeyHash   string    `json:"key_hash,omitempty"` // agent credential (sha256)
	EnrollTok string    `json:"enroll_token,omitempty"`
	Connected bool      `json:"connected"`
	LastSeen  float64   `json:"last_seen,omitempty"`
	Networks  []string  `json:"networks,omitempty"`
	Gateway   string    `json:"gateway,omitempty"`
	PublicIP  string    `json:"public_ip,omitempty"`
	Version   string    `json:"version,omitempty"`
	OS        string    `json:"os,omitempty"`
	Host      string    `json:"host,omitempty"`
	Limited   bool      `json:"limited"`
	Interval  int       `json:"interval,omitempty"`
	LastScan  *ScanInfo `json:"last_scan,omitempty"`
	Created   float64   `json:"created"`
}

// Host is one device observed in a sweep.
type Host struct {
	MAC      string         `json:"mac"`
	IP       string         `json:"ip"`
	Hostname string         `json:"hostname,omitempty"`
	Self     bool           `json:"self,omitempty"`
	Evidence map[string]any `json:"evidence,omitempty"` // only sources that changed since last sent
}

// Sweep is the result of one discovery pass on a network.
type Sweep struct {
	TS       float64  `json:"ts"`
	Duration float64  `json:"duration"`
	Hosts    []Host   `json:"hosts"`
	Gateway  string   `json:"gateway,omitempty"`
	Networks []string `json:"networks,omitempty"`
	Errors   []string `json:"errors,omitempty"`
	Limited  bool     `json:"limited"`
}

// Job is an action that must run on the machine attached to a site's network.
type Job struct {
	Kind string `json:"kind"` // portscan | ping | wake | scan
	MAC  string `json:"mac,omitempty"`
	IP   string `json:"ip,omitempty"`
	Deep bool   `json:"deep,omitempty"`
	Top  int    `json:"top,omitempty"`
}

type PortScanResult struct {
	Ports   []Port           `json:"ports"`
	OSGuess string           `json:"os_guess,omitempty"`
	HTTP    []map[string]any `json:"http,omitempty"`
}

type PingResult struct {
	Reachable bool     `json:"reachable"`
	Loss      float64  `json:"loss"`
	Min       *float64 `json:"min"`
	Avg       *float64 `json:"avg"`
	Max       *float64 `json:"max"`
	Method    string   `json:"method"`
}

// User is a login account (hub). Hash = PBKDF2-SHA256(password, salt, iter).
type User struct {
	Name    string  `json:"name"`
	Hash    string  `json:"hash"`
	Salt    string  `json:"salt"`
	Iter    int     `json:"iter"`
	Created float64 `json:"created"`
}

// Session is a signed-in browser; stored under sha256(token), never the token itself.
type Session struct {
	User     string  `json:"user"`
	Created  float64 `json:"created"`
	Expires  float64 `json:"expires"`
	LastSeen float64 `json:"last_seen"`
}
