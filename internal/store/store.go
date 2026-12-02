// Package store keeps all state in memory and snapshots it atomically to a JSON file.
// LANLens data is small (hundreds of devices, tens of thousands of events), so this
// avoids a CGO/SQLite dependency and keeps the binaries single-file and portable.
package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/model"
)

const maxEvents = 50000

type data struct {
	Sites      map[string]*model.Site    `json:"sites"`
	Devices    map[string]*model.Device  `json:"devices"` // key: site|mac
	People     map[int]*model.Person     `json:"people"`
	Events     []model.Event             `json:"events"`
	Users      map[string]*model.User    `json:"users,omitempty"`
	Tokens     map[string]*model.Token   `json:"tokens,omitempty"`
	Speed      []model.SpeedTest         `json:"speed,omitempty"`
	Outages    []model.Outage            `json:"outages,omitempty"`
	Sessions   map[string]*model.Session `json:"sessions,omitempty"`
	NextPerson int                       `json:"next_person"`
	NextEvent  int64                     `json:"next_event"`
}

type Store struct {
	sync.RWMutex
	data
	path  string
	dirty bool
	hooks []func(model.Event)
}

func Key(site, mac string) string { return site + "|" + mac }

func Open(path string) (*Store, error) {
	s := &Store{path: path}
	s.Sites = map[string]*model.Site{}
	s.Devices = map[string]*model.Device{}
	s.People = map[int]*model.Person{}
	s.NextPerson, s.NextEvent = 1, 1
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &s.data); err != nil {
			return nil, err
		}
		if s.Sites == nil {
			s.Sites = map[string]*model.Site{}
		}
		if s.Devices == nil {
			s.Devices = map[string]*model.Device{}
		}
		if s.People == nil {
			s.People = map[int]*model.Person{}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.Users == nil {
		s.Users = map[string]*model.User{}
	}
	if s.Sessions == nil {
		s.Sessions = map[string]*model.Session{}
	}
	if s.Tokens == nil {
		s.Tokens = map[string]*model.Token{}
	}
	for _, st := range s.Sites {
		st.Connected = false
	}
	go s.loop()
	return s, nil
}

// Touch marks the store dirty; call with the lock held.
func (s *Store) Touch() { s.dirty = true }

// OnEvent hooks run (in a goroutine, after the caller releases the lock) for every new event.
func (s *Store) OnEvent(f func(model.Event)) { s.hooks = append(s.hooks, f) }

// AddSpeed / AddOutage record internet-health history (call with the write lock held).
func (s *Store) AddSpeed(t model.SpeedTest) {
	s.Speed = append(s.Speed, t)
	if len(s.Speed) > 5000 {
		s.Speed = append([]model.SpeedTest(nil), s.Speed[len(s.Speed)-4500:]...)
	}
	s.dirty = true
}

func (s *Store) AddOutage(o model.Outage) {
	s.Outages = append(s.Outages, o)
	if len(s.Outages) > 2000 {
		s.Outages = append([]model.Outage(nil), s.Outages[len(s.Outages)-1800:]...)
	}
	s.dirty = true
}

// AddEvent appends an event; call with the write lock held.
func (s *Store) AddEvent(e model.Event) model.Event {
	e.ID = s.NextEvent
	s.NextEvent++
	if e.TS == 0 {
		e.TS = model.Now()
	}
	s.Events = append(s.Events, e)
	for _, h := range s.hooks {
		go h(e)
	}
	if len(s.Events) > maxEvents {
		s.Events = append([]model.Event(nil), s.Events[len(s.Events)-maxEvents*9/10:]...)
	}
	s.dirty = true
	return e
}

func (s *Store) Prune(days int) {
	s.Lock()
	defer s.Unlock()
	cutoff := model.Now() - float64(days*86400)
	i := 0
	for i < len(s.Events) && s.Events[i].TS < cutoff {
		i++
	}
	if i > 0 {
		s.Events = append([]model.Event(nil), s.Events[i:]...)
		s.dirty = true
	}
}

func (s *Store) Save() error {
	s.Lock()
	if !s.dirty {
		s.Unlock()
		return nil
	}
	b, err := json.Marshal(&s.data)
	s.dirty = false
	s.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) loop() {
	t := time.NewTicker(15 * time.Second)
	for range t.C {
		_ = s.Save()
	}
}
