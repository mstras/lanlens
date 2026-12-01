package core

import (
	"path/filepath"
	"testing"

	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/store"
)

func sweep(hosts ...model.Host) model.Sweep {
	return model.Sweep{TS: model.Now(), Gateway: "10.0.0.1", Hosts: append([]model.Host{{MAC: "aa:00:00:00:00:01", IP: "10.0.0.1"}}, hosts...)}
}

func TestPresenceIsStickyAndMoves(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "s.json"))
	e := New(Config{OfflineAfter: 1, PersonAwayAfter: 0}, st)
	e.EnsureSite("home", "Home", true)
	e.EnsureSite("office", "Office", true)
	phone := model.Host{MAC: "00:1b:63:00:00:01", IP: "10.0.0.5", Hostname: "iphone"}
	laptop := model.Host{MAC: "00:1b:63:00:00:02", IP: "10.0.0.6", Hostname: "macbook"}
	e.ApplySweep("home", sweep(phone))
	e.ApplySweep("office", sweep(laptop))
	st.Lock()
	st.People[1] = &model.Person{ID: 1, Name: "M"}
	st.Devices[store.Key("home", phone.MAC)].OwnerID = 1
	st.Devices[store.Key("office", laptop.MAC)].OwnerID = 1
	st.Unlock()
	for i := 0; i < 5; i++ { // both online at different sites: must not flap
		e.ApplySweep("office", sweep(laptop))
		e.ApplySweep("home", sweep(phone))
	}
	if got := st.People[1].SiteID; got != "home" {
		t.Fatalf("want home (phone beats laptop), got %q", got)
	}
	arrivals := 0
	for _, ev := range st.Events {
		if ev.Kind == "arrived" {
			arrivals++
		}
	}
	if arrivals != 0 {
		t.Fatalf("expected no arrival events while stationary, got %d", arrivals)
	}
	// phone leaves home; laptop still at office -> moves to office
	e.ApplySweep("home", sweep(model.Host{MAC: "aa:00:00:00:00:09", IP: "10.0.0.9"}))
	if got := st.People[1].SiteID; got != "office" {
		t.Fatalf("want office, got %q", got)
	}
}

func TestNewDeviceInheritsAcrossSites(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "s.json"))
	e := New(Config{}, st)
	e.EnsureSite("home", "Home", true)
	e.EnsureSite("office", "Office", true)
	lap := model.Host{MAC: "3c:22:fb:00:00:02", IP: "10.0.0.6"}
	e.ApplySweep("home", sweep(lap))
	st.Lock()
	st.Devices[store.Key("home", lap.MAC)].Name = "Work MacBook"
	st.Unlock()
	e.ApplySweep("office", sweep(lap))
	if n := st.Devices[store.Key("office", lap.MAC)].Name; n != "Work MacBook" {
		t.Fatalf("name not inherited: %q", n)
	}
}
