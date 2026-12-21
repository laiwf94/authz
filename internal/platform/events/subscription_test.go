package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func sub(id string) Subscription {
	return Subscription{ID: id, Endpoint: "https://hooks.example.com/" + id}
}

func TestSubscriptionValidate(t *testing.T) {
	good := Subscription{
		ID: "search-index", Tracks: []string{TrackAuthz, TrackAgents}, Tenants: []string{"acme", "beta/sales"},
		Types: []string{"relationship.written", "approval.*", "a.b.*"}, Filter: `subject.startsWith("doc:")`,
		Endpoint: "https://hooks.example.com:8443/in?x=1", MaxPending: 50, MaxLagSeconds: MaxMaxLagSeconds,
	}
	if _, err := Compile(good); err != nil {
		t.Fatal(err)
	}
	many := make([]string, MaxSelectors+1)
	for i := range many {
		many[i] = fmt.Sprintf("t%d", i)
	}
	cases := map[string]func(*Subscription){
		"id":                func(s *Subscription) { s.ID = "Search" },
		"empty id":          func(s *Subscription) { s.ID = "" },
		"track":             func(s *Subscription) { s.Tracks = []string{"billing"} },
		"tenant":            func(s *Subscription) { s.Tenants = []string{"Acme"} },
		"tenant org":        func(s *Subscription) { s.Tenants = []string{"acme/"} },
		"tenant two orgs":   func(s *Subscription) { s.Tenants = []string{"acme/a/b"} },
		"type":              func(s *Subscription) { s.Types = []string{"written"} },
		"type pattern":      func(s *Subscription) { s.Types = []string{"approval*"} },
		"type pattern dots": func(s *Subscription) { s.Types = []string{".*"} },
		"type mid star":     func(s *Subscription) { s.Types = []string{"a.*.b"} },
		"too many tenants":  func(s *Subscription) { s.Tenants = many },
		"long filter":       func(s *Subscription) { s.Filter = strings.Repeat(" ", MaxFilterLen+1) + "true" },
		"filter syntax":     func(s *Subscription) { s.Filter = `type ==` },
		"filter type":       func(s *Subscription) { s.Filter = `type` },
		"filter var":        func(s *Subscription) { s.Filter = `actor == "x"` },
		"no endpoint":       func(s *Subscription) { s.Endpoint = "" },
		"relative":          func(s *Subscription) { s.Endpoint = "/hooks" },
		"scheme":            func(s *Subscription) { s.Endpoint = "ftp://hooks.example.com/" },
		"no host":           func(s *Subscription) { s.Endpoint = "https:///x" },
		"credentials":       func(s *Subscription) { s.Endpoint = "https://u:p@hooks.example.com/" },
		"fragment":          func(s *Subscription) { s.Endpoint = "https://hooks.example.com/#x" },
		"empty fragment":    func(s *Subscription) { s.Endpoint = "https://hooks.example.com/#" },
		"bad url":           func(s *Subscription) { s.Endpoint = "https://hooks.example.com:x/" },
		"long endpoint":     func(s *Subscription) { s.Endpoint = "https://h.example.com/" + strings.Repeat("a", MaxEndpointLen) },
		"negative pending":  func(s *Subscription) { s.MaxPending = -1 },
		"huge pending":      func(s *Subscription) { s.MaxPending = MaxMaxPending + 1 },
		"negative lag":      func(s *Subscription) { s.MaxLagSeconds = -1 },
		"huge lag":          func(s *Subscription) { s.MaxLagSeconds = MaxMaxLagSeconds + 1 },
	}
	for name, change := range cases {
		s := good
		change(&s)
		if _, err := Compile(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Compile = %v, want ErrInvalid", name, err)
		}
	}
}

func TestMatch(t *testing.T) {
	ev := func(track, ten, org, typ string, data string) *Event {
		e := &Event{ID: "evt_1", Track: track, Tenant: ten, Org: org, Type: typ, Time: t0, Subject: "doc:readme"}
		if data != "" {
			e.Data = json.RawMessage(data)
		}
		return e
	}
	rel := ev(TrackAuthz, "acme", "", "relationship.written", `{"relation":"owner","count":3,"big":9007199254740993,"tags":["a","b"]}`)
	relOrg := ev(TrackAuthz, "acme", "sales", "relationship.deleted", "")
	appr := ev(TrackAgents, "beta", "", "approval.requested", `{"tool":"deploy"}`)
	platform := ev(TrackPlatform, "", "", "audit.checkpoint", "")
	all := []*Event{rel, relOrg, appr, platform}

	cases := []struct {
		name string
		sub  func(*Subscription)
		want []bool // per event in all
	}{
		{"everything", func(*Subscription) {}, []bool{true, true, true, true}},
		{"track", func(s *Subscription) { s.Tracks = []string{TrackAuthz} }, []bool{true, true, false, false}},
		{"two tracks", func(s *Subscription) { s.Tracks = []string{TrackAgents, TrackPlatform} }, []bool{false, false, true, true}},
		{"tenant", func(s *Subscription) { s.Tenants = []string{"acme"} }, []bool{true, true, false, false}},
		{"organization", func(s *Subscription) { s.Tenants = []string{"acme/sales"} }, []bool{false, true, false, false}},
		{"other organization", func(s *Subscription) { s.Tenants = []string{"acme/hr"} }, []bool{false, false, false, false}},
		{"tenants", func(s *Subscription) { s.Tenants = []string{"beta", "acme/sales"} }, []bool{false, true, true, false}},
		{"exact type", func(s *Subscription) { s.Types = []string{"approval.requested"} }, []bool{false, false, true, false}},
		{"prefix", func(s *Subscription) { s.Types = []string{"relationship.*"} }, []bool{true, true, false, false}},
		{"prefix is whole parts", func(s *Subscription) { s.Types = []string{"relation.*"} }, []bool{false, false, false, false}},
		{"star", func(s *Subscription) { s.Types = []string{"approval.requested", "*"} }, []bool{true, true, true, true}},
		{"types", func(s *Subscription) { s.Types = []string{"audit.checkpoint", "relationship.deleted"} }, []bool{false, true, false, true}},
		{"filter on data", func(s *Subscription) { s.Filter = `has(data.relation) && data.relation == "owner"` }, []bool{true, false, false, false}},
		{"filter number", func(s *Subscription) { s.Filter = `has(data.count) && data.count > 2` }, []bool{true, false, false, false}},
		{"filter big integer", func(s *Subscription) { s.Filter = `has(data.big) && data.big == 9007199254740993` }, []bool{true, false, false, false}},
		{"filter list", func(s *Subscription) { s.Filter = `has(data.tags) && "b" in data.tags` }, []bool{true, false, false, false}},
		{"filter fields", func(s *Subscription) {
			s.Filter = `track == "agents" && tenant == "beta" && org == "" && type.startsWith("approval.") && subject == "doc:readme" && id == "evt_1"`
		}, []bool{false, false, true, false}},
		{"filter time", func(s *Subscription) { s.Filter = `time.getHours() == 9 && time < timestamp("2027-01-01T00:00:00Z")` }, []bool{true, true, true, true}},
		{"filter and selectors", func(s *Subscription) {
			s.Tracks = []string{TrackAuthz}
			s.Filter = `org != ""`
		}, []bool{false, true, false, false}},
		{"disabled", func(s *Subscription) { s.Disabled = true }, []bool{false, false, false, false}},
	}
	for _, c := range cases {
		s := sub("s")
		c.sub(&s)
		m, err := Compile(s)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for i, e := range all {
			got, err := m.Match(e)
			if err != nil {
				t.Errorf("%s: event %d: %v", c.name, i, err)
			}
			if got != c.want[i] {
				t.Errorf("%s: event %d (%s %s) = %v, want %v", c.name, i, e.Track, e.Type, got, c.want[i])
			}
		}
	}

	// A filter that reads a missing field fails and does not match.
	m, err := Compile(Subscription{ID: "s", Endpoint: "https://x.example.com/", Filter: `data.tool == "deploy"`})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Match(appr); !ok || err != nil {
		t.Errorf("tool filter on approval = %v, %v", ok, err)
	}
	if ok, err := m.Match(rel); ok || err == nil {
		t.Errorf("tool filter on relationship = %v, %v; want an error", ok, err)
	}
	// The cost limit stops a filter that runs too long.
	m, err = Compile(Subscription{ID: "s", Endpoint: "https://x.example.com/",
		Filter: `[1,2,3,4,5,6,7,8,9,10].all(a, [1,2,3,4,5,6,7,8,9,10].all(b, [1,2,3,4,5,6,7,8,9,10].all(c, [1,2,3,4,5,6,7,8,9,10].all(d, a+b+c+d > 0))))`})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Match(rel); ok || err == nil || !strings.Contains(err.Error(), "cost") {
		t.Errorf("expensive filter = %v, %v", ok, err)
	}
}

func TestMatcherSubscriptionIsACopy(t *testing.T) {
	s := sub("s")
	s.Types = []string{"a.b"}
	m, err := Compile(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Types[0] = "c.d"
	got := m.Subscription()
	if got.Types[0] != "a.b" {
		t.Fatal("Compile kept the caller's slice")
	}
	got.Types[0] = "e.f"
	if m.Subscription().Types[0] != "a.b" {
		t.Fatal("Subscription returned the matcher's slice")
	}
}

func TestFilterInputBuiltOnce(t *testing.T) {
	e := &Event{ID: "e", Track: TrackAuthz, Type: "a.b", Time: t0, Data: json.RawMessage(`{"n":1}`)}
	var in input
	v1, err := in.get(e)
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := in.get(e)
	if fmt.Sprintf("%p", v1) != fmt.Sprintf("%p", v2) {
		t.Fatal("variables built twice for one event")
	}
	// Data that does not decode (only possible for an event not checked by
	// Validate) fails every filter once.
	bad := &Event{ID: "e", Track: TrackAuthz, Type: "a.b", Time: t0, Data: json.RawMessage(`{`)}
	var in2 input
	if _, err := in2.get(bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad data: %v", err)
	}
	if _, err := in2.get(bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad data again: %v", err)
	}
	m, _ := Compile(Subscription{ID: "s", Endpoint: "https://x.example.com/", Filter: "true"})
	if ok, err := m.Match(bad); ok || err == nil {
		t.Fatalf("match with bad data = %v, %v", ok, err)
	}
}
