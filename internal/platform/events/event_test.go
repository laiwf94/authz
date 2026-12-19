package events

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)

func TestValidType(t *testing.T) {
	for _, ok := range []string{"a.b", "relationship.written", "approval.requested", "a1.b_2.c3", strings.Repeat("a", 60) + "." + strings.Repeat("b", 67)} {
		if err := ValidType(ok); err != nil {
			t.Errorf("ValidType(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a", "a.", ".a", "a..b", "A.b", "a.B", "1a.b", "a.1b", "a._b", "a.b-c", "a b.c", "a.b*", strings.Repeat("a", 64) + "." + strings.Repeat("b", 64)} {
		if err := ValidType(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ValidType(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestEventValidate(t *testing.T) {
	good := Event{ID: "evt_1", Track: TrackAuthz, Tenant: "acme", Org: "sales", Type: "relationship.written", Time: t0, Subject: "doc:readme", Data: json.RawMessage(`{"a":1}`)}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Event){
		"empty id":       func(e *Event) { e.ID = "" },
		"long id":        func(e *Event) { e.ID = strings.Repeat("x", MaxIDLen+1) },
		"space in id":    func(e *Event) { e.ID = "evt 1" },
		"control in id":  func(e *Event) { e.ID = "evt\n" },
		"track":          func(e *Event) { e.Track = "billing" },
		"no track":       func(e *Event) { e.Track = "" },
		"tenant":         func(e *Event) { e.Tenant = "Acme" },
		"org":            func(e *Event) { e.Org = "-x" },
		"org no tenant":  func(e *Event) { e.Tenant = "" },
		"type":           func(e *Event) { e.Type = "written" },
		"zero time":      func(e *Event) { e.Time = time.Time{} },
		"long subject":   func(e *Event) { e.Subject = strings.Repeat("s", MaxSubjectLen+1) },
		"data not json":  func(e *Event) { e.Data = json.RawMessage(`{`) },
		"data array":     func(e *Event) { e.Data = json.RawMessage(` [1]`) },
		"data string":    func(e *Event) { e.Data = json.RawMessage(`"x"`) },
		"data too large": func(e *Event) { e.Data = json.RawMessage(`{"a":"` + strings.Repeat("x", MaxDataSize) + `"}`) },
	}
	for name, change := range cases {
		e := good
		change(&e)
		if err := e.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Validate = %v, want ErrInvalid", name, err)
		}
	}
}

func TestPrepare(t *testing.T) {
	local := time.FixedZone("x", 3600)
	in := Event{Track: TrackAgents, Type: "approval.requested", Data: json.RawMessage("{ \"b\" : [1, 2],\n \"a\": \"<x>\" }")}
	e, err := prepare(in, t0.In(local))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(e.ID, "evt_") || len(e.ID) != 30 {
		t.Errorf("ID = %q", e.ID)
	}
	if !e.Time.Equal(t0) || e.Time.Location() != time.UTC {
		t.Errorf("Time = %v", e.Time)
	}
	if string(e.Data) != `{"b":[1,2],"a":"<x>"}` {
		t.Errorf("Data = %s", e.Data)
	}
	if in.ID != "" || !in.Time.IsZero() {
		t.Error("prepare changed the caller's event")
	}
	e2, _ := prepare(in, t0)
	if e2.ID == e.ID {
		t.Error("two events got the same ID")
	}
	// An empty object is stored as no data.
	if e, err := prepare(Event{ID: "x", Track: TrackAuthn, Type: "a.b", Data: json.RawMessage(" { } ")}, t0); err != nil || e.Data != nil {
		t.Errorf("empty object: %s, %v", e.Data, err)
	}
	if _, err := prepare(Event{Track: TrackAuthn, Type: "a.b", Data: json.RawMessage("{")}, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad data: %v", err)
	}
	if _, err := prepare(Event{Track: "x", Type: "a.b"}, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad track: %v", err)
	}
}

func TestEncodeDecode(t *testing.T) {
	e, err := prepare(Event{ID: "evt_1", Track: TrackAuthz, Tenant: "acme", Org: "sales", Type: "relationship.written", Time: t0.Add(123 * time.Nanosecond), Subject: "doc:<a>&b", Data: json.RawMessage(`{"x":"<y>"}`)}, t0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := encode(&e)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":"evt_1","track":"authz","tenant":"acme","org":"sales","type":"relationship.written","time":"2026-12-28T09:00:00.000000123Z","subject":"doc:<a>&b","data":{"x":"<y>"}}`
	if string(b) != want {
		t.Fatalf("encode = %s\nwant     %s", b, want)
	}
	got, err := decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != e.ID || got.Track != e.Track || got.Tenant != e.Tenant || got.Org != e.Org || got.Type != e.Type ||
		!got.Time.Equal(e.Time) || got.Subject != e.Subject || string(got.Data) != string(e.Data) {
		t.Fatalf("decode = %+v, want %+v", got, e)
	}
	for _, bad := range []string{
		``, `{`, `[]`, `{"id":"x"}`,
		`{"id":"x","track":"authz","type":"a.b","time":"2026-12-28T09:00:00Z","extra":1}`,
		`{"id":"x","track":"authz","type":"a.b","time":"2026-12-28T09:00:00Z"} {}`,
		`{"id":"x","track":"authz","type":"a.b","time":"2026-12-28T09:00:00Z","data":[1]}`,
	} {
		if _, err := decode([]byte(bad)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("decode(%q) = %v, want ErrCorrupt", bad, err)
		}
	}
}
