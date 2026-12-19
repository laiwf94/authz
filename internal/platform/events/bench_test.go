package events

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// benchSubs is a deployment's worth of subscriptions: 100 over 10
// tenants, of which an authz relationship event of tenant t3 matches 5
// (the t3 subscriptions that take relationship events, each through a
// filter on its data; the other 5 take agents events only).
func benchSubs() []Subscription {
	var out []Subscription
	for i := range 100 {
		s := sub(fmt.Sprintf("s%03d", i))
		s.Tenants = []string{fmt.Sprintf("t%d", i%10)}
		switch i % 4 {
		case 0:
			s.Types = []string{"relationship.*"}
		case 1:
			s.Types = []string{"relationship.written", "relationship.deleted"}
			s.Filter = `has(data.relation) && data.relation == "owner"`
		case 2:
			s.Tracks = []string{TrackAuthz}
			s.Filter = `subject.startsWith("doc:")`
		case 3:
			s.Tracks = []string{TrackAgents}
		}
		out = append(out, s)
	}
	return out
}

var benchEvent = Event{ID: "evt_1", Track: TrackAuthz, Tenant: "t3", Type: "relationship.written", Time: t0,
	Subject: "doc:readme", Data: json.RawMessage(`{"relation":"owner","subject":"user:anne"}`)}

// BenchmarkRoute routes one event through 100 compiled subscriptions.
func BenchmarkRoute(b *testing.B) {
	var ms []*Matcher
	for _, s := range benchSubs() {
		m, err := Compile(s)
		if err != nil {
			b.Fatal(err)
		}
		ms = append(ms, m)
	}
	b.ReportAllocs()
	n := 0
	for b.Loop() {
		e := benchEvent
		var in input
		for _, m := range ms {
			if ok, _ := m.match(&e, &in); ok {
				n++
			}
		}
	}
	if n != 5*b.N {
		b.Fatalf("matched %d, want %d", n, 5*b.N)
	}
}

// BenchmarkPublish publishes one event that 5 of 100 subscriptions match
// into a memory store, acknowledging as it goes so the queues stay short.
func BenchmarkPublish(b *testing.B) {
	m := memstore.New()
	bus := openBus(b, m)
	for _, s := range benchSubs() {
		if err := bus.Create(ctx, s); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		rc, err := bus.Publish(ctx, benchEvent)
		if err != nil || rc.Queued != 5 {
			b.Fatalf("%+v, %v", rc, err)
		}
		if i++; i%1000 == 0 {
			b.StopTimer()
			for _, s := range benchSubs() {
				st, _ := bus.Stats(s.ID)
				if st.Pending > 0 {
					if err := bus.Ack(ctx, s.ID, st.Queued); err != nil {
						b.Fatal(err)
					}
				}
			}
			if err := m.Compact(m.Head()); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
		}
	}
}
