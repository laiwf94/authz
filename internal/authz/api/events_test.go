package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/events"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

var bg = context.Background()

func testTokens(t testing.TB) *token.Issuer {
	t.Helper()
	tok, err := token.NewIssuer(bytes.Repeat([]byte{7}, token.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// eventBus opens a bus on m with one subscription, "all", that takes
// every authz event, and any others given.
func eventBus(t testing.TB, m storage.MVCC, subs ...events.Subscription) *events.Bus {
	t.Helper()
	b, err := events.Open(m, events.Options{})
	if err != nil {
		t.Fatal(err)
	}
	subs = append([]events.Subscription{{ID: "all", Tracks: []string{events.TrackAuthz}}}, subs...)
	for _, s := range subs {
		s.Endpoint = "https://hooks.example.com/" + s.ID
		s.MaxPending = events.MaxMaxPending
		if err := b.Create(bg, s); err != nil && !errors.Is(err, events.ErrExists) {
			t.Fatal(err)
		}
	}
	return b
}

func newBridge(t testing.TB, cfg BridgeConfig) *Bridge {
	t.Helper()
	if cfg.Tokens == nil {
		cfg.Tokens = testTokens(t)
	}
	b, err := NewBridge(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sync1(t testing.TB, b *Bridge) int {
	t.Helper()
	n, _, err := b.Sync(bg)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// relEvent is a delivered relationship event with its data decoded.
type relEvent struct {
	events.Event
	d relationshipEvent
	r resyncEvent
}

func queued(t testing.TB, bus *events.Bus, id string) []relEvent {
	t.Helper()
	ds, err := bus.Peek(id, events.MaxMaxPending)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]relEvent, len(ds))
	for i, d := range ds {
		out[i].Event = d.Event
		dst := any(&out[i].d)
		if d.Event.Type == EventRelationshipResync {
			dst = &out[i].r
		}
		dec := json.NewDecoder(bytes.NewReader(d.Event.Data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(dst); err != nil {
			t.Fatalf("event %s data %s: %v", d.Event.ID, d.Event.Data, err)
		}
	}
	return out
}

func write(t testing.TB, st *store.Store, ups ...string) store.Revision {
	t.Helper()
	var us []store.Update
	for _, u := range ups {
		op, rel, _ := strings.Cut(u, " ")
		r, err := store.ParseRelationship(rel)
		if err != nil {
			t.Fatal(err)
		}
		us = append(us, store.Update{Op: store.Op(op), Relationship: r})
	}
	rev, err := st.Write(us, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

// readAll reads every doc relationship at rev, page by page.
func readAll(t testing.TB, st *store.Store, rev store.Revision) []store.Relationship {
	t.Helper()
	var out []store.Relationship
	after := ""
	for {
		page, next, err := st.Read(rev, store.Filter{ResourceType: "doc"}, after, 0)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, page...)
		if next == "" {
			return out
		}
		after = next
	}
}

func relationships(evs []relEvent) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		if e.Type == EventRelationshipResync {
			out[i] = "resync:" + e.r.Reason
			continue
		}
		out[i] = e.d.Op + " " + e.d.Relationship
	}
	return out
}

// TestBridgePublishesChanges follows a store through writes, deletes, an
// expiry, a caveat and a schema write: every change is queued once, in
// order, typed, with its revision's token, index and count, and a
// consumer resumes /v1/watch from any revision's token without missing
// or repeating a change.
func TestBridgePublishesChanges(t *testing.T) {
	h := newHarness(t, 0)
	h.setup()
	m := memstore.New()
	bus := eventBus(t, m)
	br := newBridge(t, BridgeConfig{Store: h.st, Bus: bus})
	// The first sync starts at the head: what was written before is not
	// published.
	if n := sync1(t, br); n != 0 {
		t.Fatalf("first sync published %d", n)
	}
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	rev1 := write(t, h.st, "touch doc:a#owner@user:ann", "touch doc:a#viewer@group:eng#member", "touch doc:b#banned@user:bob")
	if _, err := h.st.Write([]store.Update{{Op: store.OpTouch, Relationship: store.Relationship{ResourceType: "doc", ResourceID: "c",
		Relation: "viewer", SubjectType: "user", SubjectID: "cat"}, ExpiresAt: exp}}, nil); err != nil {
		t.Fatal(err)
	}
	// The schema write moves the head without changes.
	h.ok("PUT", "/v1/schema", map[string]any{"schema": schemaSrc})
	rev3 := write(t, h.st, "delete doc:a#owner@user:ann")
	if n := sync1(t, br); n != 5 {
		t.Fatalf("sync published %d, want 5", n)
	}
	got := queued(t, bus, "all")
	want := []string{"touch doc:a#owner@user:ann", "touch doc:a#viewer@group:eng#member", "touch doc:b#banned@user:bob",
		"touch doc:c#viewer@user:cat", "delete doc:a#owner@user:ann"}
	if fmt.Sprint(relationships(got)) != fmt.Sprint(want) {
		t.Fatalf("queued %v\nwant %v", relationships(got), want)
	}
	tok := testTokens(t)
	ids := map[string]bool{}
	for i, e := range got {
		rev, err := tok.Decode(e.d.Token)
		if err != nil {
			t.Fatal(err)
		}
		wantType := EventRelationshipWritten
		if e.d.Op == "delete" {
			wantType = EventRelationshipDeleted
		}
		if e.Type != wantType || e.Track != events.TrackAuthz || e.Tenant != tenant.Default || e.Org != "" ||
			e.Subject != e.d.ResourceType+":"+e.d.ResourceID || ids[e.ID] || !strings.HasPrefix(e.ID, "rel_") {
			t.Fatalf("event %d: %+v", i, e.Event)
		}
		ids[e.ID] = true
		at, _ := h.st.RevisionTime(rev)
		if !e.Time.Equal(at) {
			t.Fatalf("event %d time %v, revision %d committed at %v", i, e.Time, rev, at)
		}
		switch {
		case i < 3:
			if rev != rev1 || e.d.Index != i || e.d.Count != 3 {
				t.Fatalf("event %d: revision %d index %d of %d", i, rev, e.d.Index, e.d.Count)
			}
		case i == 3:
			if !e.d.ExpiresAt.Equal(exp) || e.d.Count != 1 || e.d.SubjectID != "cat" {
				t.Fatalf("expiring event: %+v", e.d)
			}
		case i == 4:
			if rev != rev3 || e.d.Count != 1 {
				t.Fatalf("delete event at %d: %+v", rev, e.d)
			}
		}
	}
	if got[1].d.SubjectRelation != "member" || got[1].d.SubjectType != "group" || got[1].d.Relation != "viewer" {
		t.Fatalf("subject set: %+v", got[1].d)
	}
	// A consumer that handled every change through an event resumes with
	// its token and gets exactly the changes of the events after it.
	for i, e := range got {
		if e.d.Index != e.d.Count-1 {
			continue
		}
		out := h.ok("POST", "/v1/watch", map[string]any{"after": e.d.Token})
		var rest []string
		for _, c := range out["changes"].([]any) {
			c := c.(map[string]any)
			rest = append(rest, c["op"].(string)+" "+c["relationship"].(string))
		}
		if fmt.Sprint(rest) != fmt.Sprint(want[i+1:]) {
			t.Fatalf("watch after event %d = %v, want %v", i, rest, want[i+1:])
		}
	}
	// A check at least as fresh as the deletion sees it.
	out := h.ok("POST", "/v1/check", map[string]any{"resource": "doc:a", "permission": "view", "subject": "user:ann",
		"consistency": map[string]any{"mode": "at_least_as_fresh", "token": got[4].d.Token}})
	if out["allowed"] != false {
		t.Fatalf("check after the deletion's token: %v", out)
	}
	// Nothing more to publish, and the cursor is past the schema write.
	if n := sync1(t, br); n != 0 {
		t.Fatalf("idle sync published %d", n)
	}
	h.ok("PUT", "/v1/schema", map[string]any{"schema": schemaSrc})
	if n, head, err := br.Sync(bg); err != nil || n != 0 || head != h.st.Head() {
		t.Fatalf("sync after a schema write = %d, %d, %v (head %d)", n, head, err, h.st.Head())
	}
	raw, _ := bus.Cursor(br.source)
	if c, _ := decodeBridgeCursor(raw); c != (bridgeCursor{rev: h.st.Head()}) {
		t.Fatalf("cursor %+v, head %d", c, h.st.Head())
	}
}

// TestBridgeExactlyOnceAcrossRestarts restarts bridges and the bus, and
// runs several bridges at once on several buses over one store, while
// writers commit: each change is queued once, in the feed's order.
func TestBridgeExactlyOnceAcrossRestarts(t *testing.T) {
	st, err := store.Open(store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteSchema(schemaSrc); err != nil {
		t.Fatal(err)
	}
	m := memstore.New()
	first := newBridge(t, BridgeConfig{Store: st, Bus: eventBus(t, m)})
	sync1(t, first)
	start := st.Head()

	const writers, writes = 4, 60
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range writes {
				ups := []string{fmt.Sprintf("touch doc:w%d-%d#viewer@user:u%d", w, i, i)}
				if i%7 == 3 {
					ups = append(ups, fmt.Sprintf("touch doc:w%d-%d#owner@user:o", w, i), fmt.Sprintf("delete doc:w%d-%d#viewer@user:u%d", w, i-1, i-1))
				}
				write(t, st, ups...)
			}
		}()
	}
	ctx, cancel := context.WithCancel(bg)
	var bridges sync.WaitGroup
	for range 3 {
		bridges.Add(1)
		go func() {
			defer bridges.Done()
			// Each bridge is a new process: a bus and a bridge of its own,
			// restarted every few syncs, with small batches so revisions
			// are cut across commits.
			for ctx.Err() == nil {
				br := newBridge(t, BridgeConfig{Store: st, Bus: eventBus(t, m), MaxBatch: 2})
				for range 3 {
					if _, _, err := br.Sync(ctx); err != nil && ctx.Err() == nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	sync1(t, first)
	cancel()
	bridges.Wait()
	sync1(t, first)

	feed, err := st.Changes(start, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := queued(t, eventBus(t, m), "all")
	if len(got) != len(feed) {
		t.Fatalf("queued %d events for %d changes", len(got), len(feed))
	}
	tok := testTokens(t)
	for i, c := range feed {
		e := got[i]
		rev, _ := tok.Decode(e.d.Token)
		if rev != c.Revision || e.d.Op != string(c.Op) || e.d.Relationship != c.Relationship.String() {
			t.Fatalf("event %d = %s %s at %d, change is %s %s at %d", i, e.d.Op, e.d.Relationship, rev, c.Op, c.Relationship, c.Revision)
		}
	}
}

// TestBridgeLongRevision publishes a delete by filter of many
// relationships in several commits, and a bridge that restarts part way
// through a revision carries on from the next change of it.
func TestBridgeLongRevision(t *testing.T) {
	st, err := store.Open(store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteSchema(schemaSrc); err != nil {
		t.Fatal(err)
	}
	m := memstore.New()
	bus := eventBus(t, m)
	br := newBridge(t, BridgeConfig{Store: st, Bus: bus, MaxBatch: 4})
	sync1(t, br)
	var ups []string
	for i := range 10 {
		ups = append(ups, fmt.Sprintf("touch doc:d#viewer@user:u%02d", i))
	}
	rev := write(t, st, ups...)
	// Queue the first three changes of the revision as a bridge would
	// have before it stopped.
	raw, _ := bus.Cursor(br.source)
	changes, err := st.Changes(rev-1, 0)
	if err != nil {
		t.Fatal(err)
	}
	var evs []events.Event
	tok := testTokens(t)
	for k := range 3 {
		e, err := br.event(changes[k], tok.Encode(rev), k, 10, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e)
	}
	if _, err := bus.PublishAt(bg, br.source, raw, bridgeCursor{rev: rev, done: 3}.encode(), evs...); err != nil {
		t.Fatal(err)
	}
	before := m.Head()
	if n := sync1(t, newBridge(t, BridgeConfig{Store: st, Bus: bus, MaxBatch: 4})); n != 7 {
		t.Fatalf("restarted bridge published %d, want 7", n)
	}
	// Seven events in commits of at most four.
	if commits := m.Head() - before; commits != 2 {
		t.Fatalf("published in %d commits, want 2", commits)
	}
	got := queued(t, bus, "all")
	if len(got) != 10 {
		t.Fatalf("queued %d", len(got))
	}
	for i, e := range got {
		if e.d.Index != i || e.d.Count != 10 || e.d.Relationship != fmt.Sprintf("doc:d#viewer@user:u%02d", i) {
			t.Fatalf("event %d: %+v", i, e.d)
		}
	}
	// A delete by filter is one revision of ten deletes.
	if _, err := st.DeleteByFilter(store.DeleteRequest{Filter: store.Filter{ResourceType: "doc", ResourceID: "d"}}); err != nil {
		t.Fatal(err)
	}
	if n := sync1(t, br); n != 10 {
		t.Fatalf("delete by filter published %d", n)
	}
	got = queued(t, bus, "all")[10:]
	for i, e := range got {
		if e.Type != EventRelationshipDeleted || e.d.Index != i || e.d.Count != 10 {
			t.Fatalf("delete event %d: %s %+v", i, e.Type, e.d)
		}
	}
}

// TestBridgeResync covers a bridge whose changes are no longer kept and
// one whose store no longer has its revision: each publishes
// relationship.resync with the token to read the relationships at, then
// the changes after it.
func TestBridgeResync(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		st, err := store.Open(store.Options{Retention: 3})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.WriteSchema(schemaSrc); err != nil {
			t.Fatal(err)
		}
		bus := eventBus(t, memstore.New())
		br := newBridge(t, BridgeConfig{Store: st, Bus: bus})
		sync1(t, br)
		// The store drops history every 128 revisions.
		for i := range 300 {
			write(t, st, fmt.Sprintf("touch doc:e#viewer@user:u%d", i))
		}
		if st.MinRevision() == 0 {
			t.Fatal("retention kept everything")
		}
		sync1(t, br)
		got := queued(t, bus, "all")
		if got[0].Type != EventRelationshipResync || got[0].r.Reason != ResyncExpired {
			t.Fatalf("first event %+v", got[0])
		}
		from, err := testTokens(t).Decode(got[0].r.Token)
		if err != nil || from != st.MinRevision() {
			t.Fatalf("resync token at %d, %v; min revision %d", from, err, st.MinRevision())
		}
		feed, _ := st.Changes(from, 0)
		if len(got)-1 != len(feed) || got[1].d.Relationship != feed[0].Relationship.String() {
			t.Fatalf("after resync %v, feed has %d", relationships(got), len(feed))
		}
		// The consumer's read at the token plus the events gives the head.
		live := map[string]bool{}
		for _, r := range readAll(t, st, from) {
			live[r.String()] = true
		}
		for _, e := range got[1:] {
			live[e.d.Relationship] = e.d.Op != "delete"
		}
		head := readAll(t, st, st.Head())
		n := 0
		for _, ok := range live {
			if ok {
				n++
			}
		}
		if n != len(head) || n != 300 {
			t.Fatalf("mirror has %d, head %d", n, len(head))
		}
	})
	t.Run("reset", func(t *testing.T) {
		st, _ := store.Open(store.Options{})
		if _, err := st.WriteSchema(schemaSrc); err != nil {
			t.Fatal(err)
		}
		m := memstore.New()
		bus := eventBus(t, m)
		br := newBridge(t, BridgeConfig{Store: st, Bus: bus})
		sync1(t, br)
		for i := range 4 {
			write(t, st, fmt.Sprintf("touch doc:r#viewer@user:u%d", i))
		}
		sync1(t, br)
		// The store is replaced by an empty one that holds one write.
		st2, _ := store.Open(store.Options{})
		if _, err := st2.WriteSchema(schemaSrc); err != nil {
			t.Fatal(err)
		}
		write(t, st2, "touch doc:new#owner@user:n")
		if n := sync1(t, newBridge(t, BridgeConfig{Store: st2, Bus: bus})); n != 2 {
			t.Fatalf("published %d after the reset", n)
		}
		got := relationships(queued(t, bus, "all"))
		if fmt.Sprint(got[4:]) != "[resync:reset touch doc:new#owner@user:n]" {
			t.Fatalf("queued %v", got)
		}
		// A cursor part way through a revision the store does not have
		// that far, and one that does not decode, reset too.
		for _, bad := range [][]byte{bridgeCursor{rev: st2.Head(), done: 1}.encode(), []byte("junk"), bridgeCursor{done: 1}.encode()} {
			raw, _ := bus.Cursor(BridgeSource(tenant.In(tenant.Default)))
			if _, err := bus.PublishAt(bg, BridgeSource(tenant.In(tenant.Default)), raw, bad); err != nil {
				t.Fatal(err)
			}
			if n := sync1(t, newBridge(t, BridgeConfig{Store: st2, Bus: bus})); n != 2 {
				t.Fatalf("cursor %x: published %d", bad, n)
			}
			evs := queued(t, bus, "all")
			if last := relationships(evs[len(evs)-2:]); fmt.Sprint(last) != "[resync:reset touch doc:new#owner@user:n]" {
				t.Fatalf("cursor %x: %v", bad, last)
			}
		}
	})
}

// TestBridgeTenantScoping runs a bridge per scope over stores that share
// one MVCC with the bus: events carry their scope, a subscription to one
// tenant gets only its events, and each bridge keeps its own cursor.
func TestBridgeTenantScoping(t *testing.T) {
	m := memstore.New()
	ts, err := store.NewTenants(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "sales"}); err != nil {
		t.Fatal(err)
	}
	bus := eventBus(t, m, events.Subscription{ID: "acme", Tenants: []string{"acme"}},
		events.Subscription{ID: "sales", Tenants: []string{"acme/sales"}, Filter: `data.relation == "owner"`})
	scopes := []tenant.Scope{{}, tenant.In("acme"), tenant.InOrg("acme", "sales")}
	var sts []*store.Store
	var brs []*Bridge
	for _, sc := range scopes {
		st, err := store.Open(store.Options{Storage: ts, Scope: sc})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.WriteSchema(schemaSrc); err != nil {
			t.Fatal(err)
		}
		sts = append(sts, st)
		br := newBridge(t, BridgeConfig{Store: st, Bus: bus, Scope: sc})
		sync1(t, br)
		brs = append(brs, br)
	}
	for round := range 3 {
		for i, st := range sts {
			write(t, st, fmt.Sprintf("touch doc:s%d-%d#viewer@user:v", i, round), fmt.Sprintf("touch doc:s%d-%d#owner@user:o", i, round))
		}
	}
	for _, br := range brs {
		if n := sync1(t, br); n != 6 {
			t.Fatalf("%s published %d", br.source, n)
		}
	}
	for _, c := range []struct {
		sub, tenant, org string
		n                int
	}{{"acme", "acme", "", 12}, {"sales", "acme", "sales", 3}} {
		got := queued(t, bus, c.sub)
		if len(got) != c.n {
			t.Fatalf("%s got %v", c.sub, relationships(got))
		}
		// A subscription to a tenant takes its organizations' events too.
		for _, e := range got {
			if e.Tenant != c.tenant || (c.org != "" && e.Org != c.org) {
				t.Fatalf("%s got an event of %s/%s", c.sub, e.Tenant, e.Org)
			}
		}
	}
	all := queued(t, bus, "all")
	if len(all) != 18 {
		t.Fatalf("all got %d", len(all))
	}
	for i, sc := range scopes {
		want := sc
		if want == (tenant.Scope{}) {
			want = tenant.In(tenant.Default)
		}
		raw, _ := bus.Cursor(BridgeSource(want))
		if c, ok := decodeBridgeCursor(raw); !ok || c.rev != sts[i].Head() {
			t.Fatalf("%v cursor %+v, head %d", want, c, sts[i].Head())
		}
	}
	if BridgeSource(tenant.InOrg("acme", "sales")) != "authz.relationships/acme/sales" {
		t.Fatal(BridgeSource(tenant.InOrg("acme", "sales")))
	}
}

// TestBridgeLargestCaveat publishes a relationship with the longest IDs
// and the largest caveat context the store takes, whole.
func TestBridgeLargestCaveat(t *testing.T) {
	st, _ := store.Open(store.Options{})
	long := func(c string) string { return strings.Repeat(c, 128) }
	if _, err := st.WriteSchema(`
caveat near(limit int, note string) { limit > 0 }
definition user { relation self: user }
definition doc { relation viewer: user with near | user#self with near }`); err != nil {
		t.Fatal(err)
	}
	bus := eventBus(t, memstore.New())
	br := newBridge(t, BridgeConfig{Store: st, Bus: bus})
	sync1(t, br)
	rel := store.Relationship{ResourceType: "doc", ResourceID: long("x"), Relation: "viewer", SubjectType: "user",
		SubjectID: long("u"), SubjectRelation: "self"}
	// The context's encoding, {"limit":3,"note":"..."}, is the most the
	// store takes; the escapes make the event's JSON longer.
	note := strings.Repeat("<", (store.MaxCaveatContextSize-len(`{"limit":3,"note":""}`))/6)
	note += strings.Repeat("n", store.MaxCaveatContextSize-len(`{"limit":3,"note":""}`)-6*len(note))
	if _, err := st.Write([]store.Update{{Op: store.OpTouch, Relationship: rel,
		Caveat: &store.Caveat{Name: "near", Context: map[string]any{"limit": json.Number("3"), "note": note}}}}, nil); err != nil {
		t.Fatal(err)
	}
	if n := sync1(t, br); n != 1 {
		t.Fatalf("published %d", n)
	}
	got := queued(t, bus, "all")
	if c := got[0].d.Caveat; c == nil || c.Name != "near" || c.Context["note"] != note || got[0].d.Relationship != rel.String() {
		t.Fatalf("event: %+v", got[0].d)
	}
	if len(got[0].Data) > events.MaxDataSize/4 {
		t.Fatalf("data of %d bytes", len(got[0].Data))
	}
}

// TestBridgeRun follows the store as it is written, retries after the bus
// fails, and stops with its context.
func TestBridgeRun(t *testing.T) {
	st, _ := store.Open(store.Options{})
	if _, err := st.WriteSchema(schemaSrc); err != nil {
		t.Fatal(err)
	}
	m := &failingMVCC{MVCC: memstore.New()}
	bus := eventBus(t, m)
	br := newBridge(t, BridgeConfig{Store: st, Bus: bus, RetryDelay: 5 * time.Millisecond})
	sync1(t, br)
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	go func() { done <- br.Run(ctx) }()
	wait := func(n uint64) {
		t.Helper()
		wctx, stop := context.WithTimeout(bg, 10*time.Second)
		defer stop()
		if err := bus.Wait(wctx, "all", n-1); err != nil {
			t.Fatalf("waiting for event %d: %v", n, err)
		}
	}
	write(t, st, "touch doc:run#viewer@user:a")
	wait(1)
	m.fail(3)
	write(t, st, "touch doc:run#viewer@user:b")
	wait(2)
	write(t, st, "touch doc:run#viewer@user:c")
	wait(3)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
	if got := relationships(queued(t, bus, "all")); len(got) != 3 {
		t.Fatalf("queued %v", got)
	}
	// Run stops while it waits to retry too.
	m.fail(1 << 30)
	ctx, cancel = context.WithCancel(bg)
	br = newBridge(t, BridgeConfig{Store: st, Bus: bus, RetryDelay: time.Hour})
	go func() { done <- br.Run(ctx) }()
	write(t, st, "touch doc:run#viewer@user:d")
	for m.failures() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
}

// failingMVCC fails the next n commits.
type failingMVCC struct {
	storage.MVCC
	mu       sync.Mutex
	n, count int
}

func (f *failingMVCC) fail(n int) {
	f.mu.Lock()
	f.n, f.count = n, 0
	f.mu.Unlock()
}

func (f *failingMVCC) failures() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count
}

func (f *failingMVCC) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	f.mu.Lock()
	if f.n > 0 {
		f.n--
		f.count++
		f.mu.Unlock()
		return 0, errors.New("disk on fire")
	}
	f.mu.Unlock()
	return f.MVCC.Commit(b, conds...)
}

func TestNewBridgeValidation(t *testing.T) {
	st, _ := store.Open(store.Options{})
	bus := eventBus(t, memstore.New())
	tok := testTokens(t)
	for _, cfg := range []BridgeConfig{
		{Tokens: tok, Bus: bus},
		{Store: st, Bus: bus},
		{Store: st, Tokens: tok},
		{Store: st, Tokens: tok, Bus: bus, Scope: tenant.Scope{Tenant: "Bad"}},
		{Store: st, Tokens: tok, Bus: bus, Scope: tenant.Scope{Tenant: "acme", Org: "-x"}},
		{Store: st, Tokens: tok, Bus: bus, Scope: tenant.Scope{Org: "x"}},
		{Store: st, Tokens: tok, Bus: bus, MaxBatch: -1},
		{Store: st, Tokens: tok, Bus: bus, RetryDelay: -1},
	} {
		if _, err := NewBridge(cfg); err == nil {
			t.Errorf("NewBridge(%+v) succeeded", cfg)
		}
	}
	// A stopped context stops Sync before it reads anything.
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, _, err := newBridge(t, BridgeConfig{Store: st, Bus: bus}).Sync(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Sync with a stopped context = %v", err)
	}
}
