package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

var ctx = context.Background()

func openBus(t testing.TB, m storage.MVCC) *Bus {
	t.Helper()
	b, err := Open(m, Options{Clock: clock.NewFake(t0)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func relEvent(n int, tenant string) Event {
	return Event{Track: TrackAuthz, Tenant: tenant, Type: "relationship.written", Subject: fmt.Sprintf("doc:%d", n),
		Data: json.RawMessage(fmt.Sprintf(`{"n":%d}`, n))}
}

func peekAll(t testing.TB, b *Bus, id string) []Delivery {
	t.Helper()
	d, err := b.Peek(id, MaxMaxPending)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func subjects(ds []Delivery) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = d.Event.Subject
	}
	return out
}

// stores runs fn on a memory store and on a disk store, with a reopen
// function that gives the same state after a restart.
func stores(t *testing.T, fn func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC)) {
	t.Run("memstore", func(t *testing.T) {
		m := memstore.New()
		fn(t, m, func() storage.MVCC { return m })
	})
	t.Run("diskstore", func(t *testing.T) {
		dir := t.TempDir()
		d, err := diskstore.Open(dir, diskstore.Options{MemtableSize: 4 << 10})
		if err != nil {
			t.Fatal(err)
		}
		cur := storage.MVCC(d)
		t.Cleanup(func() { cur.Close() })
		fn(t, d, func() storage.MVCC {
			if err := cur.Close(); err != nil {
				t.Fatal(err)
			}
			d, err := diskstore.Open(dir, diskstore.Options{MemtableSize: 4 << 10})
			if err != nil {
				t.Fatal(err)
			}
			cur = d
			return d
		})
	})
}

func TestBusLifecycle(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC) {
		// Another track's rows share the store and are left alone.
		var other storage.Batch
		if _, err := m.Commit(other.Put(storage.SpaceRelationships.Key("doc", "x"), []byte("v"))); err != nil {
			t.Fatal(err)
		}
		b := openBus(t, m)
		if l, err := b.List(); err != nil || len(l) != 0 {
			t.Fatalf("List on an empty store = %v, %v", l, err)
		}
		acme := sub("acme-index")
		acme.Tenants = []string{"acme"}
		acme.Types = []string{"relationship.*"}
		all := sub("all")
		owners := sub("owners")
		owners.Filter = `data.n % 2 == 0`
		for _, s := range []Subscription{acme, all, owners} {
			if err := b.Create(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Create(ctx, all); !errors.Is(err, ErrExists) {
			t.Fatalf("second Create = %v, want ErrExists", err)
		}
		if err := b.Create(ctx, Subscription{ID: "x"}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Create without endpoint = %v", err)
		}
		if l, _ := b.List(); len(l) != 3 || l[0].ID != "acme-index" || l[1].ID != "all" || l[2].ID != "owners" {
			t.Fatalf("List = %+v", l)
		}
		if g, err := b.Get("acme-index"); err != nil || g.Tenants[0] != "acme" || g.Endpoint != acme.Endpoint {
			t.Fatalf("Get = %+v, %v", g, err)
		}
		if _, err := b.Get("nope"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get missing = %v", err)
		}

		rc, err := b.Publish(ctx, relEvent(1, "acme"), relEvent(2, "beta"), relEvent(3, "acme"),
			Event{ID: "audit-1", Track: TrackPlatform, Type: "audit.checkpoint", Time: t0.Add(-time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		// acme-index: 1, 3; all: four; owners: 2 (the checkpoint has no n,
		// so its filter fails).
		if rc.Queued != 7 || rc.Dropped != 0 || rc.FilterErrors != 1 || rc.Revision != m.Head() {
			t.Fatalf("Receipt = %+v (head %d)", rc, m.Head())
		}
		check := func(b *Bus, id string, want ...string) {
			t.Helper()
			got := subjects(peekAll(t, b, id))
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("%s queue = %q, want %q", id, got, want)
			}
		}
		check(b, "acme-index", "doc:1", "doc:3")
		check(b, "all", "doc:1", "doc:2", "doc:3", "")
		check(b, "owners", "doc:2")
		d := peekAll(t, b, "all")
		if d[0].Seq != 1 || d[3].Seq != 4 || d[3].Event.ID != "audit-1" || !d[3].Event.Time.Equal(t0.Add(-time.Hour)) {
			t.Fatalf("all = %+v", d)
		}
		if !d[0].Event.Time.Equal(t0) || len(d[0].Event.ID) != 30 || string(d[0].Event.Data) != `{"n":1}` {
			t.Fatalf("stamped event = %+v", d[0].Event)
		}
		if d, err := b.Peek("all", 2); err != nil || len(d) != 2 || d[1].Seq != 2 {
			t.Fatalf("Peek 2 = %+v, %v", d, err)
		}
		if _, err := b.Peek("all", 0); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Peek 0 = %v", err)
		}
		if _, err := b.Peek("nope", 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Peek missing = %v", err)
		}

		if err := b.Ack(ctx, "all", 2); err != nil {
			t.Fatal(err)
		}
		check(b, "all", "doc:3", "")
		if st, err := b.Stats("all"); err != nil || st.Queued != 4 || st.Acked != 2 || st.Pending != 2 || st.Dropped != 0 {
			t.Fatalf("Stats = %+v, %v", st, err)
		}
		if err := b.Ack(ctx, "all", 1); err != nil {
			t.Fatalf("acknowledging again = %v", err)
		}
		if err := b.Ack(ctx, "all", 5); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Ack past the queue = %v", err)
		}
		if err := b.Ack(ctx, "nope", 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Ack missing = %v", err)
		}

		// An update changes routing and keeps the queue.
		acme.Tenants = []string{"beta"}
		if err := b.Update(ctx, acme); err != nil {
			t.Fatal(err)
		}
		if err := b.Update(ctx, sub("nope")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Update missing = %v", err)
		}
		if _, err := b.Publish(ctx, relEvent(4, "beta"), relEvent(5, "acme")); err != nil {
			t.Fatal(err)
		}
		check(b, "acme-index", "doc:1", "doc:3", "doc:4")

		// A restart reads back subscriptions, queues and positions.
		m = reopen()
		b = openBus(t, m)
		check(b, "acme-index", "doc:1", "doc:3", "doc:4")
		check(b, "all", "doc:3", "", "doc:4", "doc:5")
		check(b, "owners", "doc:2", "doc:4")
		if st, _ := b.Stats("all"); st.Queued != 6 || st.Acked != 2 {
			t.Fatalf("Stats after restart = %+v", st)
		}
		if err := b.Ack(ctx, "all", 6); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Publish(ctx, relEvent(6, "acme")); err != nil {
			t.Fatal(err)
		}
		if d := peekAll(t, b, "all"); len(d) != 1 || d[0].Seq != 7 {
			t.Fatalf("all after ack and publish = %+v", d)
		}

		// Deleting removes the subscription and every key of its queue.
		if err := b.Delete(ctx, "acme-index"); err != nil {
			t.Fatal(err)
		}
		if err := b.Delete(ctx, "acme-index"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second Delete = %v", err)
		}
		if n := countKeys(t, m, "acme-index"); n != 0 {
			t.Fatalf("%d keys left after Delete", n)
		}
		if _, err := b.Stats("acme-index"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Stats after Delete = %v", err)
		}
		r, _ := m.Snapshot(m.Head())
		if _, ok, _ := r.Get(storage.SpaceRelationships.Key("doc", "x")); !ok {
			t.Fatal("another space's row went")
		}
	})
}

// countKeys counts every key of id in the events space.
func countKeys(t testing.TB, m storage.MVCC, id string) int {
	t.Helper()
	r, err := m.Snapshot(m.Head())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, k := range []string{"s", "n", "a", "c", "q", "d"} {
		if err := r.Scan(storage.SpaceEvents.Range(k, id), func(storage.Item) bool { n++; return true }); err != nil {
			t.Fatal(err)
		}
	}
	return n
}

func TestPublishIsAllOrNothing(t *testing.T) {
	m := memstore.New()
	b := openBus(t, m)
	if err := b.Create(ctx, sub("all")); err != nil {
		t.Fatal(err)
	}
	head := m.Head()
	if _, err := b.Publish(ctx, relEvent(1, ""), Event{Track: TrackAuthz, Type: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Publish with a bad event = %v", err)
	}
	if m.Head() != head {
		t.Fatal("a refused publish committed")
	}
	// Nothing matching writes nothing.
	s := sub("all")
	s.Disabled = true
	if err := b.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	head = m.Head()
	rc, err := b.Publish(ctx, relEvent(1, ""))
	if err != nil || rc.Queued != 0 || rc.Revision != head || m.Head() != head {
		t.Fatalf("Publish to a disabled subscription = %+v, %v (head %d)", rc, err, m.Head())
	}
	if rc, err := b.Publish(ctx); err != nil || rc.Queued != 0 {
		t.Fatalf("empty Publish = %+v, %v", rc, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := b.Publish(cctx, relEvent(1, "")); !errors.Is(err, context.Canceled) {
		t.Fatalf("Publish with a cancelled context = %v", err)
	}
}

func TestQueueBound(t *testing.T) {
	m := memstore.New()
	b := openBus(t, m)
	small := sub("small")
	small.MaxPending = 3
	if err := b.Create(ctx, small); err != nil {
		t.Fatal(err)
	}
	if err := b.Create(ctx, sub("big")); err != nil {
		t.Fatal(err)
	}
	evs := make([]Event, 5)
	for i := range evs {
		evs[i] = relEvent(i, "")
	}
	rc, err := b.Publish(ctx, evs...)
	if err != nil || rc.Queued != 8 || rc.Dropped != 2 {
		t.Fatalf("Receipt = %+v, %v", rc, err)
	}
	if got := subjects(peekAll(t, b, "small")); fmt.Sprint(got) != "[doc:0 doc:1 doc:2]" {
		t.Fatalf("small = %v", got)
	}
	if st, _ := b.Stats("small"); st.Queued != 3 || st.Dropped != 2 || st.Pending != 3 {
		t.Fatalf("Stats = %+v", st)
	}
	if err := b.Ack(ctx, "small", 2); err != nil {
		t.Fatal(err)
	}
	rc, _ = b.Publish(ctx, relEvent(5, ""), relEvent(6, ""), relEvent(7, ""))
	if rc.Dropped != 1 {
		t.Fatalf("Receipt after ack = %+v", rc)
	}
	d := peekAll(t, b, "small")
	if fmt.Sprint(subjects(d)) != "[doc:2 doc:5 doc:6]" || d[1].Seq != 4 {
		t.Fatalf("small after ack = %+v", d)
	}
	if st, _ := b.Stats("small"); st.Dropped != 3 {
		t.Fatalf("dropped = %+v", st)
	}
	if st, _ := b.Stats("big"); st.Pending != 8 || st.Dropped != 0 {
		t.Fatalf("big = %+v", st)
	}
	// Lowering the bound keeps what is queued and drops new events.
	small.MaxPending = 1
	if err := b.Update(ctx, small); err != nil {
		t.Fatal(err)
	}
	if rc, _ := b.Publish(ctx, relEvent(8, "")); rc.Dropped != 1 || len(peekAll(t, b, "small")) != 3 {
		t.Fatalf("after lowering the bound = %+v", rc)
	}
}

func TestAckInChunks(t *testing.T) {
	m := memstore.New()
	b := openBus(t, m)
	if err := b.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	evs := make([]Event, 2500)
	for i := range evs {
		evs[i] = relEvent(i, "")
	}
	if _, err := b.Publish(ctx, evs...); err != nil {
		t.Fatal(err)
	}
	head := m.Head()
	if err := b.Ack(ctx, "s", 2400); err != nil {
		t.Fatal(err)
	}
	if m.Head() != head+3 {
		t.Fatalf("acknowledging 2,400 took %d commits, want 3", m.Head()-head)
	}
	d := peekAll(t, b, "s")
	if len(d) != 100 || d[0].Seq != 2401 || d[0].Event.Subject != "doc:2400" {
		t.Fatalf("left = %d from %+v", len(d), d[0])
	}
	r, _ := m.Snapshot(m.Head())
	n := 0
	_ = r.Scan(storage.SpaceEvents.Range("q", "s"), func(storage.Item) bool { n++; return true })
	if n != 100 {
		t.Fatalf("%d queue entries stored, want 100", n)
	}
}

// Two buses over one store, as two replicas or an old and a new leader:
// concurrent publishers keep every queue gapless and in publish order,
// and concurrent consumers acknowledge without losing a position.
func TestConcurrentBuses(t *testing.T) {
	m := memstore.New()
	b1, b2 := openBus(t, m), openBus(t, m)
	for _, id := range []string{"a", "b", "c"} {
		s := sub(id)
		if id == "b" {
			s.Filter = `data.p == 1`
		}
		if err := b1.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	const publishers, each = 4, 150
	var wg sync.WaitGroup
	for p := range publishers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := []*Bus{b1, b2}[p%2]
			for i := 0; i < each; i += 3 {
				var evs []Event
				for j := i; j < i+3 && j < each; j++ {
					evs = append(evs, Event{Track: TrackAgents, Type: "call.done", Subject: fmt.Sprintf("%d/%d", p, j),
						Data: json.RawMessage(fmt.Sprintf(`{"p":%d,"i":%d}`, p, j))})
				}
				if _, err := b.Publish(ctx, evs...); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	// A consumer on each bus acknowledges queue a as it fills.
	stop := make(chan struct{})
	var cwg sync.WaitGroup
	for _, b := range []*Bus{b1, b2} {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				d, err := b.Peek("a", 7)
				if err != nil {
					t.Error(err)
					return
				}
				if len(d) > 0 {
					if err := b.Ack(ctx, "a", d[len(d)-1].Seq); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	cwg.Wait()

	verify := func(id string, want int) {
		t.Helper()
		d := peekAll(t, b2, id)
		st, _ := b2.Stats(id)
		if int(st.Queued) != want || st.Dropped != 0 {
			t.Fatalf("%s: %+v, want %d queued", id, st, want)
		}
		last := map[string]int{}
		for i, x := range d {
			if x.Seq != st.Acked+uint64(i)+1 {
				t.Fatalf("%s: entry %d has seq %d", id, i, x.Seq)
			}
			var p, n int
			fmt.Sscanf(x.Event.Subject, "%d/%d", &p, &n)
			k := fmt.Sprint(p)
			if prev, ok := last[k]; ok && n <= prev {
				t.Fatalf("%s: publisher %d's %d after %d", id, p, n, prev)
			}
			last[k] = n
		}
	}
	verify("a", publishers*each)
	verify("b", each)
	verify("c", publishers*each)
	if d := peekAll(t, b1, "c"); len(d) != publishers*each {
		t.Fatalf("c holds %d", len(d))
	}
	// Drain a: everything was handed out once, in order.
	if err := b1.Ack(ctx, "a", publishers*each); err != nil {
		t.Fatal(err)
	}
	if st, _ := b1.Stats("a"); st.Pending != 0 || st.Acked != publishers*each {
		t.Fatalf("a = %+v", st)
	}
}

// A bus whose routing is cached sees a change another bus committed
// before it publishes: the publish's commit is conditioned on the
// subscription set's version.
func TestRoutingFollowsOtherWriters(t *testing.T) {
	m := memstore.New()
	b1, b2 := openBus(t, m), openBus(t, m)
	s := sub("s")
	s.Types = []string{"a.b"}
	if err := b1.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, err := b2.Publish(ctx, Event{Track: TrackAuthz, Type: "a.b"}); err != nil {
		t.Fatal(err)
	}
	s.Types = []string{"c.d"}
	if err := b1.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if rc, err := b2.Publish(ctx, Event{Track: TrackAuthz, Type: "a.b"}, Event{Track: TrackAuthz, Type: "c.d", Subject: "new"}); err != nil || rc.Queued != 1 {
		t.Fatalf("Publish after another bus's update = %+v, %v", rc, err)
	}
	if got := subjects(peekAll(t, b2, "s")); fmt.Sprint(got) != "[ new]" {
		t.Fatalf("queue = %q", got)
	}
	if err := b1.Delete(ctx, "s"); err != nil {
		t.Fatal(err)
	}
	if rc, err := b2.Publish(ctx, Event{Track: TrackAuthz, Type: "c.d"}); err != nil || rc.Queued != 0 {
		t.Fatalf("Publish after another bus's delete = %+v, %v", rc, err)
	}
	if err := b2.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	if _, err := b1.Get("s"); err != nil {
		t.Fatalf("Get through the other bus = %v", err)
	}
	// An unchanged version keeps the compiled routing.
	r, _ := m.Snapshot(m.Head())
	rt1, _ := b1.current(r)
	rt2, _ := b1.current(r)
	if rt1 != rt2 {
		t.Fatal("routing compiled again without a change")
	}
}

// A publish racing subscription changes on another bus never queues an
// event for a subscription that was deleted before the publish committed,
// and a recreated subscription's queue starts afresh.
func TestPublishRacesSubscriptionChanges(t *testing.T) {
	m := memstore.New()
	b1, b2 := openBus(t, m), openBus(t, m)
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			if _, err := b1.Publish(ctx, relEvent(i, "")); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for round := 0; round < 50; round++ {
		if err := b2.Create(ctx, sub("s")); err != nil {
			t.Fatal(err)
		}
		if err := b2.Delete(ctx, "s"); err != nil {
			t.Fatal(err)
		}
		if n := countKeys(t, m, "s"); n != 0 {
			t.Fatalf("round %d: %d keys left after Delete", round, n)
		}
	}
	if err := b2.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	if err := b2.Wait(ctx, "s", 2); err != nil {
		t.Fatal(err)
	}
	close(done)
	wg.Wait()
	d := peekAll(t, b2, "s")
	if len(d) < 3 || d[0].Seq != 1 {
		t.Fatalf("recreated queue = %d entries from %+v", len(d), d[0])
	}
	for i := 1; i < len(d); i++ {
		var a, c int
		fmt.Sscanf(d[i-1].Event.Subject, "doc:%d", &a)
		fmt.Sscanf(d[i].Event.Subject, "doc:%d", &c)
		if d[i].Seq != d[i-1].Seq+1 || c != a+1 {
			t.Fatalf("entry %d: seq %d doc %d after seq %d doc %d", i, d[i].Seq, c, d[i-1].Seq, a)
		}
	}
}

// What a crash between a subscription's deletion and the removal of its
// queue leaves is removed by Open, or by Create of the same ID.
func TestSweepAfterInterruptedDelete(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC) {
		b := openBus(t, m)
		for _, id := range []string{"gone", "kept", "reused"} {
			if err := b.Create(ctx, sub(id)); err != nil {
				t.Fatal(err)
			}
		}
		evs := make([]Event, 2100)
		for i := range evs {
			evs[i] = relEvent(i, "")
		}
		if _, err := b.Publish(ctx, evs...); err != nil {
			t.Fatal(err)
		}
		// The deletion's first commit only, as a crash would leave it; for
		// "gone" also leave its counters, as an older layout might.
		var batch storage.Batch
		batch.Delete(subKey("gone")).Delete(subKey("reused")).Delete(nextKey("reused")).Delete(ackKey("reused"))
		batch.Put(versionKey, u64(99))
		if _, err := m.Commit(&batch); err != nil {
			t.Fatal(err)
		}
		m = reopen()
		b = openBus(t, m)
		if n := countKeys(t, m, "gone"); n != 0 {
			t.Fatalf("gone: %d keys left after Open", n)
		}
		if n := countKeys(t, m, "reused"); n != 0 {
			t.Fatalf("reused: %d keys left after Open", n)
		}
		if st, _ := b.Stats("kept"); st.Pending != 2100 {
			t.Fatalf("kept = %+v", st)
		}
		// Leave entries again, then Create the same ID: it starts empty.
		batch.Reset()
		for i := uint64(1); i <= 5; i++ {
			batch.Put(queueKey("reused", i), []byte("{}"))
		}
		if _, err := m.Commit(&batch); err != nil {
			t.Fatal(err)
		}
		if err := b.Create(ctx, sub("reused")); err != nil {
			t.Fatal(err)
		}
		if d := peekAll(t, b, "reused"); len(d) != 0 {
			t.Fatalf("recreated queue holds %d", len(d))
		}
		if _, err := b.Publish(ctx, relEvent(1, "")); err != nil {
			t.Fatal(err)
		}
		if d := peekAll(t, b, "reused"); len(d) != 1 || d[0].Seq != 1 {
			t.Fatalf("recreated queue = %+v", d)
		}
	})
}

func TestCorruptRecords(t *testing.T) {
	put := func(m storage.MVCC, k, v []byte) {
		t.Helper()
		var b storage.Batch
		if _, err := m.Commit(b.Put(k, v).Put(versionKey, u64(uint64(m.Head())+1000))); err != nil {
			t.Fatal(err)
		}
	}
	del := func(m storage.MVCC, k []byte) {
		t.Helper()
		var b storage.Batch
		if _, err := m.Commit(b.Delete(k)); err != nil {
			t.Fatal(err)
		}
	}
	setup := func() (storage.MVCC, *Bus) {
		m := memstore.New()
		b := openBus(t, m)
		if err := b.Create(ctx, sub("s")); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Publish(ctx, relEvent(1, ""), relEvent(2, ""), relEvent(3, "")); err != nil {
			t.Fatal(err)
		}
		return m, b
	}
	for name, damage := range map[string]func(storage.MVCC){
		"not json": func(m storage.MVCC) { put(m, subKey("s"), []byte("{")) },
		"unknown field": func(m storage.MVCC) {
			put(m, subKey("s"), []byte(`{"id":"s","endpoint":"https://x.example.com/","x":1}`))
		},
		"trailing": func(m storage.MVCC) { put(m, subKey("s"), []byte(`{"id":"s","endpoint":"https://x.example.com/"} {}`)) },
		"wrong id": func(m storage.MVCC) { put(m, subKey("s"), []byte(`{"id":"t","endpoint":"https://x.example.com/"}`)) },
		"invalid":  func(m storage.MVCC) { put(m, subKey("s"), []byte(`{"id":"s","endpoint":"ftp://x.example.com/"}`)) },
		"bad filter": func(m storage.MVCC) {
			put(m, subKey("s"), []byte(`{"id":"s","endpoint":"https://x.example.com/","filter":"1"}`))
		},
		"bad key":        func(m storage.MVCC) { put(m, append(storage.SpaceEvents.Key("s"), 'x'), []byte(`{}`)) },
		"key with extra": func(m storage.MVCC) { put(m, append(subKey("s"), 'x'), []byte(`{}`)) },
	} {
		m, _ := setup()
		damage(m)
		if _, err := Open(m, Options{}); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: Open = %v, want ErrCorrupt", name, err)
		}
	}

	m, b := setup()
	del(m, nextKey("s"))
	if _, err := b.Publish(ctx, relEvent(4, "")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Publish without counters = %v", err)
	}
	if _, err := b.Peek("s", 1); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Peek without counters = %v", err)
	}
	m, b = setup()
	del(m, ackKey("s"))
	if _, err := b.Stats("s"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Stats without position = %v", err)
	}
	m, b = setup()
	var bt storage.Batch
	if _, err := m.Commit(bt.Put(ackKey("s"), u64(9))); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Stats("s"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Stats with a position past the queue = %v", err)
	}
	m, b = setup()
	bt.Reset()
	if _, err := m.Commit(bt.Put(queueKey("s", 2), []byte(`{"id":"x"}`))); err != nil {
		t.Fatal(err)
	}
	if d, err := b.Peek("s", 1); err != nil || len(d) != 1 {
		t.Errorf("Peek before the damaged entry = %v, %v", d, err)
	}
	if _, err := b.Peek("s", 3); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Peek over a damaged entry = %v", err)
	}
	m, b = setup()
	del(m, queueKey("s", 2))
	if _, err := b.Peek("s", 3); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Peek over a missing entry = %v", err)
	}
	m, b = setup()
	del(m, queueKey("s", 3))
	if _, err := b.Peek("s", 3); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Peek with the last entry missing = %v", err)
	}
	_ = m

	for _, k := range [][]byte{
		{}, {byte(storage.SpaceAudit)}, storage.SpaceEvents.Key("v", "x"), storage.SpaceEvents.Key("z", "x"),
		storage.SpaceEvents.Key("q", "x"), append(nextKey("x"), 1), {byte(storage.SpaceEvents), 'q'},
		append(storage.SpaceEvents.Key("q"), 'x'),
	} {
		if _, _, _, err := parseKey(k); !errors.Is(err, ErrCorrupt) {
			t.Errorf("parseKey(%q) = %v", k, err)
		}
	}
}

func TestWait(t *testing.T) {
	m := memstore.New()
	b := openBus(t, m)
	if err := b.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- b.Wait(ctx, "s", 0) }()
	// Commits that do not touch the queue do not end the wait.
	var other storage.Batch
	if _, err := m.Commit(other.Put(storage.SpacePins.Key("x"), nil)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		t.Fatalf("Wait returned %v before anything was queued", err)
	case <-time.After(20 * time.Millisecond):
	}
	if _, err := b.Publish(ctx, relEvent(1, "")); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if err := b.Wait(ctx, "s", 0); err != nil {
		t.Fatalf("Wait with an event queued = %v", err)
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if err := b.Wait(tctx, "s", 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait past the queue = %v", err)
	}
	if err := b.Wait(ctx, "nope", 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Wait on a missing subscription = %v", err)
	}
}

func TestMaxSubscriptions(t *testing.T) {
	m := memstore.New()
	b := openBus(t, m)
	for i := range MaxSubscriptions {
		if err := b.Create(ctx, sub(fmt.Sprintf("s%04d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Create(ctx, sub("one-more")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Create past the limit = %v", err)
	}
	if err := b.Delete(ctx, "s0000"); err != nil {
		t.Fatal(err)
	}
	if err := b.Create(ctx, sub("one-more")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get("s0999"); err != nil {
		t.Fatal(err)
	}
}

func TestClosedStore(t *testing.T) {
	m := memstore.New()
	b := openBus(t, m)
	if err := b.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if _, err := b.Publish(ctx, relEvent(1, "")); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Publish = %v", err)
	}
	if err := b.Create(ctx, sub("t")); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Create = %v", err)
	}
	if _, err := b.List(); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("List = %v", err)
	}
	if _, err := Open(m, Options{}); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Open = %v", err)
	}
}

// Changing one subscription compiles only that one again.
func TestRoutingReusesUnchangedMatchers(t *testing.T) {
	m := memstore.New()
	b := openBus(t, m)
	for _, id := range []string{"a", "b", "c"} {
		s := sub(id)
		s.Filter = `data.n > 0`
		if err := b.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	r0, _ := m.Snapshot(m.Head())
	before, err := b.current(r0)
	if err != nil || len(before.matchers) != 3 {
		t.Fatalf("routing = %+v, %v", before, err)
	}
	s := sub("b")
	s.Types = []string{"x.y"}
	if err := b.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	r, _ := m.Snapshot(m.Head())
	after, err := b.current(r)
	if err != nil {
		t.Fatal(err)
	}
	if after == before || after.matchers[0] != before.matchers[0] || after.matchers[2] != before.matchers[2] {
		t.Fatal("unchanged subscriptions were compiled again")
	}
	if after.matchers[1] == before.matchers[1] || after.matchers[1].sub.Types[0] != "x.y" {
		t.Fatal("the changed subscription kept its old matcher")
	}
	// A fresh bus over the same store compiles the same routing.
	b2 := openBus(t, m)
	l1, _ := b.List()
	l2, _ := b2.List()
	if fmt.Sprint(l1) != fmt.Sprint(l2) {
		t.Fatalf("List = %v and %v", l1, l2)
	}
}
