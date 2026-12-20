package events

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

func deadSeqs(t testing.TB, b *Bus, id string) []uint64 {
	t.Helper()
	ds, err := b.DeadLetters(id, 0, chunk)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]uint64, len(ds))
	for i, d := range ds {
		out[i] = d.Seq
	}
	return out
}

func eqSeqs(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDeadLetterLifecycle(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC) {
		b := openBus(t, m)
		if err := b.Create(ctx, sub("s")); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 5; i++ {
			if _, err := b.Publish(ctx, relEvent(i, "")); err != nil {
				t.Fatal(err)
			}
		}
		head := peekAll(t, b, "s")

		// Only the head of the queue can be dead-lettered.
		if _, err := b.DeadLetter(ctx, "s", 2, DeadLetterInfo{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("DeadLetter of entry 2 before 1 = %v, want ErrInvalid", err)
		}
		if _, err := b.DeadLetter(ctx, "s", 9, DeadLetterInfo{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("DeadLetter past the queue = %v, want ErrInvalid", err)
		}
		long := strings.Repeat("x", MaxDeadLetterError+10)
		moved, err := b.DeadLetter(ctx, "s", 1, DeadLetterInfo{Attempts: 8, Status: 503, Error: long})
		if err != nil || !moved {
			t.Fatalf("DeadLetter(1) = %v, %v", moved, err)
		}
		// Moving it again, as a second consumer would, does nothing.
		if moved, err := b.DeadLetter(ctx, "s", 1, DeadLetterInfo{}); err != nil || moved {
			t.Fatalf("second DeadLetter(1) = %v, %v; want false, nil", moved, err)
		}
		if err := b.Ack(ctx, "s", 2); err != nil {
			t.Fatal(err)
		}
		if moved, err := b.DeadLetter(ctx, "s", 3, DeadLetterInfo{Attempts: 1, Status: 400, Error: "the receiver answered 400"}); err != nil || !moved {
			t.Fatalf("DeadLetter(3) = %v, %v", moved, err)
		}

		m = reopen()
		b = openBus(t, m)
		st, err := b.Stats("s")
		if err != nil {
			t.Fatal(err)
		}
		if st.Acked != 3 || st.Pending != 2 || st.DeadLetters != 2 || st.DeadDiscarded != 0 {
			t.Fatalf("stats after dead letters = %+v", st)
		}
		ds, err := b.DeadLetters("s", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(ds) != 2 || ds[0].Seq != 1 || ds[1].Seq != 3 {
			t.Fatalf("dead letters = %+v", ds)
		}
		if ds[0].Event.ID != head[0].Event.ID || ds[0].Attempts != 8 || ds[0].Status != 503 ||
			len(ds[0].Error) != MaxDeadLetterError || !ds[0].FailedAt.Equal(t0) {
			t.Fatalf("dead letter 1 = %+v", ds[0])
		}
		if ds, err := b.DeadLetters("s", 1, 10); err != nil || len(ds) != 1 || ds[0].Seq != 3 {
			t.Fatalf("dead letters after 1 = %+v, %v", ds, err)
		}
		if ds, err := b.DeadLetters("s", 0, 1); err != nil || len(ds) != 1 || ds[0].Seq != 1 {
			t.Fatalf("one dead letter = %+v, %v", ds, err)
		}
		if ds, err := b.DeadLetters("s", ^uint64(0), 1); err != nil || len(ds) != 0 {
			t.Fatalf("dead letters after the last number = %+v, %v", ds, err)
		}
		if _, err := b.DeadLetters("s", 0, 0); !errors.Is(err, ErrInvalid) {
			t.Fatalf("DeadLetters limit 0 = %v", err)
		}
		if _, err := b.DeadLetters("nope", 0, 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("DeadLetters of a missing subscription = %v", err)
		}

		// Replay puts them at the end of the queue with new numbers and
		// the same event IDs; a number that is no dead letter is skipped.
		n, err := b.Replay(ctx, "s", 3, 1, 2, 3)
		if err != nil || n != 2 {
			t.Fatalf("Replay = %d, %v", n, err)
		}
		q := peekAll(t, b, "s")
		if got := subjects(q); strings.Join(got, ",") != "doc:4,doc:5,doc:1,doc:3" {
			t.Fatalf("queue after replay = %v", got)
		}
		if q[2].Seq != 6 || q[2].Event.ID != head[0].Event.ID || q[3].Seq != 7 {
			t.Fatalf("replayed deliveries = %+v", q[2:])
		}
		if st, _ := b.Stats("s"); st.DeadLetters != 0 || st.Queued != 7 {
			t.Fatalf("stats after replay = %+v", st)
		}
		if n, err := b.Replay(ctx, "s", 1); err != nil || n != 0 {
			t.Fatalf("Replay of nothing = %d, %v", n, err)
		}
	})
}

func TestReplayStopsAtTheQueueBound(t *testing.T) {
	b := openBus(t, memstore.New())
	s := sub("s")
	s.MaxPending = 3
	if err := b.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := b.Publish(ctx, relEvent(i, "")); err != nil {
			t.Fatal(err)
		}
	}
	for seq := uint64(1); seq <= 3; seq++ {
		if _, err := b.DeadLetter(ctx, "s", seq, DeadLetterInfo{Error: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Publish(ctx, relEvent(4, ""), relEvent(5, "")); err != nil {
		t.Fatal(err)
	}
	n, err := b.ReplayAll(ctx, "s")
	if err != nil || n != 1 {
		t.Fatalf("ReplayAll into a queue with room for one = %d, %v", n, err)
	}
	if got := deadSeqs(t, b, "s"); !eqSeqs(got, []uint64{2, 3}) {
		t.Fatalf("dead letters left = %v", got)
	}
	if err := b.Ack(ctx, "s", 6); err != nil {
		t.Fatal(err)
	}
	if n, err := b.ReplayAll(ctx, "s"); err != nil || n != 2 {
		t.Fatalf("ReplayAll with room = %d, %v", n, err)
	}
	if got := deadSeqs(t, b, "s"); len(got) != 0 {
		t.Fatalf("dead letters left = %v", got)
	}
	if n, err := b.ReplayAll(ctx, "s"); err != nil || n != 0 {
		t.Fatalf("ReplayAll of none = %d, %v", n, err)
	}
}

func TestReplayAllInChunks(t *testing.T) {
	b := openBus(t, memstore.New())
	if err := b.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	const n = chunk + 5
	evs := make([]Event, n)
	for i := range evs {
		evs[i] = relEvent(i, "")
	}
	if _, err := b.Publish(ctx, evs...); err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= n; seq++ {
		if _, err := b.DeadLetter(ctx, "s", seq, DeadLetterInfo{}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := b.ReplayAll(ctx, "s"); err != nil || got != n {
		t.Fatalf("ReplayAll = %d, %v", got, err)
	}
	if st, _ := b.Stats("s"); st.Pending != n || st.DeadLetters != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestDiscardAndArguments(t *testing.T) {
	b := openBus(t, memstore.New())
	if err := b.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Publish(ctx, relEvent(1, ""), relEvent(2, ""), relEvent(3, "")); err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= 3; seq++ {
		if _, err := b.DeadLetter(ctx, "s", seq, DeadLetterInfo{}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := b.Discard(ctx, "s", 2, 2, 7); err != nil || n != 1 {
		t.Fatalf("Discard = %d, %v", n, err)
	}
	if n, err := b.Discard(ctx, "s", 7); err != nil || n != 0 {
		t.Fatalf("Discard of nothing = %d, %v", n, err)
	}
	if got := deadSeqs(t, b, "s"); !eqSeqs(got, []uint64{1, 3}) {
		t.Fatalf("dead letters = %v", got)
	}
	if st, _ := b.Stats("s"); st.DeadLetters != 2 {
		t.Fatalf("stats = %+v", st)
	}
	tooMany := make([]uint64, chunk+1)
	for _, call := range []func() error{
		func() error { _, err := b.Replay(ctx, "s"); return err },
		func() error { _, err := b.Replay(ctx, "s", tooMany...); return err },
		func() error { _, err := b.Discard(ctx, "s"); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalid) {
			t.Errorf("bad sequence numbers = %v, want ErrInvalid", err)
		}
	}
	for _, call := range []func() error{
		func() error { _, err := b.Replay(ctx, "nope", 1); return err },
		func() error { _, err := b.Discard(ctx, "nope", 1); return err },
		func() error { _, err := b.DeadLetter(ctx, "nope", 1, DeadLetterInfo{}); return err },
		func() error { _, err := b.ReplayAll(ctx, "nope"); return err },
	} {
		if err := call(); !errors.Is(err, ErrNotFound) {
			t.Errorf("missing subscription = %v, want ErrNotFound", err)
		}
	}
}

func TestDeadLetterBound(t *testing.T) {
	old := maxDeadLetters
	maxDeadLetters = 3
	t.Cleanup(func() { maxDeadLetters = old })
	b := openBus(t, memstore.New())
	if err := b.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if _, err := b.Publish(ctx, relEvent(i, "")); err != nil {
			t.Fatal(err)
		}
		if _, err := b.DeadLetter(ctx, "s", uint64(i), DeadLetterInfo{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := deadSeqs(t, b, "s"); !eqSeqs(got, []uint64{3, 4, 5}) {
		t.Fatalf("dead letters = %v", got)
	}
	if st, _ := b.Stats("s"); st.DeadLetters != 3 || st.DeadDiscarded != 2 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestDeadLettersGoWithTheSubscription(t *testing.T) {
	stores(t, func(t *testing.T, m storage.MVCC, reopen func() storage.MVCC) {
		b := openBus(t, m)
		if err := b.Create(ctx, sub("s")); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Publish(ctx, relEvent(1, ""), relEvent(2, "")); err != nil {
			t.Fatal(err)
		}
		if _, err := b.DeadLetter(ctx, "s", 1, DeadLetterInfo{}); err != nil {
			t.Fatal(err)
		}
		if err := b.Delete(ctx, "s"); err != nil {
			t.Fatal(err)
		}
		if n := countKeys(t, m, "s"); n != 0 {
			t.Fatalf("%d keys left after Delete", n)
		}
		// A crash between the deletion and the sweep leaves dead letters
		// and counters; Open removes them, and a new subscription with
		// the ID starts without them.
		var batch storage.Batch
		batch.Put(deadKey("s", 1), []byte(`{}`)).Put(deadCountKey("s"), nextValue(1, 0))
		if _, err := m.Commit(&batch); err != nil {
			t.Fatal(err)
		}
		m = reopen()
		b = openBus(t, m)
		if n := countKeys(t, m, "s"); n != 0 {
			t.Fatalf("%d keys left after Open", n)
		}
		if _, err := m.Commit(&batch); err != nil {
			t.Fatal(err)
		}
		if err := b.Create(ctx, sub("s")); err != nil {
			t.Fatal(err)
		}
		if st, err := b.Stats("s"); err != nil || st.DeadLetters != 0 {
			t.Fatalf("new subscription stats = %+v, %v", st, err)
		}
		if got := deadSeqs(t, b, "s"); len(got) != 0 {
			t.Fatalf("new subscription has dead letters %v", got)
		}
	})
}

func TestConcurrentDeadLetter(t *testing.T) {
	m := memstore.New()
	b1, b2 := openBus(t, m), openBus(t, m)
	if err := b1.Create(ctx, sub("s")); err != nil {
		t.Fatal(err)
	}
	const n = 50
	for i := 1; i <= n; i++ {
		if _, err := b1.Publish(ctx, relEvent(i, "")); err != nil {
			t.Fatal(err)
		}
	}
	// Two consumers, one per bus, give up on every event at once: each
	// becomes one dead letter.
	var wg sync.WaitGroup
	var mu sync.Mutex
	moves := 0
	for _, b := range []*Bus{b1, b2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seq := uint64(1); seq <= n; seq++ {
				moved, err := b.DeadLetter(ctx, "s", seq, DeadLetterInfo{})
				if err != nil {
					t.Error(err)
					return
				}
				if moved {
					mu.Lock()
					moves++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if moves != n {
		t.Fatalf("%d moves, want %d", moves, n)
	}
	if st, _ := b1.Stats("s"); st.DeadLetters != n || st.Pending != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestCorruptDeadLetters(t *testing.T) {
	setup := func() (storage.MVCC, *Bus) {
		m := memstore.New()
		b := openBus(t, m)
		if err := b.Create(ctx, sub("s")); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Publish(ctx, relEvent(1, ""), relEvent(2, "")); err != nil {
			t.Fatal(err)
		}
		if _, err := b.DeadLetter(ctx, "s", 1, DeadLetterInfo{}); err != nil {
			t.Fatal(err)
		}
		return m, b
	}
	put := func(m storage.MVCC, k, v []byte) {
		t.Helper()
		var batch storage.Batch
		if _, err := m.Commit(batch.Put(k, v)); err != nil {
			t.Fatal(err)
		}
	}
	good := func(m storage.MVCC) []byte {
		r, err := m.Snapshot(m.Head())
		if err != nil {
			t.Fatal(err)
		}
		it, _, _ := r.Get(deadKey("s", 1))
		return it.Value
	}
	for name, damage := range map[string]func(storage.MVCC){
		"not json":      func(m storage.MVCC) { put(m, deadKey("s", 1), []byte("{")) },
		"unknown field": func(m storage.MVCC) { put(m, deadKey("s", 1), []byte(`{"seq":1,"x":1}`)) },
		"wrong seq":     func(m storage.MVCC) { put(m, deadKey("s", 5), good(m)) },
		"bad event":     func(m storage.MVCC) { put(m, deadKey("s", 1), []byte(`{"seq":1,"event":{"id":"x"}}`)) },
	} {
		m, b := setup()
		damage(m)
		if _, err := b.DeadLetters("s", 0, 10); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: DeadLetters = %v, want ErrCorrupt", name, err)
		}
	}

	m, b := setup()
	put(m, deadCountKey("s"), []byte{1})
	if _, err := b.Stats("s"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Stats with short counters = %v", err)
	}
	if _, err := b.DeadLetter(ctx, "s", 2, DeadLetterInfo{}); !errors.Is(err, ErrCorrupt) {
		t.Errorf("DeadLetter with short counters = %v", err)
	}
	if _, err := b.Replay(ctx, "s", 1); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Replay with short counters = %v", err)
	}
	if _, err := b.Discard(ctx, "s", 1); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Discard with short counters = %v", err)
	}
	m, b = setup()
	put(m, deadCountKey("s"), nextValue(0, 0))
	if _, err := b.Replay(ctx, "s", 1); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Replay of an uncounted dead letter = %v", err)
	}
	if _, err := b.Discard(ctx, "s", 1); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Discard of an uncounted dead letter = %v", err)
	}
	m, b = setup()
	put(m, deadKey("s", 1), []byte("{"))
	if _, err := b.Replay(ctx, "s", 1); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Replay of a damaged dead letter = %v", err)
	}
	// The bound is reached with the counters saying so but no dead letter
	// stored.
	old := maxDeadLetters
	maxDeadLetters = 1
	t.Cleanup(func() { maxDeadLetters = old })
	m, b = setup()
	var batch storage.Batch
	if _, err := m.Commit(batch.Delete(deadKey("s", 1))); err != nil {
		t.Fatal(err)
	}
	if _, err := b.DeadLetter(ctx, "s", 2, DeadLetterInfo{}); !errors.Is(err, ErrCorrupt) {
		t.Errorf("DeadLetter at a bound with nothing held = %v", err)
	}
	m, b = setup()
	batch.Reset()
	if _, err := m.Commit(batch.Delete(queueKey("s", 2))); err != nil {
		t.Fatal(err)
	}
	if _, err := b.DeadLetter(ctx, "s", 2, DeadLetterInfo{}); !errors.Is(err, ErrCorrupt) {
		t.Errorf("DeadLetter of a missing entry = %v", err)
	}
	m, b = setup()
	put(m, queueKey("s", 2), []byte("{"))
	if _, err := b.DeadLetter(ctx, "s", 2, DeadLetterInfo{}); !errors.Is(err, ErrCorrupt) {
		t.Errorf("DeadLetter of a damaged entry = %v", err)
	}
	for _, k := range [][]byte{storage.SpaceEvents.Key("d", "x"), append(deadCountKey("x"), 1)} {
		if _, _, _, err := parseKey(k); !errors.Is(err, ErrCorrupt) {
			t.Errorf("parseKey(%q) = %v", k, err)
		}
	}
	if _, err := decodeDead(storage.Item{Key: []byte("x")}, "s"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("decodeDead of a bad key = %v", err)
	}
}
