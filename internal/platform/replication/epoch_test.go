package replication

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

func put(t testing.TB, m storage.MVCC, k, v string) storage.Revision {
	t.Helper()
	var b storage.Batch
	b.Put([]byte(k), []byte(v))
	rev, err := m.Commit(&b)
	if err != nil {
		t.Fatalf("put %s: %v", k, err)
	}
	return rev
}

func puts(t testing.TB, m storage.MVCC, prefix string, n int) {
	t.Helper()
	for i := range n {
		put(t, m, fmt.Sprintf("%s/%03d", prefix, i), prefix)
	}
}

func TestEpochsEncoding(t *testing.T) {
	e := Epochs{{Epoch: 1, Base: 10, ID: 0xdead}, {Epoch: 3, Base: 10, ID: 1}, {Epoch: 4, Base: 900, ID: 1<<64 - 1}}
	got, err := parseEpochs(appendEpochs(nil, e))
	if err != nil || len(got) != 3 || got[0] != e[0] || got[1] != e[1] || got[2] != e[2] {
		t.Fatalf("round trip: %v, %v", got, err)
	}
	if got, err := parseEpochs(appendEpochs(nil, nil)); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v, %v", got, err)
	}
	if c := (Epochs{}).Current(); c != (EpochStart{}) {
		t.Fatalf("Current of none: %+v", c)
	}
	good := appendEpochs(nil, e)
	for name, p := range map[string][]byte{
		"empty":          nil,
		"version":        append([]byte{2}, good[1:]...),
		"count":          {1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
		"too many":       {1, 9, 1, 1, 1},
		"truncated":      good[:len(good)-1],
		"trailing":       append(append([]byte{}, good...), 0),
		"epoch repeated": appendEpochs(nil, Epochs{{Epoch: 2, Base: 1}, {Epoch: 2, Base: 5}}),
		"epoch zero":     appendEpochs(nil, Epochs{{Epoch: 0, Base: 1}}),
		"base back":      appendEpochs(nil, Epochs{{Epoch: 1, Base: 5}, {Epoch: 2, Base: 4}}),
		"bad varint":     {1, 1, 0x80, 0x80, 0x80},
	} {
		if _, err := parseEpochs(p); err == nil {
			t.Errorf("%s: parsed % x", name, p)
		}
	}
}

func TestEpochsShared(t *testing.T) {
	hist := Epochs{{Epoch: 1, Base: 10, ID: 7}, {Epoch: 2, Base: 25, ID: 8}, {Epoch: 5, Base: 40, ID: 9}}
	for _, c := range []struct {
		name    string
		fe      EpochStart
		rev     storage.Revision
		limited bool
	}{
		{"epoch 0 is shared up to the first promotion", EpochStart{}, 10, true},
		{"a known epoch is shared up to the next", EpochStart{Epoch: 1, Base: 10, ID: 7}, 25, true},
		{"the current epoch is shared whole", EpochStart{Epoch: 5, Base: 40, ID: 9}, 0, false},
		{"same number, another promotion", EpochStart{Epoch: 2, Base: 30, ID: 1}, 25, true},
		{"same number, another base", EpochStart{Epoch: 2, Base: 20, ID: 8}, 20, true},
		{"an epoch this history skipped", EpochStart{Epoch: 3, Base: 33, ID: 2}, 33, true},
		{"an epoch this history skipped, based later", EpochStart{Epoch: 4, Base: 60, ID: 2}, 40, true},
		{"an epoch past this history", EpochStart{Epoch: 6, Base: 50, ID: 2}, 50, true},
	} {
		rev, limited := hist.Shared(c.fe)
		if rev != c.rev || limited != c.limited {
			t.Errorf("%s: Shared(%+v) = %d, %v; want %d, %v", c.name, c.fe, rev, limited, c.rev, c.limited)
		}
	}
	if rev, limited := (Epochs{}).Shared(EpochStart{}); limited || rev != 0 {
		t.Fatalf("never promoted: %d, %v", rev, limited)
	}
}

// Promote numbers each epoch past every one the store has seen, bases it
// on the head and gives it a fresh id; a promotion that races another of
// the same store fails.
func TestPromote(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	if e, err := StoreEpoch(m); err != nil || e != (EpochStart{}) {
		t.Fatalf("new store: %+v, %v", e, err)
	}
	puts(t, m, "a", 5)
	e1, err := Promote(m)
	if err != nil {
		t.Fatal(err)
	}
	if e1.Epoch != 1 || e1.Base != 5 || m.Head() != 6 {
		t.Fatalf("first promotion %+v, head %d", e1, m.Head())
	}
	puts(t, m, "b", 3)
	e2, err := Promote(m)
	if err != nil {
		t.Fatal(err)
	}
	if e2.Epoch != 2 || e2.Base != 9 || e2.ID == e1.ID {
		t.Fatalf("second promotion %+v after %+v", e2, e1)
	}
	snap, _ := m.Snapshot(m.Head())
	hist, err := ReadEpochs(snap)
	if err != nil || len(hist) != 2 || hist[0] != e1 || hist[1] != e2 {
		t.Fatalf("history %+v, %v", hist, err)
	}
	if e, _ := StoreEpoch(m); e != e2 {
		t.Fatalf("StoreEpoch %+v, want %+v", e, e2)
	}

	// A fence marker from a newer epoch numbers the next promotion past it.
	var b storage.Batch
	b.Put(FenceKey, binary.AppendUvarint(nil, 7))
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}
	if e, err := Promote(m); err != nil || e.Epoch != 8 {
		t.Fatalf("promotion past a fence marker: %+v, %v", e, err)
	}

	// Two promotions from one head: the history changed under the second.
	racing := &commitHook{MVCC: m, before: func() {
		if _, err := Promote(m); err != nil {
			t.Error(err)
		}
	}}
	if _, err := Promote(racing); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("racing promotion: %v", err)
	}
	if e, _ := StoreEpoch(m); e.Epoch != 9 {
		t.Fatalf("after the race, epoch %d", e.Epoch)
	}

	// Damaged records and a closed store fail.
	for name, kv := range map[string][2][]byte{
		"history": {EpochKey, []byte{9}},
		"marker":  {FenceKey, {0x80}},
	} {
		d := memstore.New()
		var b storage.Batch
		b.Put(kv[0], kv[1])
		if _, err := d.Commit(&b); err != nil {
			t.Fatal(err)
		}
		if _, err := Promote(d); err == nil {
			t.Errorf("Promote with a damaged %s", name)
		}
		if _, err := NewFence(d); err == nil {
			t.Errorf("NewFence with a damaged %s", name)
		}
		if name == "history" {
			if _, err := StoreEpoch(d); err == nil {
				t.Errorf("StoreEpoch with a damaged history")
			}
		}
		d.Close()
	}
	closed := memstore.New()
	closed.Close()
	if _, err := Promote(closed); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("Promote on a closed store: %v", err)
	}
	if _, err := NewFence(closed); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("NewFence on a closed store: %v", err)
	}
}

// commitHook runs before ahead of the first commit through it.
type commitHook struct {
	storage.MVCC
	before func()
	ran    bool
}

func (c *commitHook) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	if !c.ran {
		c.ran = true
		c.before()
	}
	return c.MVCC.Commit(b, conds...)
}

// errStore fails its commits and, once broken, its snapshots.
type errStore struct {
	storage.MVCC
	broken bool
}

func (e *errStore) Commit(*storage.Batch, ...storage.Condition) (storage.Revision, error) {
	return 0, errors.New("disk full")
}

func (e *errStore) Snapshot(rev storage.Revision) (storage.Reader, error) {
	if e.broken {
		return nil, errors.New("disk gone")
	}
	return e.MVCC.Snapshot(rev)
}

// A fence passes writes until it sees a newer epoch, then writes its
// marker and refuses every write after it, also after a restart; only
// promotion and fencing write the reserved keys.
func TestFence(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	puts(t, m, "a", 3)
	e1, err := Promote(m)
	if err != nil {
		t.Fatal(err)
	}
	f, err := NewFence(m)
	if err != nil {
		t.Fatal(err)
	}
	s := f.Store()
	if _, ok := s.(storage.Pipeliner); ok {
		t.Fatal("a memory store's fence is not a Pipeliner")
	}
	if f.Epoch() != e1 {
		t.Fatalf("Epoch %+v, want %+v", f.Epoch(), e1)
	}
	put(t, s, "b", "1")
	for _, key := range [][]byte{EpochKey, FenceKey} {
		var b storage.Batch
		b.Put(key, []byte{1})
		if _, err := s.Commit(&b); !errors.Is(err, storage.ErrInvalid) {
			t.Fatalf("write to %q: %v", key, err)
		}
		b.Reset()
		b.Put([]byte("c"), nil)
		if _, err := s.Commit(&b, storage.Condition{Key: key, Kind: storage.MustExist}); !errors.Is(err, storage.ErrInvalid) {
			t.Fatalf("condition on %q: %v", key, err)
		}
	}
	for _, epoch := range []uint64{0, 1} {
		if fenced, err := f.Observe(epoch); fenced || err != nil {
			t.Fatalf("Observe(%d): %v, %v", epoch, fenced, err)
		}
	}
	if _, ok := f.Fenced(); ok {
		t.Fatal("fenced by an epoch not newer")
	}
	head := m.Head()
	if fenced, err := f.Observe(3); !fenced || err != nil {
		t.Fatalf("Observe(3): %v, %v", fenced, err)
	}
	if m.Head() != head+1 {
		t.Fatalf("the fence marker was not written: head %d, was %d", m.Head(), head)
	}
	// Older or equal epochs change nothing more.
	for _, epoch := range []uint64{2, 3} {
		if fenced, err := f.Observe(epoch); !fenced || err != nil || m.Head() != head+1 {
			t.Fatalf("Observe(%d) after fencing: %v, %v, head %d", epoch, fenced, err, m.Head())
		}
	}
	if by, ok := f.Fenced(); !ok || by != 3 {
		t.Fatalf("Fenced %d, %v", by, ok)
	}
	var b storage.Batch
	b.Put([]byte("late"), []byte("write"))
	if _, err := s.Commit(&b); !errors.Is(err, ErrFenced) || !strings.Contains(err.Error(), "fenced by epoch 3") {
		t.Fatalf("write after fencing: %v", err)
	}
	// Reads, compaction and closing go through.
	if s.Head() != m.Head() || s.MinRevision() != m.MinRevision() {
		t.Fatal("head or minimum differ")
	}
	if _, err := s.Snapshot(1); err != nil {
		t.Fatal(err)
	}
	if cs, err := s.Changes(0, 2); err != nil || len(cs) != 2 {
		t.Fatalf("Changes: %d, %v", len(cs), err)
	}
	if err := s.Wait(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.Compact(2); err != nil || m.MinRevision() != 2 {
		t.Fatalf("Compact: %v, min %d", err, m.MinRevision())
	}

	// A leader restarted on the store comes back fenced; one promoted on
	// it again takes an epoch past the fence and is not.
	again, err := NewFence(m)
	if err != nil {
		t.Fatal(err)
	}
	if by, ok := again.Fenced(); !ok || by != 3 {
		t.Fatalf("after a restart: fenced %d, %v", by, ok)
	}
	if _, err := again.Store().Commit(&b); !errors.Is(err, ErrFenced) {
		t.Fatalf("write after a restart: %v", err)
	}
	e4, err := Promote(m)
	if err != nil || e4.Epoch != 4 {
		t.Fatalf("promotion of a fenced store: %+v, %v", e4, err)
	}
	promoted, err := NewFence(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := promoted.Fenced(); ok {
		t.Fatal("a store promoted past its fence is still fenced")
	}
	put(t, promoted.Store(), "new", "leader")

	// A marker that cannot be written still fences the leader in memory.
	broken := &errStore{MVCC: memstore.New()}
	defer broken.Close()
	bf, err := NewFence(broken)
	if err != nil {
		t.Fatal(err)
	}
	if fenced, err := bf.Observe(1); !fenced || err == nil {
		t.Fatalf("Observe on a failing store: %v, %v", fenced, err)
	}
	if _, err := bf.Store().Commit(&b); !errors.Is(err, ErrFenced) {
		t.Fatalf("write after a failed marker: %v", err)
	}
	if err := bf.Store().Close(); err != nil {
		t.Fatal(err)
	}
}

// A disk store's fence pipelines: Enqueue numbers writes until the fence,
// and refuses them after it.
func TestFencePipelines(t *testing.T) {
	d, err := diskstore.Open(t.TempDir(), diskstore.Options{Sync: wal.SyncNever})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f, err := NewFence(d)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := f.Store().(storage.Pipeliner)
	if !ok {
		t.Fatal("a disk store's fence is not a Pipeliner")
	}
	var b storage.Batch
	b.Put([]byte("k"), []byte("v"))
	rev, wait, err := p.Enqueue(&b)
	if err != nil {
		t.Fatal(err)
	}
	if err := wait(); err != nil || rev != 1 {
		t.Fatalf("enqueued %d: %v", rev, err)
	}
	b.Reset()
	b.Put(EpochKey, nil)
	if _, _, err := p.Enqueue(&b); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("enqueue to the history: %v", err)
	}
	if _, err := f.Observe(1); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	b.Put([]byte("k"), []byte("w"))
	if _, _, err := p.Enqueue(&b); !errors.Is(err, ErrFenced) {
		t.Fatalf("enqueue after fencing: %v", err)
	}
}

// switchable serves whichever handler it holds, as a leader address that
// an operator moves to the new leader.
type switchable struct{ h atomic.Pointer[http.Handler] }

func (s *switchable) ServeHTTP(w http.ResponseWriter, r *http.Request) { (*s.h.Load()).ServeHTTP(w, r) }
func (s *switchable) to(h http.Handler)                                { s.h.Store(&h) }

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func fastClient(url string) *Client {
	return &Client{URL: url, Token: token, IdleTimeout: time.Second, MinBackoff: time.Millisecond, MaxBackoff: 20 * time.Millisecond}
}

func newFencedLeader(t *testing.T, m storage.MVCC) (*Fence, http.Handler) {
	t.Helper()
	f, err := NewFence(m)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := newLeader(t, m, ServerOptions{Fence: f, Heartbeat: 10 * time.Millisecond})
	return f, s
}

// TestPromotion runs a leader and two followers, promotes one follower
// while the old leader keeps taking writes that only the other follower
// saw, and checks that the old leader is fenced, that the other follower
// moves to the new leader and replaces its diverged copy with a
// checkpoint, and that the old leader rejoins as a follower the same way.
func TestPromotion(t *testing.T) {
	for _, how := range []string{"fence request", "follower of the new epoch"} {
		t.Run(how, func(t *testing.T) {
			old := memstore.New()
			t.Cleanup(func() { old.Close() })
			oldFence, oldSrv := newFencedLeader(t, old)
			oldStore := oldFence.Store()
			puts(t, oldStore, "before", 20)

			addrA, addrB := &switchable{}, &switchable{}
			addrA.to(oldSrv)
			addrB.to(oldSrv)
			hsA, hsB := httptest.NewServer(addrA), httptest.NewServer(addrB)
			t.Cleanup(hsA.Close)
			t.Cleanup(hsB.Close)

			start := func(url string, store storage.MVCC) *Running {
				t.Helper()
				r, err := NewFollower(fastClient(url), store, memRestoreTo).Start(context.Background(), StartOptions{})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { r.Stop(); r.Follower().Store().Close() })
				return r
			}
			a := start(hsA.URL, memstore.New())
			b := start(hsB.URL, memstore.New())
			head := old.Head()
			waitUntil(t, "both followers at the head", func() bool {
				return a.Follower().Store().Head() == head && b.Follower().Store().Head() == head
			})

			// A stops; the old leader takes writes that only B sees.
			a.Stop()
			puts(t, oldStore, "lost", 5)
			waitUntil(t, "B to apply the lost writes", func() bool { return b.Follower().Store().Head() == old.Head() })

			// A is promoted and serves the new epoch.
			newStore := a.Follower().Store()
			epoch, err := Promote(newStore)
			if err != nil {
				t.Fatal(err)
			}
			if epoch.Epoch != 1 || epoch.Base != head {
				t.Fatalf("promoted to %+v, want epoch 1 after %d", epoch, head)
			}
			newFence, newSrv := newFencedLeader(t, newStore)
			if newFence.Epoch() != epoch {
				t.Fatalf("new leader's epoch %+v", newFence.Epoch())
			}
			put(t, newFence.Store(), "after", "promotion")

			switch how {
			case "fence request":
				hsNew := httptest.NewServer(newSrv)
				t.Cleanup(hsNew.Close)
				st, err := fastClient(hsA.URL).Fence(context.Background(), epoch.Epoch)
				if err != nil || st != (FenceState{Epoch: 0, Fenced: 1}) {
					t.Fatalf("Fence: %+v, %v", st, err)
				}
				// The old leader ends B's open stream and refuses new ones.
				waitUntil(t, "the old leader to end B's stream", func() bool {
					_, err := fastClient(hsB.URL).Stream(context.Background(), b.Follower().Store().Head(), func(Frame) error { return nil })
					return errors.Is(err, ErrStaleLeader)
				})
				// A newer epoch's own fence request is answered by the new leader.
				if st, err := fastClient(hsNew.URL).Fence(context.Background(), 1); err != nil || st != (FenceState{Epoch: 1}) {
					t.Fatalf("fencing the new leader with its own epoch: %+v, %v", st, err)
				}
			case "follower of the new epoch":
				// A follower that has seen epoch 1 reaches the old leader,
				// which fences itself and refuses it.
				fresh := memstore.New()
				t.Cleanup(func() { fresh.Close() })
				newAddr := httptest.NewServer(newSrv)
				t.Cleanup(newAddr.Close)
				if _, err := fastClient(newAddr.URL).Stream(context.Background(), 0, func(f Frame) error {
					if f.Kind == FrameChange {
						if err := Apply(fresh, f.Change); err != nil {
							return err
						}
						if fresh.Head() == newStore.Head() {
							return errStop
						}
					}
					return nil
				}); !errors.Is(err, errStop) {
					t.Fatalf("copying the new leader: %v", err)
				}
				e, _ := StoreEpoch(fresh)
				_, err := fastClient(hsA.URL).stream(context.Background(), fresh.Head(), &e, func(Frame) error { return nil })
				if !errors.Is(err, ErrStaleLeader) {
					t.Fatalf("follower of epoch 1 at the old leader: %v", err)
				}
			}
			if by, ok := oldFence.Fenced(); !ok || by != 1 {
				t.Fatalf("old leader fenced %d, %v", by, ok)
			}
			var w storage.Batch
			w.Put([]byte("stale"), []byte("write"))
			if _, err := oldStore.Commit(&w); !errors.Is(err, ErrFenced) {
				t.Fatalf("old leader took a write: %v", err)
			}
			if _, err := fastClient(hsB.URL).Checkpoint(context.Background(), func(storage.Revision, iter.Seq2[storage.Item, error]) error { return nil }); !errors.Is(err, ErrStaleLeader) {
				t.Fatalf("checkpoint from the old leader: %v", err)
			}

			// B's address moves to the new leader: B's copy holds the lost
			// writes, so it is replaced with a checkpoint and follows on.
			var checkpoints atomic.Int64
			b.Stop()
			addrB.to(newSrv)
			bf := NewFollower(fastClient(hsB.URL), b.Follower().Store(), memRestoreTo)
			bf.OnCheckpoint = func(storage.Revision, time.Duration) { checkpoints.Add(1) }
			rb, err := bf.Start(context.Background(), StartOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { rb.Stop(); rb.Follower().Store().Close() })
			put(t, newFence.Store(), "after", "again")
			waitUntil(t, "B to follow the new leader", func() bool { return bf.Store().Head() == newStore.Head() })
			sameState(t, newStore, bf.Store(), newStore.Head())
			if checkpoints.Load() != 1 {
				t.Fatalf("B took %d checkpoints, want 1", checkpoints.Load())
			}
			if e, _ := StoreEpoch(bf.Store()); e != epoch {
				t.Fatalf("B's epoch %+v", e)
			}
			// The heads B heard from the old leader are forgotten.
			waitUntil(t, "B's lag to read the new leader's head", func() bool {
				st := bf.Lag().Status()
				return st.Applied == newStore.Head() && st.LeaderHead == newStore.Head()
			})

			// The old leader rejoins as a follower of the new one.
			addrA.to(newSrv)
			stale := memstore.New()
			if err := copyStore(old, stale); err != nil {
				t.Fatal(err)
			}
			rs := NewFollower(fastClient(hsA.URL), stale, memRestoreTo)
			rr, err := rs.Start(context.Background(), StartOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { rr.Stop(); rr.Follower().Store().Close() })
			waitUntil(t, "the old leader to follow", func() bool { return rs.Store().Head() == newStore.Head() })
			sameState(t, newStore, rs.Store(), newStore.Head())
			rejoined, err := NewFence(rs.Store())
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := rejoined.Fenced(); ok || rejoined.Epoch() != epoch {
				t.Fatalf("rejoined copy: fenced %v, epoch %+v", ok, rejoined.Epoch())
			}
		})
	}
}

var errStop = errors.New("stop")

// copyStore replays src's history into dst, as a restarted leader's disk
// would hold it.
func copyStore(src, dst storage.MVCC) error {
	cs, err := src.Changes(0, int(src.Head()))
	if err != nil {
		return err
	}
	for _, c := range cs {
		if err := Apply(dst, c); err != nil {
			return err
		}
	}
	return nil
}

// A server with no Fence still judges a follower's epoch against the
// history its source holds, but cannot be fenced.
func TestServerEpochWithoutFence(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	puts(t, m, "a", 4)
	e1, err := Promote(m)
	if err != nil {
		t.Fatal(err)
	}
	puts(t, m, "b", 2)
	_, hs := newLeader(t, m, ServerOptions{Heartbeat: 10 * time.Millisecond})
	c := fastClient(hs.URL)
	stream := func(after storage.Revision, e EpochStart) error {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, err := c.stream(ctx, after, &e, func(Frame) error { return nil })
		return err
	}
	if err := stream(4, EpochStart{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("epoch 0 within its share: %v", err)
	}
	if err := stream(5, EpochStart{}); !errors.Is(err, ErrDiverged) || !Terminal(err) {
		t.Fatalf("epoch 0 past its share: %v", err)
	}
	if err := stream(m.Head(), e1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the current epoch: %v", err)
	}
	err = stream(m.Head(), EpochStart{Epoch: 2, Base: 7, ID: 1})
	if !errors.Is(err, ErrStaleLeader) || Terminal(err) {
		t.Fatalf("a newer epoch: %v", err)
	}
	resp, err := http.Post(hs.URL+"?fence=2", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("fence without a token: %d", resp.StatusCode)
	}
	if _, err := c.Fence(context.Background(), 2); !isStatus(err, http.StatusNotFound) {
		t.Fatalf("fence with no Fence: %v", err)
	}

	// A source whose history cannot be read refuses epoch-bearing streams.
	broken := &errStore{MVCC: memstore.New(), broken: true}
	defer broken.Close()
	_, bhs := newLeader(t, broken, ServerOptions{})
	_, err = fastClient(bhs.URL).stream(context.Background(), 0, &EpochStart{}, func(Frame) error { return nil })
	if !isStatus(err, http.StatusServiceUnavailable) {
		t.Fatalf("unreadable history: %v", err)
	}
}

func isStatus(err error, status int) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == status
}

// The server checks epoch and fence requests before acting on them.
func TestServerEpochRequests(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	puts(t, m, "a", 2)
	f, err := NewFence(m)
	if err != nil {
		t.Fatal(err)
	}
	_, hs := newLeader(t, m, ServerOptions{Fence: f})
	do := func(method, query string) int {
		req, _ := http.NewRequest(method, hs.URL+"?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		method, query string
		status        int
	}{
		{http.MethodGet, "after=0&epoch=x&epoch_base=0&epoch_id=0", 400},
		{http.MethodGet, "after=0&epoch=1&epoch_base=y&epoch_id=0", 400},
		{http.MethodGet, "after=0&epoch=1&epoch_base=0&epoch_id=zz", 400},
		{http.MethodGet, "after=0&epoch=1", 400},
		{http.MethodGet, "after=0&epoch_base=3", 400},
		{http.MethodGet, "after=0&epoch_id=3", 400},
		{http.MethodGet, "after=0&epoch=0&epoch_base=3&epoch_id=0", 400},
		{http.MethodGet, "after=0&epoch=0&epoch_base=0&epoch_id=4", 400},
		{http.MethodGet, "checkpoint&epoch=0", 400},
		{http.MethodGet, "fence=1", 405},
		{http.MethodPut, "fence=1", 405},
		{http.MethodPost, "", 405},
		{http.MethodPost, "after=0", 405},
		{http.MethodPost, "fence=1&after=0", 400},
		{http.MethodPost, "fence=0", 400},
		{http.MethodPost, "fence=x", 400},
	} {
		if got := do(c.method, c.query); got != c.status {
			t.Errorf("%s ?%s: %d, want %d", c.method, c.query, got, c.status)
		}
	}
	if _, ok := f.Fenced(); ok {
		t.Fatal("a refused request fenced the leader")
	}
	if do(http.MethodPost, "fence=2") != 200 {
		t.Fatal("fence refused")
	}
	if by, _ := f.Fenced(); by != 2 {
		t.Fatalf("fenced by %d", by)
	}
	if got := do(http.MethodGet, "after=0"); got != http.StatusConflict {
		t.Fatalf("stream from a fenced leader: %d", got)
	}

	// Client.Fence reports transport, URL and answer errors.
	if _, err := (&Client{URL: "http://[::1"}).Fence(context.Background(), 1); err == nil {
		t.Fatal("bad URL")
	}
	if _, err := (&Client{URL: "http://127.0.0.1:1"}).Fence(context.Background(), 1); err == nil {
		t.Fatal("no server")
	}
	junk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("not json")) }))
	defer junk.Close()
	if _, err := (&Client{URL: junk.URL, HTTP: junk.Client()}).Fence(context.Background(), 1); err == nil {
		t.Fatal("junk answer")
	}
	if _, err := (&Client{URL: hs.URL, Token: "wrong"}).Fence(context.Background(), 1); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong token: %v", err)
	}
	var seen url.Values
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.URL.Query()
		w.WriteHeader(http.StatusTeapot)
	}))
	defer echo.Close()
	u2, _ := url.Parse(echo.URL)
	u2.RawQuery = "after=3&checkpoint&fence=9&epoch=1&epoch_base=2&epoch_id=3&keep=1"
	_, _ = (&Client{URL: u2.String()}).stream(context.Background(), 5, &EpochStart{Epoch: 2, Base: 4, ID: 0xab}, func(Frame) error { return nil })
	if seen.Get("after") != "5" || seen.Has("checkpoint") || seen.Has("fence") || seen.Get("epoch") != "2" ||
		seen.Get("epoch_base") != "4" || seen.Get("epoch_id") != "ab" || seen.Get("keep") != "1" {
		t.Fatalf("stream query %v", seen)
	}
}

// A follower whose store's history cannot be read stops with an
// *ApplyError, since no stream can present its epoch.
func TestFollowerWithAnUnreadableEpoch(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	_, hs := newLeader(t, leader, ServerOptions{})
	st := memstore.New()
	defer st.Close()
	var b storage.Batch
	b.Put(EpochKey, []byte{7})
	if _, err := st.Commit(&b); err != nil {
		t.Fatal(err)
	}
	err := NewFollower(fastClient(hs.URL), st, memRestoreTo).Run(context.Background())
	var ae *ApplyError
	if !errors.As(err, &ae) || !Terminal(err) {
		t.Fatalf("Run: %v", err)
	}
}

func TestLagRebase(t *testing.T) {
	now := time.Unix(100, 0)
	l := newLag(10, func() time.Time { return now })
	l.heartbeat(50)
	l.heartbeat(60)
	now = now.Add(3 * time.Second)
	l.rebase(20)
	st := l.Status()
	if st.Applied != 20 || st.LeaderHead != 20 || st.Revisions != 0 || st.Behind != 0 {
		t.Fatalf("after rebase: %+v", st)
	}
	l.heartbeat(25)
	if st := l.Status(); st.Revisions != 5 {
		t.Fatalf("after a heartbeat: %+v", st)
	}
}

// A leader fenced while streams are open ends them with a stale_leader
// error frame, and sends nothing written at or after its fence marker.
func TestFencingEndsOpenStreams(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	f, err := NewFence(m)
	if err != nil {
		t.Fatal(err)
	}
	_, hs := newLeader(t, m, ServerOptions{Fence: f, Heartbeat: 10 * time.Millisecond})
	puts(t, f.Store(), "a", 3)
	got := make(chan error, 1)
	var applied atomic.Uint64
	go func() {
		last, err := fastClient(hs.URL).Stream(context.Background(), 0, func(fr Frame) error {
			if fr.Kind == FrameChange {
				applied.Store(uint64(fr.Change.Revision))
			}
			return nil
		})
		applied.Store(uint64(last))
		got <- err
	}()
	waitUntil(t, "the stream to deliver", func() bool { return applied.Load() == 3 })
	if _, err := f.Observe(1); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		var se *StreamError
		if !errors.Is(err, ErrStaleLeader) || !errors.As(err, &se) || se.Code != CodeStaleLeader {
			t.Fatalf("stream ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stream outlived the fence")
	}
	if applied.Load() != 3 {
		t.Fatalf("the fence marker at %d left the leader: applied %d", m.Head(), applied.Load())
	}
}

// A leader whose fence marker cannot be written is fenced all the same,
// whether a fence request or a follower of a newer epoch fences it.
func TestServerFencesWhenTheMarkerFails(t *testing.T) {
	for _, how := range []string{"fence request", "follower"} {
		broken := &errStore{MVCC: memstore.New()}
		f, err := NewFence(broken)
		if err != nil {
			t.Fatal(err)
		}
		_, hs := newLeader(t, broken, ServerOptions{Fence: f})
		c := fastClient(hs.URL)
		if how == "fence request" {
			if st, err := c.Fence(context.Background(), 2); err != nil || st.Fenced != 2 {
				t.Fatalf("%s: %+v, %v", how, st, err)
			}
		} else if _, err := c.stream(context.Background(), 0, &EpochStart{Epoch: 2, Base: 0, ID: 5}, func(Frame) error { return nil }); !errors.Is(err, ErrStaleLeader) {
			t.Fatalf("%s: %v", how, err)
		}
		if by, ok := f.Fenced(); !ok || by != 2 {
			t.Fatalf("%s: fenced %d, %v", how, by, ok)
		}
		broken.Close()
	}
}
