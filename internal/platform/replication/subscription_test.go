package replication

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// commitN commits n batches to m, each putting one counter key and
// deleting the previous batch's own key, and returns their revisions.
func commitN(t testing.TB, m storage.MVCC, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		var b storage.Batch
		head := m.Head()
		b.Put([]byte("counter"), fmt.Appendf(nil, "%d", head+1))
		b.Put(fmt.Appendf(nil, "k%06d", head+1), []byte("v"))
		if head > 0 && head%2 == 0 {
			b.Delete(fmt.Appendf(nil, "k%06d", head))
		}
		if _, err := m.Commit(&b); err != nil {
			t.Fatal(err)
		}
	}
}

// sameState fails unless a and b hold the same items at revision rev.
func sameState(t testing.TB, a, b storage.MVCC, rev storage.Revision) {
	t.Helper()
	dump := func(m storage.MVCC) []storage.Item {
		r, err := m.Snapshot(rev)
		if err != nil {
			t.Fatalf("snapshot %d: %v", rev, err)
		}
		var items []storage.Item
		if err := r.Scan(storage.All, func(it storage.Item) bool { items = append(items, it); return true }); err != nil {
			t.Fatal(err)
		}
		return items
	}
	x, y := dump(a), dump(b)
	if len(x) != len(y) {
		t.Fatalf("revision %d: %d items, want %d", rev, len(y), len(x))
	}
	for i := range x {
		if !bytes.Equal(x[i].Key, y[i].Key) || !bytes.Equal(x[i].Value, y[i].Value) || x[i].ModRevision != y[i].ModRevision {
			t.Fatalf("revision %d: item %d is %q=%q@%d, want %q=%q@%d", rev, i, y[i].Key, y[i].Value, y[i].ModRevision, x[i].Key, x[i].Value, x[i].ModRevision)
		}
	}
}

func TestSubscriptionYieldsEveryRevisionInOrder(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	commitN(t, leader, 10)
	sub, err := Subscribe(leader, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	follower := memstore.New()
	defer follower.Close()
	commitThrough(t, leader, follower, 3)

	ctx := context.Background()
	done := make(chan error, 1)
	go func() {
		for sub.Revision() < 40 {
			cs, err := sub.Next(ctx)
			if err != nil {
				done <- err
				return
			}
			if len(cs) > 4 {
				done <- fmt.Errorf("%d changes over the limit", len(cs))
				return
			}
			for _, c := range cs {
				if err := Apply(follower, c); err != nil {
					done <- err
					return
				}
			}
		}
		done <- nil
	}()
	// The rest commit while the subscription waits.
	for leader.Head() < 40 {
		commitN(t, leader, 1)
		time.Sleep(time.Millisecond)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for rev := storage.Revision(3); rev <= 40; rev++ {
		sameState(t, leader, follower, rev)
	}
}

// commitThrough applies the leader's history up to rev to an empty follower.
func commitThrough(t testing.TB, leader, follower storage.MVCC, rev storage.Revision) {
	t.Helper()
	cs, err := leader.Changes(follower.Head(), int(rev-follower.Head()))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if err := Apply(follower, c); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSubscribeRefusesRevisionsOutsideTheWindow(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	commitN(t, m, 10)
	if err := m.Compact(5); err != nil {
		t.Fatal(err)
	}
	if _, err := Subscribe(m, 4, 0); !errors.Is(err, ErrBehind) || !errors.Is(err, storage.ErrCompacted) {
		t.Fatalf("behind: %v", err)
	}
	if _, err := Subscribe(m, 11, 0); !errors.Is(err, ErrAhead) || !errors.Is(err, storage.ErrFutureRevision) {
		t.Fatalf("ahead: %v", err)
	}
	for _, rev := range []storage.Revision{5, 10} {
		if _, err := Subscribe(m, rev, 0); err != nil {
			t.Fatalf("after %d: %v", rev, err)
		}
	}
}

func TestSubscriptionNextErrors(t *testing.T) {
	m := memstore.New()
	commitN(t, m, 6)
	sub, err := Subscribe(m, 6, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := sub.Next(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("idle: %v", err)
	}
	// Compacted past the subscription while it was not reading.
	behind, err := Subscribe(m, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Compact(4); err != nil {
		t.Fatal(err)
	}
	if _, err := behind.Next(context.Background()); !errors.Is(err, ErrBehind) {
		t.Fatalf("compacted: %v", err)
	}
	if behind.Revision() != 2 {
		t.Fatalf("a failed Next moved the subscription to %d", behind.Revision())
	}
	m.Close()
	if _, err := sub.Next(context.Background()); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("closed: %v", err)
	}
}

// brokenSource wraps a source and misbehaves on purpose.
type brokenSource struct {
	Source
	changes func(after storage.Revision, limit int) ([]storage.Change, error)
}

func (b brokenSource) Changes(after storage.Revision, limit int) ([]storage.Change, error) {
	return b.changes(after, limit)
}

func TestSubscriptionRefusesABrokenSource(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	commitN(t, m, 5)
	for name, changes := range map[string]func(storage.Revision, int) ([]storage.Change, error){
		"empty": func(storage.Revision, int) ([]storage.Change, error) { return nil, nil },
		"gap": func(after storage.Revision, limit int) ([]storage.Change, error) {
			cs, err := m.Changes(after, limit)
			return cs[1:], err
		},
		"error": func(storage.Revision, int) ([]storage.Change, error) { return nil, errors.New("disk on fire") },
	} {
		sub, err := Subscribe(brokenSource{m, changes}, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sub.Next(context.Background()); err == nil || sub.Revision() != 1 {
			t.Errorf("%s: %v at %d", name, err, sub.Revision())
		}
	}
}

func TestApplyRefusesOutOfOrderChanges(t *testing.T) {
	leader, follower := memstore.New(), memstore.New()
	defer leader.Close()
	defer follower.Close()
	commitN(t, leader, 3)
	cs, err := leader.Changes(0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(follower, cs[1]); err == nil {
		t.Fatal("applied revision 2 on an empty store")
	}
	if err := Apply(follower, cs[0]); err != nil {
		t.Fatal(err)
	}
	follower.Close()
	if err := Apply(follower, cs[1]); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("closed follower: %v", err)
	}
	// A store that numbers a commit differently is caught.
	if err := Apply(renumbering{memstore.New()}, cs[0]); err == nil {
		t.Fatal("renumbered commit accepted")
	}
}

type renumbering struct{ storage.MVCC }

func (r renumbering) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	rev, err := r.MVCC.Commit(b, conds...)
	return rev + 1, err
}

// TestSubscriptionOnDiskStore streams a disk store's history while it
// flushes and compacts under small memtables, so changes come from the
// memtables' commit logs and from rebuilt segment batches, from 8
// concurrent writers.
func TestSubscriptionOnDiskStore(t *testing.T) {
	leader, err := diskstore.Open(t.TempDir(), diskstore.Options{MemtableSize: 8 << 10, Sync: wal.SyncNever, L0Trigger: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer leader.Close()
	follower := memstore.New()
	defer follower.Close()

	const writers, each = 8, 60
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				var b storage.Batch
				b.Put(fmt.Appendf(nil, "w%d/%04d", w, i), bytes.Repeat([]byte{byte(i)}, 100))
				if i > 0 {
					b.Delete(fmt.Appendf(nil, "w%d/%04d", w, i-1))
				}
				if _, err := leader.Commit(&b); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	// Start after some history has been flushed to segments.
	commitN(t, leader, 50)
	if err := leader.Flush(); err != nil {
		t.Fatal(err)
	}
	sub, err := Subscribe(leader, 0, 7)
	if err != nil {
		t.Fatal(err)
	}
	const total = writers*each + 50
	for sub.Revision() < total {
		cs, err := sub.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cs {
			if err := Apply(follower, c); err != nil {
				t.Fatal(err)
			}
		}
	}
	wg.Wait()
	for rev := storage.Revision(1); rev <= total; rev += 17 {
		sameState(t, leader, follower, rev)
	}
	sameState(t, leader, follower, total)
}
