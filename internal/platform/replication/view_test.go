package replication

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// TestView reads the follower's store through its view, refuses commits,
// lets compaction through, leaves the store open on Close, and follows the
// follower to a new store when one replaces the old.
func TestView(t *testing.T) {
	m := memstore.New()
	for _, k := range []string{"a", "b", "c"} {
		var b storage.Batch
		if _, err := m.Commit(b.Put([]byte(k), []byte(k))); err != nil {
			t.Fatal(err)
		}
	}
	f := NewFollower(&Client{}, m, nil)
	v := f.View()
	if v.Head() != 3 || v.MinRevision() != 0 {
		t.Fatalf("view at %d, min %d", v.Head(), v.MinRevision())
	}
	var b storage.Batch
	if _, err := v.Commit(b.Put([]byte("x"), nil)); !errors.Is(err, ErrReadOnly) || m.Head() != 3 {
		t.Fatalf("commit through the view: %v, head %d", err, m.Head())
	}
	r, err := v.Snapshot(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := r.Get([]byte("c")); ok || err != nil {
		t.Fatalf("snapshot 2 sees c: %v %v", ok, err)
	}
	cs, err := v.Changes(1, 10)
	if err != nil || len(cs) != 2 {
		t.Fatalf("changes: %v %v", cs, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := v.Wait(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if err := v.Compact(2); err != nil || m.MinRevision() != 2 {
		t.Fatalf("compact: %v, min %d", err, m.MinRevision())
	}
	if err := v.Close(); err != nil || m.Head() != 3 {
		t.Fatalf("close: %v", err)
	}
	if _, err := m.Snapshot(3); err != nil {
		t.Fatalf("the view closed the store: %v", err)
	}
	fresh := memstore.New()
	f.mu.Lock()
	f.store = fresh
	f.mu.Unlock()
	if v.Head() != 0 {
		t.Fatalf("the view did not follow the new store: head %d", v.Head())
	}
}
