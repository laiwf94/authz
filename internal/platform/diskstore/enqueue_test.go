package diskstore

import (
	"errors"
	"sync"
	"syscall"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Enqueue numbers commits under a caller's lock in that lock's order and
// judges conditions after every commit numbered before, while the caller
// waits for the disk outside its lock: commits enqueued while one waits
// on a held fsync share the next group, and a failed group fails the
// commits enqueued behind it, whose conditions are judged again on what
// is left.
func TestEnqueue(t *testing.T) {
	h := hookLogs(t)
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	if _, err := s.Commit(put("k", "0")); err != nil {
		t.Fatal(err)
	}
	g := newGate()
	h.set(nil, g.sync)

	var mu sync.Mutex // the caller's lock
	enqueue := func(b *storage.Batch, conds ...storage.Condition) (storage.Revision, func() error, error) {
		mu.Lock()
		defer mu.Unlock()
		return s.Enqueue(b, conds...)
	}
	rev1, wait1, err := enqueue(put("k", "1"), storage.Condition{Key: []byte("k"), Kind: storage.ModRevisionIs, Revision: 1})
	if err != nil || rev1 != 2 {
		t.Fatalf("first enqueue: %d, %v", rev1, err)
	}
	done1 := make(chan error, 1)
	go func() { done1 <- wait1() }()
	<-g.entered
	// Judged after the in-flight revision 2, not the head.
	if _, _, err := enqueue(put("k", "x"), storage.Condition{Key: []byte("k"), Kind: storage.ModRevisionIs, Revision: 1}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("condition on the head behind an in-flight write: %v, want ErrConflict", err)
	}
	rev2, wait2, err := enqueue(put("k", "2"), storage.Condition{Key: []byte("k"), Kind: storage.ModRevisionIs, Revision: 2})
	if err != nil || rev2 != 3 {
		t.Fatalf("second enqueue: %d, %v", rev2, err)
	}
	if s.Head() != 1 {
		t.Fatalf("head %d with every commit in flight", s.Head())
	}
	g.released <- syscall.EIO
	if err := <-done1; err == nil {
		t.Fatal("commit in the failed group succeeded")
	}
	if err := wait2(); err == nil {
		t.Fatal("commit queued behind the failed group succeeded")
	}
	// Revision 2 is gone: a condition on it fails, one on the head holds
	// and takes the freed revision.
	if _, _, err := enqueue(put("k", "y"), storage.Condition{Key: []byte("k"), Kind: storage.ModRevisionIs, Revision: 2}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("condition on a failed revision: %v, want ErrConflict", err)
	}
	rev, wait, err := enqueue(put("k", "3"), storage.Condition{Key: []byte("k"), Kind: storage.ModRevisionIs, Revision: 1})
	if err != nil || rev != 2 {
		t.Fatalf("enqueue after the failure: %d, %v, want revision 2", rev, err)
	}
	if err := wait(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Enqueue(new(storage.Batch)); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("empty batch: %v", err)
	}
	if _, _, err := s.Enqueue(put("k", "z"), storage.Condition{Kind: storage.MustExist}); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("condition without a key: %v", err)
	}
	s.Close()
	s = mustOpen(t, dir, Options{})
	r, err := s.Snapshot(s.Head())
	if err != nil {
		t.Fatal(err)
	}
	it, ok, err := r.Get([]byte("k"))
	if err != nil || !ok || string(it.Value) != "3" || it.ModRevision != 2 || s.Head() != 2 {
		t.Fatalf("after a restart: %+v %v %v, head %d", it, ok, err, s.Head())
	}
}
