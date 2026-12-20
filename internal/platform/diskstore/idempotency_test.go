package diskstore

import (
	"errors"
	"syscall"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// A retry behind a first attempt whose group fsync fails is refused while
// the attempt is in flight, and is the write once it has failed: the
// failed attempt's record went with it, so the key commits exactly once,
// at the revision the failure freed, and survives a restart.
func TestIdempotencyFailedAttempt(t *testing.T) {
	h := hookLogs(t)
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	if _, err := s.Commit(put("k", "0")); err != nil {
		t.Fatal(err)
	}
	g := newGate()
	h.set(nil, g.sync)

	b := put("k", "1")
	q := storage.Idempotent{Scope: "s", Key: "req", Fingerprint: storage.FingerprintBatch(b)}
	rev, wait, replayed, err := storage.EnqueueOnce(s, q, b)
	if err != nil || replayed || rev != 2 {
		t.Fatalf("first attempt: %d %v %v", rev, replayed, err)
	}
	done := make(chan error, 1)
	go func() { done <- wait() }()
	<-g.entered
	if _, _, _, err := storage.EnqueueOnce(s, q, b); !errors.Is(err, storage.ErrIdempotencyInProgress) {
		t.Fatalf("retry while the attempt is in flight: %v", err)
	}
	g.released <- syscall.EIO
	if err := <-done; err == nil {
		t.Fatal("the attempt in the failed group succeeded")
	}

	rev, wait, replayed, err = storage.EnqueueOnce(s, q, b)
	if err != nil || replayed || rev != 2 {
		t.Fatalf("retry after the failure: %d %v %v, want a write at revision 2", rev, replayed, err)
	}
	if err := wait(); err != nil {
		t.Fatal(err)
	}
	if rev, wait, replayed, err = storage.EnqueueOnce(s, q, b); err != nil || !replayed || rev != 2 || wait() != nil {
		t.Fatalf("second retry: %d %v %v", rev, replayed, err)
	}
	s.Close()

	s = mustOpen(t, dir, Options{})
	defer s.Close()
	ch, err := s.Changes(0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 2 || ch[1].Revision != 2 || len(ch[1].Mutations) != 2 {
		t.Fatalf("history after a restart: %+v", ch)
	}
	r, err := s.Snapshot(s.Head())
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, err := q.Lookup(r, s.MinRevision()); err != nil || !ok || got != 2 {
		t.Fatalf("record after a restart: %d %v %v", got, ok, err)
	}
}
