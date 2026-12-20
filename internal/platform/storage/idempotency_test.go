package storage_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// idemStores runs fn on the memory store and on a disk store, the two
// implementations the platform ships.
func idemStores(t *testing.T, fn func(t *testing.T, m storage.MVCC)) {
	t.Run("memstore", func(t *testing.T) {
		m := memstore.New()
		t.Cleanup(func() { m.Close() })
		fn(t, m)
	})
	t.Run("diskstore", func(t *testing.T) {
		m, err := diskstore.Open(t.TempDir(), diskstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		fn(t, m)
	})
}

func putBatch(kv ...string) *storage.Batch {
	b := new(storage.Batch)
	for i := 0; i < len(kv); i += 2 {
		b.Put([]byte(kv[i]), []byte(kv[i+1]))
	}
	return b
}

func get(t *testing.T, m storage.MVCC, key string) (storage.Item, bool) {
	t.Helper()
	it, ok, err := storage.Head(m).Get([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return it, ok
}

func idem(scope, key string, b *storage.Batch) storage.Idempotent {
	return storage.Idempotent{Scope: scope, Key: key, Fingerprint: storage.FingerprintBatch(b)}
}

// A retry with the same key and request is answered with the first
// attempt's revision and writes nothing; the same key with another request
// is refused; the same key in another scope is another write.
func TestCommitOnce(t *testing.T) {
	idemStores(t, func(t *testing.T, m storage.MVCC) {
		ctx := context.Background()
		b := putBatch("a", "1")
		q := idem("tenant-1/write", "req-1", b)
		rev, replayed, err := storage.CommitOnce(ctx, m, q, b)
		if err != nil || replayed || rev != 1 {
			t.Fatalf("first attempt: %d %v %v", rev, replayed, err)
		}
		if it, ok := get(t, m, "a"); !ok || string(it.Value) != "1" || it.ModRevision != 1 {
			t.Fatalf("write: %+v %v", it, ok)
		}
		// The caller's batch is not changed by the record.
		if b.Len() != 1 {
			t.Fatalf("caller's batch has %d mutations", b.Len())
		}
		rev, replayed, err = storage.CommitOnce(ctx, m, q, putBatch("a", "1"))
		if err != nil || !replayed || rev != 1 || m.Head() != 1 {
			t.Fatalf("retry: %d %v %v, head %d", rev, replayed, err, m.Head())
		}

		other := putBatch("a", "2")
		bad := q
		bad.Fingerprint = storage.FingerprintBatch(other)
		if _, _, err := storage.CommitOnce(ctx, m, bad, other); !errors.Is(err, storage.ErrIdempotencyMismatch) {
			t.Fatalf("same key, other request: %v", err)
		}
		if it, _ := get(t, m, "a"); string(it.Value) != "1" || m.Head() != 1 {
			t.Fatalf("a refused retry wrote: %+v, head %d", it, m.Head())
		}

		q2 := idem("tenant-2/write", "req-1", other)
		rev, replayed, err = storage.CommitOnce(ctx, m, q2, other)
		if err != nil || replayed || rev != 2 {
			t.Fatalf("same key in another scope: %d %v %v", rev, replayed, err)
		}

		// Lookup answers without writing.
		r, err := m.Snapshot(m.Head())
		if err != nil {
			t.Fatal(err)
		}
		if got, ok, err := q.Lookup(r, m.MinRevision()); err != nil || !ok || got != 1 {
			t.Fatalf("Lookup: %d %v %v", got, ok, err)
		}
		if _, _, err := bad.Lookup(r, m.MinRevision()); !errors.Is(err, storage.ErrIdempotencyMismatch) {
			t.Fatalf("Lookup with another fingerprint: %v", err)
		}
		if _, ok, err := idem("tenant-1/write", "req-2", b).Lookup(r, m.MinRevision()); err != nil || ok {
			t.Fatalf("Lookup of an unused key: %v %v", ok, err)
		}
	})
}

// A first attempt whose own condition fails writes no record, so its
// retry is judged again; a retry whose first attempt changed what its
// conditions check is still told it is a retry, not a conflict.
func TestCommitOnceConditions(t *testing.T) {
	idemStores(t, func(t *testing.T, m storage.MVCC) {
		ctx := context.Background()
		if _, err := m.Commit(putBatch("a", "0")); err != nil {
			t.Fatal(err)
		}
		create := storage.Condition{Key: []byte("a"), Kind: storage.MustNotExist}
		b := putBatch("a", "1")
		q := storage.Idempotent{Scope: "s", Key: "k", Fingerprint: storage.FingerprintBatch(b, create)}
		_, _, err := storage.CommitOnce(ctx, m, q, b, create)
		var ce *storage.ConflictError
		if !errors.As(err, &ce) || !bytes.Equal(ce.Condition.Key, []byte("a")) || errors.Is(err, storage.ErrIdempotencyInProgress) {
			t.Fatalf("failed condition: %v", err)
		}
		if _, ok := get(t, m, string(q.RecordKey())); ok {
			t.Fatal("a failed attempt left a record")
		}
		del := new(storage.Batch).Delete([]byte("a"))
		if _, err := m.Commit(del); err != nil {
			t.Fatal(err)
		}
		rev, replayed, err := storage.CommitOnce(ctx, m, q, b, create)
		if err != nil || replayed || rev != 3 {
			t.Fatalf("attempt once the condition holds: %d %v %v", rev, replayed, err)
		}
		// Prepare at a reader from before the first attempt calls it a
		// first attempt; the commit then fails on the record, which wins
		// over the caller's own failed condition.
		old, err := m.Snapshot(2)
		if err != nil {
			t.Fatal(err)
		}
		replay, put, cond, err := q.Prepare(old, m.MinRevision())
		if err != nil || replay != 0 || cond.Kind != storage.MustNotExist || !bytes.Equal(put.Key, q.RecordKey()) {
			t.Fatalf("Prepare on an old reader: %d %+v %+v %v", replay, put, cond, err)
		}
		nb := putBatch("a", "1")
		nb.Put(put.Key, put.Value)
		_, cerr := m.Commit(nb, cond, create)
		if !errors.As(cerr, &ce) || !bytes.Equal(ce.Condition.Key, q.RecordKey()) {
			t.Fatalf("commit behind the first attempt: %v", cerr)
		}
		head, err := m.Snapshot(m.Head())
		if err != nil {
			t.Fatal(err)
		}
		if got, err := q.Resolve(head, m.MinRevision(), cerr); err != nil || got != 3 {
			t.Fatalf("Resolve: %d %v", got, err)
		}
		// Errors that are not conflicts pass through.
		if _, err := q.Resolve(head, m.MinRevision(), storage.ErrClosed); err != storage.ErrClosed {
			t.Fatalf("Resolve of another error: %v", err)
		}
		if got, err := q.Resolve(head, m.MinRevision(), nil); err != nil || got != 0 {
			t.Fatalf("Resolve of no error: %d %v", got, err)
		}
	})
}

// Records last as long as their revision is in the retention window: once
// the store is compacted past one, a retry with its key is a new write,
// and PruneIdempotency removes expired records and keeps live ones.
func TestIdempotencyRetention(t *testing.T) {
	idemStores(t, func(t *testing.T, m storage.MVCC) {
		ctx := context.Background()
		var qs []storage.Idempotent
		for i := range 5 {
			b := putBatch(fmt.Sprintf("k%d", i), "v")
			q := idem("s", fmt.Sprintf("req-%d", i), b)
			if rev, _, err := storage.CommitOnce(ctx, m, q, b); err != nil || rev != storage.Revision(i+1) {
				t.Fatalf("write %d: %d %v", i, rev, err)
			}
			qs = append(qs, q)
		}
		if err := m.Compact(3); err != nil {
			t.Fatal(err)
		}
		// req-0 and req-1 (revisions 1 and 2) have expired; req-2 is the
		// oldest revision still readable and so still live.
		r, err := m.Snapshot(m.Head())
		if err != nil {
			t.Fatal(err)
		}
		for i, q := range qs {
			_, ok, err := q.Lookup(r, m.MinRevision())
			if err != nil || ok != (i >= 2) {
				t.Fatalf("req-%d after compaction: %v %v", i, ok, err)
			}
		}
		// An expired key is a new write, even with another request, and
		// its record is replaced.
		b := putBatch("k0", "again")
		q0 := idem("s", "req-0", b)
		rev, replayed, err := storage.CommitOnce(ctx, m, q0, b)
		if err != nil || replayed || rev != 6 {
			t.Fatalf("expired key: %d %v %v", rev, replayed, err)
		}
		if rev, replayed, err = storage.CommitOnce(ctx, m, q0, b); err != nil || !replayed || rev != 6 {
			t.Fatalf("retry of the new write: %d %v %v", rev, replayed, err)
		}

		// One expired record is left (req-1).
		if n, err := storage.PruneIdempotency(m, 0); err != nil || n != 1 {
			t.Fatalf("prune: %d %v", n, err)
		}
		if _, ok := get(t, m, string(qs[1].RecordKey())); ok {
			t.Fatal("expired record kept")
		}
		for _, q := range []storage.Idempotent{q0, qs[2], qs[3], qs[4]} {
			if _, ok := get(t, m, string(q.RecordKey())); !ok {
				t.Fatalf("live record %s pruned", q.Key)
			}
		}
		if n, err := storage.PruneIdempotency(m, 0); err != nil || n != 0 {
			t.Fatalf("prune with nothing expired: %d %v", n, err)
		}

		// More than one batch, under a limit.
		for i := range 2500 {
			b := putBatch("bulk", fmt.Sprint(i))
			if _, _, err := storage.CommitOnce(ctx, m, idem("bulk", fmt.Sprint(i), b), b); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.Compact(m.Head()); err != nil {
			t.Fatal(err)
		}
		if n, err := storage.PruneIdempotency(m, 1500); err != nil || n != 1500 {
			t.Fatalf("limited prune: %d %v", n, err)
		}
		// Every record but the newest has expired: 999 bulk records and
		// the four earlier ones are left after the limited prune.
		if n, err := storage.PruneIdempotency(m, -1); err != nil || n != 1003 {
			t.Fatalf("rest of the prune: %d %v", n, err)
		}
		var left []string
		if err := storage.Head(m).Scan(storage.SpaceIdempotency.Range(), func(it storage.Item) bool {
			_, parts, _ := storage.SplitKey(it.Key)
			left = append(left, strings.Join(parts, "/"))
			return true
		}); err != nil {
			t.Fatal(err)
		}
		if len(left) != 1 || left[0] != "bulk/2499" {
			t.Fatalf("records left: %v", left)
		}
	})
}

// Concurrent attempts with one key commit once: one is the write, every
// other one is answered with its revision, waiting for it on a disk store
// where it is in flight.
func TestCommitOnceConcurrent(t *testing.T) {
	idemStores(t, func(t *testing.T, m storage.MVCC) {
		ctx := context.Background()
		const n = 32
		for round := range 20 {
			b := putBatch("counter", fmt.Sprint(round))
			q := idem("s", fmt.Sprint("round-", round), b)
			var wg sync.WaitGroup
			revs := make([]storage.Revision, n)
			replays := make([]bool, n)
			errs := make([]error, n)
			for i := range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					revs[i], replays[i], errs[i] = storage.CommitOnce(ctx, m, q, putBatch("counter", fmt.Sprint(round)))
				}()
			}
			wg.Wait()
			writes := 0
			for i := range n {
				if errs[i] != nil {
					t.Fatalf("round %d attempt %d: %v", round, i, errs[i])
				}
				if revs[i] != storage.Revision(round+1) {
					t.Fatalf("round %d attempt %d: revision %d", round, i, revs[i])
				}
				if !replays[i] {
					writes++
				}
			}
			if writes != 1 || m.Head() != storage.Revision(round+1) {
				t.Fatalf("round %d: %d writes, head %d", round, writes, m.Head())
			}
		}
	})
}

// On a disk store a retry behind a first attempt that is numbered but not
// yet published cannot be answered: EnqueueOnce refuses it at once (its
// caller may hold a lock that attempt needs), CommitOnce waits until its
// context ends. Once the attempt is published both replay it, and the
// record survives a restart.
func TestIdempotencyInFlight(t *testing.T) {
	dir := t.TempDir()
	s, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	b := putBatch("a", "1")
	q := idem("s", "k", b)
	rev, wait, replayed, err := storage.EnqueueOnce(s, q, b)
	if err != nil || replayed || rev != 1 {
		t.Fatalf("first attempt: %d %v %v", rev, replayed, err)
	}
	_, _, _, err = storage.EnqueueOnce(s, q, b)
	if !errors.Is(err, storage.ErrIdempotencyInProgress) || !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("EnqueueOnce behind the attempt: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, _, err = storage.CommitOnce(ctx, s, q, b)
	if !errors.Is(err, storage.ErrIdempotencyInProgress) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CommitOnce behind the attempt: %v", err)
	}
	// Another request with the key is refused as soon as it is visible,
	// and is in progress until then.
	other := putBatch("a", "2")
	bad := idem("s", "k", other)
	if _, _, _, err := storage.EnqueueOnce(s, bad, other); !errors.Is(err, storage.ErrIdempotencyInProgress) {
		t.Fatalf("other request behind the attempt: %v", err)
	}

	// A waiting CommitOnce is answered as the attempt publishes.
	done := make(chan error, 1)
	go func() {
		got, replayed, err := storage.CommitOnce(context.Background(), s, q, b)
		if err == nil && (got != 1 || !replayed) {
			err = fmt.Errorf("revision %d, replayed %v", got, replayed)
		}
		done <- err
	}()
	time.Sleep(5 * time.Millisecond)
	if err := wait(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("CommitOnce waiting on the attempt: %v", err)
	}
	rev, wait, replayed, err = storage.EnqueueOnce(s, q, b)
	if err != nil || !replayed || rev != 1 || wait() != nil {
		t.Fatalf("EnqueueOnce after the attempt: %d %v %v", rev, replayed, err)
	}
	if _, _, _, err := storage.EnqueueOnce(s, bad, other); !errors.Is(err, storage.ErrIdempotencyMismatch) {
		t.Fatalf("other request after the attempt: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := storage.EnqueueOnce(s, q, b); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("closed store: %v", err)
	}
	if _, _, err := storage.CommitOnce(context.Background(), s, q, b); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("closed store: %v", err)
	}

	s, err = diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rev, replayed, err = storage.CommitOnce(context.Background(), s, q, b)
	if err != nil || !replayed || rev != 1 || s.Head() != 1 {
		t.Fatalf("retry after a restart: %d %v %v, head %d", rev, replayed, err, s.Head())
	}
}

func TestIdempotentValidate(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	ctx := context.Background()
	b := putBatch("a", "1")
	for _, q := range []storage.Idempotent{
		{Scope: "s"},
		{Scope: "s", Key: strings.Repeat("k", storage.MaxIdempotencyKey+1)},
		{Scope: "s", Key: "k", Fingerprint: make([]byte, storage.MaxFingerprintSize+1)},
		{Scope: strings.Repeat("s", storage.MaxKeySize), Key: "k"},
	} {
		if err := q.Validate(); !errors.Is(err, storage.ErrInvalid) {
			t.Errorf("Validate(%.20q, %.20q, %d bytes): %v", q.Scope, q.Key, len(q.Fingerprint), err)
		}
		if _, _, err := storage.CommitOnce(ctx, m, q, b); !errors.Is(err, storage.ErrInvalid) {
			t.Errorf("CommitOnce with an invalid key: %v", err)
		}
		r, _ := m.Snapshot(0)
		if _, _, err := q.Lookup(r, 0); !errors.Is(err, storage.ErrInvalid) {
			t.Errorf("Lookup with an invalid key: %v", err)
		}
	}
	q := storage.Idempotent{Scope: "s", Key: strings.Repeat("k", storage.MaxIdempotencyKey), Fingerprint: make([]byte, storage.MaxFingerprintSize)}
	if err := q.Validate(); err != nil {
		t.Fatalf("largest key and fingerprint: %v", err)
	}
	if _, _, err := storage.CommitOnce(ctx, m, q, new(storage.Batch)); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("empty batch: %v", err)
	}
	d, err := diskstore.Open(t.TempDir(), diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, _, _, err := storage.EnqueueOnce(d, q, new(storage.Batch)); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("EnqueueOnce with an empty batch: %v", err)
	}
	if _, _, _, err := storage.EnqueueOnce(d, storage.Idempotent{}, b); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("EnqueueOnce with an empty key: %v", err)
	}
	// A record in an unknown format is an error, not a match.
	if _, err := m.Commit(new(storage.Batch).Put(q.RecordKey(), []byte{0x7f})); err != nil {
		t.Fatal(err)
	}
	r, _ := m.Snapshot(m.Head())
	if _, _, err := q.Lookup(r, 0); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("Lookup of an unknown format: %v", err)
	}
	if _, _, _, err := q.Prepare(r, 0); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("Prepare on an unknown format: %v", err)
	}
}

// The fingerprint is of what a batch does: the same effective writes and
// conditions give the same one, anything else another.
func TestFingerprintBatch(t *testing.T) {
	cond := storage.Condition{Key: []byte("a"), Kind: storage.ModRevisionIs, Revision: 3}
	base := storage.FingerprintBatch(putBatch("a", "1", "b", "2"), cond)
	if len(base) != 32 {
		t.Fatalf("fingerprint of %d bytes", len(base))
	}
	same := []*storage.Batch{
		putBatch("b", "2", "a", "1"),
		putBatch("a", "0", "b", "2", "a", "1"),
	}
	for i, b := range same {
		if !bytes.Equal(storage.FingerprintBatch(b, cond), base) {
			t.Errorf("same writes %d: another fingerprint", i)
		}
	}
	del := putBatch("a", "1")
	del.Delete([]byte("b"))
	differ := map[string][]byte{
		"value":     storage.FingerprintBatch(putBatch("a", "1", "b", "3"), cond),
		"key":       storage.FingerprintBatch(putBatch("a", "1", "c", "2"), cond),
		"split":     storage.FingerprintBatch(putBatch("a", "1b", "", "2"), cond),
		"delete":    storage.FingerprintBatch(del, cond),
		"no cond":   storage.FingerprintBatch(putBatch("a", "1", "b", "2")),
		"cond rev":  storage.FingerprintBatch(putBatch("a", "1", "b", "2"), storage.Condition{Key: []byte("a"), Kind: storage.ModRevisionIs, Revision: 4}),
		"cond kind": storage.FingerprintBatch(putBatch("a", "1", "b", "2"), storage.Condition{Key: []byte("a"), Kind: storage.MustExist}),
	}
	for name, fp := range differ {
		if bytes.Equal(fp, base) {
			t.Errorf("%s: same fingerprint", name)
		}
	}
}

// A failed condition is a *ConflictError naming it, with the text it
// always had.
func TestConflictError(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	for _, c := range []storage.Condition{
		{Key: []byte("k"), Kind: storage.MustExist},
		{Key: []byte("k"), Kind: storage.ModRevisionIs, Revision: 7},
	} {
		_, err := m.Commit(putBatch("x", "1"), c)
		var ce *storage.ConflictError
		if !errors.As(err, &ce) || !errors.Is(err, storage.ErrConflict) || !bytes.Equal(ce.Condition.Key, c.Key) || ce.Condition.Kind != c.Kind {
			t.Fatalf("%v: %v", c, err)
		}
		want := `storage: condition failed: key "k" must exist`
		if c.Kind == storage.ModRevisionIs {
			want = `storage: condition failed: key "k": mod revision is 7`
		}
		if err.Error() != want {
			t.Fatalf("error text %q, want %q", err, want)
		}
	}
}
