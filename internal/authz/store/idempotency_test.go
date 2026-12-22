package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

func create(t *testing.T, rels ...string) []Update {
	ups := make([]Update, len(rels))
	for i, r := range rels {
		ups[i] = Update{Op: OpCreate, Relationship: mustRel(t, r)}
	}
	return ups
}

func writeOnce(t *testing.T, s *Store, key string, ups []Update) (Revision, bool) {
	t.Helper()
	rev, replayed, err := s.WriteOnce(key, ups, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rev, replayed
}

// TestWriteOnceReplays: a keyed write commits once; a retry with the same
// key and request gets its revision back, replayed, and writes nothing,
// even where the same write without a key would now conflict; the same
// key with another request is refused; and the record survives a restart.
func TestWriteOnceReplays(t *testing.T) {
	dir := t.TempDir()
	s := newStore(t, dir)
	withSchema(t, s)

	ups := create(t, "doc:a#viewer@user:ann")
	rev, replayed := writeOnce(t, s, "k1", ups)
	if replayed || rev != s.Head() {
		t.Fatalf("first attempt: rev %d replayed %v, head %d", rev, replayed, s.Head())
	}
	if _, err := s.Write(ups, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("the write again without a key: %v, want a conflict", err)
	}
	for range 3 {
		again, replayed := writeOnce(t, s, "k1", ups)
		if !replayed || again != rev || s.Head() != rev {
			t.Fatalf("retry: rev %d replayed %v head %d, want %d replayed", again, replayed, s.Head(), rev)
		}
	}

	// The same key for another request, or the same updates with a
	// precondition added, is a different request.
	if _, _, err := s.WriteOnce("k1", create(t, "doc:b#viewer@user:ann"), nil); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("other updates: %v", err)
	}
	pre := []Precondition{{MustExist: true, Filter: Filter{ResourceType: "doc"}}}
	if _, _, err := s.WriteOnce("k1", ups, pre); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("precondition added: %v", err)
	}
	// A delete by filter under a write's key is another request too.
	if _, err := s.DeleteByFilter(DeleteRequest{Filter: Filter{ResourceType: "doc"}, IdempotencyKey: "k1"}); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("delete under a write's key: %v", err)
	}
	if s.Head() != rev {
		t.Fatalf("refused requests moved the head to %d", s.Head())
	}

	// Other keys are other writes.
	rev2, replayed := writeOnce(t, s, "k2", create(t, "doc:b#viewer@user:ann"))
	if replayed || rev2 != rev+1 {
		t.Fatalf("k2: rev %d replayed %v", rev2, replayed)
	}
	if n := s.IdempotencyRecords(); n != 2 {
		t.Fatalf("%d records, want 2", n)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = newStore(t, dir)
	if n := s.IdempotencyRecords(); n != 2 {
		t.Fatalf("%d records after a restart, want 2", n)
	}
	for key, want := range map[string]Revision{"k1": rev, "k2": rev2} {
		u := ups
		if key == "k2" {
			u = create(t, "doc:b#viewer@user:ann")
		}
		got, replayed := writeOnce(t, s, key, u)
		if !replayed || got != want {
			t.Fatalf("%s after a restart: rev %d replayed %v, want %d", key, got, replayed, want)
		}
	}
	if s.Head() != rev2 {
		t.Fatalf("head %d after replays, want %d", s.Head(), rev2)
	}
}

// TestWriteOnceRecordsNoOps: a keyed write that changes nothing still
// commits a revision, so a retry after another client deleted the
// relationship replays the answer instead of touching it back.
func TestWriteOnceRecordsNoOps(t *testing.T) {
	s := newStore(t, "")
	withSchema(t, s)
	write(t, s, OpTouch, "doc:a#viewer@user:ann")
	head := s.Head()
	ups := touch(t, "doc:a#viewer@user:ann")
	rev, replayed := writeOnce(t, s, "noop", ups)
	if replayed || rev != head+1 {
		t.Fatalf("keyed no-op: rev %d replayed %v, head was %d", rev, replayed, head)
	}
	changes, err := s.Changes(head, 10)
	if err != nil || len(changes) != 0 {
		t.Fatalf("a no-op revision has changes %v (%v)", changes, err)
	}
	write(t, s, OpDelete, "doc:a#viewer@user:ann")
	again, replayed := writeOnce(t, s, "noop", ups)
	if !replayed || again != rev {
		t.Fatalf("retry: rev %d replayed %v, want %d", again, replayed, rev)
	}
	if got := allDocs(t, s); len(got) != 0 {
		t.Fatalf("the retry touched the relationship back: %v", got)
	}
	// Without a key a no-op still commits nothing.
	head = s.Head()
	if rev, err := s.Write(touch(t, "doc:b#viewer@user:ann"), nil); err != nil || rev != head+1 {
		t.Fatalf("plain touch: %d, %v", rev, err)
	}
	if rev, err := s.Write(touch(t, "doc:b#viewer@user:ann"), nil); err != nil || rev != head+1 {
		t.Fatalf("plain no-op touch: %d, %v", rev, err)
	}
}

// TestWriteOnceRefusalsAreNotRecorded: a keyed write that is refused (a
// conflict, an unmet precondition) records nothing, so a retry is judged
// again and commits once what stopped it is gone.
func TestWriteOnceRefusalsAreNotRecorded(t *testing.T) {
	s := newStore(t, "")
	withSchema(t, s)
	write(t, s, OpTouch, "doc:a#viewer@user:ann")
	ups := create(t, "doc:a#viewer@user:ann")
	if _, _, err := s.WriteOnce("k", ups, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting create: %v", err)
	}
	if n := s.IdempotencyRecords(); n != 0 {
		t.Fatalf("a refused write left %d records", n)
	}
	write(t, s, OpDelete, "doc:a#viewer@user:ann")
	rev, replayed := writeOnce(t, s, "k", ups)
	if replayed || rev != s.Head() {
		t.Fatalf("retry once free: rev %d replayed %v", rev, replayed)
	}
}

func TestIdempotencyKeyValidation(t *testing.T) {
	s := newStore(t, "")
	withSchema(t, s)
	for _, key := range []string{"has space", "tab\t", "é", string(make([]byte, MaxIdempotencyKey+1))} {
		if _, _, err := s.WriteOnce(key, touch(t, "doc:a#viewer@user:ann"), nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("write key %q: %v", key, err)
		}
		if _, err := s.DeleteByFilter(DeleteRequest{Filter: Filter{ResourceType: "doc"}, IdempotencyKey: key}); !errors.Is(err, ErrInvalid) {
			t.Errorf("delete key %q: %v", key, err)
		}
	}
	long := fmt.Sprintf("%0*d", MaxIdempotencyKey, 7)
	if _, _, err := s.WriteOnce(long, touch(t, "doc:a#viewer@user:ann"), nil); err != nil {
		t.Fatalf("a key of %d bytes: %v", MaxIdempotencyKey, err)
	}
	if s.Head() != 2 {
		t.Fatalf("head %d", s.Head())
	}
}

// TestDeleteOnceReplays: a retried keyed delete by filter gets the first
// attempt's count and partial flag back and does not delete the next
// page.
func TestDeleteOnceReplays(t *testing.T) {
	dir := t.TempDir()
	s := newStore(t, dir)
	withSchema(t, s)
	for i := range 5 {
		write(t, s, OpTouch, fmt.Sprintf("doc:d%d#viewer@user:ann", i))
	}
	req := DeleteRequest{Filter: Filter{ResourceType: "doc"}, Limit: 2, AllowPartial: true, IdempotencyKey: "page-1"}
	first, err := s.DeleteByFilter(req)
	if err != nil || first.Deleted != 2 || !first.Partial || first.Replayed {
		t.Fatalf("first attempt: %+v, %v", first, err)
	}
	for range 2 {
		again, err := s.DeleteByFilter(req)
		want := first
		want.Replayed = true
		if err != nil || again != want {
			t.Fatalf("retry: %+v, %v, want %+v", again, err, want)
		}
	}
	if got := allDocs(t, s); len(got) != 3 {
		t.Fatalf("after retries %d relationships are left, want 3: %v", len(got), got)
	}
	other := req
	other.Limit = 3
	if _, err := s.DeleteByFilter(other); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("another limit under the key: %v", err)
	}

	// A keyed delete that matches nothing still records its answer.
	none := DeleteRequest{Filter: Filter{ResourceType: "doc", ResourceID: "nothing"}, IdempotencyKey: "none"}
	res, err := s.DeleteByFilter(none)
	if err != nil || res.Deleted != 0 || res.Revision != first.Revision+1 {
		t.Fatalf("keyed delete of nothing: %+v, %v", res, err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = newStore(t, dir)
	again, err := s.DeleteByFilter(req)
	if err != nil || again.Revision != first.Revision || again.Deleted != 2 || !again.Partial || !again.Replayed {
		t.Fatalf("retry after a restart: %+v, %v", again, err)
	}
	if got := allDocs(t, s); len(got) != 3 {
		t.Fatalf("after a restart %d relationships are left, want 3", len(got))
	}
}

// TestIdempotencyRetention: a record lasts while its revision is within
// the retention window of the head, also across a restart; after that its
// key is free and a retry is a new write.
func TestIdempotencyRetention(t *testing.T) {
	dir := t.TempDir()
	open := func() *Store {
		s, err := Open(Options{Dir: dir, Retention: 4})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	s := open()
	withSchema(t, s)
	ups := touch(t, "doc:kept#viewer@user:ann")
	rev, _ := writeOnce(t, s, "k", ups)
	for i := range 3 {
		write(t, s, OpTouch, fmt.Sprintf("doc:x%d#viewer@user:ann", i))
	}
	// rev+3 is the head: still inside a window of 4.
	if got, replayed := writeOnce(t, s, "k", ups); !replayed || got != rev {
		t.Fatalf("inside the window: rev %d replayed %v", got, replayed)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	if got, replayed := writeOnce(t, s, "k", ups); !replayed || got != rev {
		t.Fatalf("inside the window after a restart: rev %d replayed %v", got, replayed)
	}
	write(t, s, OpTouch, "doc:x3#viewer@user:ann")
	if n := s.IdempotencyRecords(); n != 0 {
		t.Fatalf("%d records once the window passed", n)
	}
	got, replayed := writeOnce(t, s, "k", ups)
	if replayed || got != s.Head() || got <= rev+4 {
		t.Fatalf("outside the window: rev %d replayed %v head %d", got, replayed, s.Head())
	}
	// The key now names the new write, also after a restart.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	if again, replayed := writeOnce(t, s, "k", ups); !replayed || again != got {
		t.Fatalf("reused key after a restart: rev %d replayed %v, want %d", again, replayed, got)
	}
	if n := s.IdempotencyRecords(); n != 1 {
		t.Fatalf("%d records, want 1", n)
	}
}

// TestCheckpointKeepsIdempotencyRecords: an online checkpoint carries the
// live records, so a retry after the log was compacted and the store
// restarted is still answered.
func TestCheckpointKeepsIdempotencyRecords(t *testing.T) {
	dir := t.TempDir()
	s := newStore(t, dir)
	withSchema(t, s)
	revs := map[string]Revision{}
	for i := range 4 {
		k := fmt.Sprintf("k%d", i)
		revs[k], _ = writeOnce(t, s, k, create(t, fmt.Sprintf("doc:d%d#viewer@user:ann", i)))
	}
	if err := s.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	after, _ := writeOnce(t, s, "late", create(t, "doc:late#viewer@user:ann"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = newStore(t, dir)
	for i := range 4 {
		k := fmt.Sprintf("k%d", i)
		got, replayed := writeOnce(t, s, k, create(t, fmt.Sprintf("doc:d%d#viewer@user:ann", i)))
		if !replayed || got != revs[k] {
			t.Fatalf("%s: rev %d replayed %v, want %d", k, got, replayed, revs[k])
		}
	}
	if got, replayed := writeOnce(t, s, "late", create(t, "doc:late#viewer@user:ann")); !replayed || got != after {
		t.Fatalf("late: rev %d replayed %v, want %d", got, replayed, after)
	}
}

// TestRetryWaitsForInflightAttempt holds the fsync of a keyed write's
// first attempt, as a client times out on it, and retries meanwhile: the
// retry waits for the first attempt and replays its revision. When the
// first attempt's fsync fails, the waiting retry is judged again and
// commits the write once, at the revision the failure freed.
func TestRetryWaitsForInflightAttempt(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			s, g := openGated(t, t.TempDir())
			testRetryWaits(t, s, g, fail)
		})
	}
}

// TestStorageRetryWaitsForInflightAttempt is the same on a disk store.
func TestStorageRetryWaitsForInflightAttempt(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			s, g := openGatedDisk(t, t.TempDir())
			testRetryWaits(t, s.Store, g, fail)
		})
	}
}

func testRetryWaits(t *testing.T, s *Store, g *gatedWAL, fail bool) {
	ups := create(t, "doc:a#viewer@user:ann")
	head := s.Head()
	type result struct {
		rev      Revision
		replayed bool
		err      error
	}
	attempt := func() chan result {
		ch := make(chan result, 1)
		go func() {
			rev, replayed, err := s.WriteOnce("k", ups, nil)
			ch <- result{rev, replayed, err}
		}()
		return ch
	}
	g.setHold(true)
	first := attempt()
	gate := heldFsync(t, g)
	retry := attempt()
	// The retry must not answer while the first attempt is in flight.
	select {
	case r := <-retry:
		t.Fatalf("the retry answered while the first attempt was in flight: %+v", r)
	case <-time.After(20 * time.Millisecond):
	}
	g.setHold(false)
	if fail {
		gate <- syscall.EIO
	} else {
		gate <- nil
	}
	r1, r2 := <-first, <-retry
	if fail {
		if r1.err == nil || !errors.Is(r1.err, ErrUnavailable) {
			t.Fatalf("first attempt: %+v, want unavailable", r1)
		}
		if r2.err != nil || r2.replayed || r2.rev != head+1 {
			t.Fatalf("retry after a failed attempt: %+v, want a commit at %d", r2, head+1)
		}
	} else {
		if r1.err != nil || r1.replayed || r1.rev != head+1 {
			t.Fatalf("first attempt: %+v", r1)
		}
		if r2.err != nil || !r2.replayed || r2.rev != r1.rev {
			t.Fatalf("retry: %+v, want a replay of %d", r2, r1.rev)
		}
	}
	if s.Head() != head+1 {
		t.Fatalf("head %d, want one revision after %d", s.Head(), head)
	}
	changes, err := s.Changes(head, 10)
	if err != nil || len(changes) != 1 {
		t.Fatalf("changes %v (%v), want one create", changes, err)
	}
	if rev, replayed := writeOnce(t, s, "k", ups); !replayed || rev != head+1 {
		t.Fatalf("a later retry: rev %d replayed %v", rev, replayed)
	}
}

// TestStorageIdempotencyRows: on a disk store each keyed write leaves one
// row in its scope, and the rows of expired records are deleted by later
// commits and never read back as records.
func TestStorageIdempotencyRows(t *testing.T) {
	dir := t.TempDir()
	d := openDiskStore(t, dir, nil)
	withSchema(t, d.Store)
	d.retention = 3
	rows := func() int {
		t.Helper()
		n := 0
		err := d.ts.View(d.scope, func(tx *tenant.Tx) error {
			return tx.ScanRevision(storage.SpaceSchemas, []string{idemRow}, func([]string, []byte, storage.Revision) bool {
				n++
				return true
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for i := range 3 {
		writeOnce(t, d.Store, fmt.Sprintf("k%d", i), touch(t, fmt.Sprintf("doc:d%d#viewer@user:ann", i)))
	}
	if n := rows(); n != 3 {
		t.Fatalf("%d rows, want 3", n)
	}
	// Three more revisions take k0, k1 and k2 out of the window; the
	// commits after each expiry delete its row.
	for i := range 4 {
		write(t, d.Store, OpTouch, fmt.Sprintf("doc:x%d#viewer@user:ann", i))
	}
	if n, recs := rows(), d.IdempotencyRecords(); n != 0 || recs != 0 {
		t.Fatalf("%d rows and %d records after the window, want none", n, recs)
	}

	// Records are read back at open and expire by the window in force
	// then; the commit after the expiry deletes the row.
	writeOnce(t, d.Store, "late", touch(t, "doc:late#viewer@user:ann"))
	d.close(t)
	d = openDiskStore(t, dir, nil)
	d.retention = 1
	if n := d.IdempotencyRecords(); n != 1 {
		t.Fatalf("%d records loaded, want 1", n)
	}
	write(t, d.Store, OpTouch, "doc:y#viewer@user:ann")
	write(t, d.Store, OpTouch, "doc:z#viewer@user:ann")
	if n := rows(); n != 0 {
		t.Fatalf("%d rows left", n)
	}
}

// TestBadIdempotencyRecordsAreRefused: a log whose idempotency records
// are malformed does not open.
func TestBadIdempotencyRecordsAreRefused(t *testing.T) {
	fp := make([]byte, 32)
	good := walIdem{Key: "k", Fingerprint: fp}
	for name, rec := range map[string]walRecord{
		"write naming a revision":      {Rev: 2, Type: recWrite, Idem: &walIdem{Rev: 2, Key: "k", Fingerprint: fp}},
		"write with a bad key":         {Rev: 2, Type: recWrite, Idem: &walIdem{Key: "a b", Fingerprint: fp}},
		"write with a short print":     {Rev: 2, Type: recWrite, Idem: &walIdem{Key: "k", Fingerprint: fp[:31]}},
		"write deleting too many":      {Rev: 2, Type: recWrite, Idem: &walIdem{Key: "k", Fingerprint: fp, Deleted: MaxDeletesPerFilter + 1}},
		"checkpoint without revisions": {Rev: 2, Type: recCheckpoint, Schema: testSchema, Idems: []walIdem{good}},
		"checkpoint from the future":   {Rev: 2, Type: recCheckpoint, Schema: testSchema, Idems: []walIdem{{Rev: 3, Key: "k", Fingerprint: fp}}},
		"checkpoint out of order": {Rev: 3, Type: recCheckpoint, Schema: testSchema,
			Idems: []walIdem{{Rev: 2, Key: "a", Fingerprint: fp}, {Rev: 1, Key: "b", Fingerprint: fp}}},
		"checkpoint with a bad record": {Rev: 2, Type: recCheckpoint, Schema: testSchema, Idems: []walIdem{{Rev: 1, Key: "", Fingerprint: fp}}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			first, _ := encodeRecord(walRecord{Rev: 1, Type: recSchema, Schema: testSchema})
			b, err := encodeRecord(rec)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, walName), append(first, b...), 0o600); err != nil {
				t.Fatal(err)
			}
			if s, err := Open(Options{Dir: dir}); err == nil {
				s.Close()
				t.Fatal("opened a log with a bad idempotency record")
			}
		})
	}
}

func TestIdempotencyRowEncoding(t *testing.T) {
	rec := &idemRecord{key: "k", deleted: 1000, partial: true}
	for i := range rec.fp {
		rec.fp[i] = byte(i)
	}
	got, err := decodeIdemRow("k", encodeIdemRow(rec))
	if err != nil || got.fp != rec.fp || got.deleted != 1000 || !got.partial || got.key != "k" {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	good := encodeIdemRow(rec)
	for name, b := range map[string][]byte{
		"empty":          nil,
		"unknown format": append([]byte{2}, good[1:]...),
		"cut":            good[:20],
		"bad flags":      append(append(append([]byte{}, good[:33]...), 2), good[34:]...),
		"trailing bytes": append(append([]byte{}, good...), 0),
		"no count":       good[:34],
		"too many":       append(append([]byte{}, good[:34]...), 0xe9, 0x07),
	} {
		if _, err := decodeIdemRow("k", b); err == nil {
			t.Errorf("%s: decoded %x", name, b)
		}
	}
}
