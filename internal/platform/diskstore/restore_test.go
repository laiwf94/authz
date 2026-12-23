package diskstore

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/segment"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

func seqOf(err error, its ...storage.Item) iter.Seq2[storage.Item, error] {
	return func(yield func(storage.Item, error) bool) {
		for _, it := range its {
			if !yield(it, nil) {
				return
			}
		}
		if err != nil {
			yield(storage.Item{}, err)
		}
	}
}

func scanItems(t testing.TB, m storage.MVCC, rev storage.Revision) []storage.Item {
	t.Helper()
	r, err := m.Snapshot(rev)
	if err != nil {
		t.Fatalf("snapshot %d: %v", rev, err)
	}
	var out []storage.Item
	if err := r.Scan(storage.All, func(it storage.Item) bool { out = append(out, it); return true }); err != nil {
		t.Fatal(err)
	}
	return out
}

func sameItems(t testing.TB, got, want []storage.Item) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d items, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].Key, want[i].Key) || !bytes.Equal(got[i].Value, want[i].Value) || got[i].ModRevision != want[i].ModRevision {
			t.Fatalf("item %d: %q=%q@%d, want %q=%q@%d", i, got[i].Key, got[i].Value, got[i].ModRevision, want[i].Key, want[i].Value, want[i].ModRevision)
		}
	}
}

// restoreSource builds a memory store with history, deletions and a
// compaction and returns it with its items at the head.
func restoreSource(t testing.TB, n int) (*memstore.Store, []storage.Item) {
	t.Helper()
	src := memstore.New()
	t.Cleanup(func() { src.Close() })
	for i := 0; i < n; i++ {
		var b storage.Batch
		b.Put(fmt.Appendf(nil, "key/%05d", i%(n/3+1)), bytes.Repeat(fmt.Appendf(nil, "%d.", i), 1+i%9))
		if i%7 == 0 {
			b.Delete(fmt.Appendf(nil, "key/%05d", (i+11)%(n/3+1)))
		}
		if _, err := src.Commit(&b); err != nil {
			t.Fatal(err)
		}
	}
	if err := src.Compact(src.Head() / 2); err != nil {
		t.Fatal(err)
	}
	return src, scanItems(t, src, src.Head())
}

// TestRestoreHoldsTheSnapshot restores a disk store from another store's
// head into segments cut small, checks it reads the same items with the
// same revisions, commits on from the restored revision, and keeps all of
// it across a flush, a full compaction and a restart.
func TestRestoreHoldsTheSnapshot(t *testing.T) {
	src, want := restoreSource(t, 2000)
	head := src.Head()
	dir := filepath.Join(t.TempDir(), "restored")
	opts := Options{TargetFileSize: 2 << 10, Segment: segment.Options{BlockSize: 256}, MemtableSize: 4 << 10}
	s, err := Restore(dir, opts, head, seqOf(nil, want...))
	if err != nil {
		t.Fatal(err)
	}
	if s.Head() != head || s.MinRevision() != head {
		t.Fatalf("head %d, min %d; want %d", s.Head(), s.MinRevision(), head)
	}
	st := s.Stats()
	if st.Segments < 5 || len(st.Levels) != DefaultMaxLevels+1 || st.Levels[DefaultMaxLevels].Segments != st.Segments {
		t.Fatalf("restored into %d segments over levels %+v, want several in the bottom level", st.Segments, st.Levels)
	}
	sameItems(t, scanItems(t, s, head), want)
	if _, err := s.Snapshot(head - 1); !errors.Is(err, storage.ErrCompacted) {
		t.Fatalf("snapshot before the restored revision: %v", err)
	}
	for _, it := range want[:50] {
		r, _ := s.Snapshot(head)
		got, ok, err := r.Get(it.Key)
		if err != nil || !ok || !bytes.Equal(got.Value, it.Value) || got.ModRevision != it.ModRevision {
			t.Fatalf("get %q: %v %v %v", it.Key, got, ok, err)
		}
	}

	// Commit on from the restored revision, through flushes.
	m2, err := memstore.Restore(head, seqOf(nil, want...))
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	for i := 0; i < 300; i++ {
		var b storage.Batch
		b.Put(fmt.Appendf(nil, "key/%05d", (i*37)%900), fmt.Appendf(nil, "after %d", i))
		if i%4 == 0 {
			b.Delete(fmt.Appendf(nil, "key/%05d", (i*53)%900))
		}
		r1, err1 := s.Commit(&b)
		r2, err2 := m2.Commit(&b)
		if err1 != nil || err2 != nil || r1 != r2 || r1 != head+storage.Revision(i)+1 {
			t.Fatalf("commit %d: %d %v, model %d %v", i, r1, err1, r2, err2)
		}
	}
	end := s.Head()
	if cs, err := s.Changes(head, 1000); err != nil || len(cs) != 300 || cs[0].Revision != head+1 {
		t.Fatalf("changes after the restored revision: %d %v", len(cs), err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	sameItems(t, scanItems(t, s, head), want)
	sameItems(t, scanItems(t, s, end), scanItems(t, m2, end))
	if err := s.Compact(end); err != nil {
		t.Fatal(err)
	}
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	sameItems(t, scanItems(t, s, end), scanItems(t, m2, end))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir, opts)
	defer s.Close()
	if s.Head() != end || s.MinRevision() != end {
		t.Fatalf("reopened at head %d, min %d; want %d", s.Head(), s.MinRevision(), end)
	}
	sameItems(t, scanItems(t, s, end), scanItems(t, m2, end))
}

// TestRestoreEmptyAndReopen restores an empty checkpoint, which writes
// only a manifest, and reopens it before and after a commit.
func TestRestoreEmptyAndReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := Restore(dir, Options{}, 77, seqOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.Head() != 77 || s.MinRevision() != 77 || s.Stats().Segments != 0 {
		t.Fatalf("head %d, min %d, %d segments", s.Head(), s.MinRevision(), s.Stats().Segments)
	}
	s.Close()
	s = mustOpen(t, dir, Options{})
	if rev := commit(t, s, "a", "1"); rev != 78 {
		t.Fatalf("commit at %d", rev)
	}
	s.Close()
	s = mustOpen(t, dir, Options{})
	defer s.Close()
	if s.Head() != 78 || s.MinRevision() != 77 {
		t.Fatalf("reopened at head %d, min %d", s.Head(), s.MinRevision())
	}
}

// TestRestoreFailuresLeaveNoStore feeds restores that fail at the start,
// in the middle and at the end, and checks each leaves a directory that
// holds no store, so the next restore into it succeeds.
func TestRestoreFailuresLeaveNoStore(t *testing.T) {
	_, want := restoreSource(t, 600)
	rev := want[len(want)-1].ModRevision + 1000
	boom := errors.New("boom")
	opts := Options{TargetFileSize: 1 << 10, Segment: segment.Options{BlockSize: 128}}
	bad := append([]storage.Item(nil), want...)
	bad[len(bad)/2], bad[len(bad)/2+1] = bad[len(bad)/2+1], bad[len(bad)/2]
	dir := filepath.Join(t.TempDir(), "r")
	for name, c := range map[string]struct {
		seq  iter.Seq2[storage.Item, error]
		want error
	}{
		"error at once":      {seqOf(boom), boom},
		"error at the end":   {seqOf(boom, want...), boom},
		"out of order":       {seqOf(nil, bad...), storage.ErrInvalid},
		"newer than the rev": {seqOf(nil, storage.Item{Key: []byte("a"), ModRevision: rev + 1}), storage.ErrInvalid},
	} {
		if s, err := Restore(dir, opts, rev, c.seq); !errors.Is(err, c.want) || s != nil {
			t.Fatalf("%s: %v, %v; want %v", name, s, err, c.want)
		}
		if held, err := Holds(dir); err != nil || held {
			t.Fatalf("%s: the directory holds a store after a failed restore (%v)", name, err)
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 0 {
			t.Fatalf("%s: left %d files", name, len(ents))
		}
	}
	s, err := Restore(dir, opts, rev, seqOf(nil, want...))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sameItems(t, scanItems(t, s, rev), want)
	if _, err := Restore(dir, opts, rev, seqOf(nil)); err == nil {
		t.Fatal("restored into a directory holding a store")
	}
}

// TestRestoreSegmentWriteFailure fails the creation of the third segment:
// the restore fails and removes the two it wrote.
func TestRestoreSegmentWriteFailure(t *testing.T) {
	_, want := restoreSource(t, 900)
	orig := createFile
	n := 0
	createFile = func(path string) (*os.File, error) {
		if n++; n == 3 {
			return nil, errors.New("disk full")
		}
		return orig(path)
	}
	defer func() { createFile = orig }()
	dir := t.TempDir()
	rev := want[len(want)-1].ModRevision + 900
	if _, err := Restore(dir, Options{TargetFileSize: 1 << 10}, rev, seqOf(nil, want...)); err == nil || !strings.Contains(err.Error(), "disk full") || n != 3 {
		t.Fatalf("restore after %d files: %v", n, err)
	}
	if held, _ := Holds(dir); held {
		t.Fatal("a failed restore left a store")
	}
}
