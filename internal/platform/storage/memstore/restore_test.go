package memstore

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// items yields its arguments, then err when it is not nil.
func items(err error, its ...storage.Item) iter.Seq2[storage.Item, error] {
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

func scanAll(t *testing.T, r storage.Reader) []storage.Item {
	t.Helper()
	var out []storage.Item
	if err := r.Scan(storage.All, func(it storage.Item) bool { out = append(out, it); return true }); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRestoreHoldsTheSnapshot restores a store from another's head after
// puts, overwrites, deletes and a compaction, and checks it reads the
// same items with the same revisions, starts its history at the head and
// commits on from it.
func TestRestoreHoldsTheSnapshot(t *testing.T) {
	src := New()
	defer src.Close()
	for i := 0; i < 300; i++ {
		var b storage.Batch
		b.Put(fmt.Appendf(nil, "k%03d", i%97), fmt.Appendf(nil, "v%d", i))
		if i%5 == 0 {
			b.Delete(fmt.Appendf(nil, "k%03d", (i+40)%97))
		}
		if _, err := src.Commit(&b); err != nil {
			t.Fatal(err)
		}
		if i == 150 {
			if err := src.Compact(120); err != nil {
				t.Fatal(err)
			}
		}
	}
	head := src.Head()
	snap, err := src.Snapshot(head)
	if err != nil {
		t.Fatal(err)
	}
	want := scanAll(t, snap)
	s, err := Restore(head, items(nil, want...))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Head() != head || s.MinRevision() != head || s.Keys() != len(want) {
		t.Fatalf("head %d, min %d, keys %d; want %d, %d, %d", s.Head(), s.MinRevision(), s.Keys(), head, head, len(want))
	}
	r, err := s.Snapshot(head)
	if err != nil {
		t.Fatal(err)
	}
	got := scanAll(t, r)
	if len(got) != len(want) {
		t.Fatalf("%d items, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].Key, want[i].Key) || !bytes.Equal(got[i].Value, want[i].Value) || got[i].ModRevision != want[i].ModRevision {
			t.Fatalf("item %d: %q=%q@%d, want %q=%q@%d", i, got[i].Key, got[i].Value, got[i].ModRevision, want[i].Key, want[i].Value, want[i].ModRevision)
		}
		if it, ok, err := r.Get(want[i].Key); err != nil || !ok || it.ModRevision != want[i].ModRevision {
			t.Fatalf("get %q: %v %v %v", want[i].Key, it, ok, err)
		}
	}
	if _, err := s.Snapshot(head - 1); !errors.Is(err, storage.ErrCompacted) {
		t.Fatalf("snapshot before the restored revision: %v", err)
	}
	if cs, err := s.Changes(head, 10); err != nil || len(cs) != 0 {
		t.Fatalf("changes after the head: %v %v", cs, err)
	}
	var b storage.Batch
	b.Put([]byte("k000"), []byte("new")).Put([]byte("zz"), nil)
	rev, err := s.Commit(&b, storage.Condition{Key: want[0].Key, Kind: storage.ModRevisionIs, Revision: want[0].ModRevision})
	if err != nil || rev != head+1 {
		t.Fatalf("commit on the restored store: %d %v", rev, err)
	}
	if r2, _ := s.Snapshot(rev); len(scanAll(t, r2)) != len(want)+1 {
		t.Fatalf("commit did not add a key")
	}
	if got := scanAll(t, r); len(got) != len(want) {
		t.Fatalf("the restored revision changed under a commit")
	}
}

func TestRestoreEmpty(t *testing.T) {
	s, err := Restore(42, items(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.Head() != 42 || s.MinRevision() != 42 || s.Keys() != 0 {
		t.Fatalf("head %d, min %d, keys %d", s.Head(), s.MinRevision(), s.Keys())
	}
	if rev, err := s.Commit(new(storage.Batch).Put([]byte("a"), nil)); err != nil || rev != 43 {
		t.Fatalf("commit: %d %v", rev, err)
	}
}

func TestRestoreRefusesBadItems(t *testing.T) {
	it := func(k string, rev storage.Revision) storage.Item {
		return storage.Item{Key: []byte(k), Value: []byte("v"), ModRevision: rev}
	}
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		seq  iter.Seq2[storage.Item, error]
		want error
	}{
		"out of order":     {items(nil, it("b", 1), it("a", 1)), storage.ErrInvalid},
		"repeated":         {items(nil, it("a", 1), it("a", 2)), storage.ErrInvalid},
		"empty key":        {items(nil, it("", 1)), storage.ErrInvalid},
		"no revision":      {items(nil, it("a", 0)), storage.ErrInvalid},
		"after the head":   {items(nil, it("a", 11)), storage.ErrInvalid},
		"source error":     {items(boom, it("a", 1)), boom},
		"huge value":       {items(nil, storage.Item{Key: []byte("a"), ModRevision: 1, Value: make([]byte, storage.MaxValueSize+1)}), storage.ErrInvalid},
		"huge key":         {items(nil, storage.Item{Key: make([]byte, storage.MaxKeySize+1), ModRevision: 1}), storage.ErrInvalid},
		"error before any": {items(boom), boom},
	} {
		if s, err := Restore(10, c.seq); !errors.Is(err, c.want) || s != nil {
			t.Errorf("%s: %v, %v; want %v", name, s, err, c.want)
		}
	}
}
