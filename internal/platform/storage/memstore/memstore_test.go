package memstore

import (
	"fmt"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, storetest.Factory{
		Open: func(testing.TB, string) storage.MVCC { return New() },
	})
}

func TestConformanceKV(t *testing.T) {
	storetest.RunKV(t, func(testing.TB, string) storage.KV { return storage.Head(New()) })
}

// TestCompactFreesKeys checks that compaction drops deleted keys and old
// versions, so a store that churns keys does not grow.
func TestCompactFreesKeys(t *testing.T) {
	s := New()
	defer s.Close()
	for round := 0; round < 20; round++ {
		var b storage.Batch
		for i := 0; i < 500; i++ {
			b.Put([]byte(fmt.Sprintf("r%02d/%03d", round, i)), []byte("v"))
		}
		if _, err := s.Commit(&b); err != nil {
			t.Fatal(err)
		}
		b.Reset()
		for i := 0; i < 500; i++ {
			b.Delete([]byte(fmt.Sprintf("r%02d/%03d", round, i)))
		}
		if _, err := s.Commit(&b); err != nil {
			t.Fatal(err)
		}
		if err := s.Compact(s.Head()); err != nil {
			t.Fatal(err)
		}
		if n := s.Keys(); n != 0 {
			t.Fatalf("round %d: %d keys left after deleting and compacting all", round, n)
		}
	}
	if s.level != 1 {
		t.Fatalf("skip list kept %d levels with no keys", s.level)
	}
	if _, err := s.Commit(new(storage.Batch).Put([]byte("k"), []byte("1"))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(new(storage.Batch).Put([]byte("k"), []byte("2"))); err != nil {
		t.Fatal(err)
	}
	if err := s.Compact(s.Head()); err != nil {
		t.Fatal(err)
	}
	n := s.findGE([]byte("k"), nil)
	if len(n.versions) != 1 || string(n.versions[0].value) != "2" {
		t.Fatalf("versions after compaction: %+v", n.versions)
	}
}

func BenchmarkCommit(b *testing.B) {
	s := New()
	defer s.Close()
	var batch storage.Batch
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		batch.Reset()
		batch.Put(storage.SpaceRelationships.Key("doc", fmt.Sprint(i%100000), "viewer", "user", "u"), nil)
		if _, err := s.Commit(&batch); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGet(b *testing.B) {
	s := New()
	defer s.Close()
	var batch storage.Batch
	keys := make([][]byte, 100000)
	for i := range keys {
		keys[i] = storage.SpaceRelationships.Key("doc", fmt.Sprint(i), "viewer", "user", "u")
		batch.Put(keys[i], nil)
	}
	if _, err := s.Commit(&batch); err != nil {
		b.Fatal(err)
	}
	r, _ := s.Snapshot(s.Head())
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if _, ok, err := r.Get(keys[i%len(keys)]); !ok || err != nil {
			b.Fatal(ok, err)
		}
	}
}
