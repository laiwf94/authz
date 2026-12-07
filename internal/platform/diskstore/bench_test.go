package diskstore

import (
	"fmt"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

const benchN = 100_000

// benchKey is a relationship tuple key, as the segment benchmarks use.
func benchKey(i int) []byte {
	return storage.SpaceRelationships.Key("document", fmt.Sprintf("doc-%07d", i/10), "viewer", fmt.Sprintf("user:u%06d", i%10*7919%100000))
}

// benchStore loads benchN relationships in batches of 100: in one
// memtable, or flushed to segments of 4 MiB of memtable each.
func benchStore(b *testing.B, flush bool) *Store {
	opts := Options{Sync: wal.SyncNever, MemtableSize: 1 << 30}
	if flush {
		opts.MemtableSize = 4 << 20
	}
	s, err := Open(b.TempDir(), opts)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	var batch storage.Batch
	for i := 0; i < benchN; i++ {
		batch.Put(benchKey(i), []byte(`{"e":0}`))
		if batch.Len() == 100 {
			if _, err := s.Commit(&batch); err != nil {
				b.Fatal(err)
			}
			batch.Reset()
		}
	}
	if flush {
		if err := s.Flush(); err != nil {
			b.Fatal(err)
		}
	}
	return s
}

func benchGet(b *testing.B, flush bool) {
	s := benchStore(b, flush)
	keys := make([][]byte, 1024)
	for i := range keys {
		keys[i] = benchKey(i * 97 % benchN)
	}
	r, _ := s.Snapshot(s.Head())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok, err := r.Get(keys[i%len(keys)]); !ok || err != nil {
			b.Fatal(ok, err)
		}
	}
}

// BenchmarkGetMemtable reads from 100,000 relationships in memtables.
func BenchmarkGetMemtable(b *testing.B) { benchGet(b, false) }

// BenchmarkGetSegments reads the same relationships flushed to segments.
func BenchmarkGetSegments(b *testing.B) { benchGet(b, true) }

func benchScan(b *testing.B, flush bool) {
	s := benchStore(b, flush)
	r, _ := s.Snapshot(s.Head())
	b.ReportAllocs()
	b.ResetTimer()
	n := 0
	for i := 0; i < b.N; i++ {
		if err := r.Scan(storage.All, func(storage.Item) bool { n++; return true }); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(n), "ns/item")
}

func BenchmarkScanMemtable(b *testing.B) { benchScan(b, false) }
func BenchmarkScanSegments(b *testing.B) { benchScan(b, true) }

// BenchmarkCommit commits one relationship per batch, without fsync, so
// it measures the store rather than the disk.
func BenchmarkCommit(b *testing.B) {
	s, err := Open(b.TempDir(), Options{Sync: wal.SyncNever})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	var batch storage.Batch
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		batch.Reset()
		batch.Put(benchKey(i), []byte(`{"e":0}`))
		if _, err := s.Commit(&batch); err != nil {
			b.Fatal(err)
		}
	}
}
