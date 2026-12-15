package diskstore

import (
	"fmt"
	"sync/atomic"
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
// memtable, or flushed to level-0 segments of 4 MiB of memtable each and
// left there.
func benchStore(b *testing.B, flush bool) *Store {
	opts := Options{Sync: wal.SyncNever, MemtableSize: 1 << 30, DisableAutoCompaction: true}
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

// overwritten loads benchN relationships and writes each again twice, the
// last time as a deletion for one in ten, in level-0 segments, with the
// minimum revision at the head: two thirds of the versions are garbage.
func overwritten(b *testing.B) (*Store, int64) {
	s, err := Open(b.TempDir(), Options{Sync: wal.SyncNever, MemtableSize: 4 << 20, DisableAutoCompaction: true})
	if err != nil {
		b.Fatal(err)
	}
	var batch storage.Batch
	for round := 0; round < 3; round++ {
		for i := 0; i < benchN; i++ {
			if round == 2 && i%10 == 0 {
				batch.Delete(benchKey(i))
			} else {
				batch.Put(benchKey(i), []byte(fmt.Sprintf(`{"e":%d}`, round)))
			}
			if batch.Len() == 100 {
				if _, err := s.Commit(&batch); err != nil {
					b.Fatal(err)
				}
				batch.Reset()
			}
		}
	}
	if err := s.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := s.Compact(s.Head()); err != nil {
		b.Fatal(err)
	}
	return s, s.Stats().SegmentBytes
}

// BenchmarkCompactAll merges the level-0 segments of 300,000 versions of
// 100,000 relationships into level 1, dropping the garbage. It reports
// the input rate and how much of the input was kept.
func BenchmarkCompactAll(b *testing.B) {
	var in, out int64
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		s, n := overwritten(b)
		b.StartTimer()
		if err := s.CompactAll(); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		in, out = n, s.Stats().SegmentBytes
		s.Close()
		b.StartTimer()
	}
	b.SetBytes(in)
	b.ReportMetric(float64(out)/float64(in), "kept")
}

// BenchmarkGetOverwritten and BenchmarkGetCompacted read the same
// relationships before and after CompactAll.
func BenchmarkGetOverwritten(b *testing.B) { benchGetOverwritten(b, false) }
func BenchmarkGetCompacted(b *testing.B)   { benchGetOverwritten(b, true) }

func benchGetOverwritten(b *testing.B, compact bool) {
	s, _ := overwritten(b)
	defer s.Close()
	if compact {
		if err := s.CompactAll(); err != nil {
			b.Fatal(err)
		}
	}
	keys := make([][]byte, 1024)
	for i := range keys {
		keys[i] = benchKey((i*97 + 1) % benchN)
		if (i*97+1)%benchN%10 == 0 {
			keys[i] = benchKey((i*97 + 2) % benchN)
		}
	}
	r, _ := s.Snapshot(s.Head())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok, err := r.Get(keys[i%len(keys)]); !ok || err != nil {
			b.Fatal(ok, err)
		}
	}
	b.ReportMetric(float64(s.Stats().Segments), "segments")
}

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

// BenchmarkCommitParallel commits one relationship per batch from many
// writers with every commit fsynced, on a real disk: the writers waiting
// for one fsync share the next. fsyncs/op is the fraction of commits that
// paid for one.
func BenchmarkCommitParallel(b *testing.B) {
	// The writers are par goroutines per GOMAXPROCS.
	for _, par := range []int{1, 4, 16, 64} {
		b.Run(fmt.Sprintf("par=%d", par), func(b *testing.B) {
			s, err := Open(b.TempDir(), Options{})
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			var n atomic.Int64
			b.SetParallelism(par)
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				var batch storage.Batch
				for pb.Next() {
					batch.Reset()
					batch.Put(benchKey(int(n.Add(1))), []byte(`{"e":0}`))
					if _, err := s.Commit(&batch); err != nil {
						b.Error(err)
						return
					}
				}
			})
			b.StopTimer()
			st := s.Stats().Log
			b.ReportMetric(float64(st.Syncs)/float64(st.Commits), "fsyncs/op")
		})
	}
}
