package segment

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// benchEntries returns n relationship keys as the disk store will write
// them, (doc id, relation, subject) tuples in the relationships space, one
// version each with a small value.
func benchEntries(n int) []Entry {
	es := make([]Entry, n)
	for i := range es {
		es[i] = Entry{
			Key:   storage.SpaceRelationships.Key("document", fmt.Sprintf("doc-%07d", i/10), "viewer", fmt.Sprintf("user:u%06d", i%10*7919%100000)),
			Rev:   uint64(1 + i),
			Value: []byte(`{"e":0}`),
		}
	}
	sortEntries(es)
	return es
}

func benchFile(b *testing.B, es []Entry) (*Reader, Info) {
	path := filepath.Join(b.TempDir(), "bench.seg")
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	w := NewWriter(f, Options{})
	for _, e := range es {
		if err := w.Add(e); err != nil {
			b.Fatal(err)
		}
	}
	info, err := w.Finish()
	if err != nil {
		b.Fatal(err)
	}
	f.Close()
	if f, err = os.Open(path); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { f.Close() })
	r, err := Open(f, info.Size)
	if err != nil {
		b.Fatal(err)
	}
	return r, info
}

const benchN = 100_000

func BenchmarkWrite(b *testing.B) {
	es := benchEntries(benchN)
	var buf bytes.Buffer
	b.ReportAllocs()
	for b.Loop() {
		buf.Reset()
		w := NewWriter(&buf, Options{})
		for _, e := range es {
			if err := w.Add(e); err != nil {
				b.Fatal(err)
			}
		}
		if _, err := w.Finish(); err != nil {
			b.Fatal(err)
		}
	}
	raw := 0
	for _, e := range es {
		raw += len(e.Key) + len(e.Value)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*benchN), "ns/entry")
	b.ReportMetric(float64(buf.Len())/benchN, "bytes/entry")
	b.ReportMetric(float64(raw)/benchN, "raw-bytes/entry")
}

func BenchmarkGet(b *testing.B) {
	es := benchEntries(benchN)
	r, _ := benchFile(b, es)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		e := es[i*7919%benchN]
		if _, ok, err := r.Get(e.Key, e.Rev); !ok || err != nil {
			b.Fatal(ok, err)
		}
		i++
	}
}

func BenchmarkGetAbsent(b *testing.B) {
	es := benchEntries(benchN)
	r, _ := benchFile(b, es)
	missing := make([][]byte, 1024)
	for i := range missing {
		missing[i] = storage.SpaceRelationships.Key("document", fmt.Sprintf("doc-%07d", i), "editor", "user:nobody")
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		if _, _, err := r.Get(missing[i%len(missing)], MaxRevision); err != nil {
			b.Fatal(err)
		}
		i++
	}
}

func BenchmarkScan(b *testing.B) {
	es := benchEntries(benchN)
	r, _ := benchFile(b, es)
	b.ReportAllocs()
	for b.Loop() {
		it := r.NewIter()
		n := 0
		for ok := it.First(); ok; ok = it.Next() {
			n++
		}
		if n != benchN || it.Err() != nil {
			b.Fatal(n, it.Err())
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*benchN), "ns/entry")
}
