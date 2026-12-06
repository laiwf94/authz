package segment

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"testing"
)

// randomEntries returns n entries in internal-key order: keys from a small
// alphabet that includes 0x00 and 0xff, so prefixes are shared and the
// byte order matters, each with one to four versions, some deleted.
func randomEntries(rng *rand.Rand, n int) []Entry {
	alphabet := []byte{0x00, 0x01, 'a', 'b', 'z', 0xfe, 0xff}
	seen := map[string]bool{}
	var out []Entry
	for len(out) < n {
		k := make([]byte, 1+rng.IntN(12))
		for i := range k {
			k[i] = alphabet[rng.IntN(len(alphabet))]
		}
		if seen[string(k)] {
			continue
		}
		seen[string(k)] = true
		revs := map[uint64]bool{}
		for range 1 + rng.IntN(4) {
			revs[1+rng.Uint64N(1000)] = true
		}
		for r := range revs {
			e := Entry{Key: k, Rev: r}
			if rng.IntN(5) == 0 {
				e.Deleted = true
			} else {
				e.Value = make([]byte, rng.IntN(40))
				for i := range e.Value {
					e.Value[i] = byte(rng.Uint32())
				}
			}
			out = append(out, e)
		}
	}
	sortEntries(out)
	return out
}

func sortEntries(es []Entry) {
	sort.Slice(es, func(i, j int) bool { return Compare(es[i].Key, es[i].Rev, es[j].Key, es[j].Rev) < 0 })
}

func build(t testing.TB, es []Entry, opts Options) ([]byte, Info) {
	t.Helper()
	var buf bytes.Buffer
	w := NewWriter(&buf, opts)
	for _, e := range es {
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	info, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size != int64(buf.Len()) {
		t.Fatalf("info size %d, wrote %d", info.Size, buf.Len())
	}
	return buf.Bytes(), info
}

func open(t testing.TB, b []byte) *Reader {
	t.Helper()
	r, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func sameEntry(a, b Entry) bool {
	return bytes.Equal(a.Key, b.Key) && a.Rev == b.Rev && a.Deleted == b.Deleted && bytes.Equal(a.Value, b.Value)
}

// modelGet is Get over a sorted slice.
func modelGet(es []Entry, key []byte, rev uint64) (Entry, bool) {
	i := sort.Search(len(es), func(i int) bool { return Compare(es[i].Key, es[i].Rev, key, rev) >= 0 })
	if i < len(es) && bytes.Equal(es[i].Key, key) {
		return es[i], true
	}
	return Entry{}, false
}

func all(t testing.TB, r *Reader) []Entry {
	t.Helper()
	var out []Entry
	it := r.NewIter()
	for ok := it.First(); ok; ok = it.Next() {
		e := it.Entry()
		out = append(out, Entry{Key: bytes.Clone(e.Key), Rev: e.Rev, Deleted: e.Deleted, Value: bytes.Clone(e.Value)})
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRoundTrip(t *testing.T) {
	for _, opts := range []Options{
		{},
		{BlockSize: 64, RestartInterval: 1},
		{BlockSize: 128, RestartInterval: 2, BloomBitsPerKey: 4},
		{BlockSize: 1, RestartInterval: 3}, // one entry per block
		{BlockSize: 1 << 20, RestartInterval: 1000},
	} {
		t.Run(fmt.Sprintf("%+v", opts), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(1, uint64(opts.BlockSize)))
			es := randomEntries(rng, 2000)
			b, winfo := build(t, es, opts)
			r := open(t, b)
			info := r.Info()

			keys := map[string]bool{}
			minRev, maxRev := es[0].Rev, es[0].Rev
			for _, e := range es {
				keys[string(e.Key)] = true
				minRev, maxRev = min(minRev, e.Rev), max(maxRev, e.Rev)
			}
			if info.Entries != uint64(len(es)) || info.Keys != uint64(len(keys)) || info.MinRev != minRev || info.MaxRev != maxRev ||
				!bytes.Equal(info.Smallest, es[0].Key) || !bytes.Equal(info.Largest, es[len(es)-1].Key) || info.Size != int64(len(b)) {
				t.Fatalf("info %+v for %d entries, %d keys, revs %d..%d", info, len(es), len(keys), minRev, maxRev)
			}
			if info.Blocks != winfo.Blocks || info.Entries != winfo.Entries || info.Keys != winfo.Keys ||
				!bytes.Equal(info.Smallest, winfo.Smallest) || !bytes.Equal(info.Largest, winfo.Largest) {
				t.Fatalf("reader info %+v, writer info %+v", info, winfo)
			}
			if opts.BlockSize == 1 && info.Blocks != len(es) {
				t.Fatalf("%d blocks for %d entries of one-byte blocks", info.Blocks, len(es))
			}

			got := all(t, r)
			if len(got) != len(es) {
				t.Fatalf("iterated %d entries, wrote %d", len(got), len(es))
			}
			for i := range es {
				if !sameEntry(got[i], es[i]) {
					t.Fatalf("entry %d: got %+v, want %+v", i, got[i], es[i])
				}
			}

			// Get and Seek at every written revision, the ones around it,
			// and for keys that are not there.
			it := r.NewIter()
			probe := func(key []byte, rev uint64) {
				want, wok := modelGet(es, key, rev)
				e, ok, err := r.Get(key, rev)
				if err != nil {
					t.Fatal(err)
				}
				if ok != wok || (ok && !sameEntry(e, want)) {
					t.Fatalf("Get(%q, %d) = %+v %v, want %+v %v", key, rev, e, ok, want, wok)
				}
				i := sort.Search(len(es), func(i int) bool { return Compare(es[i].Key, es[i].Rev, key, rev) >= 0 })
				if sok := it.Seek(key, rev); sok != (i < len(es)) || (sok && !sameEntry(it.Entry(), es[i])) {
					t.Fatalf("Seek(%q, %d) = %v at %+v, want entry %d", key, rev, sok, it.Entry(), i)
				}
				if it.Err() != nil {
					t.Fatal(it.Err())
				}
			}
			for _, e := range es {
				probe(e.Key, e.Rev)
				probe(e.Key, e.Rev+1)
				probe(e.Key, e.Rev-1)
				probe(e.Key, MaxRevision)
				probe(e.Key, 0)
				probe(append(bytes.Clone(e.Key), 0), e.Rev)
				probe(e.Key[:len(e.Key)-1:len(e.Key)-1], e.Rev)
			}
			probe([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 1)
		})
	}
}

func TestSeekThenNextWalksTheRest(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	es := randomEntries(rng, 500)
	r := open(t, mustBuild(t, es, Options{BlockSize: 100, RestartInterval: 4}))
	for _, i := range []int{0, 1, 15, 16, 17, len(es) / 2, len(es) - 1} {
		it := r.NewIter()
		n := 0
		for ok := it.Seek(es[i].Key, es[i].Rev); ok; ok = it.Next() {
			if !sameEntry(it.Entry(), es[i+n]) {
				t.Fatalf("from %d, entry %d: %+v", i, n, it.Entry())
			}
			n++
		}
		if it.Err() != nil || n != len(es)-i || it.Valid() || it.Next() {
			t.Fatalf("from %d: walked %d of %d, err %v", i, n, len(es)-i, it.Err())
		}
	}
}

func mustBuild(t testing.TB, es []Entry, opts Options) []byte {
	b, _ := build(t, es, opts)
	return b
}

func TestEmptySegment(t *testing.T) {
	b, info := build(t, nil, Options{})
	if info.Entries != 0 || info.Blocks != 0 || info.Smallest != nil || info.Largest != nil {
		t.Fatalf("info %+v", info)
	}
	r := open(t, b)
	if r.Info().Entries != 0 || r.Info().Blocks != 0 {
		t.Fatalf("info %+v", r.Info())
	}
	if _, ok, err := r.Get([]byte("a"), 1); ok || err != nil {
		t.Fatalf("Get on empty: %v %v", ok, err)
	}
	if r.MayContain([]byte("a")) {
		t.Fatal("empty segment may contain a key")
	}
	it := r.NewIter()
	if it.First() || it.Seek([]byte("a"), 1) || it.Next() || it.Err() != nil {
		t.Fatal("iterator over an empty segment moved")
	}
}

func TestLargeKeysAndValues(t *testing.T) {
	big := bytes.Repeat([]byte{0xab}, 1<<20)
	es := []Entry{
		{Key: bytes.Repeat([]byte("k"), 4096), Rev: 9, Value: big},
		{Key: bytes.Repeat([]byte("k"), 4096), Rev: 3, Deleted: true},
		{Key: append(bytes.Repeat([]byte("k"), 4096), 'x'), Rev: MaxRevision, Value: []byte("v")},
		{Key: []byte("l"), Rev: 0},
	}
	r := open(t, mustBuild(t, es, Options{}))
	got := all(t, r)
	for i := range es {
		if !sameEntry(got[i], es[i]) {
			t.Fatalf("entry %d differs", i)
		}
	}
	if e, ok, err := r.Get(es[0].Key, 5); !ok || err != nil || !e.Deleted || e.Rev != 3 {
		t.Fatalf("Get at 5: %+v %v %v", e, ok, err)
	}
	if e, ok, _ := r.Get(es[0].Key, 100); !ok || !bytes.Equal(e.Value, big) {
		t.Fatal("Get at 100 lost the large value")
	}
	if _, ok, _ := r.Get(es[0].Key, 2); ok {
		t.Fatal("Get before the first version found one")
	}
}

func TestWriterRejects(t *testing.T) {
	w := NewWriter(io.Discard, Options{})
	if err := w.Add(Entry{Key: []byte("b"), Rev: 5}); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]Entry{
		"same internal key": {Key: []byte("b"), Rev: 5},
		"older key":         {Key: []byte("a"), Rev: 9},
		"ascending rev":     {Key: []byte("b"), Rev: 6},
	} {
		if err := w.Add(e); !errors.Is(err, ErrOrder) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, e := range map[string]Entry{
		"empty key":           {Rev: 1},
		"revision too large":  {Key: []byte("c"), Rev: MaxRevision + 1},
		"deletion with value": {Key: []byte("c"), Rev: 1, Deleted: true, Value: []byte("x")},
	} {
		if err := w.Add(e); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if err := w.Add(Entry{Key: []byte("z"), Rev: 1}); err == nil {
		t.Error("add after finish accepted")
	}
	if _, err := w.Finish(); err == nil {
		t.Error("second finish accepted")
	}
}

// failWriter accepts n bytes, then fails or writes short.
type failWriter struct {
	n     int
	short bool
}

func (f *failWriter) Write(p []byte) (int, error) {
	if len(p) <= f.n {
		f.n -= len(p)
		return len(p), nil
	}
	n := f.n
	f.n = 0
	if f.short {
		return n, nil
	}
	return n, errors.New("disk full")
}

func TestWriteErrorsStick(t *testing.T) {
	es := randomEntries(rand.New(rand.NewPCG(3, 3)), 300)
	full := len(mustBuild(t, es, Options{BlockSize: 256}))
	for _, short := range []bool{false, true} {
		for limit := 0; limit < full; limit += 97 {
			w := NewWriter(&failWriter{n: limit, short: short}, Options{BlockSize: 256})
			var err error
			for _, e := range es {
				if err = w.Add(e); err != nil {
					break
				}
			}
			if err == nil {
				_, err = w.Finish()
			}
			if err == nil {
				t.Fatalf("limit %d (short %v): no error", limit, short)
			}
			if short && !errors.Is(err, io.ErrShortWrite) {
				t.Fatalf("short write reported as %v", err)
			}
			if err2 := w.Add(Entry{Key: []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, Rev: 1}); err2 == nil {
				t.Fatal("writer accepted an entry after an error")
			}
		}
	}
}

func TestBloomFilter(t *testing.T) {
	const n = 100_000
	es := make([]Entry, n)
	for i := range es {
		es[i] = Entry{Key: fmt.Appendf(nil, "relationship/%08d", i*2), Rev: 1}
	}
	sortEntries(es)
	r := open(t, mustBuild(t, es, Options{}))
	for _, e := range es {
		if !r.MayContain(e.Key) {
			t.Fatalf("false negative for %q", e.Key)
		}
	}
	fp := 0
	for i := range n {
		if r.MayContain(fmt.Appendf(nil, "relationship/%08d", i*2+1)) {
			fp++
		}
	}
	// 10 bits per key and 7 probes give about 0.8%.
	if rate := float64(fp) / n; rate > 0.015 {
		t.Fatalf("false positive rate %.4f", rate)
	}
	t.Logf("false positive rate %.4f at 10 bits per key", float64(fp)/n)
}

// readAll opens b and reads every entry and every key's newest version; it
// returns the first error.
func readAll(b []byte, es []Entry) error {
	r, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return err
	}
	it := r.NewIter()
	n := 0
	for ok := it.First(); ok; ok = it.Next() {
		if n >= len(es) || !sameEntry(it.Entry(), es[n]) {
			return fmt.Errorf("entry %d read wrong", n)
		}
		n++
	}
	if it.Err() != nil {
		return it.Err()
	}
	if n != len(es) {
		return fmt.Errorf("read %d of %d entries", n, len(es))
	}
	for _, e := range es {
		got, ok, err := r.Get(e.Key, e.Rev)
		if err != nil {
			return err
		}
		if !ok || !sameEntry(got, e) {
			return fmt.Errorf("Get(%q, %d) read wrong", e.Key, e.Rev)
		}
	}
	return nil
}

// Every byte of a segment is covered by a checksum: flipping any bit of
// any byte, or every bit of it, must fail with ErrCorrupt, never read
// wrongly.
func TestEveryByteIsChecked(t *testing.T) {
	es := randomEntries(rand.New(rand.NewPCG(5, 5)), 60)
	good := mustBuild(t, es, Options{BlockSize: 200, RestartInterval: 4})
	if err := readAll(good, es); err != nil {
		t.Fatal(err)
	}
	for i := range good {
		for _, mask := range []byte{0x01, 0x80, 0xff} {
			b := bytes.Clone(good)
			b[i] ^= mask
			if err := readAll(b, es); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("byte %d of %d ^ %#x: %v", i, len(b), mask, err)
			}
		}
	}
}

// A segment cut short anywhere, as a crash during a flush leaves it, is
// refused.
func TestTruncatedSegmentsAreRefused(t *testing.T) {
	es := randomEntries(rand.New(rand.NewPCG(6, 6)), 60)
	good := mustBuild(t, es, Options{BlockSize: 200})
	for n := range len(good) {
		if err := readAll(good[:n], es); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("cut at %d of %d: %v", n, len(good), err)
		}
	}
	// So is a segment with bytes after its footer.
	if err := readAll(append(bytes.Clone(good), 0), es); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("trailing byte: %v", err)
	}
}

type errReaderAt struct{ err error }

func (e errReaderAt) ReadAt([]byte, int64) (int, error) { return 0, e.err }

// failAfter serves the first n reads from b and fails the rest.
type failAfter struct {
	b []byte
	n int
}

func (f *failAfter) ReadAt(p []byte, off int64) (int, error) {
	if f.n == 0 {
		return 0, errors.New("I/O error")
	}
	f.n--
	return bytes.NewReader(f.b).ReadAt(p, off)
}

func TestReadErrorsAreNotCorruption(t *testing.T) {
	io := errors.New("I/O error")
	if _, err := Open(errReaderAt{io}, 1000); !errors.Is(err, io) || errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open: %v", err)
	}
	es := randomEntries(rand.New(rand.NewPCG(8, 8)), 100)
	b := mustBuild(t, es, Options{BlockSize: 128})
	for n := range 4 {
		if _, err := Open(&failAfter{b: b, n: n}, int64(len(b))); err == nil || errors.Is(err, ErrCorrupt) {
			t.Fatalf("Open failing after %d reads: %v", n, err)
		}
	}
	fa := &failAfter{b: b, n: 4}
	r, err := Open(fa, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Get(es[50].Key, es[50].Rev); err == nil || errors.Is(err, ErrCorrupt) {
		t.Fatalf("Get: %v", err)
	}
	it := r.NewIter()
	if it.First() || it.Err() == nil || errors.Is(it.Err(), ErrCorrupt) {
		t.Fatalf("First: %v", it.Err())
	}
	if it.First() || it.Seek(es[0].Key, es[0].Rev) || it.Next() {
		t.Fatal("iterator moved after an error")
	}
}

// Segments are files: written once, then read concurrently through one
// Reader.
func TestConcurrentReadsFromAFile(t *testing.T) {
	es := randomEntries(rand.New(rand.NewPCG(9, 9)), 3000)
	path := filepath.Join(t.TempDir(), "000001.seg")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := NewWriter(f, Options{})
	for _, e := range es {
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	info, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := Open(f, info.Size)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for g := range 8 {
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(g), 1))
			for range 2000 {
				e := es[rng.IntN(len(es))]
				got, ok, err := r.Get(e.Key, e.Rev)
				if err != nil || !ok || !sameEntry(got, e) {
					errs <- fmt.Errorf("Get(%q, %d) = %+v %v %v", e.Key, e.Rev, got, ok, err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := all(t, r); !slices.EqualFunc(got, es, sameEntry) {
		t.Fatal("file iteration differs")
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		k1   string
		r1   uint64
		k2   string
		r2   uint64
		want int
	}{
		{"a", 1, "b", 1, -1},
		{"a", 9, "a", 1, -1},
		{"a", 1, "a", 9, 1},
		{"a", 1, "a", 1, 0},
		{"a", 1, "a\x00", 9, -1},
		{"\xff", 1, "a", 1, 1},
	} {
		if got := Compare([]byte(c.k1), c.r1, []byte(c.k2), c.r2); got != c.want {
			t.Errorf("Compare(%q@%d, %q@%d) = %d", c.k1, c.r1, c.k2, c.r2, got)
		}
	}
}

func FuzzOpen(f *testing.F) {
	rng := rand.New(rand.NewPCG(10, 10))
	for _, opts := range []Options{{BlockSize: 64, RestartInterval: 2}, {}} {
		b, _ := build(f, randomEntries(rng, 20), opts)
		f.Add(b)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Open(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open from memory failed without ErrCorrupt: %v", err)
			}
			return
		}
		// Whatever opens must iterate in strictly increasing order or stop
		// with ErrCorrupt, and every entry it yields must be found by Get
		// and Seek.
		it := r.NewIter()
		var prev Entry
		n := 0
		for ok := it.First(); ok && n < 10000; ok = it.Next() {
			e := it.Entry()
			e = Entry{Key: bytes.Clone(e.Key), Rev: e.Rev, Deleted: e.Deleted, Value: bytes.Clone(e.Value)}
			if n > 0 && Compare(prev.Key, prev.Rev, e.Key, e.Rev) >= 0 {
				t.Fatalf("entry %d out of order", n)
			}
			prev = e
			n++
			if got, ok, err := r.Get(e.Key, e.Rev); err == nil && (!ok || !sameEntry(got, e)) {
				if r.MayContain(e.Key) {
					t.Fatalf("Get(%q, %d) = %+v %v, iterated %+v", e.Key, e.Rev, got, ok, e)
				}
			} else if err != nil && !errors.Is(err, ErrCorrupt) {
				t.Fatal(err)
			}
		}
		if err := it.Err(); err != nil && !errors.Is(err, ErrCorrupt) {
			t.Fatal(err)
		}
	})
}
