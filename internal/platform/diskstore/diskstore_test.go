package diskstore

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/segment"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/storetest"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

func factory(opts Options) storetest.Factory {
	return storetest.Factory{
		Open: func(t testing.TB, dir string) storage.MVCC {
			s, err := Open(dir, opts)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			return s
		},
		Durable: true,
	}
}

// The conformance suite with everything in the memtable, with a memtable
// frozen and flushed after every commit (so reads merge many segments
// and memtables), with commits waiting on the flusher, and with small
// segment blocks.
func TestSuite(t *testing.T) {
	configs := map[string]Options{
		"Memtable":     {},
		"FlushEach":    {MemtableSize: 1},
		"Backpressure": {MemtableSize: 1, MaxImmutable: 1},
		"SmallBlocks":  {MemtableSize: 600, Segment: segment.Options{BlockSize: 64, RestartInterval: 2}},
		"SyncNever":    {MemtableSize: 4 << 10, Sync: wal.SyncNever},
	}
	for name, opts := range configs {
		t.Run(name, func(t *testing.T) { storetest.Run(t, factory(opts)) })
	}
}

func TestSuiteKV(t *testing.T) {
	storetest.RunKV(t, func(t testing.TB, dir string) storage.KV {
		s, err := Open(dir, Options{MemtableSize: 1})
		if err != nil {
			t.Fatal(err)
		}
		return storage.Head(s)
	})
}

func mustOpen(t testing.TB, dir string, opts Options) *Store {
	t.Helper()
	s, err := Open(dir, opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func commit(t testing.TB, s storage.MVCC, kv ...string) storage.Revision {
	t.Helper()
	var b storage.Batch
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "-" {
			b.Delete([]byte(kv[i]))
		} else {
			b.Put([]byte(kv[i]), []byte(kv[i+1]))
		}
	}
	rev, err := s.Commit(&b)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return rev
}

func dump(t testing.TB, s storage.MVCC, rev storage.Revision) string {
	t.Helper()
	r, err := s.Snapshot(rev)
	if err != nil {
		t.Fatalf("Snapshot(%d): %v", rev, err)
	}
	var sb strings.Builder
	if err := r.Scan(storage.All, func(it storage.Item) bool {
		fmt.Fprintf(&sb, "%s=%s@%d ", it.Key, it.Value, it.ModRevision)
		return true
	}); err != nil {
		t.Fatalf("Scan at %d: %v", rev, err)
	}
	return sb.String()
}

func seqs(t testing.TB, dir, ext string) []uint64 {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []uint64
	for _, e := range ents {
		base, x, ok := strings.Cut(e.Name(), ".")
		if !ok || x != ext {
			continue
		}
		if seq, err := strconv.ParseUint(base, 10, 64); err == nil {
			out = append(out, seq)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func TestFlushMovesTheMemtableToASegment(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	defer s.Close()
	commit(t, s, "a", "1", "b", "1")
	commit(t, s, "a", "2", "c", "-")
	if st := s.Stats(); st.Segments != 0 || st.Memtables != 1 || st.LogFiles != 1 || st.MemtableBytes == 0 {
		t.Fatalf("before a flush: %+v", st)
	}
	before := []string{dump(t, s, 1), dump(t, s, 2)}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if st.Segments != 1 || st.Memtables != 1 || st.MemtableBytes != 0 || st.LogFiles != 1 || st.SegmentBytes == 0 {
		t.Fatalf("after a flush: %+v", st)
	}
	if got := seqs(t, dir, "log"); len(got) != 1 {
		t.Fatalf("log files after a flush: %v", got)
	}
	for i, rev := range []storage.Revision{1, 2} {
		if got := dump(t, s, rev); got != before[i] {
			t.Errorf("revision %d from the segment: %q, want %q", rev, got, before[i])
		}
	}
	// An empty memtable is not flushed.
	if err := s.Flush(); err != nil || s.Stats().Segments != 1 {
		t.Fatalf("second Flush: %v, %+v", err, s.Stats())
	}
	// A newer version in the memtable hides the segment's; a deletion
	// in the memtable hides the key.
	commit(t, s, "a", "3", "b", "-")
	if got, want := dump(t, s, 3), "a=3@3 "; got != want {
		t.Errorf("revision 3: %q, want %q", got, want)
	}
	if got := dump(t, s, 2); got != before[1] {
		t.Errorf("revision 2 after more commits: %q", got)
	}
	chs, err := s.Changes(0, 10)
	if err != nil || fmt.Sprint(chs) != "[{1 [{[97] [49] false} {[98] [49] false}]} {2 [{[97] [50] false} {[99] [] true}]} {3 [{[97] [51] false} {[98] [] true}]}]" {
		t.Errorf("Changes across a segment and the memtable = %v, %v", chs, err)
	}
	if chs, err := s.Changes(0, 1); err != nil || len(chs) != 1 || chs[0].Revision != 1 {
		t.Errorf("Changes(0, 1) = %v, %v", chs, err)
	}
	if chs, err := s.Changes(1, 1); err != nil || len(chs) != 1 || chs[0].Revision != 2 {
		t.Errorf("Changes(1, 1) = %v, %v", chs, err)
	}
}

// modelStore keeps every revision's state for comparison.
type modelStore struct {
	revs    []map[string]storage.Item
	changes []string
}

func (m *modelStore) apply(b *storage.Batch) {
	next := make(map[string]storage.Item, len(m.revs[len(m.revs)-1]))
	for k, v := range m.revs[len(m.revs)-1] {
		next[k] = v
	}
	rev := storage.Revision(len(m.revs))
	for _, mu := range b.Effective() {
		if mu.Delete {
			delete(next, string(mu.Key))
		} else {
			next[string(mu.Key)] = storage.Item{Key: mu.Key, Value: mu.Value, ModRevision: rev}
		}
	}
	m.revs = append(m.revs, next)
	m.changes = append(m.changes, fmt.Sprint(storage.Change{Revision: rev, Mutations: b.Effective()}))
}

func (m *modelStore) dump(rev storage.Revision) string {
	st := m.revs[rev]
	keys := make([]string, 0, len(st))
	for k := range st {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var sb strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&sb, "%s=%s@%d ", k, st[k].Value, st[k].ModRevision)
	}
	return sb.String()
}

func check(t *testing.T, s *Store, m *modelStore, rnd *rand.Rand) {
	t.Helper()
	head := s.Head()
	if int(head) != len(m.revs)-1 {
		t.Fatalf("head %d, model %d", head, len(m.revs)-1)
	}
	for rev := s.MinRevision(); rev <= head; rev++ {
		if got, want := dump(t, s, rev), m.dump(rev); got != want {
			t.Fatalf("revision %d:\n got %s\nwant %s", rev, got, want)
		}
	}
	r, _ := s.Snapshot(head)
	for i := 0; i < 20; i++ {
		key := fmt.Sprintf("k%03d", rnd.Intn(60))
		it, ok, err := r.Get([]byte(key))
		want, wok := m.revs[head][key]
		if err != nil || ok != wok || (ok && (!bytes.Equal(it.Value, want.Value) || it.ModRevision != want.ModRevision)) {
			t.Fatalf("Get(%q) at %d = %v %v %v, want %v %v", key, head, it, ok, err, want, wok)
		}
	}
	// A range scan from the middle.
	lo, hi := fmt.Sprintf("k%03d", rnd.Intn(30)), fmt.Sprintf("k%03d", 30+rnd.Intn(30))
	var got []string
	if err := r.Scan(storage.Range{Start: []byte(lo), End: []byte(hi)}, func(it storage.Item) bool {
		got = append(got, string(it.Key))
		return true
	}); err != nil {
		t.Fatal(err)
	}
	var want []string
	for k := range m.revs[head] {
		if k >= lo && k < hi {
			want = append(want, k)
		}
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("Scan [%s, %s) = %v, want %v", lo, hi, got, want)
	}
	min := s.MinRevision()
	chs, err := s.Changes(min, int(head-min)+1)
	if err != nil || len(chs) != int(head-min) {
		t.Fatalf("Changes(%d) = %d changes, %v; want %d", min, len(chs), err, head-min)
	}
	for i, c := range chs {
		if got, want := fmt.Sprint(c), m.changes[int(min)+i]; got != want {
			t.Fatalf("change %d = %s, want %s", c.Revision, got, want)
		}
	}
}

// TestModelAcrossFlushesAndRestarts runs random batches against a model,
// with flushes, compactions and reopens in between, and compares every
// readable revision and the change history after each step.
func TestModelAcrossFlushesAndRestarts(t *testing.T) {
	for _, opts := range []Options{
		{MemtableSize: 2 << 10, Segment: segment.Options{BlockSize: 256}},
		{MemtableSize: 1 << 20},
	} {
		t.Run(fmt.Sprint(opts.MemtableSize), func(t *testing.T) {
			rnd := rand.New(rand.NewSource(int64(opts.MemtableSize)))
			dir := t.TempDir()
			s := mustOpen(t, dir, opts)
			defer func() { s.Close() }()
			m := &modelStore{revs: []map[string]storage.Item{{}}}
			for step := 0; step < 300; step++ {
				var b storage.Batch
				for n := 1 + rnd.Intn(6); n > 0; n-- {
					key := []byte(fmt.Sprintf("k%03d", rnd.Intn(60)))
					if rnd.Intn(4) == 0 {
						b.Delete(key)
					} else {
						b.Put(key, bytes.Repeat([]byte{byte('a' + rnd.Intn(26))}, rnd.Intn(40)))
					}
				}
				if _, err := s.Commit(&b); err != nil {
					t.Fatal(err)
				}
				m.apply(&b)
				switch rnd.Intn(30) {
				case 0:
					if err := s.Flush(); err != nil {
						t.Fatal(err)
					}
				case 1:
					if err := s.Compact(s.Head() - storage.Revision(rnd.Intn(int(s.Head())+1))); err != nil {
						t.Fatal(err)
					}
				case 2, 3:
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					s = mustOpen(t, dir, opts)
				}
				if step%10 == 0 {
					check(t, s, m, rnd)
				}
			}
			check(t, s, m, rnd)
		})
	}
}

// copyDir copies the regular files of src into a new directory.
func copyDir(t testing.TB, src string) string {
	t.Helper()
	dst := t.TempDir()
	ents, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// TestCrashDuringFlush opens the directory as a crash at each step of a
// flush leaves it: a half-written temporary segment, a segment renamed
// into place with its log files still there, and the log files removed.
// Each one opens with every acknowledged batch.
func TestCrashDuringFlush(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	commit(t, s, "a", "1", "b", "1")
	commit(t, s, "c", "1")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	commit(t, s, "a", "2", "d", "1")
	commit(t, s, "b", "-")
	if err := s.Compact(2); err != nil {
		t.Fatal(err)
	}
	want := []string{dump(t, s, 2), dump(t, s, 3), dump(t, s, 4)}
	wantCh, _ := s.Changes(2, 10)
	before := copyDir(t, dir) // the memtable's log, not yet flushed
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	after := copyDir(t, dir) // both segments, the old log removed

	// A segment renamed into place, its log file not yet removed.
	both := copyDir(t, before)
	for _, seq := range seqs(t, after, "seg") {
		b, _ := os.ReadFile(filepath.Join(after, segName(seq)))
		os.WriteFile(filepath.Join(both, segName(seq)), b, 0o600)
	}
	// A temporary segment cut short.
	tmp := copyDir(t, before)
	last := seqs(t, after, "seg")
	b, _ := os.ReadFile(filepath.Join(after, segName(last[len(last)-1])))
	os.WriteFile(filepath.Join(tmp, segName(last[len(last)-1])+".tmp"), b[:len(b)/2], 0o600)

	for name, d := range map[string]string{"before": before, "after": after, "both": both, "tmp": tmp} {
		t.Run(name, func(t *testing.T) {
			s := mustOpen(t, d, Options{})
			defer s.Close()
			if s.Head() != 4 || s.MinRevision() != 2 {
				t.Fatalf("head %d, min %d", s.Head(), s.MinRevision())
			}
			for i, rev := range []storage.Revision{2, 3, 4} {
				if got := dump(t, s, rev); got != want[i] {
					t.Errorf("revision %d: %q, want %q", rev, got, want[i])
				}
			}
			if ch, err := s.Changes(2, 10); err != nil || fmt.Sprint(ch) != fmt.Sprint(wantCh) {
				t.Errorf("Changes = %v, %v; want %v", ch, err, wantCh)
			}
			if got := seqs(t, d, "seg.tmp"); len(got) != 0 {
				t.Errorf("temporary segments left: %v", got)
			}
			// Flushing again removes the replayed log files.
			commit(t, s, "e", "1")
			if err := s.Flush(); err != nil {
				t.Fatal(err)
			}
			if got := seqs(t, d, "log"); len(got) != 1 {
				t.Errorf("log files after a flush: %v", got)
			}
		})
	}
}

func TestOpenRefusesDamage(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	for i := 0; i < 3; i++ {
		commit(t, s, fmt.Sprint("k", i), "v")
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	commit(t, s, "x", "1")
	commit(t, s, "y", "1")
	s.Close()
	segs, logs := seqs(t, dir, "seg"), seqs(t, dir, "log")
	if len(segs) != 3 || len(logs) != 1 {
		t.Fatalf("segments %v, logs %v", segs, logs)
	}

	cases := map[string]func(d string){
		"segment byte flipped": func(d string) {
			p := filepath.Join(d, segName(segs[1]))
			b, _ := os.ReadFile(p)
			b[len(b)-20] ^= 1
			os.WriteFile(p, b, 0o600)
		},
		"segment missing": func(d string) { os.Remove(filepath.Join(d, segName(segs[1]))) },
		"log line damaged": func(d string) {
			p := filepath.Join(d, logName(logs[0]))
			b, _ := os.ReadFile(p)
			b[12] ^= 1 // inside the second line of three
			os.WriteFile(p, b, 0o600)
		},
		"log gap": func(d string) {
			// The log's first batch is gone: revision 5 follows 3.
			p := filepath.Join(d, logName(logs[0]))
			b, _ := os.ReadFile(p)
			lines := bytes.SplitAfter(b, []byte("\n"))
			os.WriteFile(p, append(append([]byte{}, lines[0]...), lines[2]...), 0o600)
		},
		"minimum past the head": func(d string) {
			l, err := wal.Open(filepath.Join(d, logName(logs[0])), wal.Options[record]{Codec: codec{}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			l.Append(record{Min: 99})
			l.Close()
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			d := copyDir(t, dir)
			damage(d)
			s, err := Open(d, Options{})
			if err == nil {
				s.Close()
				t.Fatal("Open succeeded")
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open = %v, want ErrCorrupt", err)
			}
		})
	}
	// The undamaged copy opens.
	s = mustOpen(t, copyDir(t, dir), Options{})
	if s.Head() != 5 {
		t.Errorf("head %d", s.Head())
	}
	s.Close()
}

// A damaged data block that Open does not read is found by the read
// that needs it: Get, Scan and Changes fail instead of answering wrongly.
func TestReadReportsDamagedBlock(t *testing.T) {
	dir := t.TempDir()
	opts := Options{Segment: segment.Options{BlockSize: 64}}
	s := mustOpen(t, dir, opts)
	for i := 0; i < 40; i++ {
		commit(t, s, fmt.Sprintf("k%02d", i), "value")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	commit(t, s, "z", "1")
	s.Close()
	p := filepath.Join(dir, segName(seqs(t, dir, "seg")[0]))
	b, _ := os.ReadFile(p)
	// Values are stored whole: the 31st "value" is k30's.
	i := 0
	for n := 0; n <= 30; n++ {
		i += bytes.Index(b[i:], []byte("value")) + 1
	}
	b[i] ^= 0x40
	os.WriteFile(p, b, 0o600)

	s = mustOpen(t, dir, opts)
	defer s.Close()
	r, _ := s.Snapshot(s.Head())
	if _, _, err := r.Get([]byte("k30")); !errors.Is(err, segment.ErrCorrupt) {
		t.Errorf("Get in the damaged block = %v", err)
	}
	if _, ok, err := r.Get([]byte("k01")); err != nil || !ok {
		t.Errorf("Get in an intact block = %v, %v", ok, err)
	}
	if err := r.Scan(storage.All, func(storage.Item) bool { return true }); !errors.Is(err, segment.ErrCorrupt) {
		t.Errorf("Scan over the damaged block = %v", err)
	}
	if _, err := s.Changes(0, 100); !errors.Is(err, segment.ErrCorrupt) {
		t.Errorf("Changes over the damaged block = %v", err)
	}
	if _, err := s.Commit(new(storage.Batch).Put([]byte("x"), nil), storage.Condition{Key: []byte("k30"), Kind: storage.MustExist}); !errors.Is(err, segment.ErrCorrupt) {
		t.Errorf("a condition on a key in the damaged block = %v", err)
	}
}

func TestLocked(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	if _, err := Open(dir, Options{}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open = %v, want ErrLocked", err)
	}
	s.Close()
	s = mustOpen(t, dir, Options{})
	s.Close()
}

// A flush that fails is retried; commits go on until MaxImmutable
// memtables wait, then fail with the flush's error, and resume once a
// retry succeeds.
func TestFlushFailureAndRecovery(t *testing.T) {
	var mu sync.Mutex
	fail := errors.New("disk full")
	failing := true
	orig, origRetry := createFile, flushRetry
	createFile = func(path string) (*os.File, error) {
		mu.Lock()
		defer mu.Unlock()
		if failing {
			return nil, fail
		}
		return orig(path)
	}
	flushRetry = time.Millisecond
	defer func() { createFile, flushRetry = orig, origRetry }()

	dir := t.TempDir()
	s := mustOpen(t, dir, Options{MemtableSize: 1, MaxImmutable: 2})
	defer s.Close()
	commit(t, s, "a", "1")
	commit(t, s, "b", "1")
	var err error
	deadline := time.Now().Add(10 * time.Second)
	for err == nil && time.Now().Before(deadline) {
		_, err = s.Commit(new(storage.Batch).Put([]byte("c"), []byte("1")))
	}
	if !errors.Is(err, fail) {
		t.Fatalf("Commit with two memtables waiting = %v, want the flush error", err)
	}
	if err := s.Flush(); !errors.Is(err, fail) {
		t.Fatalf("Flush = %v", err)
	}
	if got := dump(t, s, 2); got != "a=1@1 b=1@2 " {
		t.Fatalf("reads while flushes fail: %q", got)
	}
	mu.Lock()
	failing = false
	mu.Unlock()
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush after the disk recovers: %v", err)
	}
	commit(t, s, "d", "1")
	// The one-byte memtable froze again on that commit; let its flush
	// finish before the directory is listed (#275).
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush after the last commit: %v", err)
	}
	if st := s.Stats(); st.Segments < 2 {
		t.Errorf("after recovery: %+v", st)
	}
	if got := seqs(t, dir, "seg.tmp"); len(got) != 0 {
		t.Errorf("temporary files left: %v", got)
	}
}

// A failed rotation leaves the memtable active, and rename and
// directory-sync failures during a flush leave no segment behind and keep
// the log files, so nothing is lost.
func TestFlushStepFailures(t *testing.T) {
	boom := errors.New("boom")
	var failRename atomic.Bool
	var syncCalls, failSyncAt atomic.Int64
	origRename, origSync, origRetry := renameFile, syncDir, flushRetry
	flushRetry = time.Hour // retries only when Flush asks for one
	renameFile = func(a, b string) error {
		if failRename.Load() {
			return boom
		}
		return origRename(a, b)
	}
	syncDir = func(d string) error {
		if syncCalls.Add(1) == failSyncAt.Load() {
			return boom
		}
		return origSync(d)
	}
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	defer func() {
		s.Close()
		renameFile, syncDir, flushRetry = origRename, origSync, origRetry
	}()
	commit(t, s, "a", "1")
	segments := func(when string, n int) {
		t.Helper()
		if got := append(seqs(t, dir, "seg"), seqs(t, dir, "seg.tmp")...); len(got) != n {
			t.Fatalf("%s: segment files %v, want %d", when, got, n)
		}
	}

	// The rotation's directory sync fails: the memtable stays active.
	failSyncAt.Store(syncCalls.Load() + 1)
	if err := s.Flush(); !errors.Is(err, boom) {
		t.Fatalf("Flush with a failing rotation = %v", err)
	}
	if st := s.Stats(); st.Memtables != 1 || st.LogFiles != 1 {
		t.Fatalf("after a failed rotation: %+v", st)
	}
	segments("failed rotation", 0)

	// The flush's rename fails.
	failRename.Store(true)
	if err := s.Flush(); !errors.Is(err, boom) {
		t.Fatalf("Flush with a failing rename = %v", err)
	}
	segments("failed rename", 0)
	failRename.Store(false)
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush retrying the rename: %v", err)
	}
	segments("retried rename", 1)

	// The flush's directory sync fails: the renamed segment goes again.
	commit(t, s, "b", "1")
	failSyncAt.Store(syncCalls.Load() + 2) // after the rotation's
	if err := s.Flush(); !errors.Is(err, boom) {
		t.Fatalf("Flush with a failing directory sync = %v", err)
	}
	if got := seqs(t, dir, "log"); len(got) != 2 {
		t.Fatalf("log files kept: %v", got)
	}
	segments("failed sync", 1)

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir, Options{})
	if got, want := dump(t, s, 2), "a=1@1 b=1@2 "; got != want {
		t.Fatalf("after reopen: %q, want %q", got, want)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if got, want := dump(t, s, 2), "a=1@1 b=1@2 "; got != want {
		t.Fatalf("after a flush: %q, want %q", got, want)
	}
	if got := seqs(t, dir, "log"); len(got) != 1 {
		t.Fatalf("log files after a good flush: %v", got)
	}
}

func TestCodec(t *testing.T) {
	recs := []record{
		{Min: 7},
		{Rev: 3, Muts: []storage.Mutation{{Key: []byte("a"), Value: []byte("x\ny")}, {Key: []byte("b"), Delete: true}, {Key: []byte("c"), Value: []byte{}}}},
	}
	for _, r := range recs {
		b, err := codec{}.Marshal(r)
		if err != nil || bytes.ContainsRune(b, '\n') {
			t.Fatalf("Marshal(%v) = %q, %v", r, b, err)
		}
		got, err := codec{}.Unmarshal(b)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(r) || got.validate() != nil {
			t.Fatalf("round trip of %v = %v, %v", r, got, err)
		}
	}
	raw := func(p ...byte) []byte { return []byte(enc.EncodeToString(p)) }
	bad := map[string][]byte{
		"not base64":      []byte("!!"),
		"empty":           raw(),
		"unknown kind":    raw(9),
		"min truncated":   raw(kindMin),
		"trailing":        raw(kindMin, 1, 0),
		"zero revision":   raw(kindBatch, 0, 1),
		"no mutations":    raw(kindBatch, 1, 0),
		"count too large": raw(kindBatch, 1, 5, 0),
		"bad flag":        raw(kindBatch, 1, 1, 2, 1, 'a', 0),
		"deletion value":  raw(kindBatch, 1, 1, 1, 1, 'a', 1, 'x'),
		"key truncated":   raw(kindBatch, 1, 1, 0, 5, 'a'),
		"flag missing":    raw(kindBatch, 1, 1),
		"value missing":   raw(kindBatch, 1, 1, 0, 1, 'a'),
	}
	for name, b := range bad {
		if _, err := (codec{}).Unmarshal(b); err == nil {
			t.Errorf("%s: Unmarshal succeeded", name)
		}
	}
	for name, r := range map[string]record{
		"empty key":    {Rev: 1, Muts: []storage.Mutation{{}}},
		"out of order": {Rev: 1, Muts: []storage.Mutation{{Key: []byte("b")}, {Key: []byte("a")}}},
		"duplicate":    {Rev: 1, Muts: []storage.Mutation{{Key: []byte("a")}, {Key: []byte("a")}}},
		"large value":  {Rev: 1, Muts: []storage.Mutation{{Key: []byte("a"), Value: make([]byte, storage.MaxValueSize+1)}}},
	} {
		if r.validate() == nil {
			t.Errorf("%s: validate accepted it", name)
		}
	}
}

// Scans and lookups on a reader held across flushes keep their revision,
// and segments stay open for readers that still use them.
func TestReaderAcrossFlushes(t *testing.T) {
	s := mustOpen(t, t.TempDir(), Options{MemtableSize: 1})
	defer s.Close()
	for i := 0; i < 600; i++ {
		commit(t, s, fmt.Sprintf("k%04d", i), "v")
	}
	r, err := s.Snapshot(300)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = r.Scan(storage.All, func(it storage.Item) bool {
		n++
		if n%50 == 0 {
			commit(t, s, fmt.Sprintf("k%04d", n), "w")
		}
		return true
	})
	if err != nil || n != 300 {
		t.Fatalf("Scan at 300 = %d items, %v", n, err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if it, ok, err := r.Get([]byte("k0049")); err != nil || !ok || string(it.Value) != "v" {
		t.Fatalf("Get after flushes = %v %v %v", it, ok, err)
	}
	if _, ok, _ := r.Get([]byte("k0300")); ok {
		t.Fatal("a reader at 300 sees revision 301")
	}
	// A scan stopped early, and one over an empty range.
	n = 0
	r.Scan(storage.Range{Start: []byte("k0100")}, func(storage.Item) bool { n++; return n < 3 })
	if n != 3 {
		t.Fatalf("stopped scan delivered %d", n)
	}
	r.Scan(storage.Range{Start: []byte("x"), End: []byte("y")}, func(storage.Item) bool { n++; return true })
	if n != 3 {
		t.Fatal("empty range delivered items")
	}
}

// A compaction while a scan runs ends it with ErrCompacted at its next
// check.
func TestScanCompactedUnderIt(t *testing.T) {
	s := mustOpen(t, t.TempDir(), Options{})
	defer s.Close()
	var b storage.Batch
	for i := 0; i < 3*recheck; i++ {
		b.Put([]byte(fmt.Sprintf("k%04d", i)), nil)
	}
	s.Commit(&b)
	commit(t, s, "z", "1")
	r, _ := s.Snapshot(1)
	err := r.Scan(storage.All, func(storage.Item) bool {
		s.Compact(2)
		return true
	})
	if !errors.Is(err, storage.ErrCompacted) {
		t.Fatalf("Scan = %v, want ErrCompacted", err)
	}
}

func TestOpenErrors(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o600)
	if _, err := Open(filepath.Join(f, "sub"), Options{}); err == nil {
		t.Error("Open under a file succeeded")
	}
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "LOCK"), 0o700)
	if _, err := Open(dir, Options{}); err == nil {
		t.Error("Open with LOCK a directory succeeded")
	}
	// Unrelated files are left alone.
	dir = t.TempDir()
	for _, name := range []string{"README", "x.seg", "0000000000000000000a.seg", "00000000000000000001.txt"} {
		os.WriteFile(filepath.Join(dir, name), []byte("hi"), 0o600)
	}
	s := mustOpen(t, dir, Options{})
	commit(t, s, "a", "1")
	s.Close()
	if _, err := os.Stat(filepath.Join(dir, "README")); err != nil {
		t.Error(err)
	}
	if err := s.Flush(); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("Flush after Close = %v", err)
	}
	if st := s.Stats(); st.Memtables != 1 {
		t.Errorf("Stats after Close = %+v", st)
	}
}

// A store reopened with a memtable over its size flushes it.
func TestOpenFlushesALargeLog(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	for i := 0; i < 50; i++ {
		commit(t, s, fmt.Sprint("k", i), strings.Repeat("v", 100))
	}
	s.Close()
	s = mustOpen(t, dir, Options{MemtableSize: 1 << 10})
	defer s.Close()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Segments != 1 || st.MemtableBytes != 0 {
		t.Fatalf("after reopen: %+v", st)
	}
}

// Commits that the log refuses write nothing: a batch over the record
// limit is invalid, and a log that fails leaves the head where it was.
func TestCommitLogFailures(t *testing.T) {
	orig := maxRecord
	maxRecord = 100
	defer func() { maxRecord = orig }()
	s := mustOpen(t, t.TempDir(), Options{})
	defer s.Close()
	commit(t, s, "a", "1")
	_, err := s.Commit(new(storage.Batch).Put([]byte("b"), make([]byte, 200)))
	if !errors.Is(err, storage.ErrInvalid) || s.Head() != 1 {
		t.Fatalf("oversized batch = %v, head %d", err, s.Head())
	}
	s.writeMu.Lock()
	s.log.Close()
	s.writeMu.Unlock()
	if _, err := s.Commit(new(storage.Batch).Put([]byte("b"), nil)); !errors.Is(err, wal.ErrClosed) || s.Head() != 1 {
		t.Fatalf("Commit on a failed log = %v, head %d", err, s.Head())
	}
	if err := s.Compact(1); !errors.Is(err, wal.ErrClosed) || s.MinRevision() != 0 {
		t.Fatalf("Compact on a failed log = %v, min %d", err, s.MinRevision())
	}
	if got := dump(t, s, 1); got != "a=1@1 " {
		t.Fatalf("reads after log failures: %q", got)
	}
}

// A segment whose writes fail is removed and retried.
func TestSegmentWriteFailure(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	orig, origRetry := createFile, flushRetry
	flushRetry = time.Hour
	createFile = func(path string) (*os.File, error) {
		f, err := orig(path)
		if err != nil || !fail.Load() {
			return f, err
		}
		f.Close()
		return os.Open(path) // read-only: every write fails
	}
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	defer func() {
		s.Close()
		createFile, flushRetry = orig, origRetry
	}()
	commit(t, s, "a", "1")
	if err := s.Flush(); err == nil {
		t.Fatal("Flush to a read-only segment succeeded")
	}
	if got := seqs(t, dir, "seg.tmp"); len(got) != 0 {
		t.Fatalf("temporary segments left: %v", got)
	}
	fail.Store(false)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := dump(t, s, 1); got != "a=1@1 " {
		t.Fatalf("after the retry: %q", got)
	}
}

// Flush reports a failure only from an attempt that started after it was
// called. flushed is also closed when a compaction ends; that wake-up must
// not make Flush return the previous attempt's error while the retry it
// asked for is still running.
func TestFlushIgnoresEarlierFailure(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	orig, origRetry := createFile, flushRetry
	flushRetry = time.Hour
	createFile = func(path string) (*os.File, error) {
		f, err := orig(path)
		if err != nil {
			return f, err
		}
		if fail.Load() {
			f.Close()
			return os.Open(path) // read-only: every write fails
		}
		entered <- struct{}{}
		<-release // the retry waits here
		return f, nil
	}
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{DisableAutoCompaction: true})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer func() {
		unblock() // a failure must not leave the flusher waiting, or Close hangs
		s.Close()
		createFile, flushRetry = orig, origRetry
	}()
	commit(t, s, "a", "1")
	if err := s.Flush(); err == nil {
		t.Fatal("Flush to a read-only segment succeeded")
	}
	fail.Store(false)
	done := make(chan error, 1)
	go func() { done <- s.Flush() }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the retry never started")
	}
	// What a compaction's end does, while the retry is running.
	s.mu.Lock()
	s.signalLocked()
	s.mu.Unlock()
	select {
	case err := <-done:
		t.Fatalf("Flush returned %v before its retry finished", err)
	case <-time.After(100 * time.Millisecond):
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatalf("Flush after the retry: %v", err)
	}
	if got := dump(t, s, 1); got != "a=1@1 " {
		t.Fatalf("after the retry: %q", got)
	}
}

// A log file that cannot be read is an error, not damage.
func TestOpenUnreadableLog(t *testing.T) {
	for _, last := range []bool{true, false} {
		dir := t.TempDir()
		os.Mkdir(filepath.Join(dir, logName(1)), 0o700)
		if !last {
			os.WriteFile(filepath.Join(dir, logName(2)), nil, 0o600)
		}
		s, err := Open(dir, Options{})
		if err == nil {
			s.Close()
			t.Fatalf("last %v: Open succeeded", last)
		}
		if errors.Is(err, ErrCorrupt) {
			t.Fatalf("last %v: Open = %v, an I/O error reported as damage", last, err)
		}
	}
}
