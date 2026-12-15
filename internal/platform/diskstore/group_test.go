package diskstore

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// logFile is a log file whose writes and fsyncs a test controls.
type logFile struct {
	*os.File
	h *logHooks
}

// logHooks are called before every write and fsync of a log file; an
// error fails the call. A write that fails reaches the file half written.
type logHooks struct {
	mu      sync.Mutex
	onWrite func() error
	onSync  func() error
}

func (f logFile) Write(b []byte) (int, error) {
	f.h.mu.Lock()
	fn := f.h.onWrite
	f.h.mu.Unlock()
	if fn != nil {
		if err := fn(); err != nil {
			n, _ := f.File.Write(b[:len(b)/2])
			return n, err
		}
	}
	return f.File.Write(b)
}

func (f logFile) Sync() error {
	f.h.mu.Lock()
	fn := f.h.onSync
	f.h.mu.Unlock()
	if fn != nil {
		if err := fn(); err != nil {
			return err
		}
	}
	return f.File.Sync()
}

func (h *logHooks) set(onWrite, onSync func() error) {
	h.mu.Lock()
	h.onWrite, h.onSync = onWrite, onSync
	h.mu.Unlock()
}

// hookLogs routes every log file the stores open through the returned
// hooks until the test ends.
func hookLogs(t testing.TB) *logHooks {
	h := new(logHooks)
	openLog = func(path string, flag int) (wal.File, error) {
		f, err := os.OpenFile(path, flag, 0o600)
		if err != nil {
			return nil, err
		}
		return logFile{File: f, h: h}, nil
	}
	t.Cleanup(func() { openLog = nil })
	return h
}

// waitInflight waits until n commits are numbered and not yet published.
func waitInflight(t testing.TB, s *Store, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.pubMu.Lock()
		got := s.inflight
		s.pubMu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d commits in flight, want %d", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

type result struct {
	rev storage.Revision
	err error
}

func commitAsync(s *Store, b *storage.Batch, conds ...storage.Condition) chan result {
	ch := make(chan result, 1)
	go func() {
		rev, err := s.Commit(b, conds...)
		ch <- result{rev, err}
	}()
	return ch
}

func put(kv ...string) *storage.Batch {
	b := new(storage.Batch)
	for i := 0; i < len(kv); i += 2 {
		b.Put([]byte(kv[i]), []byte(kv[i+1]))
	}
	return b
}

// gate holds the first fsync of a log file until it is released, and
// makes it return err then. Later fsyncs pass.
type gate struct {
	once     sync.Once
	entered  chan struct{}
	released chan error
}

func newGate() *gate {
	return &gate{entered: make(chan struct{}), released: make(chan error, 1)}
}

func (g *gate) sync() error {
	err := error(nil)
	held := false
	g.once.Do(func() {
		held = true
		close(g.entered)
		err = <-g.released
	})
	if held {
		return err
	}
	return nil
}

// Concurrent commits share fsyncs: writers that arrive while one group's
// fsync runs are written with the next, every commit gets its own
// revision, and the log replays them all in revision order.
func TestCommitsShareFsyncs(t *testing.T) {
	h := hookLogs(t)
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	// A slow disk, so the writers queue up behind each fsync.
	h.set(nil, func() error { time.Sleep(2 * time.Millisecond); return nil })
	before := s.Stats().Log

	const writers, each = 32, 25
	revs := make([][]storage.Revision, writers)
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				rev, err := s.Commit(put(fmt.Sprintf("w%02d/%02d", w, i), strconv.Itoa(w*each+i)))
				if err != nil {
					t.Error(err)
					return
				}
				revs[w] = append(revs[w], rev)
			}
		}(w)
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	const n = writers * each
	if s.Head() != n {
		t.Fatalf("head %d, want %d", s.Head(), n)
	}
	owner := map[storage.Revision]string{}
	for w, rs := range revs {
		for i, rev := range rs {
			if i > 0 && rev <= rs[i-1] {
				t.Fatalf("writer %d got revision %d after %d", w, rev, rs[i-1])
			}
			if o, dup := owner[rev]; dup {
				t.Fatalf("revision %d given to %s and w%02d/%02d", rev, o, w, i)
			}
			owner[rev] = fmt.Sprintf("w%02d/%02d", w, i)
		}
	}
	st := s.Stats().Log
	commits, syncs := st.Commits-before.Commits, st.Syncs-before.Syncs
	if commits != n || syncs*2 > commits {
		t.Fatalf("%d commits took %d fsyncs (%+v), want at most half", commits, syncs, st)
	}
	t.Logf("%d commits, %d groups, %d fsyncs", commits, st.Groups-before.Groups, syncs)

	checkChanges := func(s *Store) {
		t.Helper()
		changes, err := s.Changes(0, n+1)
		if err != nil {
			t.Fatal(err)
		}
		if len(changes) != n {
			t.Fatalf("%d changes, want %d", len(changes), n)
		}
		for i, c := range changes {
			if c.Revision != storage.Revision(i+1) || len(c.Mutations) != 1 || string(c.Mutations[0].Key) != owner[c.Revision] {
				t.Fatalf("change %d: %+v, want %s at %d", i, c, owner[storage.Revision(i+1)], i+1)
			}
		}
	}
	checkChanges(s)
	want := dump(t, s, n)
	s.Close()
	h.set(nil, nil)
	s = mustOpen(t, dir, Options{})
	defer s.Close()
	if s.Head() != n || dump(t, s, n) != want {
		t.Fatalf("after reopen: head %d", s.Head())
	}
	checkChanges(s)
}

// A commit's conditions see the commits numbered before it that are still
// waiting for the disk, and none of them is read at the head until its
// record is durable.
func TestConditionsSeeCommitsInFlight(t *testing.T) {
	h := hookLogs(t)
	s := mustOpen(t, t.TempDir(), Options{})
	defer s.Close()
	g := newGate()
	h.set(nil, g.sync)

	a := commitAsync(s, put("a", "1"))
	<-g.entered
	waitInflight(t, s, 1)
	// b depends on a, which the disk holds: it is numbered after a.
	b := commitAsync(s, put("b", "2"), storage.Condition{Key: []byte("a"), Kind: storage.ModRevisionIs, Revision: 1})
	waitInflight(t, s, 2)
	if s.Head() != 0 {
		t.Fatalf("head %d while the first commit waits for the disk", s.Head())
	}
	if _, err := s.Snapshot(1); !errors.Is(err, storage.ErrFutureRevision) {
		t.Fatalf("Snapshot(1) before it is durable = %v", err)
	}
	// a exists for a condition already, though not for a read.
	if _, err := s.Commit(put("c", "3"), storage.Condition{Key: []byte("a"), Kind: storage.MustNotExist}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("MustNotExist on a key in flight = %v", err)
	}
	if _, err := s.Commit(put("c", "3"), storage.Condition{Key: []byte("b"), Kind: storage.ModRevisionIs, Revision: 1}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("a condition on the wrong in-flight revision = %v", err)
	}
	g.released <- nil
	if r := <-a; r.err != nil || r.rev != 1 {
		t.Fatalf("a = %+v", r)
	}
	if r := <-b; r.err != nil || r.rev != 2 {
		t.Fatalf("b = %+v", r)
	}
	if got := dump(t, s, 2); got != "a=1@1 b=2@2 " {
		t.Fatalf("dump: %q", got)
	}
}

// When a group fails, the commits queued behind it fail too and nothing of
// them is read or replayed; the next commit resumes the log and takes the
// failed group's revision.
func TestFailedGroupFailsTheCommitsBehindIt(t *testing.T) {
	h := hookLogs(t)
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{})
	commit(t, s, "x", "0")
	g := newGate()
	h.set(nil, g.sync)

	a := commitAsync(s, put("a", "1"))
	<-g.entered
	waitInflight(t, s, 1)
	b := commitAsync(s, put("b", "2", "x", "2"))
	waitInflight(t, s, 2)
	c := commitAsync(s, put("c", "3"), storage.Condition{Key: []byte("b"), Kind: storage.MustExist})
	waitInflight(t, s, 3)
	g.released <- syscall.EIO

	if r := <-a; !errors.Is(r.err, syscall.EIO) && !errors.Is(r.err, wal.ErrUnavailable) {
		t.Fatalf("the failed group's commit = %+v", r)
	}
	for _, ch := range []chan result{b, c} {
		if r := <-ch; !errors.Is(r.err, wal.ErrAborted) {
			t.Fatalf("a commit queued behind the failed group = %+v", r)
		}
	}
	if s.Head() != 1 {
		t.Fatalf("head %d after the failures", s.Head())
	}
	if got := dump(t, s, 1); got != "x=0@1 " {
		t.Fatalf("dump after the failures: %q", got)
	}
	// The failed commits' versions are gone for conditions too.
	if _, err := s.Commit(put("d", "4"), storage.Condition{Key: []byte("b"), Kind: storage.MustExist}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("a condition on a failed commit's key = %v", err)
	}
	rev, err := s.Commit(put("d", "4"), storage.Condition{Key: []byte("x"), Kind: storage.ModRevisionIs, Revision: 1})
	if err != nil || rev != 2 {
		t.Fatalf("the commit after the failures = %d, %v", rev, err)
	}
	want := "d=4@2 x=0@1 "
	if got := dump(t, s, 2); got != want {
		t.Fatalf("dump: %q", got)
	}
	changes, err := s.Changes(1, 10)
	if err != nil || len(changes) != 1 || changes[0].Revision != 2 || string(changes[0].Mutations[0].Key) != "d" {
		t.Fatalf("Changes(1) = %+v, %v", changes, err)
	}
	s.Close()
	h.set(nil, nil)
	s = mustOpen(t, dir, Options{})
	defer s.Close()
	if s.Head() != 2 || dump(t, s, 2) != want {
		t.Fatalf("after reopen: head %d, %q", s.Head(), dump(t, s, 2))
	}
}

// A commit that arrives after a group failed, while the log's queue is
// stopped, is not failed with it: it settles the store and commits.
func TestCommitAfterAFailedGroupResumes(t *testing.T) {
	h := hookLogs(t)
	s := mustOpen(t, t.TempDir(), Options{})
	defer s.Close()
	h.set(nil, func() error { return syscall.EIO })
	if _, err := s.Commit(put("a", "1")); err == nil {
		t.Fatal("a commit whose fsync fails succeeded")
	}
	h.set(nil, nil)
	if rev, err := s.Commit(put("b", "2")); err != nil || rev != 1 {
		t.Fatalf("the next commit = %d, %v", rev, err)
	}
	// Compact and Flush settle too.
	h.set(func() error { return syscall.ENOSPC }, nil)
	if _, err := s.Commit(put("c", "3")); err == nil {
		t.Fatal("a commit whose write fails succeeded")
	}
	h.set(nil, nil)
	if err := s.Compact(1); err != nil {
		t.Fatal(err)
	}
	h.set(nil, func() error { return syscall.EIO })
	if _, err := s.Commit(put("c", "3")); err == nil {
		t.Fatal("a commit whose fsync fails succeeded")
	}
	h.set(nil, nil)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if rev, err := s.Commit(put("d", "4")); err != nil || rev != 2 {
		t.Fatalf("the commit after Flush = %d, %v", rev, err)
	}
	if got := dump(t, s, 2); got != "b=2@1 d=4@2 " {
		t.Fatalf("dump: %q", got)
	}
}

// Many writers, some with conditions, commit while log writes and fsyncs
// fail at random and memtables rotate and flush: the store holds exactly
// the commits that succeeded, at consecutive revisions, before and after a
// restart, and a counter updated with compare-and-set counts every
// successful increment once.
func TestConcurrentCommitsWithFailures(t *testing.T) {
	for seed := uint64(1); seed <= 3; seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			testConcurrentCommitsWithFailures(t, seed)
		})
	}
}

func testConcurrentCommitsWithFailures(t *testing.T, seed uint64) {
	h := hookLogs(t)
	dir := t.TempDir()
	opts := Options{MemtableSize: 16 << 10}
	s := mustOpen(t, dir, opts)
	var rmu sync.Mutex
	rnd := rand.New(rand.NewPCG(seed, 7))
	fail := func(p float64, err error) func() error {
		return func() error {
			rmu.Lock()
			defer rmu.Unlock()
			if rnd.Float64() < p {
				return err
			}
			return nil
		}
	}
	h.set(fail(0.03, syscall.ENOSPC), fail(0.05, syscall.EIO))

	var mu sync.Mutex
	won := map[storage.Revision]*storage.Batch{}
	increments := 0
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				var b *storage.Batch
				var conds []storage.Condition
				counter := w%4 == 0
				if counter {
					// Compare and set at the head.
					r, err := s.Snapshot(s.Head())
					if err != nil {
						t.Error(err)
						return
					}
					it, ok, err := r.Get([]byte("counter"))
					if err != nil {
						t.Error(err)
						return
					}
					n := 0
					if ok {
						n, _ = strconv.Atoi(string(it.Value))
					}
					b = put("counter", strconv.Itoa(n+1))
					kind := storage.ModRevisionIs
					if !ok {
						kind = storage.MustNotExist
					}
					conds = append(conds, storage.Condition{Key: []byte("counter"), Kind: kind, Revision: it.ModRevision})
				} else {
					b = put(fmt.Sprintf("w%02d/%02d", w, i%20), fmt.Sprintf("%d-%d", w, i))
				}
				rev, err := s.Commit(b, conds...)
				if err != nil {
					if !errors.Is(err, storage.ErrConflict) && !errors.Is(err, wal.ErrUnavailable) {
						t.Errorf("commit: %v", err)
						return
					}
					continue
				}
				mu.Lock()
				if _, dup := won[rev]; dup {
					t.Errorf("revision %d given twice", rev)
				}
				won[rev] = b
				if counter {
					increments++
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	h.set(nil, nil)

	n := storage.Revision(len(won))
	if n == 0 || s.Head() != n {
		t.Fatalf("head %d, %d commits succeeded", s.Head(), n)
	}
	revs := make([]storage.Revision, 0, n)
	m := &modelStore{revs: []map[string]storage.Item{{}}}
	for rev := range won {
		revs = append(revs, rev)
	}
	sort.Slice(revs, func(i, j int) bool { return revs[i] < revs[j] })
	for i, rev := range revs {
		if rev != storage.Revision(i+1) {
			t.Fatalf("successful revisions are not 1 to %d: %d at %d", n, rev, i)
		}
		m.apply(won[rev])
	}
	check := func(s *Store) {
		t.Helper()
		if got, want := dump(t, s, n), m.dump(n); got != want {
			t.Fatalf("dump at %d:\n got %s\nwant %s", n, got, want)
		}
		r, err := s.Snapshot(n)
		if err != nil {
			t.Fatal(err)
		}
		it, ok, err := r.Get([]byte("counter"))
		if err != nil {
			t.Fatal(err)
		}
		if got := 0; ok {
			got, _ = strconv.Atoi(string(it.Value))
			if got != increments {
				t.Fatalf("counter %d after %d increments", got, increments)
			}
		} else if increments != 0 {
			t.Fatalf("no counter after %d increments", increments)
		}
		changes, err := s.Changes(0, int(n)+1)
		if err != nil {
			t.Fatal(err)
		}
		if len(changes) != int(n) {
			t.Fatalf("%d changes, want %d", len(changes), n)
		}
		for i, c := range changes {
			want := won[storage.Revision(i+1)].Effective()
			if c.Revision != storage.Revision(i+1) || len(c.Mutations) != 1 || string(c.Mutations[0].Key) != string(want[0].Key) || string(c.Mutations[0].Value) != string(want[0].Value) {
				t.Fatalf("change %d: %+v, want %s", i, c, want[0].Key)
			}
		}
	}
	check(s)
	t.Logf("%d commits, %d increments, %d memtables, log %+v", n, increments, s.Stats().Memtables, s.Stats().Log)
	s.Close()
	s = mustOpen(t, dir, opts)
	defer s.Close()
	if s.Head() != n {
		t.Fatalf("head %d after reopen, want %d", s.Head(), n)
	}
	check(s)
}
