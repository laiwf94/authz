package wal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// hookFile is a real file whose writes and fsyncs call hooks first, so a test
// can hold a group's fsync open or fail it.
type hookFile struct {
	*os.File
	writes, syncs atomic.Int64
	onWrite       func(n int64, b []byte) error // n is the 1-based write number
	onSync        func(n int64) error
}

func (f *hookFile) Write(b []byte) (int, error) {
	n := f.writes.Add(1)
	if f.onWrite != nil {
		if err := f.onWrite(n, b); err != nil {
			return 0, err
		}
	}
	return f.File.Write(b)
}

func (f *hookFile) Sync() error {
	n := f.syncs.Add(1)
	if f.onSync != nil {
		if err := f.onSync(n); err != nil {
			return err
		}
	}
	return f.File.Sync()
}

// openHooked opens a stream at path whose file is the returned hookFile.
func openHooked(t *testing.T, path string, opts Options[event]) (*Stream[event], *hookFile) {
	t.Helper()
	var hf *hookFile
	opts.OpenFile = func(p string, flag int) (File, error) {
		f, err := os.OpenFile(p, flag, 0o600)
		if err != nil {
			return nil, err
		}
		h := &hookFile{File: f}
		if p == path {
			hf = h
		}
		return h, nil
	}
	s, err := Open(path, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, hf
}

// queued waits until n commits are on the stream's queue.
func queued(t *testing.T, s *Stream[event], n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.q.mu.Lock()
		got := len(s.q.pending)
		s.q.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d commits queued, want %d", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// holdFirstSync makes the stream's first fsync wait until release is closed,
// and reports on entered when it has started.
func holdFirstSync(hf *hookFile) (entered chan struct{}, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	hf.onSync = func(n int64) error {
		if n == 1 {
			close(entered)
			<-release
		}
		return nil
	}
	return entered, release
}

// While one writer's fsync is in progress, the writers that arrive are
// written by the next leader with one write and one fsync, in queue order.
func TestGroupCommitSharesOneFsync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, hf := openHooked(t, path, Options[event]{})
	entered, release := holdFirstSync(hf)

	first := make(chan error, 1)
	go func() { first <- s.Append(event{Kind: "first"}) }()
	<-entered

	const writers = 16
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		c, err := s.Enqueue(event{Kind: "w", N: i})
		if err != nil {
			t.Fatal(err)
		}
		go func() { errs <- c.Wait() }()
	}
	queued(t, s, writers)
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < writers; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if w, f := hf.writes.Load(), hf.syncs.Load(); w != 2 || f != 2 {
		t.Fatalf("%d writes and %d fsyncs for 1+%d appends, want 2 and 2", w, f, writers)
	}
	if st := s.Stats(); st != (Stats{Commits: 1 + writers, Groups: 2, Syncs: 2}) {
		t.Fatalf("stats %+v", st)
	}
	s.Close()
	_, got := open(t, path, Options[event]{})
	if len(got) != 1+writers || got[0].Kind != "first" {
		t.Fatalf("recovered %+v", got)
	}
	for i, e := range got[1:] {
		if e.N != i {
			t.Fatalf("record %d is writer %d: not in queue order", i+1, e.N)
		}
	}
}

// Writers that number their records under their own lock and enqueue under
// it get them on disk in that order, while the fsyncs are shared.
func TestRevisionsInQueueOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, hf := openHooked(t, path, Options[event]{})
	// A slow disk, so writers pile up behind each fsync.
	hf.onSync = func(int64) error { time.Sleep(200 * time.Microsecond); return nil }

	const writers, each = 32, 25
	var (
		mu   sync.Mutex
		rev  int
		wg   sync.WaitGroup
		seqs sync.Map // rev -> seq
	)
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				mu.Lock()
				rev++
				r := rev
				c, err := s.Enqueue(event{Kind: "write", Key: fmt.Sprint(g), N: r})
				mu.Unlock()
				if err != nil {
					t.Error(err)
					return
				}
				seqs.Store(r, c.Seq())
				if err := c.Wait(); err != nil {
					t.Error(err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	st := s.Stats()
	total := uint64(writers * each)
	if st.Commits != total || st.Groups != st.Syncs || st.Syncs >= total/2 {
		t.Fatalf("stats %+v for %d appends: fsyncs were not shared", st, total)
	}
	t.Logf("%d appends in %d groups", total, st.Groups)
	for r := 1; r <= int(total); r++ {
		if seq, _ := seqs.Load(r); seq != uint64(r-1) {
			t.Fatalf("revision %d has queue position %v", r, seq)
		}
	}
	s.Close()
	_, got := open(t, path, Options[event]{})
	if len(got) != int(total) {
		t.Fatalf("%d records, want %d", len(got), total)
	}
	for i, e := range got {
		if e.N != i+1 {
			t.Fatalf("record %d holds revision %d", i, e.N)
		}
	}
}

// A group whose fsync fails is truncated away as a whole: every writer in it
// fails, the group before it stays, and the stream takes appends again.
func TestFailedGroupFailsEveryWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, hf := openHooked(t, path, Options[event]{})
	entered, release := make(chan struct{}), make(chan struct{})
	hf.onSync = func(n int64) error {
		switch n {
		case 1:
			close(entered)
			<-release
		case 2:
			return syscall.EIO
		}
		return nil
	}
	first := make(chan error, 1)
	go func() { first <- s.Append(event{Kind: "first"}) }()
	<-entered
	const writers = 8
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		c, err := s.Enqueue(event{Kind: "lost", N: i})
		if err != nil {
			t.Fatal(err)
		}
		go func() { errs <- c.Wait() }()
	}
	queued(t, s, writers)
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < writers; i++ {
		if err := <-errs; !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), syscall.EIO.Error()) {
			t.Fatalf("writer in the failed group: %v", err)
		}
	}
	if s.Records() != 1 || s.Err() != nil {
		t.Fatalf("after the failed group: %d records, err %v", s.Records(), s.Err())
	}
	if err := s.Append(event{Kind: "after"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	_, got := open(t, path, Options[event]{})
	if len(got) != 2 || got[0].Kind != "first" || got[1].Kind != "after" {
		t.Fatalf("recovered %+v", got)
	}
}

// A group whose write fails part way leaves the file as it was.
func TestFailedGroupWriteLeavesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, hf := openHooked(t, path, Options[event]{})
	if err := s.Append(event{Kind: "kept"}); err != nil {
		t.Fatal(err)
	}
	entered, release := holdFirstSync(hf)
	hf.syncs.Store(0)
	go s.Append(event{Kind: "second"})
	<-entered
	hf.onWrite = func(n int64, b []byte) error {
		// Half the group reaches the file, then the disk fills.
		hf.File.Write(b[:len(b)/2])
		return syscall.ENOSPC
	}
	var cs []*Commit
	for i := 0; i < 4; i++ {
		c, err := s.Enqueue(event{Kind: "lost", N: i})
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	queued(t, s, len(cs))
	close(release)
	for _, c := range cs {
		if err := c.Wait(); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), syscall.ENOSPC.Error()) {
			t.Fatalf("wait: %v", err)
		}
		if err := c.Wait(); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("second wait: %v", err)
		}
	}
	s.Close()
	_, got := open(t, path, Options[event]{})
	if len(got) != 2 || got[0].Kind != "kept" || got[1].Kind != "second" {
		t.Fatalf("recovered %+v", got)
	}
}

// Commits nobody waits for are written by Sync, Replace and Close, in order;
// commits queued after Close fail.
func TestQueuedCommitsAreDrained(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, _ := open(t, path, Options[event]{Sync: SyncNever})
	a, _ := s.Enqueue(event{Kind: "a"})
	if s.Records() != 0 {
		t.Fatal("enqueue wrote")
	}
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if s.Records() != 1 || a.Wait() != nil {
		t.Fatalf("sync did not write the queued commit: %d records", s.Records())
	}
	b, _ := s.EnqueueSync(event{Kind: "b"}, event{Kind: "c"})
	if b.Seq() != 1 || b.Len() != 2 {
		t.Fatalf("seq %d len %d", b.Seq(), b.Len())
	}
	if err := s.Replace([]event{{Kind: "snapshot"}}); err != nil {
		t.Fatal(err)
	}
	if err := b.Wait(); err != nil {
		t.Fatal(err)
	}
	d, _ := s.Enqueue(event{Kind: "d"})
	if d.Seq() != 3 {
		t.Fatalf("seq after replace %d, want 3", d.Seq())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Wait(); err != nil {
		t.Fatal(err)
	}
	late, _ := s.Enqueue(event{Kind: "late"})
	if err := late.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("commit after close: %v", err)
	}
	_, got := open(t, path, Options[event]{})
	if len(got) != 2 || got[0].Kind != "snapshot" || got[1].Kind != "d" {
		t.Fatalf("recovered %+v", got)
	}
	empty, err := s.Enqueue()
	if err != nil || empty.Wait() != nil || empty.Len() != 0 {
		t.Fatal("empty commit")
	}
	small, _ := open(t, filepath.Join(t.TempDir(), "small.wal"), Options[event]{MaxRecord: 64})
	if _, err := small.Enqueue(event{Body: strings.Repeat("x", 64)}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized enqueue: %v", err)
	}
}

// A group mixing durable and non-durable commits is fsynced once; a group of
// non-durable commits is not fsynced at all.
func TestGroupSyncsOnlyWhenNeeded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, hf := openHooked(t, path, Options[event]{Sync: SyncNever})
	a, _ := s.Enqueue(event{Kind: "a"})
	b, _ := s.Enqueue(event{Kind: "b"})
	if err := b.Wait(); err != nil || a.Wait() != nil {
		t.Fatal(err)
	}
	if hf.syncs.Load() != 0 || hf.writes.Load() != 1 {
		t.Fatalf("non-durable group: %d writes, %d fsyncs", hf.writes.Load(), hf.syncs.Load())
	}
	c, _ := s.Enqueue(event{Kind: "c"})
	d, _ := s.EnqueueSync(event{Kind: "d"})
	if err := c.Wait(); err != nil || d.Wait() != nil {
		t.Fatal(err)
	}
	if hf.syncs.Load() != 1 || hf.writes.Load() != 2 {
		t.Fatalf("mixed group: %d writes, %d fsyncs", hf.writes.Load(), hf.syncs.Load())
	}
	if st := s.Stats(); st != (Stats{Commits: 4, Groups: 2, Syncs: 1}) {
		t.Fatalf("stats %+v", st)
	}
}

// BenchmarkAppendParallel measures durable appends from many writers on a
// real disk, where group commit shares each fsync among the writers waiting
// for it. fsyncs/op is the fraction of appends that paid for one.
func BenchmarkAppendParallel(b *testing.B) {
	// The writers are par goroutines per GOMAXPROCS.
	for _, par := range []int{1, 4, 16, 64} {
		b.Run(fmt.Sprintf("par=%d", par), func(b *testing.B) {
			s, err := Open(filepath.Join(b.TempDir(), "b.wal"), Options[event]{}, nil)
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			e := event{Kind: "touch", Key: "doc:readme#viewer@user:alice", Body: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
			b.SetParallelism(par)
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if err := s.Append(e); err != nil {
						b.Error(err)
						return
					}
				}
			})
			b.StopTimer()
			st := s.Stats()
			b.ReportMetric(float64(st.Syncs)/float64(st.Commits), "fsyncs/op")
		})
	}
}
