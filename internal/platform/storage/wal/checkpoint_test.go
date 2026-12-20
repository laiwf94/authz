package wal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// reopen closes s and replays its file.
func reopen(t *testing.T, s *Stream[event]) []event {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	_, got := open(t, s.Path(), Options[event]{})
	return got
}

// checkFile checks that the stream's counters describe its file and that
// no temporary file is left beside it.
func checkFile(t *testing.T, s *Stream[event]) {
	t.Helper()
	fi, err := os.Stat(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != s.Size() {
		t.Fatalf("file holds %d bytes, the stream counts %d", fi.Size(), s.Size())
	}
	var n int
	if _, _, err := scanFile(s.Path(), &n); err != nil {
		t.Fatal(err)
	}
	if n != s.Records() {
		t.Fatalf("file holds %d records, the stream counts %d", n, s.Records())
	}
	if _, err := os.Stat(s.Path() + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary file left behind: %v", err)
	}
}

func scanFile(path string, n *int) (int64, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	end, recs, err := Scan(f, Options[event]{}, nil)
	*n = recs
	return end, recs, err
}

// A checkpoint replaces what came before the mark with the snapshot and
// keeps every commit written after the mark, before and during the
// checkpoint, in order; appends after it go to the new file.
func TestCheckpointKeepsTheTail(t *testing.T) {
	for _, tail := range []int{0, 3, 2000} { // 2000 records are past checkpointTail
		t.Run(fmt.Sprint(tail), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.wal")
			s, _ := open(t, path, Options[event]{})
			for _, r := range sample(20) {
				if err := s.Append(r); err != nil {
					t.Fatal(err)
				}
			}
			m, err := s.Mark()
			if err != nil {
				t.Fatal(err)
			}
			if m.Pos() != 20 {
				t.Fatalf("mark at %d, want 20", m.Pos())
			}
			want := []event{{Kind: "snapshot", N: 20}}
			for i := range tail {
				r := event{Kind: "after", Key: "k", Body: strings.Repeat("b", 150), N: i}
				if err := s.Append(r); err != nil {
					t.Fatal(err)
				}
				want = append(want, r)
			}
			before := s.Size()
			if err := s.Checkpoint(m, want[:1]); err != nil {
				t.Fatal(err)
			}
			if s.Size() >= before && tail < 2000 {
				t.Fatalf("checkpoint grew the file from %d to %d bytes", before, s.Size())
			}
			if s.Stats().Checkpoints != 1 {
				t.Fatalf("stats: %+v", s.Stats())
			}
			checkFile(t, s)
			last := event{Kind: "last"}
			if err := s.Append(last); err != nil {
				t.Fatal(err)
			}
			want = append(want, last)
			checkFile(t, s)
			if got := reopen(t, s); !reflect.DeepEqual(got, want) {
				t.Fatalf("after reopen %d records, want %d", len(got), len(want))
			}
		})
	}
}

// Commits queued before the mark that nobody waited for yet are written
// by the checkpoint before it looks for the tail, and are not copied: the
// snapshot holds them.
func TestCheckpointWritesQueuedCommits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, _ := open(t, path, Options[event]{Ordered: true})
	c, err := s.Enqueue(event{Kind: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	after, err := s.Enqueue(event{Kind: "after"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(m, []event{{Kind: "snapshot"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := after.Wait(); err != nil {
		t.Fatal(err)
	}
	want := []event{{Kind: "snapshot"}, {Kind: "after"}}
	if got := reopen(t, s); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// Writers keep committing while the snapshot is being written: the
// checkpoint holds the stream only for the switch.
func TestCheckpointDoesNotStopWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	entered, release := make(chan struct{}), make(chan struct{})
	opts := Options[event]{Ordered: true}
	opts.OpenFile = func(p string, flag int) (File, error) {
		f, err := os.OpenFile(p, flag, 0o600)
		if err != nil {
			return nil, err
		}
		h := &hookFile{File: f}
		if p == path+".tmp" {
			h.onWrite = func(n int64, _ []byte) error {
				if n == 1 { // the snapshot
					close(entered)
					<-release
				}
				return nil
			}
		}
		return h, nil
	}
	s, _ := open(t, path, opts)
	if err := s.Append(event{Kind: "before"}); err != nil {
		t.Fatal(err)
	}
	m, err := s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Checkpoint(m, []event{{Kind: "snapshot"}}) }()
	<-entered
	want := []event{{Kind: "snapshot"}}
	for i := range 50 {
		r := event{Kind: "during", N: i}
		if err := s.Append(r); err != nil {
			t.Fatal(err)
		}
		want = append(want, r)
	}
	select {
	case err := <-done:
		t.Fatalf("checkpoint finished while its snapshot write was held: %v", err)
	default:
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := reopen(t, s); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %d records, want %d", len(got), len(want))
	}
}

// Writers that keep ahead of the copy do not keep the checkpoint from
// finishing: after checkpointRounds rounds the switch copies what is left.
func TestCheckpointCopyRoundsAreBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	var s *Stream[event]
	var want []event
	var wantMu sync.Mutex
	big := strings.Repeat("x", 4000)
	appendMore := func() error {
		// Past checkpointTail every time, so no round ends the copy.
		for i := range 80 {
			r := event{Kind: "during", Body: big, N: i}
			if err := s.Append(r); err != nil {
				return err
			}
			wantMu.Lock()
			want = append(want, r)
			wantMu.Unlock()
		}
		return nil
	}
	var tmpWrites atomic.Int64
	opts := Options[event]{}
	opts.OpenFile = func(p string, flag int) (File, error) {
		f, err := os.OpenFile(p, flag, 0o600)
		if err != nil {
			return nil, err
		}
		h := &hookFile{File: f}
		if p == path+".tmp" {
			h.onWrite = func(n int64, _ []byte) error {
				tmpWrites.Store(n)
				if n <= checkpointRounds { // the snapshot and every round but the last
					return appendMore()
				}
				return nil
			}
		}
		return h, nil
	}
	s, _ = open(t, path, opts)
	m, err := s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	want = []event{{Kind: "snapshot"}}
	if err := s.Checkpoint(m, want[:1]); err != nil {
		t.Fatal(err)
	}
	// io.CopyN writes in chunks, so count rounds by what reached the file.
	if tmpWrites.Load() <= checkpointRounds {
		t.Fatalf("%d writes to the new file", tmpWrites.Load())
	}
	checkFile(t, s)
	if got := reopen(t, s); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %d records, want %d", len(got), len(want))
	}
}

// A commit the snapshot covers that fails makes the checkpoint fail
// rather than make a failed write durable; the stream keeps its file.
func TestCheckpointFailsWhenACoveredCommitFails(t *testing.T) {
	for _, ordered := range []bool{true, false} {
		t.Run(fmt.Sprintf("ordered=%v", ordered), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.wal")
			s, hf := openHooked(t, path, Options[event]{Ordered: ordered})
			if err := s.Append(event{Kind: "kept"}); err != nil {
				t.Fatal(err)
			}
			hf.onSync = func(n int64) error {
				if n == 2 {
					return syscall.EIO
				}
				return nil
			}
			c, err := s.Enqueue(event{Kind: "failed"})
			if err != nil {
				t.Fatal(err)
			}
			m, err := s.Mark()
			if err != nil {
				t.Fatal(err)
			}
			err = s.Checkpoint(m, []event{{Kind: "kept"}, {Kind: "failed"}})
			if !errors.Is(err, ErrCheckpoint) || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("checkpoint: %v", err)
			}
			if err := c.Wait(); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("covered commit: %v", err)
			}
			s.Resume()
			if err := s.Append(event{Kind: "next"}); err != nil {
				t.Fatal(err)
			}
			checkFile(t, s)
			want := []event{{Kind: "kept"}, {Kind: "next"}}
			if got := reopen(t, s); !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

// A commit after the mark that fails is simply not in the tail.
func TestCheckpointSkipsFailedTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, hf := openHooked(t, path, Options[event]{Ordered: true})
	m, err := s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	hf.onSync = func(n int64) error {
		if n == 1 {
			return syscall.EIO
		}
		return nil
	}
	if err := s.Append(event{Kind: "failed"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("append: %v", err)
	}
	if got := s.Resume(); got != m.Pos() {
		t.Fatalf("resume at %d, mark at %d", got, m.Pos())
	}
	if err := s.Append(event{Kind: "after"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(m, []event{{Kind: "snapshot"}}); err != nil {
		t.Fatal(err)
	}
	want := []event{{Kind: "snapshot"}, {Kind: "after"}}
	if got := reopen(t, s); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestMarkRules(t *testing.T) {
	dir := t.TempDir()
	s, _ := open(t, filepath.Join(dir, "a.wal"), Options[event]{})
	other, _ := open(t, filepath.Join(dir, "b.wal"), Options[event]{})

	m, err := s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Mark(); !errors.Is(err, ErrMarked) {
		t.Fatalf("second mark: %v", err)
	}
	if err := other.Checkpoint(m, nil); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("another stream's mark: %v", err)
	}
	if err := s.Checkpoint(nil, nil); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("nil mark: %v", err)
	}
	m.Cancel()
	m.Cancel()
	if err := s.Checkpoint(m, nil); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("cancelled mark: %v", err)
	}

	m, err = s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(m, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(m, nil); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("mark used twice: %v", err)
	}

	// Replace puts a new file in place, so a mark into the old one is void.
	if err := s.Append(event{Kind: "a"}); err != nil {
		t.Fatal(err)
	}
	m, err = s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Replace([]event{{Kind: "replaced"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(m, []event{{Kind: "a"}}); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("mark across a replace: %v", err)
	}
	if _, err := s.Mark(); err != nil {
		t.Fatalf("mark after a failed checkpoint: %v", err)
	}

	om, err := other.Mark()
	if err != nil {
		t.Fatal(err)
	}
	if m2, _ := other.Mark(); m2 != nil {
		t.Fatal("second mark returned")
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	// A closed stream's mark is good for nothing but a failed checkpoint.
	if err := other.Checkpoint(om, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("checkpoint on a closed stream: %v", err)
	}
	if got := reopen(t, s); !reflect.DeepEqual(got, []event{{Kind: "replaced"}}) {
		t.Fatalf("got %+v", got)
	}
}

func TestCheckpointClosed(t *testing.T) {
	s, _ := open(t, filepath.Join(t.TempDir(), "s.wal"), Options[event]{})
	m, err := s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(m, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("checkpoint after close: %v", err)
	}
}

func TestMarkOnStoppedQueue(t *testing.T) {
	s, _, _, _ := failBehind(t, Options[event]{Ordered: true}, 1, 1)
	if _, err := s.Mark(); !errors.Is(err, ErrAborted) {
		t.Fatalf("mark on a stopped queue: %v", err)
	}
	s.Resume()
	if _, err := s.Mark(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointEncodeError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, err := Open(path, Options[event]{Codec: badCodec{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := s.Mark()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpoint(m, []event{{}}); err == nil || !strings.Contains(err.Error(), "cannot encode") {
		t.Fatalf("checkpoint: %v", err)
	}
	if _, err := s.Mark(); err != nil {
		t.Fatalf("the failed checkpoint kept its mark: %v", err)
	}
}

// Every way the new file can fail before the rename leaves the old file,
// with every acknowledged record, and a stream that takes appends. A
// failed directory fsync after the rename leaves the new file and a
// stream that refuses appends until Replace.
func TestCheckpointFailures(t *testing.T) {
	type faults struct {
		openTmp, openSrc bool
		tmpWrite         int // fail the n-th write to the new file
		tmpSync          int // fail the n-th fsync of the new file
		rename, syncDir  bool
		bigTail          bool // past checkpointTail, so a round copies it
	}
	cases := map[string]faults{
		"open new file":     {openTmp: true},
		"open tail":         {openSrc: true},
		"write snapshot":    {tmpWrite: 1},
		"copy tail":         {tmpWrite: 2, bigTail: true},
		"first fsync":       {tmpSync: 1},
		"second fsync":      {tmpSync: 2},
		"rename":            {rename: true},
		"directory fsync":   {syncDir: true},
		"copy tail at lock": {tmpWrite: 2},
	}
	for name, fl := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "s.wal")
			tmpPath := path + ".tmp"
			opts := Options[event]{}
			opts.OpenFile = func(p string, flag int) (File, error) {
				switch {
				case p == tmpPath && fl.openTmp, p == path && flag == os.O_RDONLY && fl.openSrc:
					return nil, syscall.EACCES
				}
				f, err := os.OpenFile(p, flag, 0o600)
				if err != nil {
					return nil, err
				}
				h := &hookFile{File: f}
				if p == tmpPath {
					h.onWrite = func(n int64, _ []byte) error {
						if n == int64(fl.tmpWrite) {
							return syscall.ENOSPC
						}
						return nil
					}
					h.onSync = func(n int64) error {
						if n == int64(fl.tmpSync) {
							return syscall.EIO
						}
						return nil
					}
				}
				return h, nil
			}
			oldRename, oldSyncDir := rename, syncDir
			t.Cleanup(func() { rename, syncDir = oldRename, oldSyncDir })
			if fl.rename {
				rename = func(string, string) error { return syscall.EXDEV }
			}
			if fl.syncDir {
				syncDir = func(string) error { return syscall.EIO }
			}
			s, _ := open(t, path, opts)
			var acked []event
			for _, r := range sample(10) {
				if err := s.Append(r); err != nil {
					t.Fatal(err)
				}
				acked = append(acked, r)
			}
			m, err := s.Mark()
			if err != nil {
				t.Fatal(err)
			}
			snap := []event{{Kind: "snapshot"}}
			// A small tail is copied only at the switch.
			tail := sample(5)
			if fl.bigTail {
				tail = nil
				for i := range 2000 {
					tail = append(tail, event{Kind: "t", Body: strings.Repeat("y", 150), N: i})
				}
			}
			for _, r := range tail {
				if err := s.Append(r); err != nil {
					t.Fatal(err)
				}
				acked = append(acked, r)
			}
			err = s.Checkpoint(m, snap)
			if err == nil {
				t.Fatal("checkpoint succeeded")
			}
			if fl.syncDir {
				if !errors.Is(err, ErrUnavailable) || s.Err() == nil {
					t.Fatalf("checkpoint: %v, stream: %v", err, s.Err())
				}
				if err := s.Append(event{Kind: "refused"}); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("append after a failed directory fsync: %v", err)
				}
				syncDir = oldSyncDir
				want := append(snap, tail...)
				if err := s.Replace(want); err != nil {
					t.Fatal(err)
				}
				if got := reopen(t, s); !reflect.DeepEqual(got, want) {
					t.Fatalf("got %d records, want %d", len(got), len(want))
				}
				return
			}
			if s.Err() != nil {
				t.Fatalf("a failed checkpoint broke the stream: %v (checkpoint: %v)", s.Err(), err)
			}
			r := event{Kind: "after"}
			if err := s.Append(r); err != nil {
				t.Fatal(err)
			}
			acked = append(acked, r)
			checkFile(t, s)
			if _, err := s.Mark(); err != nil {
				t.Fatalf("mark after a failed checkpoint: %v", err)
			}
			if got := reopen(t, s); !reflect.DeepEqual(got, acked) {
				t.Fatalf("got %d records, want %d", len(got), len(acked))
			}
		})
	}
}

// A caller's state machine under concurrent writers: each writer changes
// a counter and enqueues the change under the caller's lock, while a
// checkpointer repeatedly snapshots the counters with a mark under the
// same lock. Replaying the file gives the counters every acknowledged
// write left, and the file stays small.
func TestCheckpointUnderConcurrentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.wal")
	s, _ := open(t, path, Options[event]{Ordered: true})
	var mu sync.Mutex
	counts := map[string]int{}
	const writers, each = 8, 300
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				key := fmt.Sprintf("k%d", (w*each+i)%13)
				mu.Lock()
				counts[key]++
				c, err := s.Enqueue(event{Kind: "inc", Key: key})
				mu.Unlock()
				if err != nil {
					t.Error(err)
					return
				}
				if err := c.Wait(); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	stop := make(chan struct{})
	var checkpoints int
	cpDone := make(chan struct{})
	go func() {
		defer close(cpDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			mu.Lock()
			m, err := s.Mark()
			var snap []event
			for k, n := range counts {
				snap = append(snap, event{Kind: "set", Key: k, N: n})
			}
			mu.Unlock()
			if err != nil {
				t.Error(err)
				return
			}
			if err := s.Checkpoint(m, snap); err != nil {
				t.Error(err)
				return
			}
			checkpoints++
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
	close(stop)
	<-cpDone
	if checkpoints == 0 || s.Stats().Checkpoints != uint64(checkpoints) {
		t.Fatalf("%d checkpoints, stats %+v", checkpoints, s.Stats())
	}
	checkFile(t, s)
	if s.Records() >= writers*each {
		t.Fatalf("the file holds %d records after %d checkpoints", s.Records(), checkpoints)
	}
	got := map[string]int{}
	for _, r := range reopen(t, s) {
		switch r.Kind {
		case "set":
			got[r.Key] = r.N
		case "inc":
			got[r.Key]++
		}
	}
	if !reflect.DeepEqual(got, counts) {
		t.Fatalf("replayed %v, want %v", got, counts)
	}
	t.Logf("%d checkpoints, %d records left", checkpoints, s.Records())
}
