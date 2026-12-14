package wal

import (
	"errors"
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// failBehind sets up a stream whose first fsync is held until a group of
// `failing` commits is queued behind it, and whose second fsync (that
// group's) is held until `behind` more commits are queued, then fails with
// EIO. It returns the first append's result, the failing group's commits and
// the commits queued behind it.
func failBehind(t *testing.T, opts Options[event], failing, behind int) (*Stream[event], string, []*Commit, []*Commit) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.wal")
	s, hf := openHooked(t, path, opts)
	entered1, release1 := make(chan struct{}), make(chan struct{})
	entered2, release2 := make(chan struct{}), make(chan struct{})
	hf.onSync = func(n int64) error {
		switch n {
		case 1:
			close(entered1)
			<-release1
		case 2:
			close(entered2)
			<-release2
			return syscall.EIO
		}
		return nil
	}
	first := make(chan error, 1)
	go func() { first <- s.Append(event{Kind: "first", N: 1}) }()
	<-entered1
	var group, rest []*Commit
	for i := 0; i < failing; i++ {
		c, err := s.Enqueue(event{Kind: "failed", N: 2 + i})
		if err != nil {
			t.Fatal(err)
		}
		group = append(group, c)
	}
	queued(t, s, failing)
	close(release1)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	// The failing group's leader is any of its waiters.
	results := make(chan error, failing)
	for _, c := range group {
		go func(c *Commit) { results <- c.Wait() }(c)
	}
	<-entered2
	for i := 0; i < behind; i++ {
		c, err := s.Enqueue(event{Kind: "behind", N: 2 + failing + i})
		if err != nil {
			t.Fatal(err)
		}
		rest = append(rest, c)
	}
	queued(t, s, behind)
	close(release2)
	for range group {
		if err := <-results; !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), syscall.EIO.Error()) {
			t.Fatalf("commit in the failed group: %v", err)
		}
	}
	return s, path, group, rest
}

// On an ordered stream a failed group fails the commits queued behind it
// without writing them, gives their positions back and stops the queue until
// Resume, so the file holds no record numbered after a missing one.
func TestOrderedFailedGroupAbortsQueued(t *testing.T) {
	s, path, group, rest := failBehind(t, Options[event]{Ordered: true}, 4, 3)
	for _, c := range rest {
		err := c.Wait()
		if !errors.Is(err, ErrAborted) || !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), syscall.EIO.Error()) {
			t.Fatalf("commit behind the failed group: %v", err)
		}
		if again := c.Wait(); again != err {
			t.Fatalf("second wait: %v", again)
		}
	}
	if s.Records() != 1 || s.Err() != nil {
		t.Fatalf("%d records, err %v", s.Records(), s.Err())
	}
	// The queue refuses commits, and an Append, until Resume.
	if _, err := s.Enqueue(event{Kind: "refused"}); !errors.Is(err, ErrAborted) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("enqueue on a stopped queue: %v", err)
	}
	if err := s.Append(event{Kind: "refused"}); !errors.Is(err, ErrAborted) {
		t.Fatalf("append on a stopped queue: %v", err)
	}
	// Every failed position is given back: the next commit takes the
	// failed group's first one.
	if next := s.Resume(); next != group[0].Seq() || next != 1 {
		t.Fatalf("resume: next position %d, failed group started at %d", next, group[0].Seq())
	}
	if next := s.Resume(); next != 1 {
		t.Fatalf("resume on a running queue: %d", next)
	}
	c, err := s.Enqueue(event{Kind: "after", N: 2})
	if err != nil {
		t.Fatal(err)
	}
	if c.Seq() != 1 {
		t.Fatalf("seq after resume %d, want 1", c.Seq())
	}
	if err := c.Wait(); err != nil {
		t.Fatal(err)
	}
	if s.Resume() != 2 {
		t.Fatalf("next position %d after one more record", s.Resume())
	}
	s.Close()
	_, got := open(t, path, Options[event]{})
	if len(got) != 2 || got[0].Kind != "first" || got[1].Kind != "after" || got[1].N != 2 {
		t.Fatalf("recovered %+v", got)
	}
}

// Without Ordered the commits queued behind a failed group are independent
// appends: the next group writes them, and the file holds them after the gap
// the failed group left in the positions.
func TestUnorderedFailedGroupKeepsQueued(t *testing.T) {
	s, path, _, rest := failBehind(t, Options[event]{}, 2, 3)
	for _, c := range rest {
		if err := c.Wait(); err != nil {
			t.Fatalf("commit behind the failed group: %v", err)
		}
	}
	if rest[0].Seq() != 3 || s.Resume() != 6 {
		t.Fatalf("positions: first behind %d, next %d", rest[0].Seq(), s.Resume())
	}
	s.Close()
	_, got := open(t, path, Options[event]{})
	if len(got) != 4 || got[0].Kind != "first" || got[1].Kind != "behind" || got[1].N != 4 {
		t.Fatalf("recovered %+v", got)
	}
}

// A closed ordered stream fails a late commit with ErrClosed and then stops
// its queue like any failed group; Resume does not reopen the stream.
func TestOrderedClosed(t *testing.T) {
	s, _ := open(t, filepath.Join(t.TempDir(), "s.wal"), Options[event]{Ordered: true})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(event{Kind: "late"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after close: %v", err)
	}
	if _, err := s.Enqueue(event{Kind: "late"}); !errors.Is(err, ErrAborted) || !errors.Is(err, ErrClosed) {
		t.Fatalf("enqueue after a failed commit: %v", err)
	}
	if next := s.Resume(); next != 0 {
		t.Fatalf("next position %d", next)
	}
	if err := s.Append(event{Kind: "late"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after resume: %v", err)
	}
}

// numberedLog is a caller that numbers its records under its own lock, the
// way a store assigns revisions: revision = queue position + 1. When the
// queue has stopped it resumes it and numbers from the position it gets
// back.
type numberedLog struct {
	mu   sync.Mutex
	s    *Stream[event]
	next uint64 // queue position of the next record
}

// write appends one record holding id with the next revision, and returns
// the revision and the commit's outcome.
func (l *numberedLog) write(id string) (int, error) {
	l.mu.Lock()
	rev := int(l.next) + 1
	c, err := l.s.Enqueue(event{Kind: "write", Key: id, N: rev})
	if errors.Is(err, ErrAborted) {
		l.next = l.s.Resume()
		rev = int(l.next) + 1
		c, err = l.s.Enqueue(event{Kind: "write", Key: id, N: rev})
	}
	if err != nil {
		l.mu.Unlock()
		return 0, err
	}
	if c.Seq() != l.next {
		l.mu.Unlock()
		return 0, fmt.Errorf("revision %d got queue position %d", rev, c.Seq())
	}
	l.next += uint64(c.Len())
	l.mu.Unlock()
	return rev, c.Wait()
}

// Many writers numbering revisions on an ordered stream whose writes and
// fsyncs fail at random: whatever fails, the file holds revisions 1 to n
// without a gap, every acknowledged write at its revision, and no failed
// write. Commits aborted behind a failed group are among the failures.
func TestOrderedRevisionsWithoutGapsUnderFaults(t *testing.T) {
	for _, seed := range []int64{1, 2, 3, 4, 5} {
		t.Run(fmt.Sprint("seed=", seed), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.wal")
			s, hf := openHooked(t, path, Options[event]{Ordered: true})
			var rmu sync.Mutex
			rng := rand.New(rand.NewSource(seed))
			roll := func(p float64) bool {
				rmu.Lock()
				defer rmu.Unlock()
				return rng.Float64() < p
			}
			hf.onSync = func(int64) error {
				if roll(0.08) {
					return syscall.EIO
				}
				return nil
			}
			hf.onWrite = func(_ int64, b []byte) error {
				if roll(0.04) {
					// Part of the group reaches the file, then the disk fills.
					hf.File.Write(b[:len(b)/3])
					return syscall.ENOSPC
				}
				return nil
			}
			log := &numberedLog{s: s}

			const writers, each = 24, 40
			var (
				mu      sync.Mutex
				acked   = map[int]string{} // revision -> id
				failed  = map[string]bool{}
				aborted int
				wg      sync.WaitGroup
			)
			for g := 0; g < writers; g++ {
				wg.Add(1)
				go func(g int) {
					defer wg.Done()
					for i := 0; i < each; i++ {
						id := fmt.Sprintf("%d.%d", g, i)
						rev, err := log.write(id)
						mu.Lock()
						switch {
						case err == nil:
							if prev, ok := acked[rev]; ok {
								t.Errorf("revision %d acknowledged twice: %s and %s", rev, prev, id)
							}
							acked[rev] = id
						case errors.Is(err, ErrUnavailable):
							failed[id] = true
							if errors.Is(err, ErrAborted) {
								aborted++
							}
						default:
							t.Errorf("write %s: %v", id, err)
						}
						mu.Unlock()
					}
				}(g)
			}
			wg.Wait()
			if t.Failed() {
				return
			}
			if len(failed) == 0 || len(acked) == 0 {
				t.Fatalf("%d acknowledged, %d failed: the faults did not exercise both", len(acked), len(failed))
			}
			t.Logf("%d acknowledged, %d failed (%d aborted behind a failed group), %+v", len(acked), len(failed), aborted, s.Stats())
			if s.Records() != len(acked) {
				t.Fatalf("stream counts %d records, %d acknowledged", s.Records(), len(acked))
			}
			hf.onSync, hf.onWrite = nil, nil
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			_, got := open(t, path, Options[event]{})
			if len(got) != len(acked) {
				t.Fatalf("recovered %d records, %d acknowledged", len(got), len(acked))
			}
			for i, e := range got {
				if e.N != i+1 {
					t.Fatalf("record %d holds revision %d: a gap", i, e.N)
				}
				if acked[e.N] != e.Key {
					t.Fatalf("revision %d holds %s, acknowledged %q", e.N, e.Key, acked[e.N])
				}
				if failed[e.Key] {
					t.Fatalf("failed write %s is in the file", e.Key)
				}
			}
		})
	}
}
