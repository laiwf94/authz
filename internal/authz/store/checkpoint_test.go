package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// logRecords counts the records in the store's log file.
func logRecords(t *testing.T, dir string) int {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, walName))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, n, err := wal.Scan(f, walOptions, nil)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// storeState is what a restart must give back: the head, the schema and
// every relationship with its expiry.
type storeState struct {
	head   Revision
	schema string
	rels   []string
}

func stateOf(t *testing.T, s *Store) storeState {
	t.Helper()
	s.mu.RLock()
	head, src := s.head, s.schemaSrc
	at, err := s.snapshotLocked(head)
	live := s.openAtLocked(head, at)
	s.mu.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	sortStored(live)
	var rels []string
	for _, st := range live {
		rels = append(rels, fmt.Sprintf("%s exp=%d", st.Relationship, expiryNano(st.ExpiresAt)))
	}
	return storeState{head, src, rels}
}

// Writers keep writing while checkpoints run one after another; every
// acknowledged write survives a restart, which replays a short log.
func TestCheckpointUnderWrites(t *testing.T) {
	inChild(t)
	dir := t.TempDir()
	s := newStore(t, dir)
	withSchema(t, s)
	const writers, each = 8, 150
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				doc := fmt.Sprintf("doc:d%d#viewer@user:u%d", (w*each+i)%40, w)
				up := Update{Op: OpTouch, Relationship: mustRel(t, doc)}
				switch i % 5 {
				case 3:
					up.Op = OpDelete
				case 4:
					up.ExpiresAt = t0.Add(time.Duration(1000+i) * time.Hour)
				}
				if _, err := s.Write([]Update{up}, nil); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	stop := make(chan struct{})
	cpDone := make(chan int)
	go func() {
		n := 0
		defer func() { cpDone <- n }()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := s.Checkpoint(); err != nil {
				t.Error(err)
				return
			}
			n++
		}
	}()
	wg.Wait()
	close(stop)
	n := <-cpDone
	st := s.CheckpointStats()
	if n == 0 || st.Count != uint64(n) || st.Failed != 0 || st.Err != nil {
		t.Fatalf("%d checkpoints, stats %+v", n, st)
	}
	if err := s.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if s.CheckpointStats().Revision != s.Head() {
		t.Fatalf("the last checkpoint holds %d, head is %d", s.CheckpointStats().Revision, s.Head())
	}
	want := stateOf(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got := logRecords(t, dir); got != 1 {
		t.Fatalf("the log holds %d records after a checkpoint at the head", got)
	}
	s2 := newStore(t, dir)
	if got := stateOf(t, s2); !reflect.DeepEqual(got, want) {
		t.Fatalf("after restart:\n got %+v\nwant %+v", got, want)
	}
	t.Logf("%d checkpoints during %d writes", n, writers*each)
}

// A checkpoint taken while a write is in flight holds it: the log copies
// nothing of it, and the restart finds it at its revision. When the write
// fails instead, the checkpoint is abandoned and the store goes on.
func TestCheckpointWithWriteInFlight(t *testing.T) {
	inChild(t)
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			dir := t.TempDir()
			s, g := openGated(t, dir)
			write(t, s, OpTouch, "doc:a#viewer@user:before")
			g.setHold(true)
			inflight := goWrite(s, touch(t, "doc:a#viewer@user:inflight"), nil)
			held := <-g.held
			cp := make(chan error, 1)
			go func() { cp <- s.Checkpoint() }()
			// The checkpoint has its snapshot once it waits for the
			// in-flight write; until then writes are not numbered.
			waitFor(t, "the checkpoint's mark", func() bool {
				m, err := s.wal.f.Mark()
				if err == nil {
					m.Cancel()
					return false
				}
				return errors.Is(err, wal.ErrMarked)
			})
			g.setHold(false)
			if fail {
				held <- syscall.EIO
			} else {
				held <- nil
			}
			res := <-inflight
			err := <-cp
			if fail {
				if !errors.Is(res.err, ErrUnavailable) {
					t.Fatalf("in-flight write: %v", res.err)
				}
				if !errors.Is(err, ErrUnavailable) || !errors.Is(err, wal.ErrCheckpoint) {
					t.Fatalf("checkpoint: %v", err)
				}
				if st := s.CheckpointStats(); st.Failed != 1 || st.Err == nil {
					t.Fatalf("stats %+v", st)
				}
			} else if res.err != nil || err != nil {
				t.Fatalf("write %v, checkpoint %v", res.err, err)
			} else if st := s.CheckpointStats(); st.Revision != res.rev {
				t.Fatalf("the checkpoint holds %d, the in-flight write was %d", st.Revision, res.rev)
			}
			write(t, s, OpTouch, "doc:a#viewer@user:after")
			want := stateOf(t, s)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			walOptions.OpenFile = nil
			s2 := newStore(t, dir)
			if got := stateOf(t, s2); !reflect.DeepEqual(got, want) {
				t.Fatalf("after restart:\n got %+v\nwant %+v", got, want)
			}
			has := map[bool]int{false: 3, true: 2}[fail]
			if len(want.rels) != has {
				t.Fatalf("relationships %v", want.rels)
			}
		})
	}
}

// A log that grows past CheckpointBytes is checkpointed in the background
// without a call, and stays near that size however many writes follow.
func TestCheckpointStartsWhenTheLogGrows(t *testing.T) {
	inChild(t)
	dir := t.TempDir()
	s, err := Open(Options{Dir: dir, CheckpointBytes: 8 << 10})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	withSchema(t, s)
	// Every write is a revision: a touch, then its delete.
	for i := range 1000 {
		rel := fmt.Sprintf("doc:d%d#viewer@user:u%d", i%20, i%7)
		write(t, s, OpTouch, rel)
		write(t, s, OpDelete, rel)
	}
	waitFor(t, "a checkpoint", func() bool { return s.CheckpointStats().Count > 0 })
	waitFor(t, "the checkpoint to settle", func() bool {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return !s.cp.running
	})
	st := s.CheckpointStats()
	if st.Failed != 0 || st.Count < 5 {
		t.Fatalf("stats %+v", st)
	}
	// The state is a schema and no relationship, so the log stays near
	// CheckpointBytes.
	if size := s.wal.f.Size(); size > 2*(8<<10) {
		t.Fatalf("the log is %d bytes with CheckpointBytes 8 KiB", size)
	}
	// Close waits for a checkpoint under way.
	write(t, s, OpTouch, "doc:d0#viewer@user:u0")
	want := stateOf(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := newStore(t, dir)
	if got := stateOf(t, s2); !reflect.DeepEqual(got, want) {
		t.Fatalf("after restart:\n got %+v\nwant %+v", got, want)
	}
	t.Logf("%d checkpoints, the last at revision %d left %d bytes in %v", st.Count, st.Revision, st.Bytes, st.Took)
}

// CheckpointBytes below zero turns the background checkpoints off.
func TestCheckpointOff(t *testing.T) {
	inChild(t)
	dir := t.TempDir()
	s, err := Open(Options{Dir: dir, CheckpointBytes: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	withSchema(t, s)
	for i := range 300 {
		write(t, s, OpTouch, fmt.Sprintf("doc:d%d#viewer@user:u", i))
	}
	if st := s.CheckpointStats(); st.Count != 0 {
		t.Fatalf("stats %+v", st)
	}
	if got := logRecords(t, dir); got != 302 {
		t.Fatalf("the log holds %d records", got)
	}
}

// A store without a log of its own has nothing to checkpoint, nor has a
// closed one.
func TestCheckpointWithoutLog(t *testing.T) {
	s := newStore(t, "")
	withSchema(t, s)
	write(t, s, OpTouch, "doc:a#viewer@user:x")
	if err := s.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if st := s.CheckpointStats(); st.Count != 0 {
		t.Fatalf("stats %+v", st)
	}
	d := newStore(t, t.TempDir())
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Checkpoint(); err != nil {
		t.Fatal(err)
	}
}
