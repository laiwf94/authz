package replication

import (
	"context"
	"errors"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

func memRestoreTo(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
	return memstore.Restore(rev, items)
}

// Start returns once the follower holds the leader's head as its first
// stream began, here after a checkpoint, calling Applied for the
// checkpoint and every change after it and the follower's own hooks too;
// the stream goes on after Start until Stop, which closes Done.
func TestStartCatchesUpThenFollows(t *testing.T) {
	leader := checkpointLeader(t)
	_, hs := newLeader(t, leader, ServerOptions{Heartbeat: 10 * time.Millisecond})
	head := leader.Head()
	f := NewFollower(c2(hs.URL), memstore.New(), memRestoreTo)
	var applied, frames, checkpoints atomic.Int64
	f.OnFrame = func(Frame) { frames.Add(1) }
	f.OnCheckpoint = func(storage.Revision, time.Duration) { checkpoints.Add(1) }
	r, err := f.Start(context.Background(), StartOptions{Applied: func() { applied.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { r.Follower().Store().Close() }()
	if got := f.Store().Head(); got < head {
		t.Fatalf("Start returned at revision %d, before the leader's head %d", got, head)
	}
	sameState(t, leader, f.Store(), head)
	if checkpoints.Load() != 1 || applied.Load() < 1 || frames.Load() < 1 {
		t.Fatalf("checkpoints %d, applied %d, frames %d", checkpoints.Load(), applied.Load(), frames.Load())
	}
	before := applied.Load()
	commitN(t, leader, 5)
	waitFor(t, func() bool { return f.Store().Head() == leader.Head() })
	if applied.Load() < before+5 {
		t.Fatalf("Applied called %d times for 5 changes", applied.Load()-before)
	}
	if r.Err() != nil {
		t.Fatalf("Err while running: %v", r.Err())
	}
	r.Stop()
	select {
	case <-r.Done():
	default:
		t.Fatal("Done is open after Stop")
	}
	if !errors.Is(r.Err(), context.Canceled) {
		t.Fatalf("Err after Stop: %v", r.Err())
	}
}

// Start fails with the follower's error when it stops before catching
// up, and with the context's when that ends first, telling Waiting how
// it is getting on meanwhile.
func TestStartFails(t *testing.T) {
	leader := checkpointLeader(t)
	_, hs := newLeader(t, leader, ServerOptions{})
	if _, err := NewFollower(&Client{URL: hs.URL, Token: "no"}, memstore.New(), memRestoreTo).Start(context.Background(), StartOptions{}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("a refused token: %v", err)
	}
	// A leader that never answers.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	hang := make(chan struct{})
	defer close(hang)
	_, quiet := newLeader(t, &hangingSource{Source: leader, hang: hang}, ServerOptions{})
	var waits atomic.Int64
	_, err := NewFollower(c2(quiet.URL), memstore.New(), memRestoreTo).Start(ctx, StartOptions{
		WaitingEvery: 10 * time.Millisecond, Waiting: func(storage.Revision, time.Duration) { waits.Add(1) }})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a leader that never answers: %v", err)
	}
	if waits.Load() == 0 {
		t.Fatal("Waiting was never called")
	}
}

// hangingSource holds every checkpoint snapshot until hang closes.
type hangingSource struct {
	Source
	hang chan struct{}
}

func (h *hangingSource) Snapshot(rev storage.Revision) (storage.Reader, error) {
	<-h.hang
	return nil, storage.ErrClosed
}
