package replication

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// TestFollowerOnAReplica runs a follower whose copy is a diskstore.Replica
// through restarts: a follower that stops and starts again within the
// leader's window streams on from the revision its copy kept, without a
// checkpoint; one that starts behind the window restores a checkpoint
// into a new copy, which the next start opens; and the replica ends with
// one copy, the leader's state, after every restart.
func TestFollowerOnAReplica(t *testing.T) {
	leader := checkpointLeader(t)
	_, hs := newLeader(t, leader, ServerOptions{CheckpointFrameSize: 1 << 10, Heartbeat: 10 * time.Millisecond})
	dir := t.TempDir()
	opts := diskstore.Options{MemtableSize: 8 << 10, TargetFileSize: 4 << 10, Sync: wal.SyncNever}
	var checkpoints atomic.Int64
	commits := func(n int) {
		for i := range n {
			var b storage.Batch
			b.Put(fmt.Appendf(nil, "item/%04d", (i*37)%300), fmt.Appendf(nil, "v%d", i))
			if _, err := leader.Commit(&b); err != nil {
				t.Fatal(err)
			}
		}
	}
	// start opens the replica and follows the leader until its copy is at
	// the leader's head, then stops, as a restarted process would.
	start := func(name string) storage.Revision {
		t.Helper()
		r, s, err := diskstore.OpenReplica(dir, opts)
		if err != nil {
			t.Fatalf("%s: OpenReplica: %v", name, err)
		}
		opened := s.Head()
		c := &Client{URL: hs.URL, Token: token, IdleTimeout: time.Second, MinBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
		f := NewFollower(c, s, r.Restore)
		f.OnCheckpoint = func(storage.Revision, time.Duration) { checkpoints.Add(1) }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- f.Run(ctx) }()
		head := leader.Head()
		waitFor(t, func() bool { return f.Store().Head() == head })
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: Run: %v", name, err)
		}
		cur := f.Store()
		for rev := max(cur.MinRevision(), leader.MinRevision()); rev <= head; rev += 17 {
			sameState(t, leader, cur, rev)
		}
		sameState(t, leader, cur, head)
		if err := cur.Close(); err != nil {
			t.Fatal(err)
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		if len(names) != 3 || !slices.Contains(names, "CURRENT") || !slices.Contains(names, "REPLICA.LOCK") {
			t.Fatalf("%s: the replica holds %v, want one copy", name, names)
		}
		return opened
	}

	// A new replica starts empty, behind the window: a checkpoint.
	if opened := start("first"); opened != 0 {
		t.Fatalf("a new replica opened at %d", opened)
	}
	if checkpoints.Load() != 1 {
		t.Fatalf("%d checkpoints for a new replica", checkpoints.Load())
	}
	kept := leader.Head()

	// Within the window: the copy streams on from where it stopped.
	commits(40)
	if opened := start("within the window"); opened != kept {
		t.Fatalf("restart opened at %d, the copy stopped at %d", opened, kept)
	}
	if checkpoints.Load() != 1 {
		t.Fatalf("a restart within the window took a checkpoint")
	}

	// Behind the window: a checkpoint into a new copy.
	commits(60)
	if err := leader.Compact(leader.Head()); err != nil {
		t.Fatal(err)
	}
	start("behind the window")
	if checkpoints.Load() != 2 {
		t.Fatalf("%d checkpoints after starting behind the window", checkpoints.Load())
	}
	kept = leader.Head()

	// The restored copy is the one the next start opens.
	commits(10)
	if opened := start("after the checkpoint"); opened != kept {
		t.Fatalf("restart opened at %d, the restored copy stopped at %d", opened, kept)
	}
	if checkpoints.Load() != 2 {
		t.Fatalf("a restart after a checkpoint took another")
	}
}
