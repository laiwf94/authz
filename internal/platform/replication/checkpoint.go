package replication

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"math/rand/v2"
	"net/url"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// ErrCheckpointUnread means a restore function returned without error
// before it read the whole checkpoint, so what it built is not the
// leader's state.
var ErrCheckpointUnread = errors.New("replication: restore stopped before the checkpoint's end")

// RestoreFunc builds a store from a leader's checkpoint: the state at
// revision rev, its items in ascending key order. It must read items to
// the end and return the first error they yield; memstore.Restore and
// diskstore.Restore do both.
type RestoreFunc func(rev storage.Revision, items iter.Seq2[storage.Item, error]) error

// Checkpoint downloads the leader's state at its head and gives it to
// restore, item by item as it arrives, so neither side holds it whole.
// The items restore reads are checked: in key order across frames, each
// written at or before the checkpoint's revision, and as many as the
// leader's closing frame says; a broken, stalled or refused download
// yields its error to restore and ends the items. Checkpoint returns the
// checkpoint's revision and nil when restore read every item and
// returned nil, the download's error when it failed (ErrUnauthorized,
// ErrStalled, ErrCorrupt, a *StreamError, a *StatusError, ctx's error or
// the transport's), and an *ApplyError wrapping restore's own error
// otherwise.
func (c *Client) Checkpoint(ctx context.Context, restore RestoreFunc) (storage.Revision, error) {
	o, err := c.open(ctx, func(q url.Values) { q.Set("checkpoint", "") })
	if err != nil {
		return 0, err
	}
	defer o.close()
	read := func() (Frame, error) {
		f, err := o.fr.Read()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return f, streamCause(o.ctx, err)
		}
		o.watchdog.Reset(o.idle)
		if f.Kind == FrameError {
			return f, f.Err
		}
		return f, nil
	}
	f, err := read()
	if err != nil {
		return 0, err
	}
	if f.Kind != FrameCheckpoint {
		return 0, fmt.Errorf("%w: checkpoint starts with a %s frame", ErrCorrupt, f.Kind)
	}
	rev := f.Checkpoint.Revision

	var (
		derr  error // the download's error
		done  bool  // the closing frame arrived and checked
		count uint64
		prev  []byte
	)
	items := func(yield func(storage.Item, error) bool) {
		if done || derr != nil {
			return
		}
		for {
			f, err := read()
			if err == nil {
				switch f.Kind {
				case FrameItems:
					if prev != nil && bytes.Compare(prev, f.Items[0].Key) >= 0 {
						err = fmt.Errorf("%w: checkpoint key %q after %q", ErrCorrupt, f.Items[0].Key, prev)
					}
				case FrameCheckpointEnd:
					if f.Checkpoint.Revision != rev || f.Checkpoint.Items != count {
						err = fmt.Errorf("%w: checkpoint of revision %d with %d items ends as revision %d with %d", ErrCorrupt, rev, count, f.Checkpoint.Revision, f.Checkpoint.Items)
					} else {
						done = true
						return
					}
				default:
					err = fmt.Errorf("%w: %s frame in a checkpoint", ErrCorrupt, f.Kind)
				}
			}
			if err != nil {
				derr = err
				yield(storage.Item{}, err)
				return
			}
			for _, it := range f.Items {
				if it.ModRevision > rev {
					derr = fmt.Errorf("%w: checkpoint of revision %d holds %q written at %d", ErrCorrupt, rev, it.Key, it.ModRevision)
					yield(storage.Item{}, derr)
					return
				}
				count++
				if !yield(it, nil) {
					return
				}
			}
			prev = f.Items[len(f.Items)-1].Key
		}
	}
	rerr := restore(rev, items)
	switch {
	case derr != nil:
		return rev, derr
	case rerr != nil:
		return rev, &ApplyError{Err: rerr}
	case !done:
		return rev, &ApplyError{Err: ErrCheckpointUnread}
	}
	return rev, nil
}

// Follower keeps a store in step with a leader: it applies the leader's
// stream to its store and, when the store is behind the leader's
// retention window, has a checkpoint restored into a new store, switches
// to it and streams on from the checkpoint's revision. Readers take the
// current store from Store; the one a checkpoint replaced is closed.
type Follower struct {
	// Client reads the leader. Its backoff settings pace retries of
	// checkpoints too.
	Client *Client
	// Restore builds a new store holding a checkpoint (memstore.Restore,
	// or diskstore.Restore into a new directory). Required.
	Restore func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error)
	// OnFrame, when set, sees every frame of the stream after it is
	// applied, and after Lag has taken it in.
	OnFrame func(Frame)
	// OnCheckpoint, when set, is told of every checkpoint restored: its
	// revision and how long the download and restore took.
	OnCheckpoint func(rev storage.Revision, took time.Duration)

	mu    sync.RWMutex
	store storage.MVCC

	lagOnce sync.Once
	lag     *Lag
}

// NewFollower returns a follower of c that starts with store.
func NewFollower(c *Client, store storage.MVCC, restore func(storage.Revision, iter.Seq2[storage.Item, error]) (storage.MVCC, error)) *Follower {
	return &Follower{Client: c, Restore: restore, store: store}
}

// Lag is how far the follower is behind its leader. It starts at the
// revision the follower's store holds when Lag or Run is first called,
// and Run keeps it up to date from the stream's heartbeats, changes and
// checkpoints.
func (f *Follower) Lag() *Lag {
	f.lagOnce.Do(func() { f.lag = newLag(f.Store().Head(), time.Now) })
	return f.lag
}

// Store is the store the follower applies to now.
func (f *Follower) Store() storage.MVCC {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.store
}

// Run follows the leader until ctx ends or an error retrying cannot fix:
// ErrAhead, ErrUnauthorized, an *ApplyError from applying a change or
// restoring a checkpoint, or a request the leader refuses as malformed.
// Every stream presents the epoch the store holds (see Promote), so a
// leader can tell a follower that holds writes of a stale leader
// (ErrDiverged) and a follower can fence a stale leader. A store behind
// the leader's minimum revision, or diverged from its log, is replaced
// by a checkpoint, as often as that happens; a checkpoint that fails to
// download is asked for again with backoff.
func (f *Follower) Run(ctx context.Context) error {
	backoff := f.Client.minBackoff()
	lag := f.Lag()
	for {
		st := f.Store()
		_, err := f.Client.follow(ctx, st.Head(), func() (EpochStart, error) { return StoreEpoch(st) }, func(fr Frame) error {
			switch fr.Kind {
			case FrameChange:
				if err := Apply(st, fr.Change); err != nil {
					return err
				}
				lag.apply(fr.Change.Revision)
			case FrameHeartbeat:
				lag.heartbeat(fr.Heartbeat.Head)
			}
			if f.OnFrame != nil {
				f.OnFrame(fr)
			}
			return nil
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		diverged := errors.Is(err, ErrDiverged)
		if !diverged && !errors.Is(err, ErrBehind) {
			return err
		}
		start := time.Now()
		var fresh storage.MVCC
		rev, err := f.Client.Checkpoint(ctx, func(rev storage.Revision, items iter.Seq2[storage.Item, error]) error {
			s, err := f.Restore(rev, items)
			if err != nil {
				// A failed restore leaves nothing to close (diskstore.Restore
				// removes what it wrote), and the store it returns may be a
				// nil of its own type, which is not a nil MVCC.
				return err
			}
			fresh = s
			return nil
		})
		if err == nil && fresh.Head() != rev {
			err = &ApplyError{Err: fmt.Errorf("restored store's head is %d, the checkpoint's revision %d", fresh.Head(), rev)}
		}
		if err != nil {
			if fresh != nil {
				fresh.Close()
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if Terminal(err) {
				return err
			}
			wait := backoff/2 + rand.N(backoff/2+1)
			backoff = min(2*backoff, f.Client.maxBackoff())
			if f.Client.OnRetry != nil {
				f.Client.OnRetry(err, wait)
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
			continue
		}
		backoff = f.Client.minBackoff()
		f.mu.Lock()
		old := f.store
		f.store = fresh
		f.mu.Unlock()
		old.Close()
		if diverged {
			lag.rebase(rev)
		} else {
			lag.apply(rev)
		}
		if f.OnCheckpoint != nil {
			f.OnCheckpoint(rev, time.Since(start))
		}
	}
}
