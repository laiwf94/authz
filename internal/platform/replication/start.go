package replication

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Running is a follower started with Start: its stream runs in the
// background until Stop, the context Start was given ends, or it stops
// with an error retrying cannot fix.
type Running struct {
	f    *Follower
	done chan struct{}
	err  error
	stop context.CancelFunc
}

// StartOptions are what Start tells its caller while it catches up and
// after.
type StartOptions struct {
	// Applied, when set, is called on the stream's goroutine after every
	// change and every checkpoint the follower applies, so the follower's
	// users take in what it brought.
	Applied func()
	// Waiting, when set, is called every WaitingEvery while Start waits
	// for the first catch-up, with the revision applied so far and how
	// long it has waited.
	Waiting func(rev storage.Revision, waited time.Duration)
	// WaitingEvery is how often Waiting is called. Default 10s.
	WaitingEvery time.Duration
}

// Start runs f in the background and returns once its store has applied
// the leader's head as the first heartbeat of its first stream gave it,
// so a follower that starts serving reads after Start is no further
// behind the leader than it was when it asked. Start wraps f's OnFrame
// and OnCheckpoint, which it still calls, so set those first. It fails
// when f stops before it has caught up or ctx ends; f is stopped then.
func (f *Follower) Start(ctx context.Context, o StartOptions) (*Running, error) {
	if o.WaitingEvery <= 0 {
		o.WaitingEvery = 10 * time.Second
	}
	r := &Running{f: f, done: make(chan struct{})}
	var (
		target   atomic.Uint64 // the leader's head in the first heartbeat, plus one; 0 until then
		caughtUp = make(chan struct{})
		once     sync.Once
	)
	onFrame, onCheckpoint := f.OnFrame, f.OnCheckpoint
	f.OnFrame = func(fr Frame) {
		if onFrame != nil {
			onFrame(fr)
		}
		switch fr.Kind {
		case FrameHeartbeat:
			target.CompareAndSwap(0, uint64(fr.Heartbeat.Head)+1)
		case FrameChange:
			if o.Applied != nil {
				o.Applied()
			}
		}
		if t := target.Load(); t != 0 && uint64(f.Store().Head())+1 >= t {
			once.Do(func() { close(caughtUp) })
		}
	}
	f.OnCheckpoint = func(rev storage.Revision, took time.Duration) {
		if onCheckpoint != nil {
			onCheckpoint(rev, took)
		}
		if o.Applied != nil {
			o.Applied()
		}
	}
	fctx, stop := context.WithCancel(ctx)
	r.stop = stop
	go func() {
		defer close(r.done)
		r.err = f.Run(fctx)
	}()
	start := time.Now()
	tick := time.NewTicker(o.WaitingEvery)
	defer tick.Stop()
	for {
		select {
		case <-caughtUp:
			return r, nil
		case <-r.done:
			stop()
			return nil, r.err
		case <-tick.C:
			if o.Waiting != nil {
				o.Waiting(f.Store().Head(), time.Since(start))
			}
		case <-ctx.Done():
			r.Stop()
			return nil, ctx.Err()
		}
	}
}

// Follower is the follower Start ran.
func (r *Running) Follower() *Follower { return r.f }

// Done is closed once the stream has stopped.
func (r *Running) Done() <-chan struct{} { return r.done }

// Err is why the stream stopped, once Done is closed: an error retrying
// cannot fix (see Follower.Run), or the context's error after Stop.
func (r *Running) Err() error {
	select {
	case <-r.done:
		return r.err
	default:
		return nil
	}
}

// Stop stops the stream and waits for it. It does not close the store.
func (r *Running) Stop() {
	r.stop()
	<-r.done
}
