package replication

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// fakeClock is a clock tests move by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func wantLag(t *testing.T, l *Lag, applied, head storage.Revision, behind time.Duration) {
	t.Helper()
	st := l.Status()
	if st.Applied != applied || st.LeaderHead != head || st.Revisions != uint64(head-applied) || st.Behind != behind {
		t.Fatalf("lag %+v, want applied %d, leader head %d, %d revisions, %s behind", st, applied, head, head-applied, behind)
	}
	if l.Revisions() != st.Revisions || l.Behind() != st.Behind {
		t.Fatalf("Revisions %d, Behind %s, Status %+v", l.Revisions(), l.Behind(), st)
	}
}

// TestLagFromHeartbeats walks a Lag through what a stream brings: the
// seconds are the time since the leader was last known to be at a
// revision the follower has applied, on the follower's clock, and the
// revisions the gap to the newest head heard of.
func TestLagFromHeartbeats(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	l := newLag(10, clk.now)
	wantLag(t, l, 10, 10, 0)

	// No heartbeat yet: the follower knows nothing newer than its start.
	clk.add(3 * time.Second)
	wantLag(t, l, 10, 10, 3*time.Second)

	// A heartbeat at the applied head: caught up as of now.
	l.heartbeat(10)
	wantLag(t, l, 10, 10, 0)
	if st := l.Status(); st.Heartbeats != 1 {
		t.Fatalf("%d heartbeats", st.Heartbeats)
	}

	// The leader moves on; the follower has not applied it yet.
	clk.add(time.Second)
	l.heartbeat(15) // at t+4
	clk.add(time.Second)
	wantLag(t, l, 10, 15, 2*time.Second)
	l.heartbeat(20) // at t+5
	clk.add(time.Second)
	wantLag(t, l, 10, 20, 3*time.Second)

	// Applying up to 15 makes the follower as new as the leader at t+4,
	// not later: it holds nothing of what came after.
	l.apply(12)
	wantLag(t, l, 12, 20, 3*time.Second)
	l.apply(15)
	wantLag(t, l, 15, 20, 2*time.Second)
	// Past both pending heartbeats in one step.
	l.apply(21)
	wantLag(t, l, 21, 21, time.Second)

	// A cut stream: nothing arrives, and the seconds rise.
	clk.add(time.Minute)
	wantLag(t, l, 21, 21, time.Minute+time.Second)

	// A heartbeat behind what was applied (the leader's head only grows,
	// but a heartbeat read before a change was sent can name less) still
	// says the follower is caught up, and the head heard of stays.
	l.heartbeat(18)
	wantLag(t, l, 21, 21, 0)

	// A clock that steps back never reads as negative lag.
	clk.add(-time.Second)
	wantLag(t, l, 21, 21, 0)
}

// TestLagDropsTheOldestPendingHeartbeat: past maxPendingBeats heartbeats
// ahead of the follower, the oldest go, so the lag reads high, never low,
// until the follower reaches the ones it kept.
func TestLagDropsTheOldestPendingHeartbeat(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	l := newLag(0, clk.now)
	for i := range maxPendingBeats + 10 {
		clk.add(time.Second)
		l.heartbeat(storage.Revision(i + 1))
	}
	if len(l.pending) != maxPendingBeats {
		t.Fatalf("%d pending heartbeats", len(l.pending))
	}
	total := time.Duration(maxPendingBeats+10) * time.Second
	// Revision 5's heartbeat was dropped: applying it moves nothing.
	l.apply(5)
	wantLag(t, l, 5, maxPendingBeats+10, total)
	// Revision 11's was kept (the first ten were dropped).
	l.apply(11)
	wantLag(t, l, 11, maxPendingBeats+10, total-11*time.Second)
	if len(l.pending) != maxPendingBeats-1 {
		t.Fatalf("%d pending heartbeats after applying the first kept", len(l.pending))
	}
	l.apply(maxPendingBeats + 10)
	wantLag(t, l, maxPendingBeats+10, maxPendingBeats+10, 0)
	if len(l.pending) != 0 {
		t.Fatalf("%d pending heartbeats once caught up", len(l.pending))
	}
}

func TestLagCheck(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	l := newLag(7, clk.now)
	l.heartbeat(9)
	clk.add(1500 * time.Millisecond)
	for _, max := range []time.Duration{0, -time.Second, 2 * time.Second, 1500 * time.Millisecond} {
		if st, err := l.Check(max); err != nil || st.Behind != 1500*time.Millisecond {
			t.Errorf("Check(%s): %+v %v", max, st, err)
		}
	}
	st, err := l.Check(time.Second)
	var le *LagError
	if !errors.As(err, &le) || le.Max != time.Second || le.Status != st || st.Revisions != 2 {
		t.Fatalf("Check(1s): %+v %v", st, err)
	}
	const want = "replication: follower is 1.5s behind its leader (2 revisions), more than 1s"
	if err.Error() != want {
		t.Fatalf("%q, want %q", err, want)
	}
}

func TestLagGauges(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	l := newLag(3, clk.now)
	l.heartbeat(8)
	clk.add(2500 * time.Millisecond)
	for _, prefix := range []string{"grantd", "wicket", "toolgate"} {
		reg := metrics.New()
		l.Register(reg, prefix)
		var b strings.Builder
		if err := reg.Write(&b); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			prefix + "_replication_lag_revisions 5\n",
			prefix + "_replication_lag_seconds 2.5\n",
			prefix + "_replication_applied_revision 3\n",
			prefix + "_replication_leader_head_revision 8\n",
			"# HELP " + prefix + "_replication_lag_seconds How long ago the leader was last known",
			"# TYPE " + prefix + "_replication_lag_revisions gauge\n",
		} {
			if !strings.Contains(b.String(), want) {
				t.Errorf("metrics lack %q:\n%s", want, b.String())
			}
		}
		if n := strings.Count(b.String(), "# TYPE "); n != 4 {
			t.Errorf("%s: %d families, want 4:\n%s", prefix, n, b.String())
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("Register took a prefix it has no gauges for")
		}
	}()
	l.Register(metrics.New(), "nobody")
}

func TestLagReadiness(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	l := newLag(3, clk.now)
	l.heartbeat(5)
	clk.add(2500 * time.Millisecond)
	for _, tc := range []struct {
		max     time.Duration
		members int
		err     bool
	}{
		{0, 2, false},
		{3 * time.Second, 3, false},
		{2 * time.Second, 3, true},
	} {
		body, err := l.Readiness(tc.max)
		if len(body) != tc.members || body["lag_revisions"] != uint64(2) || body["lag_seconds"] != 2.5 {
			t.Errorf("Readiness(%s): %v", tc.max, body)
		}
		if tc.max > 0 && body["max_lag_seconds"] != tc.max.Seconds() {
			t.Errorf("Readiness(%s): max_lag_seconds %v", tc.max, body["max_lag_seconds"])
		}
		var le *LagError
		if got := errors.As(err, &le); got != tc.err {
			t.Errorf("Readiness(%s): error %v", tc.max, err)
		}
	}
	if MinMaxLag != 2*DefaultHeartbeat {
		t.Errorf("MinMaxLag is %s", MinMaxLag)
	}
}

// TestFollowerReportsItsLag runs a follower against a leader: it reads
// no lag while it keeps up, and while the leader commits but the stream
// cannot reach the follower its lag in revisions is what it missed and
// its seconds rise; once it catches up both fall back. A checkpoint
// counts as applied too.
func TestFollowerReportsItsLag(t *testing.T) {
	leader := memstore.New()
	t.Cleanup(func() { leader.Close() })
	commit := func(n int) {
		for i := range n {
			var b storage.Batch
			b.Put(fmt.Appendf(nil, "k/%03d", i), []byte("v"))
			if _, err := leader.Commit(&b); err != nil {
				t.Fatal(err)
			}
		}
	}
	commit(5)
	srv, err := NewServer(ServerOptions{Source: leader, Tokens: []string{token}, Heartbeat: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var serving atomic.Pointer[Server]
	serving.Store(srv)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serving.Load().ServeHTTP(w, r) }))
	t.Cleanup(hs.Close)
	c := &Client{URL: hs.URL, Token: token, IdleTimeout: time.Second, MinBackoff: time.Millisecond, MaxBackoff: 20 * time.Millisecond}
	restore := func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
		return memstore.Restore(rev, items)
	}
	f := NewFollower(c, memstore.New(), restore)
	if st := f.Lag().Status(); st.Applied != 0 || st.Heartbeats != 0 {
		t.Fatalf("lag before running: %+v", st)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		f.Store().Close()
	})
	caughtUp := func(head storage.Revision) func() bool {
		return func() bool {
			st := f.Lag().Status()
			return st.Applied == head && st.LeaderHead == head && st.Revisions == 0 && st.Behind < 500*time.Millisecond
		}
	}
	waitFor(t, caughtUp(5))

	// The leader stops serving streams but keeps committing: the
	// follower hears of nothing new, so its revisions stay while its
	// seconds rise; a stream that comes back brings the head and the
	// changes.
	srv.Close()
	commit(3)
	time.Sleep(150 * time.Millisecond)
	if st := f.Lag().Status(); st.Applied != 5 || st.Behind < 100*time.Millisecond {
		t.Fatalf("lag with the stream cut: %+v", st)
	}
	if _, err := f.Lag().Check(50 * time.Millisecond); err == nil {
		t.Fatal("Check passed a follower cut off from its leader")
	}

	// A new server for the same leader, compacted past the follower: it
	// catches up from a checkpoint, which the lag counts as applied.
	if err := leader.Compact(leader.Head()); err != nil {
		t.Fatal(err)
	}
	srv2, err := NewServer(ServerOptions{Source: leader, Tokens: []string{token}, Heartbeat: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv2.Close)
	serving.Store(srv2)
	waitFor(t, caughtUp(8))
	if _, err := f.Lag().Check(time.Second); err != nil {
		t.Fatal(err)
	}
}
