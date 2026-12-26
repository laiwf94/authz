package approval

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// fakeLeader is a leader's store in the same process: the follower reads
// the leader's MVCC itself, which is what replication gives it, and sync,
// when set, stands for the stream applying what the leader committed.
type fakeLeader struct {
	s     *Store
	m     storage.MVCC
	sync  func()
	err   error
	calls atomic.Int32
}

func (l *fakeLeader) Begin(_ context.Context, b Binding) (Request, Outcome, storage.Revision, error) {
	l.calls.Add(1)
	if l.err != nil {
		return Request{}, 0, 0, l.err
	}
	q, out, err := l.s.Begin(b)
	rev := l.m.Head()
	if l.sync != nil {
		l.sync()
	}
	return q, out, rev, err
}

func (l *fakeLeader) Consume(_ context.Context, id string) (bool, storage.Revision, error) {
	l.calls.Add(1)
	if l.err != nil {
		return false, 0, l.err
	}
	ok := l.s.Consume(id)
	return ok, l.m.Head(), nil
}

// leaderAndFollower opens a leader's store on a memory MVCC and a
// follower's store reading the same MVCC, whose Begin waits at most wait.
func leaderAndFollower(t *testing.T, c *clock, wait time.Duration, autoSync bool) (*Store, *Store, *fakeLeader, storage.MVCC) {
	t.Helper()
	m := memstore.New()
	t.Cleanup(func() { m.Close() })
	cfg := logConfig(c)
	lead, err := OpenStorage(tenants(t, m), dflt, cfg)
	if err != nil {
		t.Fatal(err)
	}
	fl := &fakeLeader{s: lead, m: m}
	f, err := OpenFollower(tenants(t, m), dflt, cfg, FollowerOptions{Leader: fl, Wait: wait})
	if err != nil {
		t.Fatal(err)
	}
	if autoSync {
		fl.sync = func() {
			if _, err := f.Sync(); err != nil {
				t.Error(err)
			}
		}
	}
	return lead, f, fl, m
}

func mustSync(t *testing.T, s *Store) storage.Revision {
	t.Helper()
	rev, err := s.Sync()
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

// A call on a follower opens its request on the leader, waits on the
// follower for the leader's decision, and uses the grant on the leader,
// once.
func TestFollowerOpensWaitsAndConsumesOnTheLeader(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	lead, f, _, m := leaderAndFollower(t, c, time.Second, true)
	q, out, err := f.Begin(bind("alice", "v1"))
	if err != nil || out != OutcomeOpened || q.Status != Pending {
		t.Fatalf("begin: %+v %v %v", q, out, err)
	}
	if got, ok := lead.Get(q.ID); !ok || got.Status != Pending {
		t.Fatalf("the leader does not hold the request: %+v %v", got, ok)
	}
	if got, ok := f.Get(q.ID); !ok || got.ID != q.ID {
		t.Fatal("the follower does not hold the request it opened")
	}
	if f.Synced() != m.Head() {
		t.Fatalf("synced %d, head %d", f.Synced(), m.Head())
	}
	// The same call again finds the same request on the leader.
	if again, out, err := f.Begin(bind("alice", "v1")); err != nil || out != OutcomePending || again.ID != q.ID {
		t.Fatalf("begin again: %+v %v %v", again, out, err)
	}
	waited := make(chan Outcome, 1)
	go func() { waited <- f.Wait(context.Background(), q.ID, 10*time.Second) }()
	if _, err := lead.Decide(q.ID, true, 5*time.Minute, "ok"); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-waited:
		t.Fatalf("Wait returned %v before the follower applied the decision", o)
	case <-time.After(20 * time.Millisecond):
	}
	mustSync(t, f)
	select {
	case o := <-waited:
		if o != OutcomeProceed {
			t.Fatalf("wait: %v, want proceed", o)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not wake when the decision arrived")
	}
	if got, _ := f.Get(q.ID); got.Status != Approved || got.Note != "ok" {
		t.Fatalf("follower's copy: %+v", got)
	}
	if _, out, _ := f.Begin(bind("alice", "v1")); out != OutcomeProceed {
		t.Fatalf("begin after the approval: %v", out)
	}
	if !f.Consume(q.ID) {
		t.Fatal("consume on the follower failed")
	}
	if _, ok := f.Get(q.ID); ok {
		t.Fatal("the follower still holds a used grant")
	}
	if _, ok := lead.Get(q.ID); ok {
		t.Fatal("the leader still holds a used grant")
	}
	if f.Consume(q.ID) || lead.Consume(q.ID) {
		t.Fatal("a grant was used twice")
	}
	mustSync(t, f)
	if _, ok := f.Get(q.ID); ok {
		t.Fatal("the used grant came back on the follower")
	}
	// Followers do not decide.
	q2, _, _ := f.Begin(bind("alice", "v2"))
	if _, err := f.DecideAs(q2.ID, "root", true, time.Minute, ""); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("decide on a follower: %v", err)
	}
	if _, err := f.Decide(q2.ID, false, 0, ""); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("decide on a follower: %v", err)
	}
	if got, _ := lead.Get(q2.ID); got.Status != Pending {
		t.Fatalf("a follower's decision reached the leader: %+v", got)
	}
}

// Two grants racing for one approval through two followers: exactly one
// call runs.
func TestFollowersConsumeOnce(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	lead, f1, _, m := leaderAndFollower(t, c, time.Second, true)
	f2, err := OpenFollower(tenants(t, m), dflt, logConfig(c), FollowerOptions{Leader: &fakeLeader{s: lead, m: m}})
	if err != nil {
		t.Fatal(err)
	}
	q, _, _ := f1.Begin(bind("alice", "v1"))
	if _, err := lead.Decide(q.ID, true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f1)
	mustSync(t, f2)
	var won atomic.Int32
	done := make(chan struct{})
	for _, f := range []*Store{f1, f2, f1, f2} {
		go func() {
			if f.Consume(q.ID) {
				won.Add(1)
			}
			done <- struct{}{}
		}()
	}
	for range 4 {
		<-done
	}
	if won.Load() != 1 {
		t.Fatalf("%d calls used one grant", won.Load())
	}
}

// A request that needs two approvals wakes the follower's waiters only
// when the second arrives, and a denial wakes them with a denial.
func TestFollowerSeesVotesAndDenials(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	lead, f, _, _ := leaderAndFollower(t, c, time.Second, true)
	q, _, err := f.Begin(bindN("alice", "deploy", 2))
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan Outcome, 1)
	go func() { waited <- f.Wait(context.Background(), q.ID, 10*time.Second) }()
	if _, err := lead.DecideAs(q.ID, "dave", true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f)
	if got, _ := f.Get(q.ID); got.Status != Pending || len(got.Approvals) != 1 {
		t.Fatalf("after one vote: %+v", got)
	}
	select {
	case o := <-waited:
		t.Fatalf("Wait returned %v after one of two approvals", o)
	case <-time.After(20 * time.Millisecond):
	}
	if _, err := lead.DecideAs(q.ID, "erin", true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f)
	if o := <-waited; o != OutcomeProceed {
		t.Fatalf("wait: %v", o)
	}

	d, _, _ := f.Begin(bind("bob", "rm"))
	go func() { waited <- f.Wait(context.Background(), d.ID, 10*time.Second) }()
	if _, err := lead.Decide(d.ID, false, 0, "no"); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f)
	if o := <-waited; o != OutcomeDenied {
		t.Fatalf("wait: %v, want denied", o)
	}
	if _, out, _ := f.Begin(bind("bob", "rm")); out != OutcomeDenied {
		t.Fatalf("begin after a denial: %v", out)
	}
}

// A pending request the leader forgets (it expired) wakes the follower's
// waiters, who find it gone.
func TestFollowerWaiterWakesWhenTheLeaderDropsTheRequest(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	lead, f, _, _ := leaderAndFollower(t, c, time.Second, true)
	q, _, _ := f.Begin(bind("alice", "v1"))
	waited := make(chan Outcome, 1)
	go func() { waited <- f.Wait(context.Background(), q.ID, 10*time.Second) }()
	c.add(2 * time.Minute)
	// The next commit on the leader deletes the expired request's row.
	if _, _, err := lead.Begin(bind("bob", "v1")); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f)
	select {
	case o := <-waited:
		if o != OutcomePending {
			t.Fatalf("wait: %v", o)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not wake when the request was deleted")
	}
	if _, ok := f.Get(q.ID); ok {
		t.Fatal("the follower holds a deleted request")
	}
}

// When the follower does not apply the leader's revision in time, Begin
// still returns the leader's answer, and Wait on the request it cannot see
// yet answers pending rather than blocking.
func TestFollowerBeginWithoutTheStream(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	_, f, _, m := leaderAndFollower(t, c, 30*time.Millisecond, false)
	start := time.Now()
	q, out, err := f.Begin(bind("alice", "v1"))
	if err != nil || out != OutcomeOpened {
		t.Fatalf("begin: %+v %v %v", q, out, err)
	}
	if took := time.Since(start); took < 30*time.Millisecond {
		t.Fatalf("Begin returned after %v without the leader's revision", took)
	}
	if _, ok := f.Get(q.ID); ok {
		t.Fatal("the follower holds a request it has not applied")
	}
	if o := f.Wait(context.Background(), q.ID, time.Second); o != OutcomePending {
		t.Fatalf("wait: %v", o)
	}
	if rev := mustSync(t, f); rev != m.Head() {
		t.Fatalf("synced %d, head %d", rev, m.Head())
	}
	if _, ok := f.Get(q.ID); !ok {
		t.Fatal("Sync did not take in the request")
	}
}

// The leader's limits hold for followers, and a leader that cannot be
// reached makes the store unavailable rather than letting a call through.
func TestFollowerLeaderErrors(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	m := memstore.New()
	defer m.Close()
	cfg := logConfig(c)
	cfg.MaxOpenByAgent = 1
	lead, err := OpenStorage(tenants(t, m), dflt, cfg)
	if err != nil {
		t.Fatal(err)
	}
	fl := &fakeLeader{s: lead, m: m}
	f, err := OpenFollower(tenants(t, m), dflt, cfg, FollowerOptions{Leader: fl, Wait: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Begin(bind("alice", "v1")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Begin(bind("alice", "v2")); !errors.Is(err, ErrTooMany) {
		t.Fatalf("second request: %v, want ErrTooMany", err)
	}
	q, _, _ := lead.Begin(bind("bob", "v1"))
	if _, err := lead.Decide(q.ID, true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	fl.err = errors.New("connection refused")
	if _, _, err := f.Begin(bind("carol", "v1")); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrTooMany) {
		t.Fatalf("begin with the leader down: %v", err)
	}
	if f.Consume(q.ID) {
		t.Fatal("a grant was used without the leader")
	}
	fl.err = nil
	if !f.Consume(q.ID) {
		t.Fatal("the grant was lost while the leader was down")
	}
	if _, err := OpenFollower(tenants(t, m), dflt, cfg, FollowerOptions{}); err == nil {
		t.Fatal("a follower opened without a leader")
	}
	if _, err := lead.Sync(); !errors.Is(err, ErrNotFollower) {
		t.Fatalf("sync on a leader: %v", err)
	}
	if lead.Synced() != 0 {
		t.Fatal("a leader reports a synced revision")
	}
}

// A follower opened on a copy that already holds requests serves them, and
// one whose history was compacted away reads the scope again, keeping the
// entries callers wait on.
func TestFollowerLoadsAndReloads(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	m := memstore.New()
	defer m.Close()
	lead, err := OpenStorage(tenants(t, m), dflt, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	a, _, _ := lead.Begin(bind("alice", "a"))
	b, _, _ := lead.Begin(bind("bob", "b"))
	f, err := OpenFollower(tenants(t, m), dflt, logConfig(c), FollowerOptions{Leader: &fakeLeader{s: lead, m: m}})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.List()) != 2 || f.PendingCount() != 2 {
		t.Fatalf("loaded %d requests", len(f.List()))
	}
	waited := make(chan Outcome, 2)
	go func() { waited <- f.Wait(context.Background(), a.ID, 10*time.Second) }()
	go func() { waited <- f.Wait(context.Background(), b.ID, 10*time.Second) }()
	time.Sleep(10 * time.Millisecond)
	if _, err := lead.Decide(a.ID, true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	c.add(2 * time.Minute) // b expires; the next commit deletes it
	c2, _, _ := lead.Begin(bind("carol", "c"))
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	if rev := mustSync(t, f); rev != m.Head() {
		t.Fatalf("synced %d after the reload, head %d", rev, m.Head())
	}
	got := map[Outcome]int{}
	for range 2 {
		select {
		case o := <-waited:
			got[o]++
		case <-time.After(5 * time.Second):
			t.Fatal("a waiter did not wake after the reload")
		}
	}
	// a expired as well under the moved clock, so neither may proceed.
	if got[OutcomePending] != 2 {
		t.Fatalf("outcomes after the reload: %v", got)
	}
	if _, ok := f.Get(c2.ID); !ok {
		t.Fatal("the reload missed a request")
	}
	if _, ok := f.Get(b.ID); ok {
		t.Fatal("the reload kept a deleted request")
	}
}

// A damaged row stops Sync before its batch, and the batch is read again
// once the row is good.
func TestFollowerDamagedRow(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	lead, f, _, m := leaderAndFollower(t, c, time.Second, false)
	q, _, _ := lead.Begin(bind("alice", "a"))
	before := m.Head()
	if _, err := tenants(t, m).Update(dflt, func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceApprovals, []byte("{not json"), "request", "apr_bad")
	}); err != nil {
		t.Fatal(err)
	}
	rev, err := f.Sync()
	if err == nil || rev != before {
		t.Fatalf("sync over a damaged row: %d %v, want %d and an error", rev, err, before)
	}
	if _, ok := f.Get(q.ID); !ok {
		t.Fatal("the batch before the damage was not taken in")
	}
	if _, err := tenants(t, m).Update(dflt, func(tx *tenant.Tx) error {
		return tx.Delete(storage.SpaceApprovals, "request", "apr_bad")
	}); err != nil {
		t.Fatal(err)
	}
	// The damaged batch is still in the history, so Sync stops on it
	// again: a follower does not skip what it cannot read.
	if _, err := f.Sync(); err == nil {
		t.Fatal("sync skipped a damaged batch")
	}
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	if rev := mustSync(t, f); rev != m.Head() {
		t.Fatalf("synced %d after the reload, head %d", rev, m.Head())
	}
}

// Two live rows for one binding, which the leader never leaves for long:
// the follower answers the binding with the newer, as the leader does.
func TestFollowerTwoRowsForOneBinding(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	m := memstore.New()
	defer m.Close()
	ts := tenants(t, m)
	put := func(id string, created int64) {
		t.Helper()
		b := bind("alice", "same")
		q := Request{ID: id, Status: Pending, AgentID: b.AgentID, Owner: b.Owner, Tool: b.Tool, ArgsHash: b.ArgsHash,
			Arguments: b.Arguments, RuleID: b.RuleID, CreatedAt: time.Unix(created, 0), ExpiresAt: time.Unix(created+60, 0)}
		v, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ts.Update(dflt, func(tx *tenant.Tx) error {
			return tx.Put(storage.SpaceApprovals, v, "request", id)
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("apr_new", 1000)
	put("apr_old", 990)
	f, err := OpenFollower(ts, dflt, logConfig(c), FollowerOptions{Leader: &fakeLeader{m: m}})
	if err != nil {
		t.Fatal(err)
	}
	if e := f.byBinding[bind("alice", "same").key()]; e == nil || e.ID != "apr_new" {
		t.Fatalf("the binding's request: %+v", e)
	}
	put("apr_newest", 1001)
	mustSync(t, f)
	if e := f.byBinding[bind("alice", "same").key()]; e == nil || e.ID != "apr_newest" {
		t.Fatalf("the binding's request after sync: %+v", e)
	}
	if len(f.List()) != 3 {
		t.Fatalf("%d requests held", len(f.List()))
	}
}
