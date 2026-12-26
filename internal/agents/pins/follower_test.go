package pins

import (
	"context"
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

func (l *fakeLeader) Observe(_ context.Context, kind Kind, name string, canonical []byte) (bool, bool, storage.Revision, error) {
	l.calls.Add(1)
	if l.err != nil {
		return false, false, 0, l.err
	}
	trusted, newly, err := l.s.Of(kind).Observe(name, canonical)
	rev := l.m.Head()
	if l.sync != nil {
		l.sync()
	}
	return trusted, newly, rev, err
}

func leaderAndFollower(t *testing.T, wait time.Duration, autoSync bool) (*Store, *Store, *fakeLeader, storage.MVCC) {
	t.Helper()
	m := memstore.New()
	t.Cleanup(func() { m.Close() })
	lead, err := OpenStorage(tenants(t, m), dflt, nil)
	if err != nil {
		t.Fatal(err)
	}
	fl := &fakeLeader{s: lead, m: m}
	f, err := OpenFollower(tenants(t, m), dflt, FollowerOptions{Leader: fl, Wait: wait})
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

// A follower trusts a new tool on the leader, answers the trusted
// definition from its copy without asking again, has a changed definition
// quarantined on the leader, and trusts the new one once an administrator
// approved it there.
func TestFollowerObservesThroughTheLeader(t *testing.T) {
	lead, f, fl, m := leaderAndFollower(t, time.Second, true)
	v1, v2 := []byte(`{"name":"t","v":1}`), []byte(`{"name":"t","v":2}`)
	if trusted, newly, err := f.Observe("up.t", v1); !trusted || newly || err != nil {
		t.Fatalf("first observation: %v %v %v", trusted, newly, err)
	}
	if p, ok := lead.Get("up.t"); !ok || p.Hash != Hash(v1) || p.ApprovedBy != "first-use" {
		t.Fatalf("the leader's pin: %+v %v", p, ok)
	}
	if !f.Trusted("up.t", Hash(v1)) || f.Synced() != m.Head() {
		t.Fatal("the follower does not trust what the leader pinned")
	}
	calls := fl.calls.Load()
	for range 3 {
		if trusted, newly, err := f.Observe("up.t", v1); !trusted || newly || err != nil {
			t.Fatalf("observation: %v %v %v", trusted, newly, err)
		}
	}
	if fl.calls.Load() != calls {
		t.Fatal("the trusted definition was sent to the leader")
	}
	// A change, seen first by the follower, is quarantined for everyone.
	if trusted, newly, err := f.Observe("up.t", v2); trusted || !newly || err != nil {
		t.Fatalf("changed definition: %v %v %v", trusted, newly, err)
	}
	if p, _ := lead.Get("up.t"); p.PendingHash != Hash(v2) {
		t.Fatalf("the leader did not quarantine the change: %+v", p)
	}
	if f.Trusted("up.t", Hash(v1)) || f.Trusted("up.t", Hash(v2)) || f.QuarantinedCount() != 1 {
		t.Fatal("the follower trusts a quarantined tool")
	}
	calls = fl.calls.Load()
	if trusted, newly, err := f.Observe("up.t", v2); trusted || newly || err != nil {
		t.Fatalf("quarantined definition again: %v %v %v", trusted, newly, err)
	}
	if fl.calls.Load() != calls {
		t.Fatal("the quarantined definition was sent to the leader again")
	}
	if _, err := f.Approve("up.t", Hash(v2)); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("approve on a follower: %v", err)
	}
	if _, err := f.Prompts().Approve("up.t", Hash(v2)); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("approve a prompt on a follower: %v", err)
	}
	if _, err := lead.Approve("up.t", Hash(v2)); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f)
	if !f.Trusted("up.t", Hash(v2)) {
		t.Fatal("the follower does not trust the approved definition")
	}
	if p, _ := f.Get("up.t"); p.ApprovedBy != "admin" {
		t.Fatalf("follower's pin: %+v", p)
	}
	// A prompt of the same name is pinned apart.
	if trusted, _, err := f.Prompts().Observe("up.t", v1); !trusted || err != nil {
		t.Fatalf("prompt: %v %v", trusted, err)
	}
	if len(f.Prompts().List()) != 1 || len(f.List()) != 1 || len(lead.Prompts().List()) != 1 {
		t.Fatal("kinds mixed up")
	}
}

// The upstream going back to the trusted definition clears the
// quarantine on the leader.
func TestFollowerReturnToTrusted(t *testing.T) {
	lead, f, _, _ := leaderAndFollower(t, time.Second, true)
	v1, v2 := []byte(`{"v":1}`), []byte(`{"v":2}`)
	f.Observe("t", v1)
	f.Observe("t", v2)
	if trusted, newly, err := f.Observe("t", v1); !trusted || newly || err != nil {
		t.Fatalf("back to the trusted definition: %v %v %v", trusted, newly, err)
	}
	if p, _ := lead.Get("t"); p.Quarantined() {
		t.Fatal("the leader kept the quarantine")
	}
	if !f.Trusted("t", Hash(v1)) {
		t.Fatal("the follower does not trust the definition again")
	}
}

// A leader that cannot be reached fails the observation, so the
// definition is not used; a follower behind the leader's revision returns
// the leader's answer when its wait ends.
func TestFollowerLeaderDownAndBehind(t *testing.T) {
	lead, f, fl, m := leaderAndFollower(t, 30*time.Millisecond, false)
	fl.err = errors.New("connection refused")
	if trusted, _, err := f.Observe("t", []byte(`{}`)); trusted || err == nil {
		t.Fatalf("observation without the leader: %v %v", trusted, err)
	}
	if len(lead.List()) != 0 {
		t.Fatal("the leader pinned something")
	}
	fl.err = nil
	start := time.Now()
	if trusted, _, err := f.Observe("t", []byte(`{}`)); !trusted || err != nil {
		t.Fatalf("observation: %v %v", trusted, err)
	}
	if time.Since(start) < 30*time.Millisecond {
		t.Fatal("Observe did not wait for the leader's revision")
	}
	if f.Trusted("t", Hash([]byte(`{}`))) {
		t.Fatal("the follower trusts a pin it has not applied")
	}
	if rev := mustSync(t, f); rev != m.Head() || !f.Trusted("t", Hash([]byte(`{}`))) {
		t.Fatalf("after sync: %d, head %d", rev, m.Head())
	}
	if !ValidKind(KindTool) || !ValidKind(KindPrompt) || ValidKind("widget") {
		t.Fatal("ValidKind")
	}
	if _, err := lead.Sync(); !errors.Is(err, ErrNotFollower) {
		t.Fatalf("sync on a leader: %v", err)
	}
	if _, err := OpenFollower(tenants(t, m), dflt, FollowerOptions{}); err == nil {
		t.Fatal("a follower opened without a leader")
	}
}

// A follower opened on a copy that holds pins serves them, reads the
// scope again when its history was compacted away, and stops before a
// damaged row.
func TestFollowerLoadsReloadsAndDamage(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	lead, err := OpenStorage(tenants(t, m), dflt, nil)
	if err != nil {
		t.Fatal(err)
	}
	lead.Observe("a", []byte(`{"a":1}`))
	lead.Prompts().Observe("p", []byte(`{"p":1}`))
	f, err := OpenFollower(tenants(t, m), dflt, FollowerOptions{Leader: &fakeLeader{s: lead, m: m}})
	if err != nil {
		t.Fatal(err)
	}
	if !f.Trusted("a", Hash([]byte(`{"a":1}`))) || !f.Prompts().Trusted("p", Hash([]byte(`{"p":1}`))) {
		t.Fatal("the follower did not load the pins")
	}
	lead.Observe("a", []byte(`{"a":2}`))
	lead.Observe("b", []byte(`{"b":1}`))
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	if rev := mustSync(t, f); rev != m.Head() {
		t.Fatalf("synced %d, head %d", rev, m.Head())
	}
	if f.QuarantinedCount() != 1 || !f.Trusted("b", Hash([]byte(`{"b":1}`))) {
		t.Fatal("the reload missed a change")
	}
	before := m.Head()
	plant(t, m, []byte("{not json"), "", "bad")
	if rev, err := f.Sync(); err == nil || rev != before {
		t.Fatalf("sync over a damaged row: %d %v", rev, err)
	}
	if _, err := tenants(t, m).Update(dflt, func(tx *tenant.Tx) error {
		return tx.Delete(storage.SpacePins, "", "bad")
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f)
	if _, ok := f.Get("bad"); ok {
		t.Fatal("the follower holds a damaged pin")
	}
	plant(t, m, []byte("{not json"), "", "bad")
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Sync(); err == nil {
		t.Fatal("a reload over a damaged row succeeded")
	}
	if _, err := OpenFollower(tenants(t, m), dflt, FollowerOptions{Leader: &fakeLeader{s: lead, m: m}}); err == nil {
		t.Fatal("a follower opened over a damaged row")
	}
}
