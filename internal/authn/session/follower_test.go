package session

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// leaderAndFollower opens a leader's store and a follower's over one
// memory MVCC, each through its own tenant store: what replication gives
// a follower is the leader's batches, which is what sharing the MVCC
// shows it.
func leaderAndFollower(t *testing.T, c *clock) (*Store, *Store, storage.MVCC) {
	t.Helper()
	m := memstore.New()
	t.Cleanup(func() { m.Close() })
	lts := tenantsOn(t, m)
	leader := openScoped(t, lts, tenant.In(tenant.Default), c)
	fts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	follower, err := Open(Options{Storage: fts, Scope: tenant.In(tenant.Default), Follower: true,
		IdleTimeout: time.Hour, AbsoluteTimeout: 8 * time.Hour, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	return leader, follower, m
}

func mustSync(t *testing.T, f *Store, m storage.MVCC) {
	t.Helper()
	rev, err := f.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if rev != m.Head() {
		t.Fatalf("Sync took in revision %d, the head is %d", rev, m.Head())
	}
}

func found(f *Store, secret string) bool {
	_, err := f.Lookup(secret)
	return err == nil
}

// A follower holds what the leader stored when it opens, and after each
// Sync what the leader has stored since: sign-ins, revocations of one
// session, of a subject and by the provider, and the rows of expired
// sessions the leader deletes. Between two Syncs it answers from what it
// last took in.
func TestFollowerTakesInLeaderSessions(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	m := memstore.New()
	defer m.Close()
	lts := tenantsOn(t, m)
	leader := openScoped(t, lts, tenant.In(tenant.Default), c)
	before, sess0, err := leader.CreateWith(alice(), Extra{SID: "sid-0", Refresh: "sealed-0"})
	if err != nil {
		t.Fatal(err)
	}
	fts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Open(Options{Storage: fts, Scope: tenant.In(tenant.Default), Follower: true,
		IdleTimeout: time.Hour, AbsoluteTimeout: 8 * time.Hour, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if !found(f, before) || f.Len() != 1 {
		t.Fatalf("the follower does not hold the session stored before it opened")
	}
	got, _ := f.Get(sess0.ID)
	want, _ := leader.Get(sess0.ID)
	gv, err1 := encodeSession(createRecord(got))
	wv, err2 := encodeSession(createRecord(want))
	if err1 != nil || err2 != nil || string(gv) != string(wv) {
		t.Fatalf("follower's copy %s, leader's %s (%v, %v)", gv, wv, err1, err2)
	}
	if d := f.Due("corp", c.now().Add(time.Hour), 10); len(d) != 1 || d[0].Refresh != "sealed-0" {
		t.Fatalf("the follower's copy lost the refresh token: %+v", d)
	}

	var secrets []string
	for i := range 4 {
		sec, _, err := leader.CreateWith(policy.Identity{Provider: "corp", Subject: fmt.Sprint("u", i)}, Extra{SID: fmt.Sprint("s", i)})
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, sec)
	}
	if found(f, secrets[0]) {
		t.Fatal("the follower answered for a session before it took it in")
	}
	mustSync(t, f, m)
	for i, sec := range secrets {
		if !found(f, sec) {
			t.Fatalf("session %d is missing on the follower after Sync", i)
		}
	}

	s0, _ := leader.Lookup(secrets[0])
	if ok, err := leader.Revoke(s0.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if n, err := leader.RevokeSubject("corp", "u1"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if es, err := leader.EndProviderSessions("corp", "", "s2"); len(es) != 1 || err != nil {
		t.Fatal(es, err)
	}
	if !found(f, secrets[0]) {
		t.Fatal("a revocation reached the follower before Sync")
	}
	mustSync(t, f, m)
	for i, sec := range secrets[:3] {
		if found(f, sec) {
			t.Fatalf("session %d, revoked on the leader, still works on the follower", i)
		}
	}
	if !found(f, secrets[3]) || !found(f, before) || f.Len() != 2 {
		t.Fatalf("the follower holds %d sessions, want 2", f.Len())
	}
	if l := f.List("", 0); len(l) != 2 {
		t.Fatalf("List: %v", ids(l))
	}
	if es := f.UserSessions("corp", "u3"); len(es) != 1 {
		t.Fatalf("UserSessions: %v", es)
	}

	// The leader deletes the rows of sessions that expired; the follower
	// had already stopped answering for them by its own clock.
	c.add(9 * time.Hour)
	if found(f, before) {
		t.Fatal("an expired session works on the follower")
	}
	if err := leader.Sweep(); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f, m)
	if f.Len() != 0 {
		t.Fatalf("the follower holds %d sessions after the leader swept them", f.Len())
	}
	// Nothing to take in: Sync stays at the head.
	mustSync(t, f, m)
}

// Every write but a lookup's touch fails on a follower with ErrReadOnly
// and changes nothing, in memory or in the MVCC; Sweep drops expired
// sessions from memory without writing.
func TestFollowerRefusesWrites(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	leader, f, m := leaderAndFollower(t, c)
	sec, sess, err := leader.CreateWith(alice(), Extra{SID: "sid-1"})
	if err != nil {
		t.Fatal(err)
	}
	mustSync(t, f, m)
	head := m.Head()
	writes := map[string]func() error{
		"Create": func() error { _, _, err := f.Create(alice(), time.Time{}); return err },
		"Revoke": func() error { _, err := f.Revoke(sess.ID); return err },
		"RevokeSubject": func() error {
			_, err := f.RevokeSubject("", "alice")
			return err
		},
		"RevokeUser": func() error {
			_, err := f.RevokeUser("corp", "alice", sess.ID)
			return err
		},
		"EndProviderSessions": func() error {
			_, err := f.EndProviderSessions("corp", "", "sid-1")
			return err
		},
		"Revalidated": func() error { return f.Revalidated(sess.ID, "new", c.now()) },
		"Touch":       func() error { _, err := f.Touch([]Touch{{ID: sess.ID, At: c.now()}}); return err },
	}
	for name, w := range writes {
		if err := w(); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s on a follower: %v, want ErrReadOnly", name, err)
		}
		if !found(f, sec) {
			t.Fatalf("%s on a follower ended the session", name)
		}
	}
	if m.Head() != head {
		t.Fatalf("writes on the follower moved the head from %d to %d", head, m.Head())
	}
	c.add(2 * time.Hour) // past the idle timeout
	if err := f.Sweep(); err != nil {
		t.Fatal(err)
	}
	if f.Len() != 0 || m.Head() != head {
		t.Fatalf("Sweep on the follower: %d sessions held, head %d (was %d)", f.Len(), m.Head(), head)
	}
}

// A follower's lookups keep their touches, one per session per
// touchInterval, for TakeTouches; the leader's Touch stores them, and the
// stored time comes back to the follower. Touches that could not be sent
// go back with KeepTouches. The follower keeps its own later last-seen
// time when the leader rewrites the row with an older one, so a session
// used only through the follower does not idle out there.
func TestFollowerTouches(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	leader, f, m := leaderAndFollower(t, c)
	sec, sess, err := leader.CreateWith(alice(), Extra{Refresh: "r0"})
	if err != nil {
		t.Fatal(err)
	}
	sec2, sess2, err := leader.Create(policy.Identity{Provider: "corp", Subject: "bob"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	mustSync(t, f, m)
	if ts, _ := f.TakeTouches(); len(ts) != 0 {
		t.Fatalf("touches before any lookup: %v", ts)
	}
	// Within the touch interval of the sign-in: nothing to send.
	c.add(30 * time.Second)
	found(f, sec)
	if ts, _ := f.TakeTouches(); len(ts) != 0 {
		t.Fatalf("a lookup within the touch interval kept %v", ts)
	}
	c.add(time.Minute)
	t1 := c.now()
	found(f, sec)
	c.add(time.Second)
	found(f, sec) // within the interval of the first: not kept again
	found(f, sec2)
	ts, err := f.TakeTouches()
	if err != nil {
		t.Fatal(err)
	}
	want := []Touch{{ID: sess.ID, At: t1}, {ID: sess2.ID, At: t1.Add(time.Second)}}
	if sess2.ID < sess.ID {
		want[0], want[1] = want[1], want[0]
	}
	if !reflect.DeepEqual(ts, want) {
		t.Fatalf("TakeTouches %v, want %v", ts, want)
	}
	if again, _ := f.TakeTouches(); len(again) != 0 {
		t.Fatalf("TakeTouches handed %v over twice", again)
	}
	// The send failed: the touches go back, and a touch of a session the
	// follower no longer holds is dropped.
	if err := f.KeepTouches(append(ts, Touch{ID: "gone", At: t1})); err != nil {
		t.Fatal(err)
	}
	ts, _ = f.TakeTouches()
	if !reflect.DeepEqual(ts, want) {
		t.Fatalf("after KeepTouches: %v, want %v", ts, want)
	}

	head := m.Head()
	n, err := leader.Touch(append(ts, Touch{ID: "gone", At: t1}))
	if err != nil || n != 2 {
		t.Fatalf("Touch: %d, %v", n, err)
	}
	if m.Head() != head+1 {
		t.Fatalf("Touch committed %d batches, want 1", m.Head()-head)
	}
	if got, _ := leader.Get(sess.ID); !got.LastSeen.Equal(t1) {
		t.Fatalf("leader's last-seen %v, want %v", got.LastSeen, t1)
	}
	// The same touches again, or older ones, move nothing.
	if n, err := leader.Touch(ts); n != 0 || err != nil {
		t.Fatalf("Touch again: %d, %v", n, err)
	}
	if n, err := leader.Touch([]Touch{{ID: sess.ID, At: t1.Add(-time.Minute)}}); n != 0 || err != nil {
		t.Fatalf("an older touch: %d, %v", n, err)
	}
	// A touch from a clock running far ahead is stored at the leader's time.
	if n, err := leader.Touch([]Touch{{ID: sess.ID, At: c.now().Add(time.Hour)}}); n != 1 || err != nil {
		t.Fatalf("a touch from the future: %d, %v", n, err)
	}
	if got, _ := leader.Get(sess.ID); !got.LastSeen.Equal(c.now()) {
		t.Fatalf("a touch from the future stored %v, want the leader's %v", got.LastSeen, c.now())
	}
	if stored := storedIn(t, leader.kv, leader.scope)[sess.ID]; !stored.Session.LastSeen.Equal(c.now()) {
		t.Fatalf("the row holds last-seen %v", stored.Session.LastSeen)
	}
	mustSync(t, f, m)
	if got, _ := f.Get(sess.ID); !got.LastSeen.Equal(c.now()) {
		t.Fatalf("follower's last-seen %v after Sync, want %v", got.LastSeen, c.now())
	}

	// The follower sees bob later than the leader stored; the leader's
	// confirmation by the provider rewrites bob's row with its older time.
	c.add(50 * time.Minute)
	found(f, sec2)
	late := c.now()
	if err := leader.Revalidated(sess2.ID, "r1", c.now()); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f, m)
	if got, _ := f.Get(sess2.ID); !got.LastSeen.Equal(late) {
		t.Fatalf("Sync moved the follower's last-seen back to %v, want %v", got.LastSeen, late)
	}
	// Past the leader's idle timeout for bob, within the follower's.
	c.add(20 * time.Minute)
	if !found(f, sec2) {
		t.Fatal("a session used through the follower idled out there")
	}
	ts, _ = f.TakeTouches()
	if len(ts) != 1 || ts[0].ID != sess2.ID {
		t.Fatalf("touches %v", ts)
	}
	// A revoked session's kept touch is dropped by Sync.
	if _, err := leader.Revoke(sess2.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.KeepTouches(ts); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f, m)
	if ts, _ := f.TakeTouches(); len(ts) != 0 {
		t.Fatalf("a revoked session's touch survived Sync: %v", ts)
	}
}

// When the MVCC no longer holds the history since the last Sync, as after
// a checkpoint replaced the follower's store, Sync reads the scope's rows
// again, keeping the follower's later last-seen times and consistency
// tokens.
func TestFollowerReloadsAfterCompaction(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	leader, f, m := leaderAndFollower(t, c)
	sec, sess, err := leader.Create(alice(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	mustSync(t, f, m)
	c.add(2 * time.Minute)
	found(f, sec)
	seen := c.now()
	if !f.SetConsistency(sess.ID, 7, "tok-7") {
		t.Fatal("SetConsistency refused")
	}
	sec2, _, err := leader.Create(policy.Identity{Provider: "corp", Subject: "bob"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leader.RevokeSubject("", "nobody"); err != nil {
		t.Fatal(err)
	}
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f, m)
	if !found(f, sec2) || f.Len() != 2 {
		t.Fatalf("after the reload: %d sessions", f.Len())
	}
	got, _ := f.Lookup(sec)
	if got.ConsistencyToken() != "tok-7" {
		t.Fatalf("the reload lost the consistency token: %q", got.ConsistencyToken())
	}
	if got.LastSeen.Before(seen) {
		t.Fatalf("the reload moved last-seen back to %v", got.LastSeen)
	}
	ts, _ := f.TakeTouches()
	if len(ts) != 1 || !ts[0].At.Equal(seen) {
		t.Fatalf("the reload lost the kept touch: %v", ts)
	}
}

// A damaged row stops Sync before its batch, which the next Sync reads
// again; the sessions before it are taken in.
func TestFollowerDamagedRow(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	leader, f, m := leaderAndFollower(t, c)
	sec, _, err := leader.Create(alice(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leader.kv.Update(leader.scope, func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceSessions, []byte("{not json"), sessionParts("bad")...)
	}); err != nil {
		t.Fatal(err)
	}
	rev, err := f.Sync()
	if err == nil {
		t.Fatal("Sync took in a damaged row")
	}
	if rev != m.Head()-1 || !found(f, sec) {
		t.Fatalf("Sync stopped at %d (head %d); the session before it found: %v", rev, m.Head(), found(f, sec))
	}
	if _, err := f.Sync(); err == nil {
		t.Fatal("the next Sync passed over the damaged row")
	}
	if _, err := leader.kv.Update(leader.scope, func(tx *tenant.Tx) error {
		return tx.Delete(storage.SpaceSessions, sessionParts("bad")...)
	}); err != nil {
		t.Fatal(err)
	}
	// The damaged batch is still in the history; a reload after it is
	// compacted away reads the rows as they are.
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	mustSync(t, f, m)
	if !found(f, sec) || f.Len() != 1 {
		t.Fatalf("after the reload: %d sessions", f.Len())
	}
}

// The follower's methods need a follower and its storage; a leader's
// touch store needs a leader.
func TestFollowerMisuse(t *testing.T) {
	if _, err := Open(Options{Follower: true}); !errors.Is(err, ErrFollowerStorage) {
		t.Fatalf("Follower without Storage: %v", err)
	}
	c := &clock{t: time.Unix(1_000_000, 0)}
	leader, _, _ := leaderAndFollower(t, c)
	if _, err := leader.Sync(); !errors.Is(err, ErrNotFollower) {
		t.Errorf("Sync on a leader: %v", err)
	}
	if _, err := leader.TakeTouches(); !errors.Is(err, ErrNotFollower) {
		t.Errorf("TakeTouches on a leader: %v", err)
	}
	if err := leader.KeepTouches(nil); !errors.Is(err, ErrNotFollower) {
		t.Errorf("KeepTouches on a leader: %v", err)
	}
	// A follower of a scope that does not exist fails to open.
	m := memstore.New()
	defer m.Close()
	fts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Storage: fts, Scope: tenant.In("acme"), Follower: true}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a follower of a missing scope: %v", err)
	}
	// A leader in memory or on a log takes touches as well.
	mem, err := Open(Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	_, sess, err := mem.Create(alice(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c.add(time.Minute)
	if n, err := mem.Touch([]Touch{{ID: sess.ID, At: c.now()}}); n != 1 || err != nil {
		t.Fatalf("Touch in memory: %d, %v", n, err)
	}
}
