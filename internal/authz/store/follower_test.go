package store

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// swapMVCC is a follower's MVCC as replication.Follower.View gives it: it
// reads whichever store it holds now and refuses commits.
type swapMVCC struct {
	mu sync.Mutex
	m  storage.MVCC
}

func (s *swapMVCC) cur() storage.MVCC                  { s.mu.Lock(); defer s.mu.Unlock(); return s.m }
func (s *swapMVCC) swap(m storage.MVCC)                { s.mu.Lock(); s.m = m; s.mu.Unlock() }
func (s *swapMVCC) Head() storage.Revision             { return s.cur().Head() }
func (s *swapMVCC) MinRevision() storage.Revision      { return s.cur().MinRevision() }
func (s *swapMVCC) Compact(rev storage.Revision) error { return s.cur().Compact(rev) }
func (s *swapMVCC) Close() error                       { return nil }
func (s *swapMVCC) Snapshot(rev storage.Revision) (storage.Reader, error) {
	return s.cur().Snapshot(rev)
}
func (s *swapMVCC) Commit(*storage.Batch, ...storage.Condition) (storage.Revision, error) {
	return 0, replication.ErrReadOnly
}
func (s *swapMVCC) Changes(after storage.Revision, limit int) ([]storage.Change, error) {
	return s.cur().Changes(after, limit)
}
func (s *swapMVCC) Wait(ctx context.Context, after storage.Revision) error {
	return s.cur().Wait(ctx, after)
}

// pump applies to dst every batch src committed after dst's head, as a
// replication stream does.
func pump(t *testing.T, src, dst storage.MVCC) {
	t.Helper()
	for {
		cs, err := src.Changes(dst.Head(), 64)
		if err != nil {
			t.Fatal(err)
		}
		if len(cs) == 0 {
			return
		}
		for _, c := range cs {
			if err := replication.Apply(dst, c); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// checkpointOf restores src's state at its head into a new memory store,
// as a follower behind the leader's window does.
func checkpointOf(t *testing.T, src storage.MVCC) *memstore.Store {
	t.Helper()
	rev := src.Head()
	r, err := src.Snapshot(rev)
	if err != nil {
		t.Fatal(err)
	}
	var items []storage.Item
	if err := r.Scan(storage.All, func(it storage.Item) bool { items = append(items, it); return true }); err != nil {
		t.Fatal(err)
	}
	m, err := memstore.Restore(rev, iter.Seq2[storage.Item, error](func(yield func(storage.Item, error) bool) {
		for _, it := range items {
			if !yield(it, nil) {
				return
			}
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// openFollower opens a follower's store over view.
func openFollower(t *testing.T, view storage.MVCC, retention Revision) *Store {
	t.Helper()
	ts, err := NewTenants(view)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(Options{Storage: ts, Follower: true, Retention: retention})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func syncTo(t *testing.T, f *Store, want Revision) {
	t.Helper()
	got, err := f.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if got != want || f.Head() != want {
		t.Fatalf("follower synced to %d (head %d), want %d", got, f.Head(), want)
	}
}

// sameAt requires the follower to read what the leader reads at every
// revision both keep: relationships, commit times and the schema.
func sameAt(t *testing.T, leader, follower *Store) {
	t.Helper()
	if leader.Head() != follower.Head() {
		t.Fatalf("leader at %d, follower at %d", leader.Head(), follower.Head())
	}
	_, ls := leader.Schema()
	_, fs := follower.Schema()
	if ls != fs {
		t.Fatalf("follower's schema %q, leader's %q", fs, ls)
	}
	for rev := max(leader.MinRevision(), follower.MinRevision()); rev <= leader.Head(); rev++ {
		lt, err := leader.RevisionTime(rev)
		if err != nil {
			t.Fatal(err)
		}
		ft, err := follower.RevisionTime(rev)
		if err != nil {
			t.Fatalf("follower at %d: %v", rev, err)
		}
		if !lt.Equal(ft) {
			t.Fatalf("revision %d: leader's time %v, follower's %v", rev, lt, ft)
		}
		for _, typ := range []string{"doc", "group", "folder"} {
			lr, _, err := leader.ReadStored(rev, Filter{ResourceType: typ}, "", MaxReadLimit)
			if err != nil {
				t.Fatal(err)
			}
			fr, _, err := follower.ReadStored(rev, Filter{ResourceType: typ}, "", MaxReadLimit)
			if err != nil {
				t.Fatalf("follower at %d: %v", rev, err)
			}
			if !reflect.DeepEqual(lr, fr) {
				t.Fatalf("revision %d, %s: leader reads %v, follower %v", rev, typ, lr, fr)
			}
		}
	}
}

// TestFollowerTracksLeader streams a leader's commits into a follower's
// MVCC: after each Sync the follower's store reads exactly what the
// leader's does at every revision, commit times and expiry included,
// wakes its watchers, lists the same changes, and refuses every write.
func TestFollowerTracksLeader(t *testing.T) {
	inChild(t)
	c := clock.NewFake(t0)
	lm := memstore.New()
	leader, err := Open(Options{Storage: tenants(t, lm), Clock: c})
	if err != nil {
		t.Fatal(err)
	}
	fm := memstore.New()
	pump(t, lm, fm)
	view := &swapMVCC{m: fm}
	follower := openFollower(t, view, 0)
	if fm.Head() != lm.Head() {
		t.Fatalf("opening the follower wrote: head %d, leader's %d", fm.Head(), lm.Head())
	}
	sameAt(t, leader, follower)

	refused := map[string]error{
		"Write": func() error { _, err := follower.Write(touch(t, "doc:a#viewer@user:x"), nil); return err }(),
		"WriteOnce": func() error {
			_, _, err := follower.WriteOnce("k1", touch(t, "doc:a#viewer@user:x"), nil)
			return err
		}(),
		"WriteSchema": func() error { _, err := follower.WriteSchema(testSchema); return err }(),
		"DeleteByFilter": func() error {
			_, err := follower.DeleteByFilter(DeleteRequest{Filter: Filter{ResourceType: "doc"}})
			return err
		}(),
	}
	for name, err := range refused {
		if !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s on a follower: %v, want ErrReadOnly", name, err)
		}
	}
	if _, err := leader.Sync(); !errors.Is(err, ErrInvalid) {
		t.Errorf("Sync on a leader: %v", err)
	}

	steps := []func() (Revision, error){
		func() (Revision, error) { return leader.WriteSchema(testSchema) },
		func() (Revision, error) { return leader.Write(touch(t, "doc:a#viewer@user:x"), nil) },
		func() (Revision, error) {
			return leader.Write([]Update{{Op: OpTouch, Relationship: mustRel(t, "doc:a#owner@user:y"), ExpiresAt: t0.Add(time.Minute)}}, nil)
		},
		func() (Revision, error) {
			rev, _, err := leader.WriteOnce("key-1", touch(t, "group:g#member@user:z"), nil)
			return rev, err
		},
		func() (Revision, error) { return leader.Write(touch(t, "doc:b#viewer@group:g#member"), nil) },
		func() (Revision, error) {
			res, err := leader.DeleteByFilter(DeleteRequest{Filter: Filter{ResourceType: "doc", ResourceID: "a", Relation: "viewer"}})
			return res.Revision, err
		},
		func() (Revision, error) {
			return leader.WriteSchema(testSchema + "\ndefinition folder { relation viewer: user }\n")
		},
	}
	for i, step := range steps {
		c.Advance(time.Duration(i+1) * 25 * time.Second) // the owner expires after step 3
		before := follower.Head()
		woke := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			woke <- follower.WaitForRevision(ctx, before)
		}()
		rev, err := step()
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if _, err := follower.Sync(); err != nil || follower.Head() != before {
			t.Fatalf("step %d: a Sync before the stream applied moved the follower to %d (%v)", i, follower.Head(), err)
		}
		pump(t, lm, fm)
		syncTo(t, follower, rev)
		if err := <-woke; err != nil {
			t.Fatalf("step %d: the follower's watcher did not wake: %v", i, err)
		}
		sameAt(t, leader, follower)
	}
	lc, err := leader.Changes(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fc, err := follower.Changes(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(lc) != fmt.Sprint(fc) {
		t.Fatalf("follower's changes %v, leader's %v", fc, lc)
	}

	// A second follower opened now starts where the leader is.
	fm2 := memstore.New()
	pump(t, lm, fm2)
	late := openFollower(t, &swapMVCC{m: fm2}, 0)
	sameAt(t, leader, late)
}

// TestFollowerBaseAndCheckpoint opens a follower before the leader's
// store has committed anything, with another writer's commit in between
// so the follower's provisional base is not the leader's: once the
// leader's first commit arrives the follower reloads with the leader's
// base and revisions. Then the leader runs past a short retention window,
// the follower's MVCC is replaced by a checkpoint, and the follower
// reloads from it and carries on streaming. The follower compacts its own
// history to its window.
func TestFollowerBaseAndCheckpoint(t *testing.T) {
	inChild(t)
	c := clock.NewFake(t0)
	lm := memstore.New()
	lts := tenants(t, lm)
	leader, err := Open(Options{Storage: lts, Clock: c, Retention: 20})
	if err != nil {
		t.Fatal(err)
	}
	// Another writer of the leader's MVCC commits after the leader's
	// store took its base.
	if _, err := lts.CreateTenant(tenant.Tenant{ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	fm := memstore.New()
	pump(t, lm, fm)
	view := &swapMVCC{m: fm}
	follower := openFollower(t, view, 50)
	if follower.Head() != 0 || leader.Head() != 0 {
		t.Fatalf("heads %d and %d before any write", follower.Head(), leader.Head())
	}
	rev, err := leader.WriteSchema(testSchema)
	if err != nil {
		t.Fatal(err)
	}
	pump(t, lm, fm)
	syncTo(t, follower, rev)
	sameAt(t, leader, follower)

	for i := range 300 {
		c.Advance(time.Second)
		rev, err = leader.Write(touch(t, fmt.Sprintf("doc:d%d#viewer@user:u%d", i%17, i)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if i%7 == 0 {
			pump(t, lm, fm)
			syncTo(t, follower, rev)
		}
	}
	pump(t, lm, fm)
	syncTo(t, follower, rev)
	sameAt(t, leader, follower)
	if min := follower.MinRevision(); min == 0 || follower.Head()-min > 50+gcEvery {
		t.Fatalf("the follower kept revisions %d to %d with a window of 50", min, follower.Head())
	}

	// The follower falls behind the leader's window and catches up
	// from a checkpoint.
	for i := range 100 {
		c.Advance(time.Second)
		if rev, err = leader.Write(touch(t, fmt.Sprintf("doc:e%d#viewer@user:v%d", i%5, i)), nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := lm.Changes(fm.Head(), 1); !errors.Is(err, storage.ErrCompacted) {
		t.Fatalf("the leader kept the follower's revision %d: %v", fm.Head(), err)
	}
	cp := checkpointOf(t, lm)
	view.swap(cp)
	fm.Close()
	syncTo(t, follower, rev)
	if follower.MinRevision() != rev {
		t.Fatalf("after a checkpoint at %d the follower's history starts at %d", rev, follower.MinRevision())
	}
	if _, _, err := follower.Read(rev-1, Filter{ResourceType: "doc"}, "", 10); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("read before the checkpoint: %v", err)
	}
	sameAt(t, leader, follower)
	for i := range 10 {
		c.Advance(time.Second)
		if rev, err = leader.Write(touch(t, fmt.Sprintf("doc:f#viewer@user:w%d", i)), nil); err != nil {
			t.Fatal(err)
		}
	}
	pump(t, lm, cp)
	syncTo(t, follower, rev)
	sameAt(t, leader, follower)
}

// A leader's store over a replication.Fence refuses every write with
// ErrFenced, not ErrUnavailable, once a newer epoch has fenced it, and
// keeps what it had.
func TestFencedLeader(t *testing.T) {
	m := memstore.New()
	fence, err := replication.NewFence(m)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTenants(fence.Store())
	if err != nil {
		t.Fatal(err)
	}
	st, err := Open(Options{Storage: ts})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.WriteSchema(testSchema); err != nil {
		t.Fatal(err)
	}
	before, err := st.Write(touch(t, "doc:a#viewer@user:x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if fenced, err := fence.Observe(1); !fenced || err != nil {
		t.Fatalf("Observe: %v %v", fenced, err)
	}
	refused := map[string]error{
		"Write": func() error { _, err := st.Write(touch(t, "doc:b#viewer@user:x"), nil); return err }(),
		"WriteOnce": func() error {
			_, _, err := st.WriteOnce("k1", touch(t, "doc:b#viewer@user:x"), nil)
			return err
		}(),
		"WriteSchema": func() error { _, err := st.WriteSchema(testSchema); return err }(),
		"DeleteByFilter": func() error {
			_, err := st.DeleteByFilter(DeleteRequest{Filter: Filter{ResourceType: "doc"}})
			return err
		}(),
	}
	for name, err := range refused {
		if !errors.Is(err, ErrFenced) || errors.Is(err, ErrUnavailable) {
			t.Errorf("%s on a fenced leader: %v, want ErrFenced", name, err)
		}
	}
	if st.Head() != before {
		t.Fatalf("head %d after refused writes, want %d", st.Head(), before)
	}
	if msg := refused["Write"].Error(); !strings.Contains(msg, "fenced by epoch 1") {
		t.Errorf("the error does not name the epoch: %s", msg)
	}
}
