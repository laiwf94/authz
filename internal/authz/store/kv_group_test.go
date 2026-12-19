package store

import (
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// The tests in this file hold and fail the fsyncs of a disk store under a
// store opened on it (Options.Storage), the MVCC counterparts of the
// group commit tests in group_test.go.

// diskStore is a store on a disk store in dir whose log files open
// through logFile (nil: the file system).
type diskStore struct {
	*Store
	disk *diskstore.Store
}

func openDiskStore(t testing.TB, dir string, logFile func(string, int) (wal.File, error)) diskStore {
	t.Helper()
	d, err := diskstore.Open(dir, diskstore.Options{LogFile: logFile})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTenants(d)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	s, err := Open(Options{Storage: ts})
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		d.Close()
	})
	return diskStore{s, d}
}

func (d diskStore) close(t testing.TB) {
	t.Helper()
	if err := d.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.disk.Close(); err != nil {
		t.Fatal(err)
	}
}

func (d diskStore) logStats() wal.Stats { return d.disk.Stats().Log }

// openGatedDisk opens a store with a schema on a disk store in dir whose
// log fsyncs the returned gate holds while told to.
func openGatedDisk(t *testing.T, dir string) (diskStore, *gatedWAL) {
	t.Helper()
	g := newGatedWAL()
	s := openDiskStore(t, dir, g.open)
	withSchema(t, s.Store)
	// Cleanups run last first: a test that fails with an fsync held
	// lets it go before the store closes, so it fails instead of hanging.
	t.Cleanup(func() {
		g.setHold(false)
		for {
			select {
			case ch := <-g.held:
				ch <- nil
			case <-time.After(100 * time.Millisecond):
				return
			}
		}
	})
	return s, g
}

// queuedCount is the number of writes in flight, or -1 while the store's
// lock is held: a write must not hold it while it waits for the disk, so
// a test waiting for writes to queue fails rather than blocks.
func queuedCount(s *Store) int {
	if !s.mu.TryRLock() {
		return -1
	}
	defer s.mu.RUnlock()
	return len(s.inflight)
}

// heldFsync waits for an fsync g holds and returns the channel that
// answers it. A test that fails before answering it answers nil on
// cleanup, before the store closes.
func heldFsync(t *testing.T, g *gatedWAL) chan error {
	t.Helper()
	gate := <-g.held
	t.Cleanup(func() {
		select {
		case gate <- nil:
		default:
		}
	})
	return gate
}

// TestStorageWritesShareFsyncs holds the fsync of one write on a disk
// store while 16 more arrive: they must be numbered and queued while it
// is held, which they can only be once the store's lock is free, stay
// invisible to reads, and reach the disk in one more group with one
// fsync. Every write is published in revision order and survives a
// restart.
func TestStorageWritesShareFsyncs(t *testing.T) {
	inChild(t)
	dir := t.TempDir()
	s, g := openGatedDisk(t, dir)
	head := s.Head()
	before := s.logStats()

	g.setHold(true)
	first := goWrite(s.Store, touch(t, "doc:first#viewer@user:u"), nil)
	gate := heldFsync(t, g)
	var rest []chan writeResult
	for i := range 16 {
		rest = append(rest, goWrite(s.Store, touch(t, fmt.Sprintf("doc:d%02d#viewer@user:u", i)), nil))
	}
	waitFor(t, "16 writes queued behind a held fsync", func() bool { return queuedCount(s.Store) == 17 })
	if s.Head() != head {
		t.Fatalf("head moved to %d with every write in flight", s.Head())
	}
	if got := allDocs(t, s.Store); len(got) != 0 {
		t.Fatalf("in-flight writes visible: %v", got)
	}
	gate <- nil
	(<-g.held) <- nil
	g.setHold(false)

	revs := map[Revision]bool{}
	r := <-first
	if r.err != nil || r.rev != head+1 {
		t.Fatalf("first write %+v, want revision %d", r, head+1)
	}
	revs[r.rev] = true
	for i, ch := range rest {
		r := <-ch
		if r.err != nil || r.rev <= head+1 || r.rev > head+17 || revs[r.rev] {
			t.Fatalf("write %d: %+v", i, r)
		}
		revs[r.rev] = true
	}
	st := s.logStats()
	if groups, syncs := st.Groups-before.Groups, st.Syncs-before.Syncs; groups != 2 || syncs != 2 {
		t.Fatalf("17 writes took %d groups and %d fsyncs, want 2 and 2", groups, syncs)
	}
	if s.Head() != head+17 {
		t.Fatalf("head %d, want %d", s.Head(), head+17)
	}
	changes, err := s.Changes(head, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range changes {
		if c.Revision != head+Revision(i)+1 {
			t.Fatalf("change %d at revision %d, want consecutive revisions after %d", i, c.Revision, head)
		}
	}
	want := dump(t, s.Store)
	s.close(t)
	s = openDiskStore(t, dir, nil)
	if got := dump(t, s.Store); got != want || s.Head() != head+17 {
		t.Fatalf("after a restart, head %d:\n%s\nwant head %d:\n%s", s.Head(), got, head+17, want)
	}
}

// TestStorageJudgedAfterInflightWrites checks that a write on a disk
// store is judged after the writes in flight before it: a precondition
// on an in-flight relationship holds, a filter delete finds it, and a
// create of one conflicts, but only once the write it conflicts with is
// on disk.
func TestStorageJudgedAfterInflightWrites(t *testing.T) {
	inChild(t)
	s, g := openGatedDisk(t, t.TempDir())
	write(t, s.Store, OpTouch, "doc:a#viewer@user:old")
	g.setHold(true)
	first := goWrite(s.Store, []Update{
		{Op: OpTouch, Relationship: mustRel(t, "doc:a#owner@user:alice")},
		{Op: OpDelete, Relationship: mustRel(t, "doc:a#viewer@user:old")},
	}, nil)
	gate := heldFsync(t, g)
	owner := Filter{ResourceType: "doc", ResourceID: "a", Relation: "owner", SubjectType: "user", SubjectID: "alice"}
	guarded := goWrite(s.Store, touch(t, "doc:a#viewer@user:bob"), []Precondition{{MustExist: true, Filter: owner}})
	waitFor(t, "the guarded write queued", func() bool { return queuedCount(s.Store) == 2 })
	// The viewers after both in-flight writes are bob alone: old is
	// deleted in flight, bob created in flight.
	viewers := make(chan DeleteResult, 1)
	go func() {
		res, err := s.DeleteByFilter(DeleteRequest{Filter: Filter{ResourceType: "doc", ResourceID: "a", Relation: "viewer"}})
		if err != nil {
			t.Error(err)
		}
		viewers <- res
	}()
	waitFor(t, "the filter delete queued", func() bool { return queuedCount(s.Store) == 3 })
	conflict := goWrite(s.Store, []Update{{Op: OpCreate, Relationship: mustRel(t, "doc:a#owner@user:alice")}}, nil)
	noop := goWrite(s.Store, touch(t, "doc:a#owner@user:alice"), nil)
	absent := goWrite(s.Store, touch(t, "doc:b#viewer@user:x"), []Precondition{{MustExist: false, Filter: owner}})
	time.Sleep(20 * time.Millisecond)
	select {
	case r := <-conflict:
		t.Fatalf("a conflict judged on a write not yet on disk was answered: %v", r.err)
	case r := <-noop:
		t.Fatalf("a no-op judged on a write not yet on disk was answered: %v", r)
	case r := <-absent:
		t.Fatalf("an unmet precondition judged on a write not yet on disk was answered: %v", r.err)
	default:
	}
	g.setHold(false)
	gate <- nil
	r1, r2 := <-first, <-guarded
	if r1.err != nil || r2.err != nil || r2.rev != r1.rev+1 {
		t.Fatalf("first %+v, guarded %+v", r1, r2)
	}
	if res := <-viewers; res.Deleted != 1 || res.Revision != r2.rev+1 {
		t.Fatalf("filter delete %+v, want 1 deleted at %d", res, r2.rev+1)
	}
	if r := <-conflict; !errors.Is(r.err, ErrConflict) {
		t.Fatalf("create of an in-flight relationship: %v, want ErrConflict", r.err)
	}
	if r := <-noop; r.err != nil || r.rev < r2.rev {
		t.Fatalf("touch of an in-flight relationship: %+v, want no error at revision %d or later", r, r2.rev)
	}
	if r := <-absent; !errors.Is(r.err, ErrPrecondition) {
		t.Fatalf("must-not-exist on an in-flight relationship: %v, want ErrPrecondition", r.err)
	}
	if got := allDocs(t, s.Store); !reflect.DeepEqual(got, []string{"doc:a#owner@user:alice"}) {
		t.Fatal(got)
	}
}

// TestStorageFailedGroupTakesBackInflightWrites fails the fsync of a
// group on a disk store while more writes are queued behind it, some of
// them depending on it: they must all fail and leave the store, its head
// and its change feed as they were, and the next write must take the
// failed revision. A no-op judged on a failed write is judged again and
// commits.
func TestStorageFailedGroupTakesBackInflightWrites(t *testing.T) {
	inChild(t)
	dir := t.TempDir()
	s, g := openGatedDisk(t, dir)
	write(t, s.Store, OpTouch, "doc:keep#viewer@user:a", "doc:gone#viewer@user:a")
	head, docs := s.Head(), allDocs(t, s.Store)

	g.setHold(true)
	first := goWrite(s.Store, touch(t, "doc:x#viewer@user:a"), nil)
	gate := heldFsync(t, g)
	exp := time.Now().Add(time.Hour)
	queued := []chan writeResult{
		goWrite(s.Store, []Update{{Op: OpTouch, Relationship: mustRel(t, "doc:keep#viewer@user:a"), ExpiresAt: exp}}, nil),
		goWrite(s.Store, []Update{{Op: OpDelete, Relationship: mustRel(t, "doc:gone#viewer@user:a")}}, nil),
		goWrite(s.Store, []Update{{Op: OpDelete, Relationship: mustRel(t, "doc:x#viewer@user:a")}}, nil),
	}
	waitFor(t, "three writes queued", func() bool { return queuedCount(s.Store) == 4 })
	// Judged as changing nothing, because doc:x is deleted and doc:keep
	// touched with this expiry in flight.
	noop := goWrite(s.Store, []Update{{Op: OpDelete, Relationship: mustRel(t, "doc:x#viewer@user:a")}, {Op: OpTouch, Relationship: mustRel(t, "doc:keep#viewer@user:a"), ExpiresAt: exp}}, nil)
	time.Sleep(20 * time.Millisecond)
	g.setHold(false)
	gate <- syscall.EIO

	if r := <-first; !errors.Is(r.err, ErrUnavailable) {
		t.Fatalf("write in the failed group: %v, want ErrUnavailable", r.err)
	}
	for i, ch := range queued {
		if r := <-ch; !errors.Is(r.err, ErrUnavailable) {
			t.Fatalf("write %d queued behind the failed group: %v, want ErrUnavailable", i, r.err)
		}
	}
	r := <-noop
	if r.err != nil || r.rev != head+1 {
		t.Fatalf("no-op judged on a failed write: %+v, want it judged again and committed at %d", r, head+1)
	}
	s.mu.RLock()
	pending, inflight := len(s.pending), len(s.inflight)
	s.mu.RUnlock()
	if pending != 0 || inflight != 0 {
		t.Fatalf("%d pending changes and %d writes in flight after the failure, want none", pending, inflight)
	}
	if got := allDocs(t, s.Store); !reflect.DeepEqual(got, docs) {
		t.Fatalf("store after the failed group:\n%v\nwant\n%v", got, docs)
	}
	changes, err := s.Changes(head, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Revision != head+1 || changes[0].Relationship != mustRel(t, "doc:keep#viewer@user:a") || !changes[0].ExpiresAt.Equal(exp) {
		t.Fatalf("changes after the failed group: %+v, want only the re-judged touch", changes)
	}
	rev := write(t, s.Store, OpTouch, "doc:z#viewer@user:a")
	if rev != head+2 {
		t.Fatalf("next write got %d, want %d", rev, head+2)
	}
	want := dump(t, s.Store)
	s.close(t)
	s = openDiskStore(t, dir, nil)
	if got := dump(t, s.Store); got != want || s.Head() != rev {
		t.Fatalf("after a restart, head %d:\n%s\nwant head %d:\n%s", s.Head(), got, rev, want)
	}
}

// TestStorageSchemaWriteWaitsForInflightWrites checks that a schema
// change on a disk store waits until the writes in flight are on disk and
// is judged against them.
func TestStorageSchemaWriteWaitsForInflightWrites(t *testing.T) {
	inChild(t)
	s, g := openGatedDisk(t, t.TempDir())
	g.setHold(true)
	first := goWrite(s.Store, touch(t, "doc:a#viewer@user:*"), nil)
	gate := heldFsync(t, g)
	narrower := make(chan error, 1)
	go func() {
		_, err := s.WriteSchema(`
definition user {}
definition group { relation member: user | group#member }
definition doc {
  relation owner: user
  relation viewer: user | group#member
  permission view = viewer + owner
}`)
		narrower <- err
	}()
	waitFor(t, "the schema write to hold writes back", func() bool {
		if !s.mu.TryRLock() {
			return false
		}
		defer s.mu.RUnlock()
		return s.barrier != nil
	})
	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-narrower:
		t.Fatalf("schema write answered with a write in flight: %v", err)
	default:
	}
	g.setHold(false)
	gate <- nil
	if r := <-first; r.err != nil {
		t.Fatal(r.err)
	}
	if err := <-narrower; !errors.Is(err, ErrPrecondition) {
		t.Fatalf("schema that breaks the in-flight relationship: %v, want ErrPrecondition", err)
	}
}

// TestStorageRefusesAnotherWriter checks the condition every commit
// carries: a commit to the store's scope that the store did not make
// fails the store's next write instead of being overwritten unseen.
func TestStorageRefusesAnotherWriter(t *testing.T) {
	inChild(t)
	dir := t.TempDir()
	s := openDiskStore(t, dir, nil)
	withSchema(t, s.Store)
	write(t, s.Store, OpTouch, "doc:a#viewer@user:u")
	ts, err := NewTenants(s.disk)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(Options{Storage: ts})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	write(t, other, OpTouch, "doc:b#viewer@user:u")
	_, err = s.Write(touch(t, "doc:c#viewer@user:u"), nil)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), storage.ErrConflict.Error()) {
		t.Fatalf("write after another writer's commit: %v, want ErrUnavailable for a failed condition", err)
	}
	if got := allDocs(t, other); !reflect.DeepEqual(got, []string{"doc:a#viewer@user:u", "doc:b#viewer@user:u"}) {
		t.Fatal(got)
	}
}

// TestStorageConcurrentWritesUnderFaults runs 16 writers against a disk
// store whose log writes and fsyncs fail at random. Some writers touch
// relationships of their own, others race to create the same ones. The
// store must end up with exactly the acknowledged writes at consecutive
// revisions, no create acknowledged twice, every acknowledged write
// consistent with the revision it got, and the same after a restart.
func TestStorageConcurrentWritesUnderFaults(t *testing.T) {
	inChild(t)
	for seed := int64(1); seed <= 3; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			dir := t.TempDir()
			fw := &randomFaults{rnd: rand.New(rand.NewSource(seed)), p: 0.15}
			s := openDiskStore(t, dir, fw.open)
			withSchema(t, s.Store)
			fw.on(true)
			start := s.Head()

			type ack struct {
				rev Revision
				up  Update
			}
			var mu sync.Mutex
			var acked []ack
			created := map[string]int{}
			var wg sync.WaitGroup
			for w := range 16 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range 30 {
						var up Update
						var pre []Precondition
						switch {
						case w%4 == 0:
							up = Update{Op: OpCreate, Relationship: mustRel(t, fmt.Sprintf("doc:once%d#viewer@user:u", i))}
						case w%4 == 1:
							// Guarded by a relationship another writer
							// creates and deletes.
							up = Update{Op: OpTouch, Relationship: mustRel(t, fmt.Sprintf("doc:w%d#viewer@user:u%d", w, i%4))}
							pre = []Precondition{{MustExist: i%2 == 0, Filter: Filter{ResourceType: "doc", ResourceID: "w2"}}}
						default:
							op := OpTouch
							if i%3 == 2 {
								op = OpDelete
							}
							up = Update{Op: op, Relationship: mustRel(t, fmt.Sprintf("doc:w%d#viewer@user:u%d", w, i%4))}
						}
						rev, err := s.Write([]Update{up}, pre)
						switch {
						case err == nil:
							mu.Lock()
							if up.Op == OpCreate {
								created[up.Relationship.String()]++
							}
							acked = append(acked, ack{rev, up})
							mu.Unlock()
						case errors.Is(err, ErrUnavailable), errors.Is(err, ErrConflict), errors.Is(err, ErrPrecondition):
						default:
							t.Errorf("write: %v", err)
						}
					}
				}()
			}
			wg.Wait()
			fw.on(false)
			if fw.count() == 0 {
				t.Fatal("no fault injected")
			}
			for r, n := range created {
				if n > 1 {
					t.Fatalf("create of %s acknowledged %d times", r, n)
				}
			}
			changes, err := s.Changes(start, 0)
			if err != nil {
				t.Fatal(err)
			}
			model := map[string]bool{}
			for i, c := range changes {
				if c.Revision != start+Revision(i)+1 {
					t.Fatalf("change %d has revision %d, want consecutive revisions from %d", i, c.Revision, start+1)
				}
				found := false
				for _, a := range acked {
					if a.rev == c.Revision && a.up.Relationship == c.Relationship && (a.up.Op == OpDelete) == (c.Op == OpDelete) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("revision %d changed %s, which no acknowledged write did", c.Revision, c.Relationship)
				}
				if c.Op == OpTouch {
					model[c.Relationship.String()] = true
				} else {
					delete(model, c.Relationship.String())
				}
			}
			for _, a := range acked {
				r := a.up.Relationship
				has := false
				for _, sub := range direct(t, s.Store, a.rev, r.ResourceType, r.ResourceID, r.Relation) {
					has = has || sub == r.Subject().String()
				}
				if has != (a.up.Op != OpDelete) {
					t.Fatalf("write %v %s acknowledged at revision %d, which says otherwise", a.up.Op, r, a.rev)
				}
			}
			wantHead := start + Revision(len(changes))
			if s.Head() != wantHead {
				t.Fatalf("head %d, want %d", s.Head(), wantHead)
			}
			if got := allDocs(t, s.Store); !reflect.DeepEqual(got, keys(model)) {
				t.Fatalf("store:\n%v\nacknowledged:\n%v", got, keys(model))
			}
			s.close(t)
			s = openDiskStore(t, dir, nil)
			if got := allDocs(t, s.Store); s.Head() != wantHead || !reflect.DeepEqual(got, keys(model)) {
				t.Fatalf("after a restart, head %d:\n%v\nwant head %d:\n%v", s.Head(), got, wantHead, keys(model))
			}
		})
	}
}

// BenchmarkWriteParallelStorage measures relationship writes through
// Write on a disk store that fsyncs every commit, from many writers at
// once.
func BenchmarkWriteParallelStorage(b *testing.B) {
	for _, par := range []int{1, 4, 16, 64} {
		b.Run(fmt.Sprintf("par=%d", par), func(b *testing.B) {
			s := openDiskStore(b, b.TempDir(), nil)
			withSchema(b, s.Store)
			before := s.logStats()
			var n sync.Mutex
			next := 0
			b.SetParallelism(par)
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					n.Lock()
					i := next
					next++
					n.Unlock()
					r := Relationship{ResourceType: "doc", ResourceID: fmt.Sprintf("d%d", i), Relation: "viewer", SubjectType: "user", SubjectID: "u"}
					if _, err := s.Write([]Update{{Op: OpTouch, Relationship: r}}, nil); err != nil {
						b.Error(err)
						return
					}
				}
			})
			b.StopTimer()
			st := s.logStats()
			b.ReportMetric(float64(st.Syncs-before.Syncs)/float64(b.N), "fsyncs/write")
		})
	}
}
