package store

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// gatedWAL is a log file whose fsyncs a test can hold and fail: while
// hold is set, an fsync blocks until the test sends it the error to
// return (nil to succeed).
type gatedWAL struct {
	mu      sync.Mutex
	hold    bool
	held    chan chan error // an fsync waiting for its outcome
	syncs   int
	writes  int
	failAll error // every write fails with it, while set
}

type gatedFile struct {
	*os.File
	g *gatedWAL
}

func newGatedWAL() *gatedWAL { return &gatedWAL{held: make(chan chan error)} }

func (g *gatedWAL) open(path string, flag int) (wal.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	return &gatedFile{File: f, g: g}, nil
}

func (g *gatedWAL) setHold(v bool) {
	g.mu.Lock()
	g.hold = v
	g.mu.Unlock()
}

func (f *gatedFile) Write(b []byte) (int, error) {
	f.g.mu.Lock()
	f.g.writes++
	fail := f.g.failAll
	f.g.mu.Unlock()
	if fail != nil {
		return 0, fail
	}
	return f.File.Write(b)
}

func (f *gatedFile) Sync() error {
	f.g.mu.Lock()
	f.g.syncs++
	hold := f.g.hold
	f.g.mu.Unlock()
	if hold {
		ch := make(chan error)
		f.g.held <- ch
		if err := <-ch; err != nil {
			return err
		}
	}
	return f.File.Sync()
}

// openGated opens a store with a schema in dir on a gated log.
func openGated(t *testing.T, dir string) (*Store, *gatedWAL) {
	t.Helper()
	g := newGatedWAL()
	walOptions.OpenFile = g.open
	t.Cleanup(func() { walOptions.OpenFile = nil })
	s := newStore(t, dir)
	withSchema(t, s)
	return s, g
}

// inflightCount is the number of writes queued on the log and not yet
// published.
func inflightCount(s *Store) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.inflight)
}

// waitFor polls cond until it holds or a few seconds pass.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

type writeResult struct {
	rev Revision
	err error
}

func goWrite(s *Store, ups []Update, pre []Precondition) chan writeResult {
	ch := make(chan writeResult, 1)
	go func() {
		rev, err := s.Write(ups, pre)
		ch <- writeResult{rev, err}
	}()
	return ch
}

func touch(t *testing.T, rel string) []Update {
	return []Update{{Op: OpTouch, Relationship: mustRel(t, rel)}}
}

// TestWritesShareFsyncs holds the fsync of one write while 16 more
// arrive: they must be numbered and queued meanwhile, stay invisible to
// reads, and reach the disk together with one write and one fsync. Every
// write is published in revision order and survives a restart.
func TestWritesShareFsyncs(t *testing.T) {
	dir := t.TempDir()
	s, g := openGated(t, dir)
	head := s.Head()
	before := s.wal.f.Stats()

	g.setHold(true)
	first := goWrite(s, touch(t, "doc:first#viewer@user:a"), nil)
	gate := <-g.held // the first write is in its fsync
	var rest []chan writeResult
	for i := range 16 {
		rest = append(rest, goWrite(s, touch(t, fmt.Sprintf("doc:d%d#viewer@user:a", i)), nil))
	}
	waitFor(t, "16 writes queued behind the held fsync", func() bool { return inflightCount(s) == 17 })
	if s.Head() != head {
		t.Fatalf("head moved to %d before anything was on disk", s.Head())
	}
	if got := allDocs(t, s); len(got) != 0 {
		t.Fatalf("reads see writes not yet on disk: %v", got)
	}
	g.setHold(false)
	gate <- nil

	revs := map[Revision]bool{}
	for _, ch := range append([]chan writeResult{first}, rest...) {
		r := <-ch
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.rev <= head || r.rev > head+17 || revs[r.rev] {
			t.Fatalf("write got revision %d (head was %d, seen %v)", r.rev, head, revs)
		}
		revs[r.rev] = true
		if s.Head() < r.rev {
			t.Fatalf("write returned revision %d before the head (%d) reached it", r.rev, s.Head())
		}
	}
	after := s.wal.f.Stats()
	if groups, syncs := after.Groups-before.Groups, after.Syncs-before.Syncs; groups != 2 || syncs != 2 {
		t.Fatalf("17 writes took %d groups and %d fsyncs, want 2 and 2", groups, syncs)
	}
	if s.Head() != head+17 || inflightCount(s) != 0 {
		t.Fatalf("head %d with %d in flight, want %d and none", s.Head(), inflightCount(s), head+17)
	}
	changes, err := s.Changes(head, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range changes {
		if c.Revision != head+Revision(i)+1 {
			t.Fatalf("change %d has revision %d", i, c.Revision)
		}
	}
	want := dump(t, s)
	s.Close()
	s = newStore(t, dir)
	if got := dump(t, s); got != want || s.Head() != head+17 {
		t.Fatalf("after a restart, head %d:\n%s\nwant head %d:\n%s", s.Head(), got, head+17, want)
	}
}

// TestJudgedAfterInflightWrites checks that a write is judged after the
// writes in flight before it, not after the head: a precondition on an
// in-flight relationship holds, and a create of one conflicts, but only
// once the write it conflicts with is on disk.
func TestJudgedAfterInflightWrites(t *testing.T) {
	s, g := openGated(t, t.TempDir())
	g.setHold(true)
	first := goWrite(s, touch(t, "doc:a#owner@user:alice"), nil)
	gate := <-g.held
	owner := Filter{ResourceType: "doc", ResourceID: "a", Relation: "owner", SubjectType: "user", SubjectID: "alice"}
	guarded := goWrite(s, touch(t, "doc:a#viewer@user:bob"), []Precondition{{MustExist: true, Filter: owner}})
	waitFor(t, "the guarded write queued", func() bool { return inflightCount(s) == 2 })
	conflict := goWrite(s, []Update{{Op: OpCreate, Relationship: mustRel(t, "doc:a#owner@user:alice")}}, nil)
	noop := goWrite(s, touch(t, "doc:a#owner@user:alice"), nil)
	time.Sleep(20 * time.Millisecond)
	select {
	case r := <-conflict:
		t.Fatalf("a conflict judged on a write not yet on disk was answered: %v", r.err)
	case r := <-noop:
		t.Fatalf("a no-op judged on a write not yet on disk was answered: %v", r)
	default:
	}
	g.setHold(false)
	gate <- nil
	r1, r2 := <-first, <-guarded
	if r1.err != nil || r2.err != nil || r2.rev != r1.rev+1 {
		t.Fatalf("first %+v, guarded %+v", r1, r2)
	}
	if r := <-conflict; !errors.Is(r.err, ErrConflict) {
		t.Fatalf("create of an in-flight relationship: %v, want ErrConflict", r.err)
	}
	if r := <-noop; r.err != nil || r.rev < r2.rev {
		t.Fatalf("touch of an in-flight relationship: %+v, want no error at revision %d or later", r, r2.rev)
	}
	if got := allDocs(t, s); !reflect.DeepEqual(got, []string{"doc:a#owner@user:alice", "doc:a#viewer@user:bob"}) {
		t.Fatal(got)
	}
}

// TestFailedGroupTakesBackInflightWrites fails the fsync of a group while
// more writes are queued behind it, some of them depending on it: they
// must all fail, leave the index, the head, the expiry count and the log
// as they were, and the next write must take the failed revision. A
// no-op judged on a failed write is judged again and commits.
func TestFailedGroupTakesBackInflightWrites(t *testing.T) {
	dir := t.TempDir()
	s, g := openGated(t, dir)
	write(t, s, OpTouch, "doc:keep#viewer@user:a", "doc:gone#viewer@user:a")
	head, docs := s.Head(), allDocs(t, s)
	s.mu.RLock()
	expiring := s.expiring
	s.mu.RUnlock()

	g.setHold(true)
	first := goWrite(s, touch(t, "doc:x#viewer@user:a"), nil)
	gate := <-g.held
	exp := time.Now().Add(time.Hour)
	queued := []chan writeResult{
		goWrite(s, []Update{{Op: OpTouch, Relationship: mustRel(t, "doc:keep#viewer@user:a"), ExpiresAt: exp}}, nil),
		goWrite(s, []Update{{Op: OpDelete, Relationship: mustRel(t, "doc:gone#viewer@user:a")}}, nil),
		goWrite(s, []Update{{Op: OpDelete, Relationship: mustRel(t, "doc:x#viewer@user:a")}}, nil),
	}
	waitFor(t, "three writes queued", func() bool { return inflightCount(s) == 4 })
	// Judged as changing nothing, because doc:x is in flight.
	noop := goWrite(s, []Update{{Op: OpDelete, Relationship: mustRel(t, "doc:y#viewer@user:a")}, {Op: OpTouch, Relationship: mustRel(t, "doc:keep#viewer@user:a"), ExpiresAt: exp}}, nil)
	time.Sleep(20 * time.Millisecond)
	g.setHold(false)
	gate <- syscall.EIO

	if r := <-first; !errors.Is(r.err, ErrUnavailable) || errors.Is(r.err, wal.ErrAborted) {
		t.Fatalf("write in the failed group: %v, want ErrUnavailable", r.err)
	}
	for i, ch := range queued {
		if r := <-ch; !errors.Is(r.err, ErrUnavailable) || !errors.Is(r.err, wal.ErrAborted) {
			t.Fatalf("write %d queued behind the failed group: %v, want ErrUnavailable and wal.ErrAborted", i, r.err)
		}
	}
	r := <-noop
	if r.err != nil || r.rev != head+1 {
		t.Fatalf("no-op judged on a failed write: %+v, want it judged again and committed at %d", r, head+1)
	}
	s.mu.RLock()
	expiringNow, inflight := s.expiring, len(s.inflight)
	s.mu.RUnlock()
	if expiringNow != expiring+1 || inflight != 0 {
		t.Fatalf("expiring %d with %d in flight, want %d and none", expiringNow, inflight, expiring+1)
	}
	if got := allDocs(t, s); !reflect.DeepEqual(got, docs) {
		t.Fatalf("store after the failed group:\n%v\nwant\n%v", got, docs)
	}
	rev := write(t, s, OpTouch, "doc:z#viewer@user:a")
	if rev != head+2 {
		t.Fatalf("next write got %d, want %d", rev, head+2)
	}
	want := dump(t, s)
	s.Close()
	s = newStore(t, dir)
	if got := dump(t, s); got != want || s.Head() != rev {
		t.Fatalf("after a restart, head %d:\n%s\nwant head %d:\n%s", s.Head(), got, rev, want)
	}
}

// TestSchemaWriteWaitsForInflightWrites checks that a schema change waits
// until the writes in flight are on disk and is judged against them.
func TestSchemaWriteWaitsForInflightWrites(t *testing.T) {
	s, g := openGated(t, t.TempDir())
	g.setHold(true)
	first := goWrite(s, touch(t, "doc:a#viewer@user:*"), nil)
	gate := <-g.held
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
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.barrier != nil
	})
	// A write arriving now waits for the schema write, not queued.
	later := goWrite(s, touch(t, "doc:b#viewer@user:bob"), nil)
	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-narrower:
		t.Fatalf("schema write answered with a write in flight: %v", err)
	default:
	}
	if n := inflightCount(s); n != 1 {
		t.Fatalf("%d writes in flight while a schema write waits, want only the first", n)
	}
	g.setHold(false)
	gate <- nil
	if r := <-first; r.err != nil {
		t.Fatal(r.err)
	}
	if err := <-narrower; !errors.Is(err, ErrPrecondition) {
		t.Fatalf("schema that breaks the in-flight relationship: %v, want ErrPrecondition", err)
	}
	if r := <-later; r.err != nil || r.rev != s.Head() {
		t.Fatalf("write held behind the schema write: %+v, head %d", r, s.Head())
	}
}

// TestConcurrentWritesUnderFaults runs 16 writers against a log whose
// writes and fsyncs fail at random. Some writers touch relationships of
// their own, others race to create the same ones. The store must end up
// with exactly the acknowledged writes at consecutive revisions, no
// create acknowledged twice, and the same after a restart.
func TestConcurrentWritesUnderFaults(t *testing.T) {
	for seed := int64(1); seed <= 3; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			dir := t.TempDir()
			fw := &randomFaults{rnd: rand.New(rand.NewSource(seed)), p: 0.15}
			walOptions.OpenFile = fw.open
			defer func() { walOptions.OpenFile = nil }()
			s, err := Open(Options{Dir: dir})
			if err != nil {
				t.Fatal(err)
			}
			fw.on(false)
			withSchema(t, s)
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
						if w%4 == 0 {
							up = Update{Op: OpCreate, Relationship: mustRel(t, fmt.Sprintf("doc:once%d#viewer@user:u", i))}
						} else {
							op := OpTouch
							if i%3 == 2 {
								op = OpDelete
							}
							up = Update{Op: op, Relationship: mustRel(t, fmt.Sprintf("doc:w%d#viewer@user:u%d", w, i%4))}
						}
						rev, err := s.Write([]Update{up}, nil)
						switch {
						case err == nil:
							mu.Lock()
							if up.Op == OpCreate {
								created[up.Relationship.String()]++
							}
							acked = append(acked, ack{rev, up})
							mu.Unlock()
						case errors.Is(err, ErrUnavailable), errors.Is(err, ErrConflict):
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
			// Every revision after start holds one change, made by an
			// acknowledged write; every other acknowledged write changed
			// nothing, so the store at its revision already said so.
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
				subjects := direct(t, s, a.rev, r.ResourceType, r.ResourceID, r.Relation)
				has := false
				for _, sub := range subjects {
					has = has || sub == r.Subject().String()
				}
				if has != (a.up.Op != OpDelete) {
					t.Fatalf("write %v %s acknowledged at revision %d, which says otherwise", a.up.Op, r, a.rev)
				}
			}
			revs := changes
			wantHead := start + Revision(len(revs))
			if s.Head() != wantHead {
				t.Fatalf("head %d, want %d", s.Head(), wantHead)
			}
			if got := allDocs(t, s); !reflect.DeepEqual(got, keys(model)) {
				t.Fatalf("store:\n%v\nacknowledged:\n%v", got, keys(model))
			}
			s.Close()
			s = newStore(t, dir)
			if got := allDocs(t, s); s.Head() != wantHead || !reflect.DeepEqual(got, keys(model)) {
				t.Fatalf("after a restart, head %d:\n%v\nwant head %d:\n%v", s.Head(), got, wantHead, keys(model))
			}
		})
	}
}

// randomFaults fails a share p of a log's writes (half of them torn
// halfway) and fsyncs, while on.
type randomFaults struct {
	mu     sync.Mutex
	rnd    *rand.Rand
	p      float64
	active bool
	faults int
}

type randomFile struct {
	*os.File
	r *randomFaults
}

func (r *randomFaults) open(path string, flag int) (wal.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	return &randomFile{File: f, r: r}, nil
}

func (r *randomFaults) on(v bool) {
	r.mu.Lock()
	r.active = v
	r.mu.Unlock()
}

func (r *randomFaults) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.faults
}

// fire reports whether to fail this operation, and whether to tear it.
func (r *randomFaults) fire() (bool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active || r.rnd.Float64() >= r.p {
		return false, false
	}
	r.faults++
	return true, r.rnd.Intn(2) == 0
}

func (f *randomFile) Write(b []byte) (int, error) {
	fail, torn := f.r.fire()
	if !fail {
		return f.File.Write(b)
	}
	if torn {
		n, _ := f.File.Write(b[:len(b)/2])
		return n, syscall.EIO
	}
	return 0, syscall.ENOSPC
}

func (f *randomFile) Sync() error {
	if fail, _ := f.r.fire(); fail {
		return syscall.EIO
	}
	return f.File.Sync()
}

// BenchmarkWriteParallel measures relationship writes through Write on a
// log that fsyncs every write, from many writers at once.
func BenchmarkWriteParallel(b *testing.B) {
	for _, par := range []int{1, 4, 16, 64} {
		b.Run(fmt.Sprintf("par=%d", par), func(b *testing.B) {
			s := newStore(b, b.TempDir())
			withSchema(b, s)
			before := s.wal.f.Stats()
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
			st := s.wal.f.Stats()
			b.ReportMetric(float64(st.Syncs-before.Syncs)/float64(b.N), "fsyncs/write")
		})
	}
}
