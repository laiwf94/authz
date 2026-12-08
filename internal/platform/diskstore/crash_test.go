package diskstore

import (
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/platform/segment"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// The crash tests below record the store's directory at every file
// operation of a flush or a compaction (creating a file, renaming,
// removing and syncing the directory), then open every directory a crash
// can leave behind and check that nothing acknowledged is lost:
//
//   - a process crash at each of those points, and with each temporary
//     file (segment or manifest) cut at every byte it may have reached;
//   - a power loss at each of those points: the files' contents are as
//     written (segments and manifests are fsynced before they are
//     renamed, commits before they return), but every directory entry
//     changed since the last directory sync may independently be as it
//     was then or as it is now.
//
// Each directory must open with the same head, minimum revision, state
// at every readable revision and change history as the store had, with
// no temporary file left, the segments on disk exactly those the
// manifest names and the levels in shape; a directory a crash left at an
// operation boundary must then take a commit, a flush and a full
// compaction and open again.

// dirState is a directory's regular files and their contents.
type dirState map[string]string

func readState(t testing.TB, dir string) dirState {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := dirState{}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		st[e.Name()] = string(b)
	}
	return st
}

func (st dirState) clone() dirState {
	c := make(dirState, len(st))
	for k, v := range st {
		c[k] = v
	}
	return c
}

func (st dirState) names() []string {
	names := make([]string, 0, len(st))
	for k := range st {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

func (st dirState) hash() [32]byte {
	h := sha256.New()
	for _, k := range st.names() {
		fmt.Fprintf(h, "%d:%s%d:", len(k), k, len(st[k]))
		h.Write([]byte(st[k]))
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func (st dirState) write(t testing.TB, dir string) {
	t.Helper()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for k, v := range st {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// tracePoint is the directory just before or after one file operation.
type tracePoint struct {
	op    string
	state dirState
	// synced is set just after a directory sync: every entry in state is
	// durable.
	synced bool
	// writing names the temporary file about to be renamed; its content
	// in state is complete, and a crash may have cut it anywhere.
	writing string
}

// tracer swaps the package's file hooks for ones that record the
// directory at every operation.
type tracer struct {
	t      testing.TB
	dir    string
	mu     sync.Mutex
	start  dirState
	points []tracePoint
}

func startTrace(t testing.TB, dir string) *tracer {
	tr := &tracer{t: t, dir: dir, start: readState(t, dir)}
	oc, om, or, orm, osync := createFile, createManifest, renameFile, removeFile, syncDir
	restore := func() {
		createFile, createManifest, renameFile, removeFile, syncDir = oc, om, or, orm, osync
	}
	t.Cleanup(restore)
	create := func(orig func(string) (*os.File, error)) func(string) (*os.File, error) {
		return func(path string) (*os.File, error) {
			tr.record("before create "+filepath.Base(path), false, "")
			f, err := orig(path)
			tr.record("after create "+filepath.Base(path), false, "")
			return f, err
		}
	}
	createFile, createManifest = create(oc), create(om)
	renameFile = func(from, to string) error {
		tr.record("before rename "+filepath.Base(from), false, filepath.Base(from))
		err := or(from, to)
		tr.record("after rename "+filepath.Base(from), false, "")
		return err
	}
	removeFile = func(path string) error {
		tr.record("before remove "+filepath.Base(path), false, "")
		err := orm(path)
		tr.record("after remove "+filepath.Base(path), false, "")
		return err
	}
	syncDir = func(dir string) error {
		tr.record("before sync", false, "")
		err := osync(dir)
		tr.record("after sync", err == nil, "")
		return err
	}
	return tr
}

func (tr *tracer) record(op string, synced bool, writing string) {
	st := readState(tr.t, tr.dir)
	tr.mu.Lock()
	tr.points = append(tr.points, tracePoint{op: op, state: st, synced: synced, writing: writing})
	tr.mu.Unlock()
}

// crashState is one directory a crash may leave.
type crashState struct {
	name  string
	state dirState
	// boundary is set for a crash between two operations.
	boundary bool
}

// maxPending bounds the directory entries a power loss varies at once.
const maxPending = 10

// states returns every distinct directory a crash during the trace may
// leave, ending with the directory after it.
func (tr *tracer) states() []crashState {
	tr.mu.Lock()
	points := append([]tracePoint{{op: "start", state: tr.start, synced: true}}, tr.points...)
	tr.mu.Unlock()
	points = append(points, tracePoint{op: "end", state: readState(tr.t, tr.dir)})

	seen := map[[32]byte]bool{}
	var out []crashState
	add := func(name string, st dirState, boundary bool) {
		h := st.hash()
		if !seen[h] {
			seen[h] = true
			out = append(out, crashState{name: name, state: st, boundary: boundary})
		}
	}
	durable := tr.start
	for i, p := range points {
		if p.synced {
			durable = p.state
		}
		name := fmt.Sprintf("%d %s", i, p.op)
		add("crash at "+name, p.state, true)
		if p.writing != "" {
			full := p.state[p.writing]
			for n := 0; n < len(full); n++ {
				st := p.state.clone()
				st[p.writing] = full[:n]
				add(fmt.Sprintf("crash at %s with %s cut at %d of %d bytes", name, p.writing, n, len(full)), st, false)
			}
		}
		var pending []string
		for _, k := range unionNames(durable, p.state) {
			if dv, dok := durable[k]; !dok || dv != p.state[k] {
				pending = append(pending, k)
			} else if _, ok := p.state[k]; !ok {
				pending = append(pending, k)
			}
		}
		if len(pending) > maxPending {
			tr.t.Fatalf("%s: %d directory entries changed since the last sync", name, len(pending))
		}
		for mask := 1; mask < 1<<len(pending); mask++ {
			st := p.state.clone()
			var undone []string
			for j, k := range pending {
				if mask&(1<<j) == 0 {
					continue
				}
				undone = append(undone, k)
				if v, ok := durable[k]; ok {
					st[k] = v
				} else {
					delete(st, k)
				}
			}
			add(fmt.Sprintf("power loss at %s, undoing %v", name, undone), st, true)
		}
	}
	return out
}

func unionNames(a, b dirState) []string {
	var names []string
	for k := range a {
		names = append(names, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	return names
}

// crashWant is what every recovered directory must hold.
type crashWant struct {
	head, min storage.Revision
	revs      map[storage.Revision]string
	changes   string
}

func wantOf(t testing.TB, s *Store) crashWant {
	t.Helper()
	w := crashWant{head: s.Head(), min: s.MinRevision(), revs: map[storage.Revision]string{}}
	for rev := w.min; rev <= w.head; rev++ {
		w.revs[rev] = dump(t, s, rev)
	}
	chs, err := s.Changes(w.min, int(w.head-w.min)+1)
	if err != nil {
		t.Fatal(err)
	}
	w.changes = fmt.Sprint(chs)
	return w
}

func (w crashWant) check(s *Store) error {
	if s.Head() != w.head || s.MinRevision() != w.min {
		return fmt.Errorf("head %d, min %d; want %d, %d", s.Head(), s.MinRevision(), w.head, w.min)
	}
	for rev := w.min; rev <= w.head; rev++ {
		r, err := s.Snapshot(rev)
		if err != nil {
			return fmt.Errorf("Snapshot(%d): %w", rev, err)
		}
		var sb strings.Builder
		if err := r.Scan(storage.All, func(it storage.Item) bool {
			fmt.Fprintf(&sb, "%s=%s@%d ", it.Key, it.Value, it.ModRevision)
			return true
		}); err != nil {
			return fmt.Errorf("Scan at %d: %w", rev, err)
		}
		if got := sb.String(); got != w.revs[rev] {
			return fmt.Errorf("revision %d:\n got %s\nwant %s", rev, got, w.revs[rev])
		}
	}
	chs, err := s.Changes(w.min, int(w.head-w.min)+1)
	if err != nil {
		return fmt.Errorf("Changes: %w", err)
	}
	if got := fmt.Sprint(chs); got != w.changes {
		return fmt.Errorf("Changes:\n got %s\nwant %s", got, w.changes)
	}
	return nil
}

// checkFiles checks that dir holds no temporary file and exactly the
// segments s's manifest names.
func checkFiles(t testing.TB, s *Store, dir string) error {
	named := map[uint64]bool{}
	s.manMu.Lock()
	for _, f := range s.man.files {
		named[f.seq] = true
	}
	s.manMu.Unlock()
	st := readState(t, dir)
	for _, k := range st.names() {
		if strings.HasSuffix(k, ".tmp") {
			return fmt.Errorf("temporary file %s left", k)
		}
	}
	onDisk := seqs(t, dir, "seg")
	for _, seq := range onDisk {
		if !named[seq] {
			return fmt.Errorf("segment %d is not in the manifest", seq)
		}
	}
	if len(onDisk) != len(named) {
		return fmt.Errorf("segments %v on disk, manifest names %d", onDisk, len(named))
	}
	return nil
}

// recover opens c's directory in work and checks it against w; for a
// crash between operations it then commits, flushes, compacts and opens
// the directory once more.
func recoverCrash(t *testing.T, work string, opts Options, c crashState, w crashWant) {
	t.Helper()
	c.state.write(t, work)
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("%s (files %v): %s", c.name, c.state.names(), fmt.Sprintf(format, args...))
	}
	s, err := Open(work, opts)
	if err != nil {
		fail("Open: %v", err)
	}
	defer func() { s.Close() }()
	if err := w.check(s); err != nil {
		fail("%v", err)
	}
	if err := checkFiles(t, s, work); err != nil {
		fail("%v", err)
	}
	checkShape(t, s)
	if !c.boundary {
		return
	}
	rev := commit(t, s, "after", "crash")
	if err := s.Flush(); err != nil {
		fail("Flush after recovery: %v", err)
	}
	if err := s.CompactAll(); err != nil {
		fail("CompactAll after recovery: %v", err)
	}
	head := dump(t, s, rev)
	if err := s.Close(); err != nil {
		fail("Close: %v", err)
	}
	if s, err = Open(work, opts); err != nil {
		fail("Open after recovery: %v", err)
	}
	if s.Head() != rev || dump(t, s, rev) != head {
		fail("after recovery: head %d %q, want %d %q", s.Head(), dump(t, s, s.Head()), rev, head)
	}
	if err := checkFiles(t, s, work); err != nil {
		fail("after recovery: %v", err)
	}
	checkShape(t, s)
}

// crashOpts keeps segments small, so the byte-level states stay few
// enough to open each one, and lets the tests pick compactions.
var crashOpts = Options{
	DisableAutoCompaction: true,
	Segment:               segment.Options{BlockSize: 256, RestartInterval: 4},
	L0Trigger:             3,
	TargetFileSize:        1500,
	BaseLevelSize:         8 << 10,
	LevelMultiplier:       2,
	MaxLevels:             3,
}

// load commits n random batches over 40 keys, a quarter of their
// mutations deletions.
func load(t testing.TB, s *Store, rnd *rand.Rand, n int) {
	t.Helper()
	for ; n > 0; n-- {
		var b storage.Batch
		for m := 1 + rnd.Intn(4); m > 0; m-- {
			key := []byte(fmt.Sprintf("key%02d", rnd.Intn(40)))
			if rnd.Intn(4) == 0 {
				b.Delete(key)
			} else {
				b.Put(key, []byte(strings.Repeat(string(rune('a'+rnd.Intn(26))), rnd.Intn(24))))
			}
		}
		if _, err := s.Commit(&b); err != nil {
			t.Fatal(err)
		}
	}
}

func mustFlush(t testing.TB, s *Store) {
	t.Helper()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
}

// compactBack makes the minimum revision back revisions below the head,
// then commits a batch, so the log record of the minimum is synced.
func compactBack(t testing.TB, s *Store, rnd *rand.Rand, back storage.Revision) {
	t.Helper()
	if err := s.Compact(s.Head() - back); err != nil {
		t.Fatal(err)
	}
	load(t, s, rnd, 1)
}

func mustCompactOnce(t testing.TB, s *Store) {
	t.Helper()
	did, err := s.compactOnce()
	if err != nil || !did {
		t.Fatalf("compactOnce = %v, %v", did, err)
	}
}

// twoLevels flushes and compacts until level 2 holds segments and the
// next compaction merges a level-1 segment into the level-2 segments it
// overlaps.
func twoLevels(t testing.TB, s *Store, rnd *rand.Rand) {
	t.Helper()
	for i := 0; i < 100; i++ {
		load(t, s, rnd, 4)
		mustFlush(t, s)
		for c := pickPlan(s); c != nil; c = pickPlan(s) {
			if c.out == 2 && !c.move && len(c.inputs) == 2 {
				return
			}
			mustCompactOnce(t, s)
		}
	}
	t.Fatalf("no level-1 merge into level 2: %+v", s.Stats().Levels)
}

// TestCrashAtEveryByte runs a flush and each kind of compaction under the
// tracer and recovers every directory a crash during it may leave.
func TestCrashAtEveryByte(t *testing.T) {
	type scenario struct {
		opts  func(Options) Options
		setup func(t *testing.T, s *Store, rnd *rand.Rand)
		// plan checks what the operation is about to do.
		plan func(t *testing.T, c *compaction)
		run  func(t testing.TB, s *Store)
	}
	scenarios := map[string]scenario{
		// A flush of a memtable holding deletions and a moved minimum
		// revision, over a level-0 and a level-1 segment.
		"Flush": {
			setup: func(t *testing.T, s *Store, rnd *rand.Rand) {
				load(t, s, rnd, 10)
				mustFlush(t, s)
				if err := s.CompactAll(); err != nil {
					t.Fatal(err)
				}
				load(t, s, rnd, 6)
				mustFlush(t, s)
				load(t, s, rnd, 20)
				compactBack(t, s, rnd, 4)
			},
			run: mustFlush,
		},
		// Level 0 at L0Trigger merged into the level-1 segments it
		// overlaps, collecting garbage, into several outputs.
		"Level0": {
			setup: func(t *testing.T, s *Store, rnd *rand.Rand) {
				load(t, s, rnd, 12)
				mustFlush(t, s)
				if err := s.CompactAll(); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 3; i++ {
					load(t, s, rnd, 5)
					if i == 2 {
						compactBack(t, s, rnd, 6)
					}
					mustFlush(t, s)
				}
				load(t, s, rnd, 2)
			},
			plan: func(t *testing.T, c *compaction) {
				if c.out != 1 || c.move || len(c.inputs) != 2 || len(c.inputs[0]) != 3 {
					t.Fatalf("plan: out %d, move %v, inputs %d", c.out, c.move, len(c.inputs))
				}
			},
			run: mustCompactOnce,
		},
		// A level-1 segment over its size merged into the level-2
		// segments it overlaps.
		"Level1": {
			opts: func(o Options) Options { o.BaseLevelSize = 1 << 10; return o },
			setup: func(t *testing.T, s *Store, rnd *rand.Rand) {
				twoLevels(t, s, rnd)
				compactBack(t, s, rnd, 5)
			},
			plan: func(t *testing.T, c *compaction) {
				if c.out != 2 || c.move || len(c.inputs) != 2 || len(c.inputs[0]) != 1 {
					t.Fatalf("plan: out %d, move %v, inputs %d", c.out, c.move, len(c.inputs))
				}
			},
			run: mustCompactOnce,
		},
		// A lone segment moved down by the manifest alone.
		"Move": {
			opts: func(o Options) Options { o.BaseLevelSize, o.TargetFileSize = 1, 1; return o },
			setup: func(t *testing.T, s *Store, rnd *rand.Rand) {
				commit(t, s, "a", "1")
				mustFlush(t, s)
				commit(t, s, "a", "2")
				mustFlush(t, s)
				commit(t, s, "a", "3")
				mustFlush(t, s)
				mustCompactOnce(t, s) // level 0 into level 1
				load(t, s, rnd, 3)
			},
			plan: func(t *testing.T, c *compaction) {
				if !c.move || c.out != 2 {
					t.Fatalf("plan: out %d, move %v", c.out, c.move)
				}
			},
			run: mustCompactOnce,
		},
		// Every level merged into the lowest one.
		"CompactAll": {
			opts: func(o Options) Options { o.BaseLevelSize = 1 << 10; return o },
			setup: func(t *testing.T, s *Store, rnd *rand.Rand) {
				twoLevels(t, s, rnd)
				for i := 0; i < 2; i++ {
					load(t, s, rnd, 4)
					mustFlush(t, s)
				}
				compactBack(t, s, rnd, 7)
			},
			run: func(t testing.TB, s *Store) {
				if err := s.CompactAll(); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for name, sc := range scenarios {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			opts := crashOpts
			if sc.opts != nil {
				opts = sc.opts(opts)
			}
			s := mustOpen(t, dir, opts)
			defer func() { s.Close() }()
			sc.setup(t, s, rand.New(rand.NewSource(int64(len(name)))))
			if sc.plan != nil {
				c := pickPlan(s)
				if c == nil {
					t.Fatal("no compaction planned")
				}
				sc.plan(t, c)
			}
			w := wantOf(t, s)
			tr := startTrace(t, dir)
			sc.run(t, s)
			states := tr.states()
			if err := w.check(s); err != nil {
				t.Fatalf("the store after the operation: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			var cuts, boundaries int
			for _, c := range states {
				if c.boundary {
					boundaries++
				} else {
					cuts++
				}
			}
			t.Logf("%d file operations, %d directories at operation boundaries, %d with a file cut short", len(tr.points), boundaries, cuts)
			if name != "Move" && cuts == 0 {
				t.Fatal("no file was written")
			}
			work := filepath.Join(t.TempDir(), "w")
			for _, c := range states {
				recoverCrash(t, work, opts, c, w)
			}
		})
	}
}
