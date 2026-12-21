package diskstore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/segment"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/storetest"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// compacting makes every flush a level-0 segment, compacts level 0 at two
// segments and keeps levels tiny, so a few hundred commits reach level 3.
var compacting = Options{
	MemtableSize:    1 << 10,
	Segment:         segment.Options{BlockSize: 128, RestartInterval: 4},
	L0Trigger:       2,
	L0Stop:          4,
	TargetFileSize:  512,
	BaseLevelSize:   2 << 10,
	LevelMultiplier: 2,
	MaxLevels:       3,
}

func TestSuiteCompacting(t *testing.T) {
	storetest.Run(t, factory(compacting))
	t.Run("EveryCommit", func(t *testing.T) {
		o := compacting
		o.MemtableSize = 1
		storetest.Run(t, factory(o))
	})
}

// checkShape checks the invariants of the current version: level 0 holds
// runs of revisions newest first, each lower level is sorted with
// disjoint key ranges and older than level 0, and the manifest names
// exactly the version's segments.
func checkShape(t *testing.T, s *Store) {
	t.Helper()
	s.manMu.Lock()
	defer s.manMu.Unlock()
	s.mu.RLock()
	v := s.cur
	man := s.man
	s.mu.RUnlock()
	for i := 1; i < len(v.l0); i++ {
		if v.l0[i].info.MaxRev+1 != v.l0[i-1].info.MinRev {
			t.Fatalf("level 0 segments %d and %d are not consecutive", v.l0[i].seq, v.l0[i-1].seq)
		}
	}
	named := map[uint64]int{}
	for _, f := range man.files {
		named[f.seq] = f.level
	}
	for _, t0 := range v.l0 {
		if l, ok := named[t0.seq]; !ok || l != 0 {
			t.Fatalf("segment %d of level 0 is in the manifest at %d, %v", t0.seq, l, ok)
		}
	}
	n := len(v.l0)
	for i, lv := range v.levels {
		for j, tb := range lv {
			n++
			if l, ok := named[tb.seq]; !ok || l != i+1 {
				t.Fatalf("segment %d of level %d is in the manifest at %d, %v", tb.seq, i+1, l, ok)
			}
			if j > 0 && bytes.Compare(lv[j-1].info.Largest, tb.info.Smallest) >= 0 {
				t.Fatalf("level %d: segments %d and %d overlap", i+1, lv[j-1].seq, tb.seq)
			}
			if len(v.l0) > 0 && tb.info.MaxRev >= v.l0[len(v.l0)-1].info.MinRev {
				t.Fatalf("level %d segment %d is newer than level 0", i+1, tb.seq)
			}
		}
	}
	if n != len(man.files) {
		t.Fatalf("version has %d segments, manifest %d", n, len(man.files))
	}
}

// waitCompacted waits until every memtable is flushed and the compactor
// has nothing left to do.
func waitCompacted(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s.compactMu.Lock()
		s.mu.RLock()
		c := s.pick(s.cur, s.minRev)
		s.mu.RUnlock()
		s.compactMu.Unlock()
		if c == nil {
			return
		}
		s.kickCompactor()
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("compactions still pending: %+v", s.Stats())
}

// The model test with compactions running underneath, minimum revisions
// moving and restarts: every readable revision, Get, Scan and Changes
// agree with the model, and the levels keep their shape.
func TestModelWithCompaction(t *testing.T) {
	for _, seed := range []int64{1, 2, 3} {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			rnd := rand.New(rand.NewSource(seed))
			dir := t.TempDir()
			s := mustOpen(t, dir, compacting)
			defer func() { s.Close() }()
			m := &modelStore{revs: []map[string]storage.Item{{}}}
			for step := 0; step < 600; step++ {
				var b storage.Batch
				for n := 1 + rnd.Intn(6); n > 0; n-- {
					key := []byte(fmt.Sprintf("k%03d", rnd.Intn(60)))
					if rnd.Intn(4) == 0 {
						b.Delete(key)
					} else {
						b.Put(key, bytes.Repeat([]byte{byte('a' + rnd.Intn(26))}, rnd.Intn(40)))
					}
				}
				if _, err := s.Commit(&b); err != nil {
					t.Fatal(err)
				}
				m.apply(&b)
				switch rnd.Intn(40) {
				case 0:
					if err := s.Flush(); err != nil {
						t.Fatal(err)
					}
				case 1, 2, 3:
					if err := s.Compact(s.Head() - storage.Revision(rnd.Intn(20))); err != nil && !errors.Is(err, storage.ErrFutureRevision) {
						t.Fatal(err)
					}
				case 4:
					if err := s.CompactAll(); err != nil {
						t.Fatal(err)
					}
				case 5:
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					s = mustOpen(t, dir, compacting)
				}
				if step%15 == 0 {
					check(t, s, m, rnd)
					checkShape(t, s)
				}
			}
			waitCompacted(t, s)
			check(t, s, m, rnd)
			checkShape(t, s)
			st := s.Stats()
			if len(st.Levels) < 3 {
				t.Errorf("levels after 600 commits: %+v", st)
			}
			if st.Levels[0].Segments >= compacting.L0Trigger {
				t.Errorf("level 0 not compacted: %+v", st)
			}
		})
	}
}

// liveEntries counts the versions the segments hold.
func liveEntries(s *Store) (entries uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for t := range s.cur.tables() {
		entries += t.info.Entries
	}
	return entries
}

// Compactions drop what no readable revision needs: older versions at or
// below the minimum revision and deletions with nothing under them, and
// keep every version Changes after the minimum revision returns.
func TestCompactionCollectsGarbage(t *testing.T) {
	dir := t.TempDir()
	opts := Options{DisableAutoCompaction: true}
	s := mustOpen(t, dir, opts)
	defer func() { s.Close() }()
	for i := 0; i < 50; i++ {
		commit(t, s, "a", fmt.Sprint(i), "b", fmt.Sprint(i), fmt.Sprintf("gone%02d", i), "x")
		commit(t, s, fmt.Sprintf("gone%02d", i), "-")
		if i%10 == 9 {
			if err := s.Flush(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := liveEntries(s); got != 200 {
		t.Fatalf("entries before: %d", got)
	}
	// Nothing is below the minimum revision yet: everything stays.
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	if got := liveEntries(s); got != 200 {
		t.Fatalf("entries after compacting with nothing to collect: %d", got)
	}
	keep := s.Head() - 4 // revisions 97 to 100 are the last two loops
	wantAt := dump(t, s, keep)
	wantCh, _ := s.Changes(keep, 10)
	if err := s.Compact(keep); err != nil {
		t.Fatal(err)
	}
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	// a and b at 95 (the newest at or below 96), the 8 versions of
	// revisions 97 to 100, and no version of the keys deleted at or
	// before 96: 2 + 8 entries.
	if got := liveEntries(s); got != 10 {
		t.Fatalf("entries after collecting: %d", got)
	}
	if got := dump(t, s, keep); got != wantAt {
		t.Fatalf("revision %d: %q, want %q", keep, got, wantAt)
	}
	if ch, err := s.Changes(keep, 10); err != nil || fmt.Sprint(ch) != fmt.Sprint(wantCh) {
		t.Fatalf("Changes = %v, %v; want %v", ch, err, wantCh)
	}
	st := s.Stats()
	if st.Segments != 1 || st.Compactions != 2 || st.CompactionRead == 0 || st.CompactionWritten == 0 {
		t.Fatalf("stats %+v", st)
	}
	// The collection is in the manifest: a restart keeps the minimum
	// revision even when the logs lost it.
	s.Close()
	for _, seq := range seqs(t, dir, "log") {
		os.Remove(filepath.Join(dir, logName(seq)))
	}
	s = mustOpen(t, dir, opts)
	if s.MinRevision() != keep {
		t.Fatalf("minimum revision after restart %d, want %d", s.MinRevision(), keep)
	}
	if got := dump(t, s, keep); got != wantAt {
		t.Fatalf("revision %d after restart: %q, want %q", keep, got, wantAt)
	}
	// Compacting everything again changes nothing.
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	if got := liveEntries(s); got != 10 {
		t.Fatalf("entries after a second collection: %d", got)
	}
	// Removing the replaced segments took their files.
	if got := seqs(t, dir, "seg"); len(got) != 1 {
		t.Fatalf("segment files %v", got)
	}
}

// A deletion at or below the minimum revision stays while a lower level
// may hold an older version of its key, which it must keep hidden.
func TestCompactionKeepsDeletionsOverLowerLevels(t *testing.T) {
	s := mustOpen(t, t.TempDir(), Options{DisableAutoCompaction: true})
	defer s.Close()
	commit(t, s, "a", "old", "b", "old")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	// Move it to level 2 by hand.
	runPlanned(t, s, 2)
	commit(t, s, "a", "-")
	commit(t, s, "c", "1")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := s.Compact(s.Head()); err != nil {
		t.Fatal(err)
	}
	runPlanned(t, s, 1) // level 0 into level 1, level 2 below it
	if got := dump(t, s, s.Head()); got != "b=old@1 c=1@3 " {
		t.Fatalf("after compacting over level 2: %q", got)
	}
	st := s.Stats()
	if len(st.Levels) != 3 || st.Levels[1].Segments != 1 || st.Levels[2].Segments != 1 {
		t.Fatalf("levels %+v", st.Levels)
	}
	// Merging everything into the bottom drops the deletion and a's old
	// version with it.
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	if got := dump(t, s, s.Head()); got != "b=old@1 c=1@3 " {
		t.Fatalf("after CompactAll: %q", got)
	}
	if got := liveEntries(s); got != 2 {
		t.Fatalf("entries %d", got)
	}
}

// runPlanned compacts every level-0 segment into level out.
func runPlanned(t *testing.T, s *Store, out int) {
	t.Helper()
	s.compactMu.Lock()
	defer s.compactMu.Unlock()
	s.mu.RLock()
	v, gc := s.cur, s.minRev
	v.refs.Add(1)
	s.mu.RUnlock()
	defer v.unref()
	c := &compaction{v: v, out: out, gcRev: gc, inputs: [][]*table{v.l0}, from: []int{0}}
	if out < len(v.levels) {
		c.lower = v.levels[out:]
	}
	if err := s.run(c); err != nil {
		t.Fatal(err)
	}
}

// pickPlan returns what the store would compact next.
func pickPlan(s *Store) *compaction {
	s.compactMu.Lock()
	defer s.compactMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pick(s.cur, s.minRev)
}

// The picker compacts level 0 at L0Trigger, a level over its size into
// the next one round-robin by key, moves a segment that overlaps nothing
// without rewriting it, and leaves the last level alone.
func TestPick(t *testing.T) {
	opts := Options{DisableAutoCompaction: true, L0Trigger: 2, BaseLevelSize: 1, TargetFileSize: 1, MaxLevels: 2}
	s := mustOpen(t, t.TempDir(), opts)
	defer s.Close()
	if c := pickPlan(s); c != nil {
		t.Fatalf("empty store picks %+v", c)
	}
	commit(t, s, "a", "1", "b", "1", "c", "1")
	s.Flush()
	if c := pickPlan(s); c != nil {
		t.Fatalf("one level-0 segment picks %+v", c)
	}
	commit(t, s, "b", "2")
	s.Flush()
	c := pickPlan(s)
	if c == nil || c.out != 1 || len(c.inputs) != 1 || len(c.inputs[0]) != 2 || c.move {
		t.Fatalf("two level-0 segments pick %+v", c)
	}
	if err := s.run(c); err != nil {
		t.Fatal(err)
	}
	written := s.Stats().CompactionWritten
	// TargetFileSize 1 cuts a segment per key: level 1 holds a, b and c,
	// and is over its size of 1 byte.
	if st := s.Stats(); len(st.Levels) != 2 || st.Levels[1].Segments != 3 {
		t.Fatalf("after level 0: %+v", st.Levels)
	}
	var moved []string
	for i := 0; i < 3; i++ {
		c := pickPlan(s)
		if c == nil || c.out != 2 || !c.move || len(c.inputs[0]) != 1 {
			t.Fatalf("level 1 picks %+v", c)
		}
		moved = append(moved, string(c.inputs[0][0].info.Smallest))
		if err := s.run(c); err != nil {
			t.Fatal(err)
		}
	}
	if fmt.Sprint(moved) != "[a b c]" {
		t.Fatalf("moved %v, want round-robin by key", moved)
	}
	st := s.Stats()
	if len(st.Levels) != 3 || st.Levels[2].Segments != 3 || st.CompactionWritten != written || st.Compactions != 4 {
		t.Fatalf("after moves: %+v", st)
	}
	if c := pickPlan(s); c != nil {
		t.Fatalf("the last level picks %+v", c)
	}
	if got := dump(t, s, s.Head()); got != "a=1@1 b=2@2 c=1@1 " {
		t.Fatalf("after moves: %q", got)
	}
	// A level-1 segment over level-2 segments is merged, not moved, and
	// the pointer wraps around.
	commit(t, s, "a", "3", "c", "3")
	s.Flush()
	commit(t, s, "b", "4")
	s.Flush()
	if err := s.run(pickPlan(s)); err != nil {
		t.Fatal(err)
	}
	c = pickPlan(s)
	if c == nil || c.move || len(c.inputs) != 2 || string(c.inputs[0][0].info.Smallest) != "a" {
		t.Fatalf("level 1 over level 2 picks %+v", c)
	}
	if err := s.run(c); err != nil {
		t.Fatal(err)
	}
	if got := dump(t, s, s.Head()); got != "a=3@3 b=4@4 c=3@3 " {
		t.Fatalf("after merging: %q", got)
	}
	checkShape(t, s)
}

// Reads that hold a version keep its segments open and on disk while
// compactions replace them; the files go when the last read ends.
func TestReadsDuringCompaction(t *testing.T) {
	o := compacting
	o.Sync = wal.SyncNever
	s := mustOpen(t, t.TempDir(), o)
	defer s.Close()
	var stop atomic.Bool
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	m := &modelStore{revs: []map[string]storage.Item{{}}}
	var mmu sync.RWMutex
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			rnd := rand.New(rand.NewSource(seed))
			for !stop.Load() {
				mmu.RLock()
				head := storage.Revision(len(m.revs) - 1)
				mmu.RUnlock()
				rev := head - storage.Revision(rnd.Intn(int(head)+1)/4)
				if rev < s.MinRevision() {
					continue
				}
				snap, err := s.Snapshot(rev)
				if err != nil {
					if errors.Is(err, storage.ErrCompacted) {
						continue
					}
					errs <- err
					return
				}
				var sb bytes.Buffer
				err = snap.Scan(storage.All, func(it storage.Item) bool {
					fmt.Fprintf(&sb, "%s=%s@%d ", it.Key, it.Value, it.ModRevision)
					return true
				})
				if errors.Is(err, storage.ErrCompacted) {
					continue
				}
				mmu.RLock()
				want := m.dump(rev)
				mmu.RUnlock()
				if err != nil || sb.String() != want {
					errs <- fmt.Errorf("revision %d: %q, %v; want %q", rev, sb.String(), err, want)
					return
				}
			}
		}(int64(r))
	}
	rnd := rand.New(rand.NewSource(9))
	for i := 0; i < 400; i++ {
		var b storage.Batch
		b.Put([]byte(fmt.Sprintf("k%02d", rnd.Intn(40))), bytes.Repeat([]byte("v"), rnd.Intn(30)))
		if rnd.Intn(5) == 0 {
			b.Delete([]byte(fmt.Sprintf("k%02d", rnd.Intn(40))))
		}
		mmu.Lock()
		if _, err := s.Commit(&b); err != nil {
			mmu.Unlock()
			t.Fatal(err)
		}
		m.apply(&b)
		mmu.Unlock()
		if i%50 == 49 {
			s.Compact(s.Head() - 30)
		}
	}
	stop.Store(true)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if s.Stats().Compactions == 0 {
		t.Error("no compaction ran")
	}
}

// A crash at each step of a compaction: outputs written but not named,
// the manifest renamed with the inputs still there, and the inputs gone.
// Each opens with the same data, and the files nothing names are removed.
func TestCrashDuringCompaction(t *testing.T) {
	dir := t.TempDir()
	opts := Options{DisableAutoCompaction: true}
	s := mustOpen(t, dir, opts)
	for i := 0; i < 4; i++ {
		commit(t, s, "a", fmt.Sprint(i), fmt.Sprint("k", i), "v")
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	commit(t, s, "z", "1")
	if err := s.Compact(2); err != nil {
		t.Fatal(err)
	}
	want := map[storage.Revision]string{}
	for rev := storage.Revision(2); rev <= 5; rev++ {
		want[rev] = dump(t, s, rev)
	}
	before := copyDir(t, dir)
	inputs := seqs(t, dir, "seg")
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	after := copyDir(t, dir)
	outputs := seqs(t, after, "seg")
	if len(inputs) != 4 || len(outputs) != 1 {
		t.Fatalf("inputs %v, outputs %v", inputs, outputs)
	}

	// The outputs written, the manifest not: they are left over.
	unnamed := copyDir(t, before)
	out, _ := os.ReadFile(filepath.Join(after, segName(outputs[0])))
	os.WriteFile(filepath.Join(unnamed, segName(outputs[0])), out, 0o600)
	// The manifest renamed, the inputs not yet removed.
	named := copyDir(t, after)
	for _, seq := range inputs {
		in, _ := os.ReadFile(filepath.Join(before, segName(seq)))
		os.WriteFile(filepath.Join(named, segName(seq)), in, 0o600)
	}
	// A temporary manifest cut short.
	tmp := copyDir(t, before)
	man, _ := os.ReadFile(filepath.Join(after, manifestName))
	os.WriteFile(filepath.Join(tmp, manifestName+".tmp"), man[:len(man)/2], 0o600)

	for name, c := range map[string]struct {
		dir  string
		segs []uint64
	}{
		"unnamed": {unnamed, inputs},
		"named":   {named, outputs},
		"tmp":     {tmp, inputs},
		"after":   {after, outputs},
	} {
		t.Run(name, func(t *testing.T) {
			s := mustOpen(t, c.dir, opts)
			defer s.Close()
			if s.Head() != 5 || s.MinRevision() != 2 {
				t.Fatalf("head %d, min %d", s.Head(), s.MinRevision())
			}
			for rev, w := range want {
				if got := dump(t, s, rev); got != w {
					t.Errorf("revision %d: %q, want %q", rev, got, w)
				}
			}
			if got := seqs(t, c.dir, "seg"); fmt.Sprint(got) != fmt.Sprint(c.segs) {
				t.Errorf("segments %v, want %v", got, c.segs)
			}
			if _, err := os.Stat(filepath.Join(c.dir, manifestName+".tmp")); !os.IsNotExist(err) {
				t.Errorf("temporary manifest left: %v", err)
			}
			checkShape(t, s)
		})
	}
}

// Open refuses a damaged or inconsistent manifest.
func TestOpenRefusesBadManifest(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{DisableAutoCompaction: true})
	for i := 0; i < 3; i++ {
		commit(t, s, fmt.Sprint("k", i), "v")
		s.Flush()
	}
	runPlanned(t, s, 1)
	commit(t, s, "k1", "2")
	s.Flush()
	commit(t, s, "b", "1")
	s.Flush()
	s.Close()
	good, ok, err := readManifest(dir)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	write := func(d string, m manifest) {
		if _, err := writeManifest(d, m); err != nil {
			t.Fatal(err)
		}
	}
	l0 := func(m manifest) (out []manifestFile) {
		for _, f := range m.files {
			if f.level == 0 {
				out = append(out, f)
			}
		}
		return out
	}
	cases := map[string]func(d string){
		"byte flipped": func(d string) {
			p := filepath.Join(d, manifestName)
			b, _ := os.ReadFile(p)
			b[len(b)-6] ^= 1
			os.WriteFile(p, b, 0o600)
		},
		"truncated": func(d string) {
			p := filepath.Join(d, manifestName)
			b, _ := os.ReadFile(p)
			os.WriteFile(p, b[:5], 0o600)
		},
		"named segment missing": func(d string) {
			m := good
			m.files = append(append([]manifestFile{}, m.files...), manifestFile{level: 1, seq: 999})
			write(d, m)
		},
		"head mismatch": func(d string) {
			m := good
			m.segRev = 7
			write(d, m)
		},
		"overlapping level": func(d string) {
			m := good
			m.files = nil
			for _, f := range good.files {
				m.files = append(m.files, manifestFile{level: 1, seq: f.seq})
			}
			write(d, m)
		},
		"level newer than level 0": func(d string) {
			// The newest level-0 segment, b at revision 5, moved
			// to level 2 under the older one, k1 at 4.
			m := good
			m.files = nil
			for _, f := range good.files {
				if f == l0(good)[1] {
					f.level = 2
				}
				m.files = append(m.files, f)
			}
			m.segRev = 4
			write(d, m)
		},
		"minimum past head": func(d string) {
			m := good
			m.gcRev = 99
			write(d, m)
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			d := copyDir(t, dir)
			damage(d)
			s, err := Open(d, Options{})
			if err == nil {
				s.Close()
				t.Fatal("Open succeeded")
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open = %v, want ErrCorrupt", err)
			}
		})
	}
	s = mustOpen(t, copyDir(t, dir), Options{})
	if got := dump(t, s, 5); got != "b=1@5 k0=v@1 k1=2@4 k2=v@3 " {
		t.Errorf("undamaged: %q", got)
	}
	s.Close()
}

func TestManifestCodec(t *testing.T) {
	m := manifest{segRev: 1 << 40, gcRev: 7, files: []manifestFile{{0, 3}, {1, 1}, {5, 2}}}
	got, err := decodeManifest(m.encode())
	if err != nil || fmt.Sprint(got) != fmt.Sprint(m) {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
	bad := map[string][]byte{
		"empty":     nil,
		"magic":     append([]byte("azjmanf2"), m.encode()[8:]...),
		"duplicate": manifest{files: []manifestFile{{0, 1}, {1, 1}}}.encode(),
		"level":     manifest{files: []manifestFile{{maxLevels, 1}}}.encode(),
		"count": func() []byte {
			b := []byte(manifestMagic)
			b = append(b, 0, 0, 100)
			return appendCRC(b)
		}(),
		"trailing": appendCRC(append(m.encode()[:len(m.encode())-4], 0)),
		"short":    appendCRC([]byte(manifestMagic)),
	}
	for name, b := range bad {
		if _, err := decodeManifest(b); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	for i := 0; i < len(m.encode()); i++ {
		b := m.encode()
		b[i] ^= 0x10
		if _, err := decodeManifest(b); err == nil {
			t.Errorf("byte %d flipped: decoded", i)
		}
	}
}

func appendCRC(b []byte) []byte {
	return binary.LittleEndian.AppendUint32(b, crc32.Checksum(b, crcTable))
}

// A directory from before manifests opens with its segments in level 0
// and gets a manifest.
func TestOpenWithoutManifest(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, dir, Options{DisableAutoCompaction: true})
	for i := 0; i < 3; i++ {
		commit(t, s, fmt.Sprint("k", i), "v")
		s.Flush()
	}
	commit(t, s, "x", "1")
	s.Close()
	os.Remove(filepath.Join(dir, manifestName))
	s = mustOpen(t, dir, Options{})
	defer s.Close()
	if got := dump(t, s, 4); got != "k0=v@1 k1=v@2 k2=v@3 x=1@4 " {
		t.Fatalf("%q", got)
	}
	if _, ok, err := readManifest(dir); !ok || err != nil {
		t.Fatalf("manifest after Open: %v, %v", ok, err)
	}
	// Without a manifest a gap in level 0 is still damage.
	s.Close()
	d := copyDir(t, dir)
	os.Remove(filepath.Join(d, manifestName))
	segs := seqs(t, d, "seg")
	os.Remove(filepath.Join(d, segName(segs[0])))
	if s2, err := Open(d, Options{}); !errors.Is(err, ErrCorrupt) {
		if s2 != nil {
			s2.Close()
		}
		t.Fatalf("Open with a gap = %v", err)
	}
}

// A failed manifest write fails the flush or compaction and leaves no
// file behind; one that fails after its rename keeps the new files until
// the next manifest is written.
func TestManifestWriteFailures(t *testing.T) {
	boom := errors.New("boom")
	var failCreate atomic.Bool
	var syncCalls, failSyncAt atomic.Int64
	origCreate, origSync, origRetry := createManifest, syncDir, flushRetry
	flushRetry = time.Hour
	createManifest = func(p string) (*os.File, error) {
		if failCreate.Load() {
			return nil, boom
		}
		return origCreate(p)
	}
	syncDir = func(d string) error {
		if syncCalls.Add(1) == failSyncAt.Load() {
			return boom
		}
		return origSync(d)
	}
	defer func() { createManifest, syncDir, flushRetry = origCreate, origSync, origRetry }()

	dir := t.TempDir()
	s := mustOpen(t, dir, Options{DisableAutoCompaction: true})
	defer s.Close()
	commit(t, s, "a", "1")
	failCreate.Store(true)
	if err := s.Flush(); !errors.Is(err, boom) {
		t.Fatalf("Flush = %v", err)
	}
	if got := seqs(t, dir, "seg"); len(got) != 0 {
		t.Fatalf("segments after a failed manifest: %v", got)
	}
	if got := seqs(t, dir, "log"); len(got) != 2 {
		t.Fatalf("logs after a failed manifest: %v", got)
	}
	failCreate.Store(false)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	commit(t, s, "b", "1")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	failCreate.Store(true)
	if err := s.CompactAll(); !errors.Is(err, boom) {
		t.Fatalf("CompactAll = %v", err)
	}
	if got := seqs(t, dir, "seg"); len(got) != 2 {
		t.Fatalf("segments after a failed compaction: %v", got)
	}
	failCreate.Store(false)

	// The outputs' directory sync fails: they are removed.
	failSyncAt.Store(syncCalls.Load() + 1)
	if err := s.CompactAll(); !errors.Is(err, boom) {
		t.Fatalf("CompactAll with a failing output sync = %v", err)
	}
	if got := seqs(t, dir, "seg"); len(got) != 2 {
		t.Fatalf("segments after a failed output sync: %v", got)
	}

	// The sync after the manifest's rename fails: the output stays as a
	// stray, which the next manifest write removes.
	failSyncAt.Store(syncCalls.Load() + 2)
	if err := s.CompactAll(); !errors.Is(err, boom) {
		t.Fatalf("CompactAll with a failing manifest sync = %v", err)
	}
	if got := seqs(t, dir, "seg"); len(got) != 3 {
		t.Fatalf("segments after a failed manifest sync: %v", got)
	}
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	if got := seqs(t, dir, "seg"); len(got) != 1 {
		t.Fatalf("segments after the next manifest: %v", got)
	}
	if got := dump(t, s, 2); got != "a=1@1 b=1@2 " {
		t.Fatalf("%q", got)
	}

	// A flush whose manifest sync fails keeps its segment as a stray
	// and its logs; the retry writes another segment and removes it.
	commit(t, s, "c", "1")
	failSyncAt.Store(syncCalls.Load() + 3) // the rotation's, the segment's, the manifest's
	if err := s.Flush(); !errors.Is(err, boom) {
		t.Fatalf("Flush with a failing manifest sync = %v", err)
	}
	if got := seqs(t, dir, "seg"); len(got) != 2 {
		t.Fatalf("segments after a failed flush manifest sync: %v", got)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := seqs(t, dir, "seg"); len(got) != 2 {
		t.Fatalf("segments after the retried flush: %v", got)
	}
	if got := dump(t, s, 3); got != "a=1@1 b=1@2 c=1@3 " {
		t.Fatalf("%q", got)
	}
}

// When compactions fail, commits wait at L0Stop and then fail with the
// compaction's error; they resume once a retry succeeds. Here a segment
// that cannot be read stands in for the failing disk.
func TestCompactionFailureStallsCommits(t *testing.T) {
	origRetry := flushRetry
	flushRetry = time.Millisecond
	defer func() { flushRetry = origRetry }()

	dir := t.TempDir()
	s := mustOpen(t, dir, Options{MemtableSize: 1, L0Trigger: 2, L0Stop: 3})
	defer s.Close()
	commit(t, s, "k", "v")
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, segName(seqs(t, dir, "seg")[0]))
	orig, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(orig)
	damaged[3] ^= 1
	if err := os.WriteFile(p, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for err == nil && time.Now().Before(deadline) {
		_, err = s.Commit(new(storage.Batch).Put([]byte("k"), []byte("v")))
	}
	if !errors.Is(err, segment.ErrCorrupt) || !strings.Contains(err.Error(), "compaction") {
		t.Fatalf("Commit with level 0 full = %v, want the compaction error", err)
	}
	if st := s.Stats(); st.Levels[0].Segments < 3 || st.Compactions != 0 {
		t.Fatalf("stats %+v", st)
	}
	if err := os.WriteFile(p, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		if _, err = s.Commit(new(storage.Batch).Put([]byte("k"), []byte("v"))); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("commits after recovery: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	waitCompacted(t, s)
	if st := s.Stats(); st.Levels[0].Segments >= 2 || st.Compactions == 0 {
		t.Fatalf("after recovery: %+v", st)
	}
}

// Close stops a compaction that is running and leaves the directory as it
// was before it.
func TestCloseDuringCompaction(t *testing.T) {
	dir := t.TempDir()
	opts := Options{DisableAutoCompaction: true, Sync: wal.SyncNever, MemtableSize: 64 << 10}
	s := mustOpen(t, dir, opts)
	var b storage.Batch
	for i := 0; i < 20000; i++ {
		b.Put([]byte(fmt.Sprintf("k%06d", i)), []byte("value"))
		if b.Len() == 100 {
			if _, err := s.Commit(&b); err != nil {
				t.Fatal(err)
			}
			b.Reset()
		}
	}
	s.Flush()
	segs := seqs(t, dir, "seg")
	// The compaction's first output file holds it until Close has begun,
	// so it is running, with every entry still to merge, when the store
	// closes. Waiting for the .tmp file to appear instead let a busy
	// machine see it only after the merge had passed its last check for
	// Close (one per 1,024 entries), and the compaction then finished.
	reached := make(chan struct{})
	var once sync.Once
	orig := createFile
	createFile = func(path string) (*os.File, error) {
		f, err := orig(path)
		if filepath.Ext(path) == ".tmp" && filepath.Dir(path) == dir {
			once.Do(func() {
				close(reached)
				<-s.quit
			})
		}
		return f, err
	}
	defer func() { createFile = orig }()
	done := make(chan error)
	go func() { done <- s.CompactAll() }()
	<-reached
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("CompactAll = %v, want ErrClosed", err)
	}
	if got := seqs(t, dir, "seg"); fmt.Sprint(got) != fmt.Sprint(segs) {
		t.Fatalf("segments %v, want %v", got, segs)
	}
	s = mustOpen(t, dir, opts)
	defer s.Close()
	if s.Head() != 200 {
		t.Fatalf("head %d", s.Head())
	}
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.CompactAll(); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("CompactAll after Close = %v", err)
	}
	s = mustOpen(t, dir, opts)
	if st := s.Stats(); st.Segments != 1 || s.Head() != 200 {
		t.Fatalf("after reopening: head %d, %+v", s.Head(), st)
	}
	s.Close()
}

// A level split into many segments reads correctly from any start key.
func TestScanAcrossLevelSegments(t *testing.T) {
	s := mustOpen(t, t.TempDir(), Options{DisableAutoCompaction: true, TargetFileSize: 200, Segment: segment.Options{BlockSize: 64}})
	defer s.Close()
	for i := 0; i < 100; i++ {
		commit(t, s, fmt.Sprintf("k%03d", i), "value")
	}
	s.Flush()
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Levels[1].Segments < 5 {
		t.Fatalf("level 1 segments: %+v", st.Levels)
	}
	r, _ := s.Snapshot(s.Head())
	for _, start := range []int{0, 1, 17, 50, 98, 99} {
		var got []string
		r.Scan(storage.Range{Start: []byte(fmt.Sprintf("k%03d", start)), End: []byte("k100")}, func(it storage.Item) bool {
			got = append(got, string(it.Key))
			return true
		})
		if len(got) != 100-start || got[0] != fmt.Sprintf("k%03d", start) {
			t.Fatalf("Scan from %d: %d items, first %v", start, len(got), got[:min(1, len(got))])
		}
	}
	for _, k := range []string{"k000", "k050", "k099"} {
		if _, ok, err := r.Get([]byte(k)); !ok || err != nil {
			t.Fatalf("Get(%s) = %v, %v", k, ok, err)
		}
	}
	for _, k := range []string{"a", "k0505", "z"} {
		if _, ok, err := r.Get([]byte(k)); ok || err != nil {
			t.Fatalf("Get(%s) = %v, %v", k, ok, err)
		}
	}
}

// A damaged data block in a lower level fails the scan, the compaction
// and the Get that read it, instead of answering wrongly.
func TestDamagedLevelSegment(t *testing.T) {
	dir := t.TempDir()
	opts := Options{DisableAutoCompaction: true, TargetFileSize: 200, Segment: segment.Options{BlockSize: 64}}
	s := mustOpen(t, dir, opts)
	defer s.Close()
	for i := 0; i < 60; i++ {
		commit(t, s, fmt.Sprintf("k%03d", i), "value")
	}
	s.Flush()
	if err := s.CompactAll(); err != nil {
		t.Fatal(err)
	}
	s.mu.RLock()
	lv := s.cur.levels[0]
	victim := lv[len(lv)/2]
	s.mu.RUnlock()
	b, _ := os.ReadFile(victim.path)
	b[victim.info.Size/4] ^= 1 // a data block past the first, which Open read
	if err := os.WriteFile(victim.path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r, _ := s.Snapshot(s.Head())
	if err := r.Scan(storage.All, func(storage.Item) bool { return true }); !errors.Is(err, segment.ErrCorrupt) {
		t.Fatalf("Scan = %v", err)
	}
	if err := s.CompactAll(); !errors.Is(err, segment.ErrCorrupt) {
		t.Fatalf("CompactAll = %v", err)
	}
	if got := seqs(t, dir, "seg"); len(got) != len(lv) {
		t.Fatalf("segments after a failed compaction: %v, level %d", got, len(lv))
	}
	failed := 0
	for i := 0; i < 60; i++ {
		if _, _, err := r.Get([]byte(fmt.Sprintf("k%03d", i))); err != nil {
			if !errors.Is(err, segment.ErrCorrupt) {
				t.Fatal(err)
			}
			failed++
		}
	}
	if failed == 0 {
		t.Fatal("no Get read the damaged block")
	}
}
