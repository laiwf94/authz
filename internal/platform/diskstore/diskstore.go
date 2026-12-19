// Package diskstore is the disk-backed storage.MVCC: a memtable in front
// of immutable sorted segments (internal/platform/segment), with a
// write-ahead log (internal/platform/storage/wal) for what the memtable
// holds. It keeps every track's state on disk without an external
// database, so a store can hold more relationships, sessions and
// approvals than fit in memory.
//
// A commit appends its batch to the active log file, inserts its
// versions into the active memtable (a skip list in internal-key order
// that readers walk without a lock) and then publishes its revision.
// Concurrent commits share fsyncs: each numbers its revision and enqueues
// its record under the commit lock, waits for the disk outside it, and is
// published in revision order (see Commit). When
// the memtable reaches Options.MemtableSize it is frozen, a new log file
// and memtable take over, and a background flusher writes the frozen one
// to a segment: a temporary file, fsynced, renamed into place and the
// directory fsynced. Only then are the log files it came from removed.
// Commits wait while Options.MaxImmutable memtables are waiting to be
// flushed.
//
// A read at revision r looks in the memtables, newest first, and then in
// the segments, newest first; the first version at or before r it finds
// for a key is the one r sees, and a deletion marker hides the key. Every
// deletion is kept as a marker, even of a key that was not there, so the
// segments and memtables together hold every committed batch: Changes
// reads the memtables' logs for recent revisions and the segments for
// older ones.
//
// The directory holds:
//
//	LOCK                     held while a store has the directory open
//	MANIFEST                 the segments in use and their levels
//	<20-digit seq>.log       a write-ahead log file
//	<20-digit seq>.seg       a segment
//	*.tmp                    a segment or manifest being written; removed by Open
//
// Segments are kept in levels. A flush adds a segment to level 0, whose
// segments each hold a run of revisions and may overlap in keys. Below
// it, each level is one sorted run split into segments of about
// Options.TargetFileSize whose key ranges do not overlap, and holds ten
// times (Options.LevelMultiplier) the bytes of the level above it. For
// any one key, every version in a level is newer than every version in
// the levels below, so a read stops at the first version at or before its
// revision. A background compactor merges level 0 into level 1 when it
// has Options.L0Trigger segments, and a segment of a level that is over
// its size into the segments it overlaps one level down, so a read looks
// in at most L0Stop level-0 segments and one segment per level (commits
// wait while level 0 has Options.L0Stop segments). A compaction writes
// its output segments, then a new manifest naming them in place of its
// inputs; the inputs are removed once no read uses them. Compactions drop
// what no readable revision needs: of the versions of a key at or below
// the minimum revision only the newest is kept, and not even that one
// when it is a deletion and no lower level holds the key. Changes after
// the minimum revision need every version after it, which stay.
//
// Open reads the manifest, removes the segments it does not name (left
// by a flush or compaction that did not finish), checks that the level-0
// segments' revisions follow one another without a gap up to the
// manifest's newest revision, and replays the log files, skipping batches
// a segment already holds, so a crash at any point of a flush or a
// compaction loses nothing that was acknowledged. Each log file begins
// with the store's minimum revision and Compact appends the new one, and
// the manifest records the minimum revision compactions have used, so the
// minimum revision survives a restart.
package diskstore

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/platform/segment"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// Errors.
var (
	// ErrCorrupt means the directory's files are damaged or inconsistent.
	ErrCorrupt = errors.New("diskstore: corrupt")
	// ErrLocked means another store has the directory open.
	ErrLocked = errors.New("diskstore: directory is in use by another store")
)

// Defaults for Options.
const (
	DefaultMemtableSize    = 64 << 20
	DefaultMaxImmutable    = 4
	DefaultL0Trigger       = 4
	DefaultL0Stop          = 12
	DefaultTargetFileSize  = 32 << 20
	DefaultBaseLevelSize   = 256 << 20
	DefaultLevelMultiplier = 10
	DefaultMaxLevels       = 6
)

// maxRecord bounds one framed log line: a batch of up to 768 MiB encoded.
// A variable so tests can lower it.
var maxRecord = 1 << 30

// Options configures a store. Zero fields take their defaults.
type Options struct {
	// MemtableSize is the memtable size, keys, values and per-version
	// overhead, at which it is frozen and flushed. Default 64 MiB.
	MemtableSize int64
	// MaxImmutable is how many frozen memtables may wait for the flusher
	// before commits wait for it. Default 4.
	MaxImmutable int
	// Sync is when log appends are fsynced; the zero value fsyncs every
	// commit before it returns.
	Sync wal.SyncPolicy
	// SyncInterval is the period for wal.SyncInterval.
	SyncInterval time.Duration
	// Segment configures the segments flushes and compactions write.
	Segment segment.Options

	// L0Trigger is how many level-0 segments start a compaction into
	// level 1. Default 4.
	L0Trigger int
	// L0Stop is how many level-0 segments make commits wait for a
	// compaction. Default 12; at least L0Trigger.
	L0Stop int
	// TargetFileSize is the size at which a compaction starts a new
	// output segment. Default 32 MiB.
	TargetFileSize int64
	// BaseLevelSize is level 1's size; each level below holds
	// LevelMultiplier times the one above. Default 256 MiB.
	BaseLevelSize int64
	// LevelMultiplier is the size ratio of adjacent levels. Default 10.
	LevelMultiplier int
	// MaxLevels is how many levels there are below level 0; the last
	// has no size limit. Default 6.
	MaxLevels int
	// DisableAutoCompaction stops background compactions, and commits no
	// longer wait on level 0; CompactAll still compacts.
	DisableAutoCompaction bool
	// LogFile opens the log files; nil opens them on the file system. A
	// seam for tests that hold or fail the log's writes and fsyncs.
	LogFile func(path string, flag int) (wal.File, error)
}

func (o Options) withDefaults() Options {
	if o.MemtableSize <= 0 {
		o.MemtableSize = DefaultMemtableSize
	}
	if o.MaxImmutable <= 0 {
		o.MaxImmutable = DefaultMaxImmutable
	}
	if o.L0Trigger <= 0 {
		o.L0Trigger = DefaultL0Trigger
	}
	if o.L0Stop <= 0 {
		o.L0Stop = DefaultL0Stop
	}
	o.L0Stop = max(o.L0Stop, o.L0Trigger)
	if o.TargetFileSize <= 0 {
		o.TargetFileSize = DefaultTargetFileSize
	}
	if o.BaseLevelSize <= 0 {
		o.BaseLevelSize = DefaultBaseLevelSize
	}
	if o.LevelMultiplier <= 1 {
		o.LevelMultiplier = DefaultLevelMultiplier
	}
	if o.MaxLevels <= 0 {
		o.MaxLevels = DefaultMaxLevels
	}
	o.MaxLevels = min(o.MaxLevels, maxLevels-1)
	return o
}

// Hooks for fault injection in tests.
var (
	createFile = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	}
	renameFile = os.Rename
	removeFile = os.Remove
	syncDir    = func(dir string) error {
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer d.Close()
		return d.Sync()
	}
	flushRetry = 50 * time.Millisecond
)

const maxFlushRetry = 5 * time.Second

// table is an open segment file. It is closed when the last version that
// lists it lets go, and removed then if a compaction has replaced it.
type table struct {
	seq      uint64
	path     string
	f        *os.File
	r        *segment.Reader
	info     segment.Info
	refs     atomic.Int32
	obsolete atomic.Bool
}

func (t *table) unref() {
	if t.refs.Add(-1) == 0 {
		t.f.Close()
		if t.obsolete.Load() {
			removeFile(t.path)
		}
	}
}

// version is what a read sees: the memtables, the active one first, the
// level-0 segments, newest first, and the segments of each lower level
// (levels[0] is level 1) in key order. The store holds a reference to its
// current version and every read holds one while it runs.
type version struct {
	mems   []*memtable
	l0     []*table
	levels [][]*table
	refs   atomic.Int32
}

func newVersion(mems []*memtable, l0 []*table, levels [][]*table) *version {
	v := &version{mems: mems, l0: l0, levels: levels}
	v.refs.Store(1)
	for t := range v.tables() {
		t.refs.Add(1)
	}
	return v
}

// tables yields every segment of the version.
func (v *version) tables() func(func(*table) bool) {
	return func(yield func(*table) bool) {
		for _, t := range v.l0 {
			if !yield(t) {
				return
			}
		}
		for _, lv := range v.levels {
			for _, t := range lv {
				if !yield(t) {
					return
				}
			}
		}
	}
}

func (v *version) unref() {
	if v.refs.Add(-1) == 0 {
		for t := range v.tables() {
			t.unref()
		}
	}
}

// find returns the segment of a sorted level whose key range holds key.
func find(level []*table, key []byte) *table {
	i := sort.Search(len(level), func(i int) bool { return bytes.Compare(level[i].info.Largest, key) >= 0 })
	if i < len(level) && bytes.Compare(level[i].info.Smallest, key) <= 0 {
		return level[i]
	}
	return nil
}

// get returns key's newest version at or before rev; found is false when
// no memtable or segment has one. The entry may be a deletion.
func (v *version) get(key []byte, rev storage.Revision) (segment.Entry, bool, error) {
	for _, m := range v.mems {
		if m.first > rev {
			continue
		}
		if e, ok := m.get(key, rev); ok {
			return e, true, nil
		}
	}
	look := func(t *table) (segment.Entry, bool, error) {
		if t == nil || t.info.MinRev > uint64(rev) {
			return segment.Entry{}, false, nil
		}
		e, ok, err := t.r.Get(key, uint64(rev))
		if err != nil {
			return segment.Entry{}, false, fmt.Errorf("diskstore: segment %d: %w", t.seq, err)
		}
		return e, ok, nil
	}
	for _, t := range v.l0 {
		if e, ok, err := look(t); ok || err != nil {
			return e, ok, err
		}
	}
	for _, lv := range v.levels {
		if e, ok, err := look(find(lv, key)); ok || err != nil {
			return e, ok, err
		}
	}
	return segment.Entry{}, false, nil
}

// Store is a disk-backed multi-version store. It is safe for concurrent use.
type Store struct {
	dir  string
	opts Options
	lock *os.File

	// writeMu orders commits, compactions and log rotations; it guards
	// active, log, logSeqs's appends, nextSeq and assigned.
	writeMu sync.Mutex
	active  *memtable
	log     *wal.Stream[record]
	nextSeq atomic.Uint64
	// assigned is the newest revision a commit has numbered. Revisions
	// from head+1 to assigned are in flight: in the log's commit queue
	// and in the active memtable, not yet published.
	assigned storage.Revision

	// pubMu publishes in-flight commits in revision order; it guards
	// published, inflight, ready and failed. It is taken before mu.
	pubMu     sync.Mutex
	pubCond   sync.Cond
	published storage.Revision // the newest published revision: head
	inflight  int              // commits numbered and not yet published or failed
	// ready holds commits whose log records are written while an earlier
	// revision is not yet published.
	ready map[storage.Revision]readyCommit
	// failed is set when a commit's log record was not written: the log's
	// queue is stopped and the in-flight revisions after head are void
	// until settleLocked resumes it.
	failed bool

	mu       sync.RWMutex
	cur      *version
	head     storage.Revision
	minRev   storage.Revision
	closed   bool
	changed  chan struct{} // closed and replaced on every commit
	flushed  chan struct{} // closed and replaced when a flush or compaction ends
	flushErr error         // the last flush's error, until one succeeds
	// Flush attempts started, and the number of the one flushErr came
	// from, so Flush reports only a failure that began after it was
	// called.
	flushAttempts, flushErrAttempt uint64
	compactErr                     error    // the last compaction's error, until one succeeds
	logSeqs                        []uint64 // the log files on disk, oldest first
	cstats                         compactionStats
	logStats                       wal.Stats // the closed log files' counters

	// manMu orders manifest writes and the changes to the version's
	// segments that go with them; it guards man and strays.
	manMu sync.Mutex
	man   manifest
	// strays are files a failed manifest write may have named: they are
	// removed after the next manifest write that succeeds.
	strays []string
	// compactMu is held while a compaction runs.
	compactMu sync.Mutex
	// pointers are where each level's next compaction starts, by key.
	pointers [maxLevels][]byte

	work  chan struct{} // wakes the flusher
	cwork chan struct{} // wakes the compactor
	quit  chan struct{}
	done  chan struct{}
	cdone chan struct{}
}

var _ storage.Pipeliner = (*Store)(nil)

func (s *Store) walOptions() wal.Options[record] {
	open := openLog
	if s.opts.LogFile != nil {
		open = s.opts.LogFile
	}
	return wal.Options[record]{
		Codec:     codec{},
		Sync:      s.opts.Sync,
		Interval:  s.opts.SyncInterval,
		MaxRecord: maxRecord,
		Validate:  record.validate,
		// A commit numbers its revision when it enqueues its record:
		// a record that fails must take every record behind it with it.
		Ordered:  true,
		OpenFile: open,
	}
}

// openLog opens log files; nil is the wal package's default. A hook for
// fault injection in tests.
var openLog func(path string, flag int) (wal.File, error)

func segName(seq uint64) string { return fmt.Sprintf("%020d.seg", seq) }
func logName(seq uint64) string { return fmt.Sprintf("%020d.log", seq) }

// Holds reports whether dir holds a disk store's files: its lock, its
// manifest, a segment or a log file. A directory that does not exist
// holds none.
func Holds(dir string) (bool, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, e := range ents {
		name := e.Name()
		if name == "LOCK" || name == manifestName {
			return true, nil
		}
		base, ext, ok := strings.Cut(name, ".")
		if !ok || len(base) != 20 || (ext != "seg" && ext != "log") {
			continue
		}
		if _, err := strconv.ParseUint(base, 10, 64); err == nil {
			return true, nil
		}
	}
	return false, nil
}

// Open opens the store in dir, creating the directory when it is missing.
func Open(dir string, opts Options) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "LOCK"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(lock); err != nil {
		lock.Close()
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	s := &Store{
		dir:     dir,
		opts:    opts.withDefaults(),
		lock:    lock,
		changed: make(chan struct{}),
		flushed: make(chan struct{}),
		work:    make(chan struct{}, 1),
		cwork:   make(chan struct{}, 1),
		quit:    make(chan struct{}),
		done:    make(chan struct{}),
		cdone:   make(chan struct{}),
		ready:   make(map[storage.Revision]readyCommit),
	}
	s.pubCond.L = &s.pubMu
	if err := s.load(); err != nil {
		lock.Close()
		return nil, err
	}
	s.assigned, s.published = s.head, s.head
	go s.flushLoop()
	go s.compactLoop()
	s.kickCompactor()
	if s.active.size.Load() >= s.opts.MemtableSize {
		s.writeMu.Lock()
		s.rotate()
		s.writeMu.Unlock()
	}
	return s, nil
}

// load reads the directory: the manifest and its segments, then the log
// files.
func (s *Store) load() (err error) {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	var segSeqs, logSeqs []uint64
	var maxSeq uint64
	for _, e := range ents {
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") {
			if err := removeFile(filepath.Join(s.dir, name)); err != nil {
				return err
			}
			continue
		}
		base, ext, ok := strings.Cut(name, ".")
		if !ok || len(base) != 20 {
			continue
		}
		seq, perr := strconv.ParseUint(base, 10, 64)
		if perr != nil {
			continue
		}
		switch ext {
		case "seg":
			segSeqs = append(segSeqs, seq)
		case "log":
			logSeqs = append(logSeqs, seq)
		default:
			continue
		}
		maxSeq = max(maxSeq, seq)
	}
	slices.Sort(segSeqs)
	slices.Sort(logSeqs)
	s.nextSeq.Store(maxSeq + 1)

	man, haveMan, err := readManifest(s.dir)
	if err != nil {
		return err
	}
	if !haveMan {
		// A directory from before manifests: its segments are level 0.
		for _, seq := range segSeqs {
			man.files = append(man.files, manifestFile{level: 0, seq: seq})
		}
	}

	var opened []*table
	defer func() {
		if err != nil {
			for _, t := range opened {
				t.f.Close()
			}
		}
	}()
	l0 := []*table{} // oldest first while loading
	levels := make([][]*table, s.opts.MaxLevels)
	named := make(map[uint64]bool, len(man.files))
	for _, mf := range man.files {
		t, err := openTable(s.dir, mf.seq)
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: segment %d named by the manifest is missing", ErrCorrupt, mf.seq)
		}
		if err != nil {
			return err
		}
		opened = append(opened, t)
		named[mf.seq] = true
		if t.info.Entries == 0 {
			return fmt.Errorf("%w: segment %d is empty", ErrCorrupt, mf.seq)
		}
		if mf.level == 0 {
			l0 = append(l0, t)
			continue
		}
		for len(levels) < mf.level {
			levels = append(levels, nil)
		}
		levels[mf.level-1] = append(levels[mf.level-1], t)
	}
	slices.SortFunc(l0, func(a, b *table) int { return cmp.Compare(a.seq, b.seq) })
	// Level 0 is a run of revisions without a gap: from revision 1 in a
	// directory from before manifests, and up to the manifest's newest
	// revision in one with a manifest. Compactions may have dropped the
	// oldest versions of the lower levels, so where level 0 starts is not
	// known from them, only that it is after all of them.
	var segRev storage.Revision
	for i, t := range l0 {
		if (i > 0 || !haveMan) && t.info.MinRev != uint64(segRev)+1 {
			return fmt.Errorf("%w: segment %d holds revisions %d to %d, after revision %d", ErrCorrupt, t.seq, t.info.MinRev, t.info.MaxRev, segRev)
		}
		segRev = storage.Revision(t.info.MaxRev)
	}
	if haveMan {
		if len(l0) > 0 && segRev != man.segRev {
			return fmt.Errorf("%w: level 0 ends at revision %d, the manifest at %d", ErrCorrupt, segRev, man.segRev)
		}
		segRev = man.segRev
	}
	for i, lv := range levels {
		slices.SortFunc(lv, func(a, b *table) int { return bytes.Compare(a.info.Smallest, b.info.Smallest) })
		for j, t := range lv {
			if j > 0 && bytes.Compare(lv[j-1].info.Largest, t.info.Smallest) >= 0 {
				return fmt.Errorf("%w: segments %d and %d of level %d overlap", ErrCorrupt, lv[j-1].seq, t.seq, i+1)
			}
			if t.info.MaxRev > uint64(segRev) || (len(l0) > 0 && t.info.MaxRev >= l0[0].info.MinRev) {
				return fmt.Errorf("%w: segment %d of level %d holds revision %d, newer than level 0", ErrCorrupt, t.seq, i+1, t.info.MaxRev)
			}
		}
	}
	// Segments the manifest does not name are what an unfinished flush or
	// compaction left.
	for _, seq := range segSeqs {
		if !named[seq] {
			if err := removeFile(filepath.Join(s.dir, segName(seq))); err != nil {
				return err
			}
		}
	}

	s.head = segRev
	s.minRev = man.gcRev
	mem := newMemtable(segRev+1, 0)
	apply := func(r record) error {
		if r.Rev == 0 {
			s.minRev = max(s.minRev, r.Min)
			return nil
		}
		if r.Rev <= segRev {
			return nil // already in a segment
		}
		if r.Rev != s.head+1 {
			return fmt.Errorf("batch at revision %d follows revision %d", r.Rev, s.head)
		}
		mem.add(r.Rev, r.Muts)
		mem.last = r.Rev
		mem.log = append(mem.log, storage.Change{Revision: r.Rev, Mutations: r.Muts})
		s.head = r.Rev
		return nil
	}
	wopts := s.walOptions()
	for i, seq := range logSeqs {
		path := filepath.Join(s.dir, logName(seq))
		if i < len(logSeqs)-1 {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, _, err = wal.Scan(f, wopts, apply)
			f.Close()
			if err != nil {
				return logError(fmt.Errorf("%s: %w", path, err))
			}
			continue
		}
		if s.log, err = wal.Open(path, wopts, apply); err != nil {
			return logError(err)
		}
		mem.walSeq = seq
	}
	if s.minRev > s.head {
		if s.log != nil {
			s.log.Close()
		}
		return fmt.Errorf("%w: minimum revision %d is past the head %d", ErrCorrupt, s.minRev, s.head)
	}
	if s.log == nil {
		seq := s.nextSeq.Add(1) - 1
		if s.log, err = s.newLog(seq); err != nil {
			return err
		}
		logSeqs = append(logSeqs, seq)
		mem.walSeq = seq
	}
	man.segRev = segRev
	if !haveMan {
		if _, err := writeManifest(s.dir, man); err != nil {
			s.log.Close()
			return err
		}
	}
	s.man = man
	s.logSeqs = logSeqs
	s.active = mem
	slices.Reverse(l0)
	s.cur = newVersion([]*memtable{mem}, l0, levels)
	for _, t := range opened {
		t.refs.Add(-1) // the version holds the only reference
	}
	return nil
}

// logError marks a damaged log file as ErrCorrupt.
func logError(err error) error {
	if errors.Is(err, wal.ErrCorrupt) {
		return fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return err
}

// newLog creates log file seq, starting with the minimum revision, and
// makes its name durable.
func (s *Store) newLog(seq uint64) (*wal.Stream[record], error) {
	path := filepath.Join(s.dir, logName(seq))
	l, err := wal.Open(path, s.walOptions(), nil)
	if err != nil {
		return nil, err
	}
	err = l.AppendSync(record{Min: s.minRev})
	if err == nil {
		err = syncDir(s.dir)
	}
	if err != nil {
		l.Close()
		removeFile(path)
		return nil, err
	}
	return l, nil
}

func openTable(dir string, seq uint64) (*table, error) {
	path := filepath.Join(dir, segName(seq))
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil {
		var r *segment.Reader
		if r, err = segment.Open(f, st.Size()); err == nil {
			t := &table{seq: seq, path: path, f: f, r: r, info: r.Info()}
			t.refs.Store(1)
			return t, nil
		}
	}
	f.Close()
	if errors.Is(err, segment.ErrCorrupt) {
		return nil, fmt.Errorf("%w: %s: %w", ErrCorrupt, path, err)
	}
	return nil, err
}

// Head returns the newest committed revision.
func (s *Store) Head() storage.Revision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.head
}

// MinRevision returns the oldest readable revision.
func (s *Store) MinRevision() storage.Revision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.minRev
}

func (s *Store) readableLocked(rev storage.Revision) error {
	if s.closed {
		return storage.ErrClosed
	}
	if rev < s.minRev {
		return fmt.Errorf("%w: revision %d is below %d", storage.ErrCompacted, rev, s.minRev)
	}
	if rev > s.head {
		return fmt.Errorf("%w: revision %d is past head %d", storage.ErrFutureRevision, rev, s.head)
	}
	return nil
}

func (s *Store) readable(rev storage.Revision) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readableLocked(rev)
}

// acquire returns the current version, referenced, if rev can be read.
func (s *Store) acquire(rev storage.Revision) (*version, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.readableLocked(rev); err != nil {
		return nil, err
	}
	s.cur.refs.Add(1)
	return s.cur, nil
}

// Snapshot returns a reader at rev.
func (s *Store) Snapshot(rev storage.Revision) (storage.Reader, error) {
	if err := s.readable(rev); err != nil {
		return nil, err
	}
	return &reader{s: s, rev: rev}, nil
}

// Commit applies b atomically if every condition holds at the head.
//
// Commits share fsyncs. Under writeMu a commit checks its conditions
// against every commit numbered before it, published or not, numbers its
// revision, enqueues its log record and inserts its versions into the
// active memtable, where reads at the head do not see them yet. It waits
// for the log outside the lock, so the commits that arrive meanwhile are
// written with the next group and one fsync, and is published only after
// every earlier revision is. The log is ordered: when a group fails, every
// commit queued behind it fails too and the next commit settles the store
// back to its head (see settleLocked), so the log never holds a revision
// whose predecessor is missing and a failed revision is never read.
func (s *Store) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	rev, wait, err := s.Enqueue(b, conds...)
	if err != nil {
		return 0, err
	}
	if err := wait(); err != nil {
		return 0, err
	}
	return rev, nil
}

// Enqueue is the first half of Commit: it checks the conditions, numbers
// the revision, enqueues the log record and inserts the versions, under
// writeMu. wait is the second: it waits for the log, publishes the
// revision in order and rotates a full memtable. A caller that enqueues
// under a lock of its own gets its revisions in that lock's order and
// shares fsyncs with the commits that arrive while it waits outside it.
func (s *Store) Enqueue(b *storage.Batch, conds ...storage.Condition) (storage.Revision, func() error, error) {
	if err := b.Validate(); err != nil {
		return 0, nil, err
	}
	for _, c := range conds {
		if err := c.Validate(); err != nil {
			return 0, nil, err
		}
	}
	muts := b.Effective()

	s.writeMu.Lock()
	rev, m, c, err := s.enqueue(muts, conds)
	s.writeMu.Unlock()
	if err != nil {
		return 0, nil, err
	}
	return rev, func() error { return s.finish(rev, m, muts, c) }, nil
}

// finish waits for the log record of rev, which enqueue queued, publishes
// rev once every earlier revision is, and rotates the memtable when it is
// full.
func (s *Store) finish(rev storage.Revision, m *memtable, muts []storage.Mutation, c *wal.Commit) error {
	if err := s.publish(rev, readyCommit{m, muts}, c.Wait()); err != nil {
		return fmt.Errorf("diskstore: write-ahead log: %w", err)
	}
	if m.size.Load() >= s.opts.MemtableSize {
		s.writeMu.Lock()
		s.mu.RLock()
		closed := s.closed
		s.mu.RUnlock()
		// Another commit may have rotated it already. A failed rotation
		// leaves the memtable active; the next commit tries again.
		if !closed && s.active == m {
			s.rotate()
		}
		s.writeMu.Unlock()
	}
	return nil
}

// enqueue checks conds, numbers the next revision, enqueues its log record
// and inserts muts into the active memtable. The caller holds writeMu.
func (s *Store) enqueue(muts []storage.Mutation, conds []storage.Condition) (storage.Revision, *memtable, *wal.Commit, error) {
	if err := s.admit(); err != nil {
		return 0, nil, nil, err
	}
	for retried := false; ; retried = true {
		s.pubMu.Lock()
		failed := s.failed
		s.pubMu.Unlock()
		if failed {
			s.settleLocked()
		}
		if err := s.check(conds); err != nil {
			return 0, nil, nil, err
		}
		rev := s.assigned + 1
		c, err := s.log.Enqueue(record{Rev: rev, Muts: muts})
		if err != nil {
			if errors.Is(err, wal.ErrAborted) && !retried {
				// A group failed after the check above: settle and
				// check again against what is left.
				s.pubMu.Lock()
				s.failed = true
				s.pubMu.Unlock()
				continue
			}
			if errors.Is(err, wal.ErrTooLarge) {
				return 0, nil, nil, fmt.Errorf("%w: batch: %w", storage.ErrInvalid, err)
			}
			return 0, nil, nil, fmt.Errorf("diskstore: write-ahead log: %w", err)
		}
		m := s.active
		m.add(rev, muts)
		s.assigned = rev
		s.pubMu.Lock()
		s.inflight++
		s.pubMu.Unlock()
		return rev, m, c, nil
	}
}

// check reports whether every condition holds after the newest numbered
// revision, in flight or not: a commit numbered after it is applied after
// it, and fails if it fails. The caller holds writeMu, so the active
// memtable holds every in-flight version.
func (s *Store) check(conds []storage.Condition) error {
	if len(conds) == 0 {
		return nil
	}
	s.mu.RLock()
	v := s.cur
	v.refs.Add(1)
	s.mu.RUnlock()
	defer v.unref()
	for _, c := range conds {
		e, found, err := v.get(c.Key, s.assigned)
		if err != nil {
			return err
		}
		ok := found && !e.Deleted
		if !c.Holds(storage.Item{Key: c.Key, Value: e.Value, ModRevision: storage.Revision(e.Rev)}, ok) {
			return c.Failed()
		}
	}
	return nil
}

// readyCommit is a commit whose log record is written: its memtable and
// batch.
type readyCommit struct {
	m    *memtable
	muts []storage.Mutation
}

// publish makes rev, whose log record has been written when werr is nil,
// the head once every earlier revision is, and returns then. Whichever
// commit finds its predecessor published publishes the run of ready
// commits after it, so a group's commits are published by one of them
// with one wake-up. When werr is not nil the commit failed: so did every
// commit queued behind it, and the store is marked failed.
func (s *Store) publish(rev storage.Revision, rc readyCommit, werr error) error {
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	if werr != nil {
		s.failed = true
		s.inflight--
		s.pubCond.Broadcast()
		return werr
	}
	if rev != s.published+1 {
		s.ready[rev] = rc
		for s.published < rev {
			s.pubCond.Wait()
		}
		return nil
	}
	s.mu.Lock()
	for {
		if rc.m == nil {
			var ok bool
			if rc, ok = s.ready[rev]; !ok {
				break
			}
			delete(s.ready, rev)
		}
		rc.m.last = rev
		rc.m.log = append(rc.m.log, storage.Change{Revision: rev, Mutations: rc.muts})
		rc = readyCommit{}
		s.head, s.published = rev, rev
		s.inflight--
		rev++
	}
	if !s.closed {
		// Close has woken the waiters already.
		close(s.changed)
		s.changed = make(chan struct{})
	}
	s.mu.Unlock()
	s.pubCond.Broadcast()
	return nil
}

// settleLocked waits until no commit is in flight. If one failed, it
// resumes the log's queue and drops the failed commits' versions from the
// active memtable, so the next commit numbers its revision after the head
// again. The caller holds writeMu.
func (s *Store) settleLocked() {
	s.pubMu.Lock()
	for s.inflight > 0 {
		s.pubCond.Wait()
	}
	failed, head := s.failed, s.published
	s.failed = false
	s.pubMu.Unlock()
	if !failed {
		return
	}
	s.log.Resume()
	if s.assigned > head {
		old := s.active
		m := old.truncate(head)
		s.mu.Lock()
		s.active = m
		ov := s.cur
		mems := append([]*memtable{m}, ov.mems[1:]...)
		s.cur = newVersion(mems, ov.l0, ov.levels)
		s.mu.Unlock()
		ov.unref()
	}
	s.assigned = head
}

// admit waits while too many frozen memtables wait for the flusher or
// too many level-0 segments wait for the compactor. The caller holds
// writeMu.
func (s *Store) admit() error {
	for {
		s.mu.RLock()
		closed, waiting, ferr, ch := s.closed, len(s.cur.mems)-1, s.flushErr, s.flushed
		l0, cerr := len(s.cur.l0), s.compactErr
		s.mu.RUnlock()
		if closed {
			return storage.ErrClosed
		}
		stalled := !s.opts.DisableAutoCompaction && l0 >= s.opts.L0Stop
		if waiting < s.opts.MaxImmutable && !stalled {
			return nil
		}
		if waiting >= s.opts.MaxImmutable && ferr != nil {
			return fmt.Errorf("diskstore: %d memtables wait for a flush that fails: %w", waiting, ferr)
		}
		if stalled && cerr != nil {
			return fmt.Errorf("diskstore: %d level-0 segments wait for a compaction that fails: %w", l0, cerr)
		}
		<-ch
	}
}

// rotate freezes the active memtable, when it holds anything, behind a
// new log file and memtable, and wakes the flusher. It first waits for
// the commits in flight, which go to the active memtable. The caller holds
// writeMu.
func (s *Store) rotate() (bool, error) {
	s.settleLocked()
	old := s.active
	if old.empty() {
		return false, nil
	}
	seq := s.nextSeq.Add(1) - 1
	l, err := s.newLog(seq)
	if err != nil {
		return false, err
	}
	prev := s.log
	m := newMemtable(old.last+1, seq)
	s.mu.Lock()
	s.log, s.active = l, m
	s.logSeqs = append(s.logSeqs, seq)
	ov := s.cur
	s.cur = newVersion(append([]*memtable{m}, ov.mems...), ov.l0, ov.levels)
	s.mu.Unlock()
	ov.unref()
	prev.Close()
	ps := prev.Stats()
	s.mu.Lock()
	s.logStats.Commits += ps.Commits
	s.logStats.Groups += ps.Groups
	s.logStats.Syncs += ps.Syncs
	s.mu.Unlock()
	s.kick()
	return true, nil
}

// Flush freezes the active memtable and waits until every frozen memtable
// is in a segment, or a flush attempt that started after the call fails.
func (s *Store) Flush() error {
	s.writeMu.Lock()
	s.mu.RLock()
	closed, started := s.closed, s.flushAttempts
	s.mu.RUnlock()
	if closed {
		s.writeMu.Unlock()
		return storage.ErrClosed
	}
	rotated, err := s.rotate()
	s.writeMu.Unlock()
	if err != nil {
		return err
	}
	if !rotated {
		s.kick() // retry now if the flusher is backing off
	}
	for {
		// flushed is also closed when a compaction ends, so waking up does
		// not mean an attempt ran: an error is reported only when the
		// attempt it came from started after the call. One already running
		// when Flush was called may fail; the retry the kick asks for is
		// the one that counts.
		s.mu.RLock()
		closed, waiting, ferr, ch := s.closed, len(s.cur.mems)-1, s.flushErr, s.flushed
		recent := s.flushErrAttempt > started
		s.mu.RUnlock()
		switch {
		case closed:
			return storage.ErrClosed
		case waiting == 0:
			return nil
		case ferr != nil && recent:
			return ferr
		}
		<-ch
	}
}

// kick wakes the flusher.
func (s *Store) kick() {
	select {
	case s.work <- struct{}{}:
	default:
	}
}

// flushLoop writes frozen memtables to segments, oldest first, retrying a
// failed flush with a backoff.
func (s *Store) flushLoop() {
	defer close(s.done)
	backoff := flushRetry
	for {
		select {
		case <-s.quit:
			return
		case <-s.work:
		}
		for {
			s.mu.RLock()
			closed, mems := s.closed, s.cur.mems
			s.mu.RUnlock()
			if closed || len(mems) < 2 {
				break
			}
			s.mu.Lock()
			s.flushAttempts++
			attempt := s.flushAttempts
			s.mu.Unlock()
			if err := s.flushOne(mems[len(mems)-1]); err != nil {
				s.mu.Lock()
				if !s.closed {
					s.flushErr, s.flushErrAttempt = err, attempt
					close(s.flushed)
					s.flushed = make(chan struct{})
				}
				s.mu.Unlock()
				t := time.NewTimer(backoff)
				select {
				case <-s.quit:
					t.Stop()
					return
				case <-s.work:
				case <-t.C:
				}
				t.Stop()
				backoff = min(2*backoff, maxFlushRetry)
				continue
			}
			backoff = flushRetry
		}
	}
}

// flushOne writes m, the oldest frozen memtable, to a level-0 segment,
// names it in the manifest, puts it in the memtable's place and removes
// the log files it came from.
func (s *Store) flushOne(m *memtable) error {
	t, err := s.writeTable(m)
	if err != nil {
		return err
	}
	s.manMu.Lock()
	defer s.manMu.Unlock()
	man := s.man
	man.segRev = m.last
	man.files = append(slices.Clone(man.files), manifestFile{level: 0, seq: t.seq})
	if err := s.saveManifest(man, t.path); err != nil {
		t.f.Close()
		return fmt.Errorf("diskstore: flushing revisions %d to %d: %w", m.first, m.last, err)
	}
	// The segment is named in a durable manifest: the log files it came
	// from can go before anyone is told it is flushed. A log file that
	// stays behind is replayed and skipped at the next Open, and removed
	// after the next flush there.
	s.mu.RLock()
	logs := slices.Clone(s.logSeqs)
	s.mu.RUnlock()
	for _, seq := range logs {
		if seq <= m.walSeq {
			removeFile(filepath.Join(s.dir, logName(seq)))
		}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		t.unref()
		return nil
	}
	ov := s.cur
	mems := ov.mems[: len(ov.mems)-1 : len(ov.mems)-1]
	s.cur = newVersion(mems, append([]*table{t}, ov.l0...), ov.levels)
	t.unref() // the version holds it now
	s.flushErr = nil
	s.signalLocked()
	s.logSeqs = slices.DeleteFunc(slices.Clone(s.logSeqs), func(seq uint64) bool { return seq <= m.walSeq })
	s.mu.Unlock()
	ov.unref()
	s.kickCompactor()
	return nil
}

// signalLocked wakes everyone waiting for a flush or compaction to end.
// The caller holds mu for writing.
func (s *Store) signalLocked() {
	if !s.closed {
		close(s.flushed)
		s.flushed = make(chan struct{})
	}
}

// saveManifest writes man and makes it the store's manifest. adding are
// the new files it names: when the write fails they are removed, or kept
// as strays until a later manifest is written if the failed one may
// survive a crash. The caller holds manMu.
func (s *Store) saveManifest(man manifest, adding ...string) error {
	renamed, err := writeManifest(s.dir, man)
	if err != nil {
		if renamed {
			s.strays = append(s.strays, adding...)
		} else {
			for _, p := range adding {
				removeFile(p)
			}
		}
		return err
	}
	s.man = man
	for _, p := range s.strays {
		removeFile(p)
	}
	s.strays = nil
	return nil
}

// writeTable writes m to a new segment file and opens it.
func (s *Store) writeTable(m *memtable) (*table, error) {
	out, err := s.newOutput()
	if err != nil {
		return nil, err
	}
	it := memIter{m: m}
	for ok := it.first(); ok; ok = it.next() {
		if err := out.w.Add(it.entry()); err != nil {
			out.abort()
			return nil, fmt.Errorf("diskstore: flushing revisions %d to %d: %w", m.first, m.last, err)
		}
	}
	t, err := out.finish(func(info segment.Info) error {
		if info.MinRev != uint64(m.first) || info.MaxRev != uint64(m.last) {
			return fmt.Errorf("segment holds revisions %d to %d", info.MinRev, info.MaxRev)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("diskstore: flushing revisions %d to %d: %w", m.first, m.last, err)
	}
	if err := syncDir(s.dir); err != nil {
		// The segment may not survive a crash, but its log files do:
		// they are removed only after a flush that synced.
		t.f.Close()
		removeFile(t.path)
		return nil, err
	}
	return t, nil
}

// output is a segment being written: a temporary file renamed into place
// when it is finished.
type output struct {
	seq        uint64
	final, tmp string
	f          *os.File
	bw         *bufio.Writer
	w          *segment.Writer
}

func (s *Store) newOutput() (*output, error) {
	seq := s.nextSeq.Add(1) - 1
	final := filepath.Join(s.dir, segName(seq))
	o := &output{seq: seq, final: final, tmp: final + ".tmp"}
	f, err := createFile(o.tmp)
	if err != nil {
		return nil, err
	}
	o.f = f
	o.bw = bufio.NewWriterSize(f, 256<<10)
	o.w = segment.NewWriter(o.bw, s.opts.Segment)
	return o, nil
}

func (o *output) abort() {
	o.f.Close()
	removeFile(o.tmp)
}

// finish completes the segment, checks its Info with check, fsyncs it,
// renames it into place and opens it. The caller syncs the directory.
func (o *output) finish(check func(segment.Info) error) (*table, error) {
	info, err := o.w.Finish()
	if err == nil {
		err = o.bw.Flush()
	}
	if err == nil {
		err = o.f.Sync()
	}
	if err == nil && check != nil {
		err = check(info)
	}
	if err != nil {
		o.abort()
		return nil, err
	}
	if err := o.f.Close(); err != nil {
		removeFile(o.tmp)
		return nil, err
	}
	if err := renameFile(o.tmp, o.final); err != nil {
		removeFile(o.tmp)
		return nil, err
	}
	t, err := openTable(filepath.Dir(o.final), o.seq)
	if err != nil {
		removeFile(o.final)
		return nil, err
	}
	return t, nil
}

// Compact makes rev the minimum revision. Versions only older revisions
// need stay on disk until a segment compaction rewrites the segments
// holding them (CompactAll rewrites them all).
func (s *Store) Compact(rev storage.Revision) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.RLock()
	closed, head, minRev := s.closed, s.head, s.minRev
	s.mu.RUnlock()
	if closed {
		return storage.ErrClosed
	}
	if rev > head {
		return fmt.Errorf("%w: compact to %d past head %d", storage.ErrFutureRevision, rev, head)
	}
	if rev <= minRev {
		return nil
	}
	s.settleLocked()
	if err := s.log.Append(record{Min: rev}); err != nil {
		// The log's queue stops after a failed record: the next commit
		// resumes it.
		s.pubMu.Lock()
		s.failed = true
		s.pubMu.Unlock()
		return fmt.Errorf("diskstore: write-ahead log: %w", err)
	}
	s.mu.Lock()
	s.minRev = rev
	s.mu.Unlock()
	s.kickCompactor()
	return nil
}

// Changes returns up to limit batches committed after revision after.
func (s *Store) Changes(after storage.Revision, limit int) ([]storage.Change, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: limit %d", storage.ErrInvalid, limit)
	}
	s.mu.RLock()
	if err := s.readableLocked(after); err != nil {
		s.mu.RUnlock()
		return nil, err
	}
	to := s.head
	if uint64(limit) < uint64(to-after) {
		to = after + storage.Revision(limit)
	}
	v := s.cur
	v.refs.Add(1)
	// The memtables' logs, oldest first, and where they begin.
	lo := to + 1
	var recent []storage.Change
	for i := len(v.mems) - 1; i >= 0; i-- {
		m := v.mems[i]
		if m.empty() || m.last <= after || m.first > to {
			lo = min(lo, m.first)
			continue
		}
		from := max(m.first, after+1)
		recent = append(recent, m.log[from-m.first:min(m.last, to)-m.first+1]...)
		lo = min(lo, m.first)
	}
	s.mu.RUnlock()
	defer v.unref()
	if after+1 >= lo {
		return recent, nil
	}
	old, err := v.segmentChanges(after, min(to, lo-1))
	if err != nil {
		return nil, err
	}
	return append(old, recent...), nil
}

// segmentChanges rebuilds the batches of revisions after+1 to to from the
// segments' versions.
func (v *version) segmentChanges(after, to storage.Revision) ([]storage.Change, error) {
	out := make([]storage.Change, to-after)
	for t := range v.tables() {
		if t.info.MaxRev <= uint64(after) || t.info.MinRev > uint64(to) {
			continue
		}
		it := t.r.NewIter()
		for ok := it.First(); ok; ok = it.Next() {
			e := it.Entry()
			if e.Rev <= uint64(after) || e.Rev > uint64(to) {
				continue
			}
			m := storage.Mutation{Key: bytes.Clone(e.Key), Delete: e.Deleted}
			if !e.Deleted {
				m.Value = append([]byte{}, e.Value...)
			}
			c := &out[e.Rev-uint64(after)-1]
			c.Revision = storage.Revision(e.Rev)
			c.Mutations = append(c.Mutations, m)
		}
		if err := it.Err(); err != nil {
			return nil, fmt.Errorf("diskstore: segment %d: %w", t.seq, err)
		}
	}
	for i := range out {
		if out[i].Revision != after+storage.Revision(i)+1 {
			return nil, fmt.Errorf("%w: no versions of revision %d", ErrCorrupt, after+storage.Revision(i)+1)
		}
		slices.SortFunc(out[i].Mutations, func(x, y storage.Mutation) int { return bytes.Compare(x.Key, y.Key) })
	}
	return out, nil
}

// Wait blocks until the head is greater than after or ctx ends.
func (s *Store) Wait(ctx context.Context, after storage.Revision) error {
	for {
		s.mu.RLock()
		closed, rev, ch := s.closed, s.head, s.changed
		s.mu.RUnlock()
		if closed {
			return storage.ErrClosed
		}
		if rev > after {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Stats describes what a store holds.
type Stats struct {
	Memtables     int   // the active one and those waiting to be flushed
	MemtableBytes int64 // their sizes as counted against MemtableSize
	Segments      int
	SegmentBytes  int64
	LogFiles      int
	// Log counts the commits written to the write-ahead log since Open,
	// the groups they were written in and the log's fsyncs.
	Log wal.Stats
	// Levels has the segments and bytes of each level, level 0 first,
	// down to the lowest level that holds a segment.
	Levels []LevelStats
	// Compactions counts the compactions this store has finished,
	// moves of a segment to the next level included, and the bytes
	// they read and wrote.
	Compactions                       uint64
	CompactionRead, CompactionWritten int64
}

// LevelStats describes one level.
type LevelStats struct {
	Segments int
	Bytes    int64
}

// Stats returns the store's current shape.
func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := Stats{Memtables: len(s.cur.mems), LogFiles: len(s.logSeqs), Log: s.logStats}
	ls := s.log.Stats()
	st.Log.Commits += ls.Commits
	st.Log.Groups += ls.Groups
	st.Log.Syncs += ls.Syncs
	for _, m := range s.cur.mems {
		st.MemtableBytes += m.size.Load()
	}
	add := func(level []*table) {
		var ls LevelStats
		for _, t := range level {
			ls.Segments++
			ls.Bytes += t.info.Size
		}
		st.Segments += ls.Segments
		st.SegmentBytes += ls.Bytes
		st.Levels = append(st.Levels, ls)
	}
	add(s.cur.l0)
	for _, lv := range s.cur.levels {
		add(lv)
	}
	for len(st.Levels) > 1 && st.Levels[len(st.Levels)-1].Segments == 0 {
		st.Levels = st.Levels[:len(st.Levels)-1]
	}
	st.Compactions = s.cstats.count
	st.CompactionRead, st.CompactionWritten = s.cstats.read, s.cstats.written
	return st
}

// Close stops the flusher, closes the log and releases the directory.
// Frozen memtables that were not flushed are replayed from their log
// files at the next Open.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return storage.ErrClosed
	}
	s.closed = true
	close(s.changed)
	close(s.flushed)
	s.mu.Unlock()

	close(s.quit)
	<-s.done
	<-s.cdone
	// A CompactAll that is running sees quit and stops; the version is
	// released after it.
	s.compactMu.Lock()
	defer s.compactMu.Unlock()
	s.writeMu.Lock()
	// The commits in flight are written by the log's Close; wait until
	// they are published too.
	s.settleLocked()
	err := s.log.Close()
	s.writeMu.Unlock()
	s.cur.unref()
	if cerr := s.lock.Close(); err == nil {
		err = cerr
	}
	return err
}

type reader struct {
	s   *Store
	rev storage.Revision
}

func (r *reader) Revision() storage.Revision { return r.rev }

func (r *reader) Get(key []byte) (storage.Item, bool, error) {
	if err := storage.ValidateKey(key); err != nil {
		return storage.Item{}, false, err
	}
	v, err := r.s.acquire(r.rev)
	if err != nil {
		return storage.Item{}, false, err
	}
	defer v.unref()
	e, found, err := v.get(key, r.rev)
	if err != nil || !found || e.Deleted {
		return storage.Item{}, false, err
	}
	return storage.Item{Key: e.Key, Value: e.Value, ModRevision: storage.Revision(e.Rev)}, true, nil
}

// recheck is how many items a scan delivers between checks that its
// revision is still readable.
const recheck = 256

func (r *reader) Scan(rg storage.Range, fn func(storage.Item) bool) error {
	if err := rg.Validate(); err != nil {
		return err
	}
	v, err := r.s.acquire(r.rev)
	if err != nil {
		return err
	}
	defer v.unref()
	m := newMerger(v, r.rev, rg)
	n := 0
	for m.next() {
		if n++; n%recheck == 0 {
			if err := r.s.readable(r.rev); err != nil {
				return err
			}
		}
		if !fn(m.item) {
			return nil
		}
	}
	return m.err
}

// source is one memtable or segment as a merge input.
type source interface {
	first() bool
	seek(key []byte, rev uint64) bool
	next() bool
	entry() segment.Entry
	err() error
}

type segIter struct{ it *segment.Iter }

func (s segIter) first() bool                      { return s.it.First() }
func (s segIter) seek(key []byte, rev uint64) bool { return s.it.Seek(key, rev) }
func (s segIter) next() bool                       { return s.it.Next() }
func (s segIter) entry() segment.Entry             { return s.it.Entry() }
func (s segIter) err() error                       { return s.it.Err() }

// cursor is a positioned source in the merge heap.
type cursor struct {
	src   source
	e     segment.Entry
	owned bool // the entry's slices stay valid: a memtable's
}

// merger yields the items a reader at rev sees in a range, merging every
// memtable and segment of a version.
type merger struct {
	h    []*cursor
	rev  uint64
	end  []byte
	last []byte
	seen bool
	item storage.Item
	err  error
}

func newMerger(v *version, rev storage.Revision, rg storage.Range) *merger {
	m := &merger{rev: uint64(rev), end: rg.End}
	add := func(src source, owned bool) {
		var ok bool
		if rg.Start == nil {
			ok = src.first()
		} else {
			ok = src.seek(rg.Start, uint64(rev))
		}
		if ok {
			m.h = append(m.h, &cursor{src: src, e: src.entry(), owned: owned})
		} else if err := src.err(); err != nil && m.err == nil {
			m.err = err
		}
	}
	for _, mt := range v.mems {
		if mt.first <= rev {
			add(&memIter{m: mt}, true)
		}
	}
	for _, t := range v.l0 {
		if t.info.MinRev <= uint64(rev) {
			add(segIter{t.r.NewIter()}, false)
		}
	}
	for _, lv := range v.levels {
		if len(lv) > 0 {
			add(&levelIter{level: lv}, false)
		}
	}
	for i := len(m.h)/2 - 1; i >= 0; i-- {
		m.down(i)
	}
	return m
}

// less orders cursors by their entries. No two sources hold the same
// version: each revision is in exactly one memtable or segment.
func (m *merger) less(a, b *cursor) bool {
	return segment.Compare(a.e.Key, a.e.Rev, b.e.Key, b.e.Rev) < 0
}

func (m *merger) down(i int) {
	n := len(m.h)
	for {
		l := 2*i + 1
		if l >= n {
			return
		}
		j := l
		if r := l + 1; r < n && m.less(m.h[r], m.h[l]) {
			j = r
		}
		if !m.less(m.h[j], m.h[i]) {
			return
		}
		m.h[i], m.h[j] = m.h[j], m.h[i]
		i = j
	}
}

// advance moves the top cursor on and restores the heap.
func (m *merger) advance() {
	c := m.h[0]
	if c.src.next() {
		c.e = c.src.entry()
	} else {
		if err := c.src.err(); err != nil && m.err == nil {
			m.err = err
		}
		last := len(m.h) - 1
		m.h[0] = m.h[last]
		m.h = m.h[:last]
	}
	if len(m.h) > 0 {
		m.down(0)
	}
}

// next moves to the next visible item.
func (m *merger) next() bool {
	for len(m.h) > 0 && m.err == nil {
		c := m.h[0]
		e := c.e
		if m.end != nil && bytes.Compare(e.Key, m.end) >= 0 {
			return false
		}
		if e.Rev > m.rev || (m.seen && bytes.Equal(e.Key, m.last)) {
			m.advance()
			continue
		}
		// The newest version at or before rev of a new key.
		m.last = append(m.last[:0], e.Key...)
		m.seen = true
		if e.Deleted {
			m.advance()
			continue
		}
		if c.owned {
			m.item = storage.Item{Key: e.Key, Value: e.Value, ModRevision: storage.Revision(e.Rev)}
		} else {
			m.item = storage.Item{Key: bytes.Clone(e.Key), Value: append([]byte{}, e.Value...), ModRevision: storage.Revision(e.Rev)}
		}
		m.advance()
		return true
	}
	return false
}
