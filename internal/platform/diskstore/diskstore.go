// Package diskstore is the disk-backed storage.MVCC: a memtable in front
// of immutable sorted segments (internal/platform/segment), with a
// write-ahead log (internal/platform/storage/wal) for what the memtable
// holds. It keeps every track's state on disk without an external
// database, so a store can hold more relationships, sessions and
// approvals than fit in memory.
//
// A commit appends its batch to the active log file, inserts its
// versions into the active memtable (a skip list in internal-key order
// that readers walk without a lock) and then publishes its revision. When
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
//	<20-digit seq>.log       a write-ahead log file
//	<20-digit seq>.seg       a segment
//	*.tmp                    a segment being written; removed by Open
//
// Open loads the segments in sequence order, checks that their revisions
// follow one another without a gap, and replays the log files, skipping
// batches a segment already holds, so a crash at any point of a flush
// loses nothing that was acknowledged. Each log file begins with the
// store's minimum revision and Compact appends the new one, so the
// minimum revision survives a restart.
//
// Compact here is logical: revisions below the minimum stop being
// readable, and the versions they alone need stay on disk until the
// segment compaction in a later change rewrites them.
package diskstore

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	DefaultMemtableSize = 64 << 20
	DefaultMaxImmutable = 4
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
	// Segment configures the segments flushes write.
	Segment segment.Options
}

func (o Options) withDefaults() Options {
	if o.MemtableSize <= 0 {
		o.MemtableSize = DefaultMemtableSize
	}
	if o.MaxImmutable <= 0 {
		o.MaxImmutable = DefaultMaxImmutable
	}
	return o
}

// Hooks for fault injection in tests.
var (
	createFile = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	}
	renameFile = os.Rename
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
// lists it lets go.
type table struct {
	seq  uint64
	f    *os.File
	r    *segment.Reader
	info segment.Info
	refs atomic.Int32
}

func (t *table) unref() {
	if t.refs.Add(-1) == 0 {
		t.f.Close()
	}
}

// version is what a read sees: the memtables, the active one first, and
// the segments, newest first. The store holds a reference to its current
// version and every read holds one while it runs.
type version struct {
	mems []*memtable
	segs []*table
	refs atomic.Int32
}

func newVersion(mems []*memtable, segs []*table) *version {
	v := &version{mems: mems, segs: segs}
	v.refs.Store(1)
	for _, t := range segs {
		t.refs.Add(1)
	}
	return v
}

func (v *version) unref() {
	if v.refs.Add(-1) == 0 {
		for _, t := range v.segs {
			t.unref()
		}
	}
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
	for _, t := range v.segs {
		if t.info.MinRev > uint64(rev) {
			continue
		}
		e, ok, err := t.r.Get(key, uint64(rev))
		if err != nil {
			return segment.Entry{}, false, fmt.Errorf("diskstore: segment %d: %w", t.seq, err)
		}
		if ok {
			return e, true, nil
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
	// active, log, logSeqs's appends and nextSeq.
	writeMu sync.Mutex
	active  *memtable
	log     *wal.Stream[record]
	nextSeq atomic.Uint64

	mu       sync.RWMutex
	cur      *version
	head     storage.Revision
	minRev   storage.Revision
	closed   bool
	changed  chan struct{} // closed and replaced on every commit
	flushed  chan struct{} // closed and replaced when a flush ends
	flushErr error         // the last flush's error, until one succeeds
	logSeqs  []uint64      // the log files on disk, oldest first

	work chan struct{} // wakes the flusher
	quit chan struct{}
	done chan struct{}
}

var _ storage.MVCC = (*Store)(nil)

func (s *Store) walOptions() wal.Options[record] {
	return wal.Options[record]{
		Codec:     codec{},
		Sync:      s.opts.Sync,
		Interval:  s.opts.SyncInterval,
		MaxRecord: maxRecord,
		Validate:  record.validate,
	}
}

func segName(seq uint64) string { return fmt.Sprintf("%020d.seg", seq) }
func logName(seq uint64) string { return fmt.Sprintf("%020d.log", seq) }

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
		quit:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	if err := s.load(); err != nil {
		lock.Close()
		return nil, err
	}
	go s.flushLoop()
	if s.active.size.Load() >= s.opts.MemtableSize {
		s.writeMu.Lock()
		s.rotate()
		s.writeMu.Unlock()
	}
	return s, nil
}

// load reads the directory: segments, then the log files.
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
			if err := os.Remove(filepath.Join(s.dir, name)); err != nil {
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

	var segs []*table // oldest first while loading
	defer func() {
		if err != nil {
			for _, t := range segs {
				t.f.Close()
			}
		}
	}()
	var segRev storage.Revision
	for _, seq := range segSeqs {
		t, err := openTable(s.dir, seq)
		if err != nil {
			return err
		}
		segs = append(segs, t)
		if t.info.Entries == 0 || t.info.MinRev != uint64(segRev)+1 {
			return fmt.Errorf("%w: segment %d holds revisions %d to %d, after revision %d", ErrCorrupt, seq, t.info.MinRev, t.info.MaxRev, segRev)
		}
		segRev = storage.Revision(t.info.MaxRev)
	}

	s.head = segRev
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
	if s.log == nil {
		seq := s.nextSeq.Add(1) - 1
		if s.log, err = s.newLog(seq); err != nil {
			return err
		}
		logSeqs = append(logSeqs, seq)
		mem.walSeq = seq
	}
	if s.minRev > s.head {
		s.log.Close()
		return fmt.Errorf("%w: minimum revision %d is past the head %d", ErrCorrupt, s.minRev, s.head)
	}
	s.logSeqs = logSeqs
	s.active = mem
	slices.Reverse(segs)
	s.cur = newVersion([]*memtable{mem}, segs)
	for _, t := range segs {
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
		os.Remove(path)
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
			t := &table{seq: seq, f: f, r: r, info: r.Info()}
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
func (s *Store) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	if err := b.Validate(); err != nil {
		return 0, err
	}
	for _, c := range conds {
		if err := c.Validate(); err != nil {
			return 0, err
		}
	}
	muts := b.Effective()

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	head, err := s.admit()
	if err != nil {
		return 0, err
	}
	if len(conds) > 0 {
		v, err := s.acquire(head)
		if err != nil {
			return 0, err
		}
		for _, c := range conds {
			e, found, err := v.get(c.Key, head)
			if err != nil {
				v.unref()
				return 0, err
			}
			ok := found && !e.Deleted
			if !c.Holds(storage.Item{Key: c.Key, Value: e.Value, ModRevision: storage.Revision(e.Rev)}, ok) {
				v.unref()
				return 0, c.Failed()
			}
		}
		v.unref()
	}

	rev := head + 1
	if err := s.log.Append(record{Rev: rev, Muts: muts}); err != nil {
		if errors.Is(err, wal.ErrTooLarge) {
			return 0, fmt.Errorf("%w: batch: %w", storage.ErrInvalid, err)
		}
		return 0, fmt.Errorf("diskstore: write-ahead log: %w", err)
	}
	m := s.active
	m.add(rev, muts)

	s.mu.Lock()
	m.last = rev
	m.log = append(m.log, storage.Change{Revision: rev, Mutations: muts})
	s.head = rev
	if !s.closed {
		// Close has woken the waiters already.
		close(s.changed)
		s.changed = make(chan struct{})
	}
	s.mu.Unlock()

	if m.size.Load() >= s.opts.MemtableSize {
		// A failed rotation leaves the memtable active; the next
		// commit tries again.
		s.rotate()
	}
	return rev, nil
}

// admit waits while too many frozen memtables wait for the flusher, and
// returns the head. The caller holds writeMu.
func (s *Store) admit() (storage.Revision, error) {
	for {
		s.mu.RLock()
		closed, waiting, ferr, ch, head := s.closed, len(s.cur.mems)-1, s.flushErr, s.flushed, s.head
		s.mu.RUnlock()
		if closed {
			return 0, storage.ErrClosed
		}
		if waiting < s.opts.MaxImmutable {
			return head, nil
		}
		if ferr != nil {
			return 0, fmt.Errorf("diskstore: %d memtables wait for a flush that fails: %w", waiting, ferr)
		}
		<-ch
	}
}

// rotate freezes the active memtable, when it holds anything, behind a
// new log file and memtable, and wakes the flusher. The caller holds
// writeMu.
func (s *Store) rotate() (bool, error) {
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
	s.cur = newVersion(append([]*memtable{m}, ov.mems...), ov.segs)
	s.mu.Unlock()
	ov.unref()
	prev.Close()
	s.kick()
	return true, nil
}

// Flush freezes the active memtable and waits until every frozen memtable
// is in a segment, or a flush attempt that started after the call fails.
func (s *Store) Flush() error {
	s.writeMu.Lock()
	s.mu.RLock()
	closed := s.closed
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
	for waited := false; ; waited = true {
		s.mu.RLock()
		closed, waiting, ferr, ch := s.closed, len(s.cur.mems)-1, s.flushErr, s.flushed
		s.mu.RUnlock()
		switch {
		case closed:
			return storage.ErrClosed
		case waiting == 0:
			return nil
		case ferr != nil && waited:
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
			if err := s.flushOne(mems[len(mems)-1]); err != nil {
				s.mu.Lock()
				if !s.closed {
					s.flushErr = err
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

// flushOne writes m, the oldest frozen memtable, to a segment, puts the
// segment in its place and removes the log files it came from.
func (s *Store) flushOne(m *memtable) error {
	t, err := s.writeTable(m)
	if err != nil {
		return err
	}
	// The segment is durable: the log files it came from can go before
	// anyone is told it is flushed. A log file that stays behind is
	// replayed and skipped at the next Open, and removed after the next
	// flush there.
	s.mu.RLock()
	logs := slices.Clone(s.logSeqs)
	s.mu.RUnlock()
	for _, seq := range logs {
		if seq <= m.walSeq {
			os.Remove(filepath.Join(s.dir, logName(seq)))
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
	s.cur = newVersion(mems, append([]*table{t}, ov.segs...))
	t.unref() // the version holds it now
	s.flushErr = nil
	close(s.flushed)
	s.flushed = make(chan struct{})
	s.logSeqs = slices.DeleteFunc(slices.Clone(s.logSeqs), func(seq uint64) bool { return seq <= m.walSeq })
	s.mu.Unlock()
	ov.unref()
	return nil
}

// writeTable writes m to a new segment file and opens it.
func (s *Store) writeTable(m *memtable) (*table, error) {
	seq := s.nextSeq.Add(1) - 1
	final := filepath.Join(s.dir, segName(seq))
	tmp := final + ".tmp"
	f, err := createFile(tmp)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*table, error) {
		f.Close()
		os.Remove(tmp)
		return nil, fmt.Errorf("diskstore: flushing revisions %d to %d: %w", m.first, m.last, err)
	}
	bw := bufio.NewWriterSize(f, 256<<10)
	w := segment.NewWriter(bw, s.opts.Segment)
	it := memIter{m: m}
	for ok := it.first(); ok; ok = it.next() {
		if err := w.Add(it.entry()); err != nil {
			return fail(err)
		}
	}
	info, err := w.Finish()
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		return fail(err)
	}
	if info.MinRev != uint64(m.first) || info.MaxRev != uint64(m.last) {
		return fail(fmt.Errorf("segment holds revisions %d to %d", info.MinRev, info.MaxRev))
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	if err := renameFile(tmp, final); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	if err := syncDir(s.dir); err != nil {
		// The segment may not survive a crash, but its log files do:
		// they are removed only after a flush that synced.
		os.Remove(final)
		return nil, err
	}
	return openTable(s.dir, seq)
}

// Compact makes rev the minimum revision. Versions only older revisions
// need stay on disk until segment compaction rewrites them.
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
	if err := s.log.Append(record{Min: rev}); err != nil {
		return fmt.Errorf("diskstore: write-ahead log: %w", err)
	}
	s.mu.Lock()
	s.minRev = rev
	s.mu.Unlock()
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
	for _, t := range v.segs {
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
}

// Stats returns the store's current shape.
func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := Stats{Memtables: len(s.cur.mems), Segments: len(s.cur.segs), LogFiles: len(s.logSeqs)}
	for _, m := range s.cur.mems {
		st.MemtableBytes += m.size.Load()
	}
	for _, t := range s.cur.segs {
		st.SegmentBytes += t.info.Size
	}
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
	s.writeMu.Lock()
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
	for _, t := range v.segs {
		if t.info.MinRev <= uint64(rev) {
			add(segIter{t.r.NewIter()}, false)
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
