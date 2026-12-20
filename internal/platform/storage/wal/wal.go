// Package wal is the platform's one append-only log: a typed stream of
// checksummed records in a single file, used by every track for state that
// must survive a crash (relationships, sessions, pins and approvals).
//
// A stream file is a sequence of lines:
//
//	<crc32c of payload, 8 hex digits> <payload>\n
//
// the framing grantd's write-ahead log and wicket's session log already used,
// so their existing files open unchanged. The payload is one encoded record
// (JSON unless the stream has its own codec) and never contains a newline.
//
// Recovery replays every intact record in order. A crash can leave a torn
// final line; it is dropped, because its write was never acknowledged. A bad
// record anywhere else means the file is damaged, and Open stops with
// ErrCorrupt instead of guessing. Every append is all or nothing: a failed
// write is truncated away, and if even that fails the stream refuses further
// appends rather than writing after garbage.
//
// Each stream has its own fsync policy: SyncAlways makes a record durable
// before Append returns, SyncInterval fsyncs in the background at a fixed
// interval, and SyncNever leaves it to explicit Sync calls and Close. Replace
// atomically swaps the whole file for a snapshot (write a temporary file,
// fsync, rename, fsync the directory), which is how callers compact at
// start-up. Mark and Checkpoint compact while writes continue: the snapshot
// and the commits queued after the mark go into a new file without holding
// the stream, which is switched in at the end in one short step
// (checkpoint.go).
//
// Appends go through a commit queue (group commit): concurrent writers that
// arrive while one write and fsync is in progress are written together by
// the next one, with a single write and a single fsync, in the order they
// were queued. Enqueue and Commit.Wait split an append in two so a caller can
// number its records under its own lock and wait for the disk outside it.
// Such a caller opens the stream with Options.Ordered: a failed group then
// also fails every commit queued behind it and stops the queue until the
// caller resumes it, so the file never holds a record numbered after one
// that is missing.
package wal

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DefaultMaxRecord bounds one framed line when Options.MaxRecord is zero.
const DefaultMaxRecord = 16 << 20

// DefaultInterval is the SyncInterval period when Options.Interval is zero.
const DefaultInterval = time.Second

// frameOverhead is the checksum, the space and the newline around a payload.
const frameOverhead = 10

// readChunk is the reader buffer; longer lines are assembled from chunks, so
// a large MaxRecord costs nothing until a record that large shows up.
const readChunk = 64 << 10

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

var (
	// ErrCorrupt means the stream is damaged somewhere other than its last
	// record, or a record failed to apply.
	ErrCorrupt = errors.New("write-ahead log is corrupt")
	// ErrUnavailable means the stream refuses appends: a partial record
	// could not be removed, or an acknowledged record may not have reached
	// the disk. Replace with the caller's full state heals it.
	ErrUnavailable = errors.New("write-ahead log unavailable")
	// ErrClosed is returned by operations on a closed stream.
	ErrClosed = errors.New("write-ahead log is closed")
	// ErrTooLarge means a record's frame would exceed the stream's MaxRecord.
	ErrTooLarge = errors.New("record too large")
	// ErrAborted is the error of a commit on an ordered stream that was
	// not written because a commit queued before it failed, and of every
	// Enqueue from then until Resume. It is returned together with the
	// failed group's error, so errors.Is also finds that error (usually
	// ErrUnavailable).
	ErrAborted = errors.New("write-ahead log commit aborted after an earlier commit failed")
)

// SyncPolicy says when appended records are fsynced.
type SyncPolicy int

const (
	// SyncAlways fsyncs before Append returns: an acknowledged record
	// survives a power cut. A failed fsync rolls the append back.
	SyncAlways SyncPolicy = iota
	// SyncInterval fsyncs in the background every Options.Interval when
	// there are unsynced records. A crash can lose up to one interval.
	SyncInterval
	// SyncNever fsyncs only on Sync and Close; appends reach the operating
	// system and survive a process crash, not a power cut.
	SyncNever
)

func (p SyncPolicy) String() string {
	switch p {
	case SyncAlways:
		return "always"
	case SyncInterval:
		return "interval"
	case SyncNever:
		return "never"
	}
	return fmt.Sprintf("SyncPolicy(%d)", int(p))
}

// Codec turns records into payloads and back. A payload must not contain a
// newline.
type Codec[T any] interface {
	Marshal(T) ([]byte, error)
	Unmarshal([]byte) (T, error)
}

// JSON is the default codec. With Strict, unknown fields and trailing data
// are decoding errors.
type JSON[T any] struct{ Strict bool }

// Marshal encodes v as compact JSON, which never holds a raw newline.
func (JSON[T]) Marshal(v T) ([]byte, error) { return json.Marshal(v) }

// Unmarshal decodes one JSON value.
func (c JSON[T]) Unmarshal(b []byte) (T, error) {
	var v T
	if !c.Strict {
		err := json.Unmarshal(b, &v)
		return v, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return v, errors.New("trailing data after record")
	}
	return v, nil
}

// Options configures a stream. The zero value is a JSON stream that fsyncs
// every append.
type Options[T any] struct {
	Codec     Codec[T]      // nil means JSON[T]{}
	Sync      SyncPolicy    // when appends are fsynced
	Interval  time.Duration // SyncInterval period; 0 means DefaultInterval
	MaxRecord int           // largest framed line in bytes; 0 means DefaultMaxRecord
	// Validate checks a decoded record during replay. A record it rejects
	// counts as damage: dropped when it is the last line, ErrCorrupt
	// anywhere else. Errors from the apply function are always ErrCorrupt.
	Validate func(T) error
	// OpenFile opens the stream's file (at Open) and the snapshot's
	// temporary file (at Replace); nil opens them with os.OpenFile and mode
	// 0600. A caller that wraps the files sees every handle the stream
	// uses: after Replace renames the snapshot into place it closes the
	// previous file and appends go to the snapshot's handle, and a Replace
	// that fails closes the snapshot's handle instead.
	OpenFile func(path string, flag int) (File, error)
	// Ordered says each commit depends on the ones queued before it, as
	// when the caller numbers its records (revisions) in queue order. When
	// a group fails, every commit still queued behind it fails with
	// ErrAborted without being written, the failed and aborted commits'
	// queue positions are given back, and Enqueue fails with ErrAborted
	// until Resume. The file then never holds a record whose predecessor
	// in queue order is missing. Without Ordered, commits queued behind a
	// failed group are written by the next one, as independent appends.
	Ordered bool
}

func (o Options[T]) codec() Codec[T] {
	if o.Codec == nil {
		return JSON[T]{}
	}
	return o.Codec
}

func (o Options[T]) openFile(path string, flag int) (File, error) {
	if o.OpenFile == nil {
		return openFile(path, flag)
	}
	return o.OpenFile(path, flag)
}

func (o Options[T]) maxRecord() int {
	if o.MaxRecord <= 0 {
		return DefaultMaxRecord
	}
	return o.MaxRecord
}

// File is the part of *os.File a stream uses.
type File interface {
	io.Reader
	io.Writer
	io.Seeker
	Sync() error
	Truncate(int64) error
	Close() error
}

// Hooks for fault injection in tests.
var (
	openFile = func(path string, flag int) (File, error) { return os.OpenFile(path, flag, 0o600) }
	rename   = os.Rename
	syncDir  = func(dir string) error {
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer d.Close()
		return d.Sync()
	}
)

// Stream is an open log of records of type T. It is safe for concurrent use.
type Stream[T any] struct {
	path  string
	opts  Options[T]
	codec Codec[T]
	max   int

	mu      sync.Mutex
	f       File
	size    int64
	records int
	dirty   bool  // appended since the last fsync
	broken  error // set when appends must stop
	closed  bool
	group   []byte // the leader's buffer for a group of several commits
	stats   Stats

	// replacing serializes Replace and Checkpoint, which both build the
	// stream's next file at path + ".tmp".
	replacing sync.Mutex

	q *commitQueue

	stop     chan struct{} // closed to end the SyncInterval loop
	done     chan struct{}
	stopOnce sync.Once
}

// Open replays the stream at path through apply, drops a torn tail, and opens
// the file for appending, creating it when missing. A nil apply only
// validates.
func Open[T any](path string, opts Options[T], apply func(T) error) (*Stream[T], error) {
	f, err := opts.openFile(path, os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	s := &Stream[T]{path: path, opts: opts, codec: opts.codec(), max: opts.maxRecord(), f: f}
	good, n, err := Scan(f, opts, apply)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	end, err := f.Seek(0, io.SeekEnd)
	if err == nil && end != good {
		// Drop the torn tail, durably, so a later append can't land
		// after it.
		if err = f.Truncate(good); err == nil {
			err = f.Sync()
		}
	}
	if err == nil {
		_, err = f.Seek(good, io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	s.size, s.records = good, n
	s.q = newCommitQueue(uint64(n), opts.Ordered, s.writeGroup)
	if opts.Sync == SyncInterval {
		iv := opts.Interval
		if iv <= 0 {
			iv = DefaultInterval
		}
		s.stop, s.done = make(chan struct{}), make(chan struct{})
		go s.syncLoop(iv)
	}
	return s, nil
}

// Scan reads records from r and applies every intact one in order. It
// returns the offset where the intact prefix ends and how many records it
// holds. A torn or damaged final line is not an error; damage before the
// last line, an oversized line or an apply error is ErrCorrupt.
func Scan[T any](r io.Reader, opts Options[T], apply func(T) error) (int64, int, error) {
	codec, max := opts.codec(), opts.maxRecord()
	br := bufio.NewReaderSize(r, readChunk)
	var (
		offset int64
		n      int
		line   []byte
	)
	for {
		line = line[:0]
		var err error
		for {
			var chunk []byte
			chunk, err = br.ReadSlice('\n')
			line = append(line, chunk...)
			if len(line) > max {
				return 0, 0, fmt.Errorf("%w: record at offset %d is longer than %d bytes", ErrCorrupt, offset, max)
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				break
			}
		}
		if errors.Is(err, io.EOF) {
			// No trailing newline: a torn final write. Drop it.
			return offset, n, nil
		}
		if err != nil {
			return 0, 0, err
		}
		rec, derr := Decode(codec, line[:len(line)-1])
		if derr == nil && opts.Validate != nil {
			derr = opts.Validate(rec)
		}
		if derr != nil {
			// Damaged record: fine if it is the last thing in the file.
			if _, perr := br.Peek(1); errors.Is(perr, io.EOF) {
				return offset, n, nil
			}
			return 0, 0, fmt.Errorf("%w: record at offset %d: %v", ErrCorrupt, offset, derr)
		}
		if apply != nil {
			if err := apply(rec); err != nil {
				return 0, 0, fmt.Errorf("%w: record at offset %d: %v", ErrCorrupt, offset, err)
			}
		}
		offset += int64(len(line))
		n++
	}
}

// Frame appends one framed line holding payload to dst.
func Frame(dst, payload []byte) []byte {
	var sum [4]byte
	c := crc32.Checksum(payload, castagnoli)
	sum[0], sum[1], sum[2], sum[3] = byte(c>>24), byte(c>>16), byte(c>>8), byte(c)
	dst = hex.AppendEncode(dst, sum[:])
	dst = append(dst, ' ')
	dst = append(dst, payload...)
	return append(dst, '\n')
}

// Unframe checks one line (without its newline) and returns its payload.
func Unframe(line []byte) ([]byte, error) {
	if len(line) < frameOverhead || line[8] != ' ' {
		return nil, errors.New("malformed record")
	}
	var sum [4]byte
	if _, err := hex.Decode(sum[:], line[:8]); err != nil {
		return nil, errors.New("malformed checksum")
	}
	payload := line[9:]
	want := uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	if crc32.Checksum(payload, castagnoli) != want {
		return nil, errors.New("checksum mismatch")
	}
	return payload, nil
}

// Encode frames records with codec as the bytes Append would write.
func Encode[T any](codec Codec[T], max int, recs ...T) ([]byte, error) {
	var buf []byte
	for _, rec := range recs {
		payload, err := codec.Marshal(rec)
		if err != nil {
			return nil, err
		}
		if bytes.IndexByte(payload, '\n') >= 0 {
			return nil, errors.New("wal: encoded record contains a newline")
		}
		if len(payload)+frameOverhead > max {
			return nil, fmt.Errorf("%w: %d bytes framed, limit %d", ErrTooLarge, len(payload)+frameOverhead, max)
		}
		buf = Frame(buf, payload)
	}
	return buf, nil
}

// Decode checks one line (without its newline) and decodes its record.
func Decode[T any](codec Codec[T], line []byte) (T, error) {
	payload, err := Unframe(line)
	if err != nil {
		var zero T
		return zero, err
	}
	rec, err := codec.Unmarshal(payload)
	if err != nil {
		return rec, fmt.Errorf("bad payload: %v", err)
	}
	return rec, nil
}

// Append writes recs as one write. Under SyncAlways they are on disk when it
// returns. Nothing is written if any record fails to encode, and a failed
// write leaves the file as it was. Concurrent appends share writes and
// fsyncs through the stream's commit queue (see Enqueue).
func (s *Stream[T]) Append(recs ...T) error {
	return s.append(s.opts.Sync == SyncAlways, recs)
}

// AppendSync is Append under SyncAlways whatever the stream's policy: recs
// are on disk when it returns, and a failed write or fsync leaves the file
// as it was. It lets one stream mix records that must be durable with
// records that may be lost in a power cut (SyncNever or SyncInterval).
// Records appended earlier without an fsync are covered by its fsync when it
// succeeds; when it fails they keep the promise of their own policy.
func (s *Stream[T]) AppendSync(recs ...T) error {
	return s.append(true, recs)
}

func (s *Stream[T]) append(durable bool, recs []T) error {
	c, err := s.enqueue(durable, recs)
	if err != nil {
		return err
	}
	return c.Wait()
}

// Enqueue puts recs on the stream's commit queue as one commit and returns
// without writing them; Commit.Wait writes them and reports the outcome.
// Commits reach the file in the order they were enqueued, so a caller that
// numbers its records (revisions) under its own lock and enqueues them under
// that same lock gets them on disk in revision order, while it waits for the
// disk outside the lock. Under SyncAlways the commit is on disk when Wait
// returns nil. Nothing is queued if any record fails to encode.
//
// Group commit: the first waiter to find no write in progress becomes the
// leader. It takes every queued commit, writes them with one write, issues
// one fsync if any of them needs it, and wakes all of their waiters; commits
// queued while it was busy wait for the next leader. A failed write or fsync
// is truncated away and fails every commit in the group.
//
// A commit that nobody waits for is still written by the next leader, or by
// Sync, Replace or Close, which first drain the queue.
func (s *Stream[T]) Enqueue(recs ...T) (*Commit, error) {
	return s.enqueue(s.opts.Sync == SyncAlways, recs)
}

// EnqueueSync is Enqueue with the commit made durable whatever the stream's
// policy, as AppendSync is to Append.
func (s *Stream[T]) EnqueueSync(recs ...T) (*Commit, error) {
	return s.enqueue(true, recs)
}

func (s *Stream[T]) enqueue(durable bool, recs []T) (*Commit, error) {
	if len(recs) == 0 {
		return &Commit{done: true}, nil
	}
	b, err := Encode(s.codec, s.max, recs...)
	if err != nil {
		return nil, err
	}
	return s.q.enqueue(b, len(recs), durable)
}

// Resume restarts an ordered stream's queue after a failed group stopped
// it, and returns the queue position the next commit will get: the
// position of the first commit that failed, since a stopped queue gives
// back the positions of the commits it failed. A caller that numbers its
// records holds its own lock, calls Resume and numbers the next record
// from the position it returns. When the queue is running it changes
// nothing and returns the next position. Whether the next commit is then
// written depends on the stream: one that refuses appends (Err) keeps
// refusing them until Replace.
func (s *Stream[T]) Resume() uint64 {
	q := s.q
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stopped = nil
	return q.next
}

// Commit is one queued append: the records of one Enqueue call.
type Commit struct {
	q       *commitQueue
	seq     uint64
	n       int
	b       []byte
	durable bool
	done    bool // guarded by q.mu
	err     error
}

// Seq is the queue position of the commit's first record. Positions count
// records in the order they were enqueued since the stream was opened,
// starting at the number of records Open replayed. On a stream that is not
// Ordered a commit that fails does not give its positions back, so later
// commits keep their order but the file may hold fewer records than the
// positions suggest. On an Ordered stream the positions of failed commits
// are given back (see Resume), so the records written since Open hold
// consecutive positions.
func (c *Commit) Seq() uint64 { return c.seq }

// Len is the number of records in the commit.
func (c *Commit) Len() int { return c.n }

// Wait blocks until the commit has been written, leading a group itself if
// no write is in progress, and returns its error: nil when it is in the file
// (and on disk, when durable). Waiting again returns the same result.
func (c *Commit) Wait() error {
	if c.q == nil {
		return nil
	}
	q := c.q
	q.mu.Lock()
	defer q.mu.Unlock()
	for !c.done {
		if q.leading {
			q.cond.Wait()
			continue
		}
		// c is not done and nobody is writing, so it is still queued.
		q.lead()
	}
	return c.err
}

// commitQueue holds commits waiting to be written. It knows nothing of the
// record type; write is the stream's group append.
type commitQueue struct {
	mu        sync.Mutex
	cond      sync.Cond
	pending   []*Commit
	leading   bool
	leadFirst uint64 // the position of the group being written, while leading
	next      uint64
	ordered   bool
	stopped   error // ordered: why Enqueue fails until Resume
	mark      *Mark // the checkpoint mark in force, if any (checkpoint.go)
	write     func(batch []*Commit, m *Mark) error
}

func newCommitQueue(next uint64, ordered bool, write func([]*Commit, *Mark) error) *commitQueue {
	q := &commitQueue{next: next, ordered: ordered, write: write}
	q.cond.L = &q.mu
	return q
}

func (q *commitQueue) enqueue(b []byte, n int, durable bool) (*Commit, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped != nil {
		return nil, q.stopped
	}
	c := &Commit{q: q, seq: q.next, n: n, b: b, durable: durable}
	q.next += uint64(n)
	q.pending = append(q.pending, c)
	return c, nil
}

// lead writes every queued commit as one group. It is called with mu held
// and no leader, releases mu for the write and holds it again on return.
func (q *commitQueue) lead() {
	batch := q.pending
	q.pending = nil
	q.leading, q.leadFirst = true, batch[0].seq
	// A mark taken while the group is written is after all of it, so
	// only a mark in force now can learn where its tail starts here.
	m := q.mark
	q.mu.Unlock()
	err := q.write(batch, m)
	q.mu.Lock()
	if err != nil && q.mark != nil && batch[0].seq < q.mark.pos {
		// A commit a checkpoint's snapshot covers is not in the file.
		q.mark.fail(fmt.Errorf("a commit before the mark failed: %w", err))
	}
	for _, c := range batch {
		c.done, c.err, c.b = true, err, nil
	}
	if err != nil && q.ordered {
		// Everything queued behind the failed group was numbered after
		// it: writing it would leave a gap in the file. Fail it, give
		// every failed position back, and stop the queue until the
		// caller has seen the failure and calls Resume.
		aborted := fmt.Errorf("%w: %w", ErrAborted, err)
		for _, c := range q.pending {
			c.done, c.err, c.b = true, aborted, nil
		}
		q.pending = nil
		q.next = batch[0].seq
		q.stopped = aborted
	}
	q.leading = false
	q.cond.Broadcast()
}

// drain returns once every commit queued before the call has been written.
func (q *commitQueue) drain() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.leading || len(q.pending) > 0 {
		if q.leading {
			q.cond.Wait()
			continue
		}
		q.lead()
	}
}

// writeGroup appends a group of commits with one write and at most one
// fsync. The file and the counters change only if all of it succeeds.
func (s *Stream[T]) writeGroup(batch []*Commit, m *Mark) (err error) {
	durable, size, recs := false, 0, 0
	for _, c := range batch {
		durable = durable || c.durable
		size += len(c.b)
		recs += c.n
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m != nil {
		defer func() {
			if err == nil {
				m.written(batch, s.size-int64(size), s.records-recs)
			}
		}()
	}
	if err := s.usable(); err != nil {
		return err
	}
	b := batch[0].b
	if len(batch) > 1 {
		s.group = s.group[:0]
		for _, c := range batch {
			s.group = append(s.group, c.b...)
		}
		b = s.group
		if cap(s.group) > maxGroupBuffer {
			s.group = nil // don't keep a rare huge group's buffer
		}
	}
	if _, err := s.f.Write(b); err != nil {
		return s.rollback(err)
	}
	if durable {
		if err := s.f.Sync(); err != nil {
			return s.rollback(err)
		}
		s.dirty = false
		s.stats.Syncs++
	} else {
		s.dirty = true
	}
	s.size += int64(size)
	s.records += recs
	s.stats.Groups++
	s.stats.Commits += uint64(len(batch))
	return nil
}

// maxGroupBuffer is the largest group buffer a stream keeps between groups.
const maxGroupBuffer = 1 << 20

// Stats counts what a stream has written since it was opened.
type Stats struct {
	Commits uint64 // appends and commits written
	Groups  uint64 // writes they were grouped into
	Syncs   uint64 // fsyncs of the file: by groups, Sync, the interval and Close
	// Checkpoints counts the online checkpoints that switched the stream
	// to a new file (Checkpoint).
	Checkpoints uint64
}

// Stats returns the stream's counters.
func (s *Stream[T]) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

func (s *Stream[T]) usable() error {
	if s.closed {
		return ErrClosed
	}
	if s.broken != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, s.broken)
	}
	return nil
}

// rollback removes a partially written append so the file stays a clean
// sequence of records. If that is impossible the stream refuses further
// appends rather than writing after garbage.
func (s *Stream[T]) rollback(cause error) error {
	if err := s.f.Truncate(s.size); err != nil {
		s.broken = fmt.Errorf("could not remove a partial record after %v: %v", cause, err)
		return fmt.Errorf("%w: %v", ErrUnavailable, s.broken)
	}
	if _, err := s.f.Seek(s.size, io.SeekStart); err != nil {
		s.broken = fmt.Errorf("could not seek after removing a partial record: %v", err)
		return fmt.Errorf("%w: %v", ErrUnavailable, s.broken)
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, cause)
}

// Sync fsyncs records appended since the last fsync. A failure means
// acknowledged records may be lost, so the stream stops taking appends.
func (s *Stream[T]) Sync() error {
	s.q.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return err
	}
	return s.syncLocked()
}

func (s *Stream[T]) syncLocked() error {
	if !s.dirty {
		return nil
	}
	if err := s.f.Sync(); err != nil {
		s.broken = fmt.Errorf("fsync: %v", err)
		return fmt.Errorf("%w: %v", ErrUnavailable, s.broken)
	}
	s.dirty = false
	s.stats.Syncs++
	return nil
}

func (s *Stream[T]) syncLoop(iv time.Duration) {
	defer close(s.done)
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.mu.Lock()
			if s.broken == nil && !s.closed {
				_ = s.syncLocked() // a failure marks the stream broken
			}
			s.mu.Unlock()
		}
	}
}

// Replace atomically swaps the stream's contents for recs: a crash leaves
// either the old file or the new one, never a mix. It is how callers compact
// a stream into a snapshot of their state, and since that state holds only
// acknowledged records, it also heals a stream that stopped taking appends.
// Commits queued before the call are written to the old file first.
func (s *Stream[T]) Replace(recs []T) error {
	b, err := Encode(s.codec, s.max, recs...)
	if err != nil {
		return err
	}
	s.replacing.Lock()
	defer s.replacing.Unlock()
	s.q.drain()
	s.q.mu.Lock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.q.mark; m != nil {
		// The file the mark points into is going away. A mark taken
		// from here on points into the new one.
		m.fail(errors.New("the stream was replaced"))
	}
	s.q.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	tmpPath := s.path + ".tmp"
	tmp, err := s.opts.openFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := rename(tmpPath, s.path); err != nil {
		return fail(err)
	}
	// The new file is the stream from here on, whatever happens next.
	s.f.Close()
	s.f, s.size, s.records, s.dirty, s.broken = tmp, int64(len(b)), len(recs), false, nil
	if err := syncDir(filepath.Dir(s.path)); err != nil {
		// The rename may not survive a power cut, so appends after it
		// could be lost with it.
		s.broken = fmt.Errorf("fsync directory after replace: %v", err)
		return fmt.Errorf("%w: %v", ErrUnavailable, s.broken)
	}
	return nil
}

// Close writes queued commits, fsyncs unsynced records and closes the file.
// Closing twice is a no-op; commits queued after Close fail with ErrClosed.
func (s *Stream[T]) Close() error {
	s.q.drain()
	if s.stop != nil {
		s.stopOnce.Do(func() {
			close(s.stop)
			<-s.done
		})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if s.broken == nil {
		err = s.syncLocked()
	}
	if cerr := s.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Path returns the stream's file.
func (s *Stream[T]) Path() string { return s.path }

// Size returns the bytes of intact records in the file.
func (s *Stream[T]) Size() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.size
}

// Records returns how many records the file holds: those replayed at Open or
// written by Replace, plus every append since.
func (s *Stream[T]) Records() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.records
}

// Err reports why the stream refuses appends, or nil.
func (s *Stream[T]) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, s.broken)
	}
	return nil
}
