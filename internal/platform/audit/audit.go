// Package audit writes the platform's tamper-evident, append-only log: what
// grantd (authz serve), wicket (authz gateway) and toolgate (authz mcp) did,
// in one hash chain.
//
// Each line is one JSON record:
//
//	{"seq":7,"time":"…","prev":"<sha256 of line 6>","event":"tool_call","data":{…}}
//
// A record may also carry the event envelope between "event" and "data":
// tenant, actor, subject, action, decision and correlation_id (see Envelope).
// Records written by Append, and every record of a toolgate log, have none, so
// those logs keep their exact bytes. "data" is the event's payload; each event
// type has a payload schema (see Schemas and the typed payloads in
// payloads.go), which Write and VerifyWith enforce.
//
// "prev" is the SHA-256 of the previous line's exact bytes (64 zeros for the
// first), so the records form a hash chain in the manner of Crosby and
// Wallach's tamper-evident logging and of Certificate Transparency. Changing,
// removing or reordering any line breaks the chain at the next line, and
// Verify names the line. The last line has no successor; to detect truncation
// or an edit of the newest record, compare the head hash with one stored
// elsewhere (the admin API serves it, and `authz mcp audit verify -head` checks
// it).
//
// Appends are durable before they return: the line is written and the file
// fsynced. Concurrent appends share fsyncs (group commit).
//
// Several processes may append to one file, so authz serve, gateway and mcp
// on one host can keep a single chain: point their audit log settings at the
// same path. Each append takes an exclusive flock on the file, first reads
// any records other writers added since its own last append (checking that
// they continue the chain), and writes its record after them. The lock is
// held for the write only; the fsync is shared as before. Opening takes the
// lock too, so a torn final line is only cut off when no live writer can be
// in the middle of it. On systems without flock (Windows) a log must have one
// writer.
//
// With Options.Rotation the log is cut into segments by size or age (see
// rotate.go): the file at the configured path is always the newest segment,
// the older ones sit beside it named for their first record, and the chain
// runs on from one into the next. VerifyChain checks it across all of them.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/merkle"
)

// MaxLineBytes bounds one record.
const MaxLineBytes = 1 << 20

// Genesis is the "prev" of the first record.
var Genesis = strings.Repeat("0", 64)

// ErrBroken means an earlier write or fsync failed, so the file's state is
// unknown and nothing more will be appended.
var ErrBroken = errors.New("audit: log is unusable after a failed write; restart after checking the file")

// Record is one parsed line.
type Record struct {
	Seq   uint64 `json:"seq"`
	Time  string `json:"time"`
	Prev  string `json:"prev"`
	Event string `json:"event"`
	Envelope
	Data json.RawMessage `json:"data"`
}

type record struct {
	Seq   uint64 `json:"seq"`
	Time  string `json:"time"`
	Prev  string `json:"prev"`
	Event string `json:"event"`
	Envelope
	Data any `json:"data"`
}

// file is the part of *os.File the log uses; tests substitute failing ones.
type file interface {
	io.Writer
	Truncate(size int64) error
	Seek(offset int64, whence int) (int64, error)
	Sync() error
	Close() error
}

// Log appends records. It is safe for concurrent use.
type Log struct {
	mu     sync.Mutex // guards the fields below and the file offset
	f      file
	seq    uint64
	head   string
	size   int64
	broken bool
	now    func() time.Time
	sch    *Schemas // nil: payloads are not checked
	// osf is the file itself when other processes may share it: appends
	// lock it and read their records first. nil where flock is missing.
	osf *os.File

	// Segments (rotate.go). size above is the active segment's; base adds
	// the segments this Log wrote or followed before it, so the offsets
	// syncTo compares run on across segments.
	path    string
	rot     Rotation
	first   uint64    // sequence of the active segment's first record; 0 while it is empty
	started time.Time // when the active segment's first record was written
	base    int64     // bytes of the earlier segments since this Log opened
	floor   int64     // offset known durable because a rotation fsynced it
	retired []file    // earlier segments' files, closed by the next syncTo

	syncMu sync.Mutex // serializes fsyncs
	synced int64      // file size known durable; guarded by syncMu

	// Checkpoints (checkpoint.go); signer is nil without them. cp and
	// cpNote are the newest checkpoint, guarded by mu.
	signer   *Signer
	verifier *Verifier
	// previous verifies checkpoints of the key signer replaced, before
	// previousUntil (Options.Previous).
	previous      *Verifier
	previousUntil time.Time
	cp            Checkpoint
	cpNote        []byte
	onCPError     func(error)
	cpStop        chan struct{}
	cpDone        chan struct{}
	closeOnce     sync.Once

	// tree is the Merkle tree of every record (tree.go), kept with a
	// signer only; guarded by mu.
	tree *merkle.Range

	// Retention (retain.go).
	ret           Retention
	onRetainError func(error)

	// The flusher fsyncs records AppendDeferred wrote (see flush.go).
	flushOnce   sync.Once
	flushC      chan struct{} // one pending wake-up
	flushStop   chan struct{}
	flushDone   chan struct{}
	onSyncError func(error)

	// Preallocation (prealloc.go): the step, the size this Log last
	// knew the active file to have, how it grows a file, and why it
	// stopped, if it did. Guarded by mu.
	prealloc    int64
	alloc       int64
	allocate    func(f file, off, n int64) error
	preallocErr error
}

// Options configures OpenWith.
type Options struct {
	// Now stamps records; nil means time.Now.
	Now func() time.Time
	// Schemas, if set, is enforced on every append: the event type must be
	// registered and its envelope and payload must match. The records
	// already in the file are checked by the chain only; VerifyWith checks
	// their payloads.
	Schemas *Schemas
	// Rotation, if set, cuts the log into segments by size or age.
	Rotation Rotation
	// SameRotation refuses to open a log whose active segment was started
	// by a size or age rotation under limits other than Rotation, so the
	// processes sharing one file rotate it alike (see CheckSameRotation).
	SameRotation bool
	// Signer, if set, signs checkpoints of the log (see checkpoint.go):
	// on open, every CheckpointEvery (DefaultCheckpointEvery if zero)
	// when records were added, after each rotation and on Close.
	Signer          *Signer
	CheckpointEvery time.Duration
	// Previous, if set, is the public key of the signing key Signer
	// replaced. Until PreviousUntil a checkpoint it signed counts as the
	// log's own: the stored checkpoint still guards against records cut
	// from the log's end when the log opens under the new key, and
	// retention still relies on the last checkpoint exported under the
	// old one. From PreviousUntil on, such a checkpoint counts for
	// nothing. The log signs only with Signer, so the first checkpoint
	// after the open replaces the old key's. Previous needs Signer and
	// PreviousUntil, and must not be Signer's own key.
	Previous      *Verifier
	PreviousUntil time.Time
	// OnCheckpointError, if set, is told about checkpoints that could not
	// be written on the timer or after a rotation; neither fails an
	// append.
	OnCheckpointError func(error)
	// Retention, if set, removes the oldest rotated-out segments once
	// they are past its limits and covered by the last exported
	// checkpoint (see retain.go). It needs Signer.
	Retention Retention
	// OnRetainError, if set, is told about segments that could not be
	// removed; that fails no append, and the next rotation tries again.
	OnRetainError func(error)
	// OnSyncError, if set, is told when the flusher could not fsync
	// records AppendDeferred wrote. The log is then unusable, as after
	// any failed fsync: every later append fails with ErrBroken.
	OnSyncError func(error)
	// Preallocate, if set, grows the active segment's file ahead of its
	// records in steps of this many bytes (MinPreallocate to
	// MaxPreallocate; DefaultPreallocate is a good one), so an append's
	// fsync commits its data without a new file size and new blocks (see
	// prealloc.go). While the log is open its file ends in zeros after
	// the last record; Close cuts them off.
	Preallocate int64
}

// Open opens or creates the log at path. An existing log is verified first; a
// torn final line (a write that was never acknowledged) is cut off, and any
// other damage stops the open with the line number.
func Open(path string, now func() time.Time) (*Log, error) {
	return OpenWith(path, Options{Now: now})
}

// OpenWith is Open with options.
func OpenWith(path string, o Options) (*Log, error) {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	if err := o.Rotation.check(); err != nil {
		return nil, err
	}
	if o.Retention.MaxBytes < 0 || o.Retention.MaxAge < 0 {
		return nil, errors.New("audit: retention limits must not be negative")
	}
	if o.Previous != nil {
		switch {
		case o.Signer == nil:
			return nil, errors.New("audit: a previous checkpoint key needs a signing key")
		case o.PreviousUntil.IsZero():
			return nil, errors.New("audit: a previous checkpoint key needs the time its overlap ends")
		case o.Previous.name == o.Signer.name && o.Previous.hash == o.Signer.hash:
			return nil, errors.New("audit: the previous checkpoint key is the signing key's own")
		}
	}
	if o.Retention.Enabled() && o.Signer == nil {
		return nil, errors.New("audit: retention needs a signing key: only segments an exported checkpoint covers are removed")
	}
	if err := checkPreallocate(o.Preallocate); err != nil {
		return nil, err
	}
	f, err := openActive(path)
	if err != nil {
		return nil, err
	}
	if canLock {
		// Closing the file would drop the lock too, but the open's own
		// failures close it only after this returns.
		defer unlockFile(f)
	}
	// With a signer the saved Merkle tree is taken up where it ends and
	// extended over the active segment as it is verified (tree.go).
	var resume *treeResume
	var each func(uint64, []byte, [sha256.Size]byte)
	if o.Signer != nil {
		if first, err := firstSeq(f); err == nil {
			if resume = resumeTree(path, first); resume != nil {
				each = resume.each
			}
		}
	}
	res, err := verifyFrom(f, readTorn|readTail, nil, Result{Head: Genesis}, 0, each)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: %s failed verification: %w", path, err)
	}
	if o.SameRotation {
		if err := CheckSameRotation(path, res.Started, o.Rotation); err != nil {
			f.Close()
			return nil, err
		}
	}
	// After the records and any torn line, only space a log preallocated:
	// zeros to the end of the file.
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: %w", err)
	}
	phys := fi.Size()
	lines := 0
	if res.First != 0 {
		lines = int(res.Records - res.First + 1)
	}
	if err := checkTail(f, res.Size+res.TornBytes, phys, lines+1); err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: %s failed verification: %w", path, err)
	}
	// A torn line is cut off, and with it the space after it; so is
	// unused space this writer will not use.
	if res.TornBytes > 0 || (phys > res.Size && o.Preallocate == 0) {
		if err := f.Truncate(res.Size); err != nil {
			f.Close()
			if res.TornBytes == 0 {
				return nil, fmt.Errorf("audit: cutting unused space: %w", err)
			}
			return nil, fmt.Errorf("audit: cutting a torn final line: %w", err)
		}
		phys = res.Size
	}
	if _, err := f.Seek(res.Size, io.SeekStart); err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: %w", err)
	}
	l := &Log{f: f, seq: res.Records, head: res.Head, size: res.Size, synced: res.Size, now: now, sch: o.Schemas,
		path: path, rot: o.Rotation, first: res.First, started: parseTime(res.FirstTime, now),
		onSyncError: o.OnSyncError, prealloc: o.Preallocate, alloc: phys, allocate: allocateFile}
	if canLock {
		l.osf = f
		// Under the lock no rotation of this file can be under way, so
		// what a crashed one left behind can go.
		if err := cleanRotation(path, f, res.First); err != nil {
			f.Close()
			return nil, err
		}
	}
	if o.Signer != nil {
		if o.CheckpointEvery < 0 {
			f.Close()
			return nil, errors.New("audit: negative checkpoint interval")
		}
		l.signer, l.verifier, l.onCPError = o.Signer, o.Signer.Verifier(), o.OnCheckpointError
		l.previous, l.previousUntil = o.Previous, o.PreviousUntil
		if l.tree = resume.tree(res); l.tree == nil {
			if err := l.rebuildTree(); err != nil {
				f.Close()
				return nil, err
			}
		}
		if err := l.checkOpenCheckpoint(); err != nil {
			f.Close()
			return nil, err
		}
		if err := l.checkpoint(); err != nil {
			f.Close()
			return nil, err
		}
		// Finish a removal that crashed, and remove what the limits
		// allow now.
		l.ret, l.onRetainError = o.Retention, o.OnRetainError
		l.retainNow()
		every := o.CheckpointEvery
		if every == 0 {
			every = DefaultCheckpointEvery
		}
		l.cpStop, l.cpDone = make(chan struct{}), make(chan struct{})
		go l.checkpointLoop(every)
	}
	return l, nil
}

// Append writes one record without an envelope and returns once it is on
// disk. It is how toolgate wrote every record, byte for byte.
func (l *Log) Append(event string, data any) error {
	return l.AppendWith(event, Envelope{}, data)
}

// Write appends a typed payload under its event type with an envelope.
func (l *Log) Write(env Envelope, p Payload) error {
	if p == nil {
		return errors.New("audit: nil payload")
	}
	return l.AppendWith(p.AuditEvent(), env, p)
}

// AppendWith writes one record with an envelope and returns once it is on
// disk. The event type and envelope are checked, and with Options.Schemas
// so is the payload, before anything is written.
func (l *Log) AppendWith(event string, env Envelope, data any) error {
	if err := l.check(event, env, data); err != nil {
		return err
	}
	end, err := l.write(event, env, data)
	if err != nil {
		return err
	}
	return l.syncTo(end)
}

// WriteAll appends typed payloads in order, each under its envelope, and
// returns once all of them are on disk: one fsync covers them all, where
// Write would wait for one each. Every record is checked before any is
// written. Records of other appends may fall between them. On an error the
// records before the failing one may have been written.
func (l *Log) WriteAll(envs []Envelope, ps []Payload) error {
	if len(envs) != len(ps) {
		return errors.New("audit: WriteAll needs one envelope per payload")
	}
	for i, p := range ps {
		if p == nil {
			return errors.New("audit: nil payload")
		}
		if err := l.check(p.AuditEvent(), envs[i], p); err != nil {
			return err
		}
	}
	var end int64
	for i, p := range ps {
		e, err := l.write(p.AuditEvent(), envs[i], p)
		if err != nil {
			return err
		}
		end = e
	}
	if len(ps) == 0 {
		return nil
	}
	return l.syncTo(end)
}

// check refuses a record before anything is written: a bad event type or
// envelope, and with Options.Schemas a payload that does not match.
func (l *Log) check(event string, env Envelope, data any) error {
	if err := checkEvent(event); err != nil {
		return err
	}
	if err := env.Check(); err != nil {
		return err
	}
	if l.sch != nil {
		raw, err := marshal(data)
		if err != nil {
			return fmt.Errorf("audit: encoding %s payload: %w", event, err)
		}
		if err := l.sch.Check(event, env, raw); err != nil {
			return err
		}
	}
	return nil
}

// write appends the record under the log's mutex and, for a shared file,
// its flock, and returns the file offset the record ends at. Both are
// released before the fsync, so appends from this process and others share
// it.
func (l *Log) write(event string, env Envelope, data any) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken {
		return 0, ErrBroken
	}
	if l.osf != nil {
		if err := lockFile(l.osf); err != nil {
			// Without the lock another writer may be mid-line, so the end
			// of the file is unknown (a closed file ends up here too).
			l.broken = true
			return 0, fmt.Errorf("audit: lock: %v: %w", err, ErrBroken)
		}
		// A rotation moves the lock to the new segment's file: unlock
		// whichever file is held at the end.
		defer func() { unlockFile(l.osf) }()
		if err := l.refresh(); err != nil {
			return 0, err
		}
	}
	if reason := l.due(); reason != "" {
		if err := l.rotate(reason); err != nil {
			return 0, err
		}
		if err := l.rotated(); err != nil {
			return 0, err
		}
	}
	line, err := marshal(record{Seq: l.seq + 1, Time: l.now().UTC().Format(time.RFC3339Nano),
		Prev: l.head, Event: event, Envelope: env, Data: data})
	if err != nil {
		return 0, fmt.Errorf("audit: encoding record: %w", err)
	}
	if len(line)+1 > MaxLineBytes {
		return 0, fmt.Errorf("audit: record is larger than %d bytes", MaxLineBytes)
	}
	if l.prealloc > 0 {
		l.grow(int64(len(line)) + 1)
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		// Cut off whatever part was written so the chain stays valid; if that
		// fails too, the end of the file is unknown and appends must stop.
		// The cut takes any preallocated space with it.
		if terr := l.f.Truncate(l.size); terr != nil {
			l.broken = true
		} else if _, serr := l.f.Seek(l.size, io.SeekStart); serr != nil {
			l.broken = true
		}
		l.alloc = l.size
		return 0, fmt.Errorf("audit: write: %w", err)
	}
	sum := sha256.Sum256(line)
	l.seq++
	l.head = hex.EncodeToString(sum[:])
	l.size += int64(len(line)) + 1
	if l.tree != nil {
		l.tree.AppendData(line)
	}
	if l.first == 0 {
		l.first, l.started = l.seq, l.now()
	}
	// Under the lock, so watchers see records in chain order.
	logging.Observe(logging.SourceAudit, line)
	return l.base + l.size, nil
}

// catchUp takes in the records other writers appended to a shared file
// since this writer's last append, so the next record follows them. The
// caller holds the flock, so no live writer is mid-line: a torn final line
// is one a writer that died never acknowledged, and is cut off as Open
// does. Records that do not continue the chain make the log unusable, like
// a failed write.
func (l *Log) catchUp() error {
	size, err := statSize(l.osf)
	if err != nil {
		l.broken = true
		return fmt.Errorf("audit: %v: %w", err, ErrBroken)
	}
	if size == l.size {
		return nil
	}
	if size < l.size {
		l.broken = true
		return fmt.Errorf("audit: the file shrank from %d to %d bytes under this writer: %w", l.size, size, ErrBroken)
	}
	// The file is longer than this writer's records: either someone
	// appended, or it is preallocated space (prealloc.go), which starts
	// with a NUL byte where the next record would.
	var next [1]byte
	if _, err := l.osf.ReadAt(next[:], l.size); err != nil {
		l.broken = true
		return fmt.Errorf("audit: %v: %w", err, ErrBroken)
	}
	if next[0] == 0 {
		return nil
	}
	start := Result{Records: l.seq, Head: l.head, Size: l.size, First: l.first}
	// A failure breaks the log, so the tree may take in records of a
	// stretch that then does not verify: nothing is signed after.
	var each func(uint64, []byte, [sha256.Size]byte)
	if l.tree != nil {
		each = func(_ uint64, line []byte, _ [sha256.Size]byte) { l.tree.AppendData(line) }
	}
	res, err := verifyFrom(io.NewSectionReader(l.osf, l.size, size-l.size), readTorn|readTail, nil, start, l.lines(), each)
	if err != nil {
		l.broken = true
		return fmt.Errorf("audit: records another writer appended do not verify: %v: %w", err, ErrBroken)
	}
	if res.TornBytes > 0 {
		if err := l.f.Truncate(res.Size); err != nil {
			l.broken = true
			return fmt.Errorf("audit: cutting a torn final line: %v: %w", err, ErrBroken)
		}
		l.alloc = res.Size
	}
	if _, err := l.f.Seek(res.Size, io.SeekStart); err != nil {
		l.broken = true
		return fmt.Errorf("audit: %v: %w", err, ErrBroken)
	}
	l.seq, l.head, l.size = res.Records, res.Head, res.Size
	if l.first == 0 && res.First != 0 {
		l.first, l.started = res.First, parseTime(res.FirstTime, l.now)
	}
	return nil
}

// lines is the number of records in the active segment.
func (l *Log) lines() int {
	if l.first == 0 {
		return 0
	}
	return int(l.seq - l.first + 1)
}

// syncTo returns once the file is durable up to offset end. Whoever holds
// syncMu fsyncs everything written so far, covering every append that was
// waiting behind it.
func (l *Log) syncTo(end int64) error {
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	if l.synced >= end {
		return nil
	}
	l.mu.Lock()
	target, broken, f, floor, old := l.base+l.size, l.broken, l.f, l.floor, l.retired
	l.retired = nil
	l.mu.Unlock()
	// No other fsync can be using an earlier segment's file: they all
	// hold syncMu, and rotations only retire files.
	for _, o := range old {
		o.Close()
	}
	if broken {
		return ErrBroken
	}
	if end <= floor {
		// A rotation fsynced the segment this record is in.
		l.synced = floor
		return nil
	}
	if err := f.Sync(); err != nil {
		// After a failed fsync the page cache can no longer be trusted to
		// reach the disk, so stop rather than retry (as PostgreSQL does).
		l.mu.Lock()
		l.broken = true
		l.mu.Unlock()
		return fmt.Errorf("audit: fsync: %w", err)
	}
	l.synced = target
	return nil
}

// Head returns the number of records and the hash of the last one. For a
// shared file it first reads the records other writers appended, so the
// head is the file's, as "authz mcp audit verify -head" expects.
func (l *Log) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.osf != nil && !l.broken {
		// A failure leaves the head as this writer last knew it, and
		// marks the log broken like a failed append would.
		if lockFile(l.osf) == nil {
			_ = l.refresh()
			unlockFile(l.osf)
		}
	}
	return l.seq, l.head
}

// Healthy reports whether appends can still succeed.
func (l *Log) Healthy() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.broken
}

// Close closes the file. With a signer it first stops the checkpoint
// timer and signs the final state.
func (l *Log) Close() error {
	var cpErr error
	l.closeOnce.Do(func() {
		// Records AppendDeferred wrote are fsynced before the file
		// closes; Checkpoint below would fsync them too, but only with
		// a signer.
		if err := l.stopFlusher(); err != nil && !errors.Is(err, ErrBroken) {
			cpErr = err
		}
		if l.signer == nil {
			return
		}
		close(l.cpStop)
		<-l.cpDone
		if _, _, err := l.Checkpoint(); err != nil && !errors.Is(err, ErrBroken) {
			cpErr = err
		}
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.prealloc > 0 || l.alloc > l.size {
		l.trimTail()
	}
	for _, o := range l.retired {
		o.Close()
	}
	l.retired = nil
	return errors.Join(cpErr, l.f.Close())
}

// Result summarizes a verified log.
type Result struct {
	Records   uint64
	Head      string // hash of the last record, or Genesis for an empty log
	Size      int64  // bytes of complete, verified records
	TornBytes int64  // bytes of an incomplete final line (only with allowTorn)

	// First is the sequence number of the file's first record (0 for an
	// empty file) and Start the hash that record links to: Genesis where
	// the chain begins, the previous segment's head in a later segment.
	First uint64
	Start string
	// FirstTime is the first record's time as written.
	FirstTime string
	// Previous is the file name of the segment a later segment's first
	// record names as the one before it; empty for the chain's beginning.
	Previous string
	// Started is a later segment's segment start record; nil for the
	// chain's beginning.
	Started *SegmentStarted
}

// LineError locates a verification failure.
type LineError struct {
	Line int
	Msg  string
}

func (e *LineError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

// Verify reads a whole log and checks every link of the chain.
//
// Verify reads a stream of records, so a file that ends in space the log
// preallocated (Options.Preallocate) fails here on its first NUL byte; use
// VerifyFile or VerifyChain for a log's files.
func Verify(r io.Reader) (Result, error) { return verify(r, 0, nil) }

// VerifyWith is Verify that also checks every record's envelope and payload
// against s: an unregistered event type or a payload that does not match its
// schema fails on that record's line.
func VerifyWith(r io.Reader, s *Schemas) (Result, error) {
	if s == nil {
		return Result{}, errors.New("audit: VerifyWith needs schemas")
	}
	return verify(r, 0, s)
}

// VerifyFile is VerifyWith (Verify when s is nil) for one file a log
// wrote: the space it preallocated after the last record ends the file
// (see Options.Preallocate). It checks the file alone, so a later segment
// verifies from its segment start record; VerifyChain checks the links.
func VerifyFile(path string, s *Schemas) (Result, error) {
	return verifyPath(path, s, nil)
}

// readMode says what a read of records accepts at the end of its input.
type readMode uint8

const (
	// readTorn accepts an incomplete final line, one a writer has not
	// finished or never will: Result.TornBytes counts it.
	readTorn readMode = 1 << iota
	// readTail ends the records at the first NUL byte: the space a log
	// preallocates after its last record is zeros (Options.Preallocate).
	// No record holds a NUL byte, because JSON escapes it. A NUL byte
	// after part of a line makes that part an incomplete line.
	readTail
)

func verify(r io.Reader, mode readMode, s *Schemas) (Result, error) {
	return verifyFrom(r, mode, s, Result{Head: Genesis}, 0, nil)
}

// verifyFrom verifies records that continue the chain res describes: r
// starts at byte res.Size of a file, after lines of its records, and the
// chain so far has res.Records records ending in res.Head. Line numbers in
// errors count from the start of the file.
//
// A file whose first record is a segment start (EventSegmentStarted) that
// links to an earlier record is a later segment: when res is the empty
// chain, its chain is taken to run on from that record, which VerifyChain
// checks against the segment before it.
//
// each, if set, is given every verified record in order: its sequence
// number, its line without the newline (the caller may keep it) and the
// line's hash.
func verifyFrom(r io.Reader, mode readMode, s *Schemas, res Result, lines int, each func(uint64, []byte, [sha256.Size]byte)) (Result, error) {
	var v visitor
	if each != nil {
		v = func(rec *Record, line []byte, sum [sha256.Size]byte) error {
			each(rec.Seq, line, sum)
			return nil
		}
	}
	return verifyRecords(r, mode, s, res, lines, v)
}

// visitor is given each verified record: the record, its line without the
// newline and the line's hash. An error stops the read and is returned as
// it is, with the result up to and including that record.
type visitor func(rec *Record, line []byte, sum [sha256.Size]byte) error

// verifyRecords is verifyFrom with a visitor that is given the decoded
// record and may stop the read.
func verifyRecords(r io.Reader, mode readMode, s *Schemas, res Result, lines int, each visitor) (Result, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	for n := lines + 1; ; n++ {
		line, err := readLineMode(br, mode&readTail != 0)
		if err == io.EOF {
			return res, nil
		}
		if err == errTorn {
			if mode&readTorn != 0 {
				res.TornBytes = int64(len(line))
				return res, nil
			}
			return res, &LineError{n, "incomplete final line (no newline)"}
		}
		if err != nil {
			return res, &LineError{n, err.Error()}
		}
		var rec Record
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil || dec.More() {
			return res, &LineError{n, "not a valid record; it was modified or damaged"}
		}
		if rec.Event == EventSegmentStarted {
			if n != 1 || rec.Prev == Genesis {
				return res, &LineError{n, "a segment start record is only valid as the first line of a later segment; it was moved or added"}
			}
			if res.Records == 0 && res.Head == Genesis {
				if rec.Seq < 2 {
					return res, &LineError{n, fmt.Sprintf("segment start record has sequence %d", rec.Seq)}
				}
				res.Records, res.Head = rec.Seq-1, rec.Prev
			}
			var ss SegmentStarted
			if json.Unmarshal(rec.Data, &ss) != nil || !validSegmentFile(ss.Previous) {
				return res, &LineError{n, "segment start record does not name the segment before it"}
			}
			res.Previous, res.Started = ss.Previous, &ss
		}
		if rec.Prev != res.Head {
			if n == 1 {
				return res, &LineError{n, "first record does not start the chain (records before it were removed?)"}
			}
			return res, &LineError{n - 1, fmt.Sprintf("record does not match the hash stored in line %d: it was modified, removed or reordered", n)}
		}
		if rec.Seq != res.Records+1 {
			return res, &LineError{n, fmt.Sprintf("sequence %d, expected %d: records were removed or reordered", rec.Seq, res.Records+1)}
		}
		if s != nil {
			if err := s.Check(rec.Event, rec.Envelope, rec.Data); err != nil {
				return res, &LineError{n, err.Error()}
			}
		}
		if res.First == 0 {
			res.First, res.Start, res.FirstTime = rec.Seq, rec.Prev, rec.Time
		}
		sum := sha256.Sum256(line)
		res.Head = hex.EncodeToString(sum[:])
		res.Records++
		res.Size += int64(len(line)) + 1
		if each != nil {
			if err := each(&rec, line, sum); err != nil {
				return res, err
			}
		}
	}
}

var errTorn = errors.New("torn line")

// readLine reads one line of a log's file: readLineMode with the
// preallocated tail ending the records.
func readLine(br *bufio.Reader) ([]byte, error) { return readLineMode(br, true) }

// readLineMode returns one line without its newline, errTorn (with the
// partial bytes) when the input ends mid-line, or an error for over-long
// lines. With tail, a NUL byte ends the input where it stands: at the start
// of a line it is the end (io.EOF), after part of one that part is torn.
// Nothing after it is read, so a reader racing a writer that fills the
// preallocated space sees what a reader racing an append always saw: the
// records so far and perhaps part of the next.
func readLineMode(br *bufio.Reader, tail bool) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if tail {
			if i := bytes.IndexByte(chunk, 0); i >= 0 {
				buf = append(buf, chunk[:i]...)
				switch {
				case len(buf) > MaxLineBytes:
					return nil, fmt.Errorf("line longer than %d bytes", MaxLineBytes)
				case len(buf) == 0:
					return nil, io.EOF
				}
				return buf, errTorn
			}
		}
		buf = append(buf, chunk...)
		if len(buf) > MaxLineBytes {
			return nil, fmt.Errorf("line longer than %d bytes", MaxLineBytes)
		}
		switch err {
		case nil:
			return buf[:len(buf)-1], nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return buf, errTorn
		default:
			return nil, err
		}
	}
}

// marshal encodes v as compact JSON without HTML escaping, the encoding
// toolgate's records were written with.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
