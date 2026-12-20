package wal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// Online checkpoints.
//
// Replace compacts a stream into a snapshot, but it first drains the
// commit queue and holds the stream for the whole write and fsync of the
// snapshot, so every writer waits for it: fine at start-up, too slow for a
// large state under load. Checkpoint compacts while writes continue:
//
//  1. The caller, under the lock it numbers its records under, takes a
//     Mark and a snapshot of its state that covers exactly the commits
//     queued before the mark. Commits queued after it are not in the
//     snapshot.
//  2. Checkpoint writes the snapshot into path + ".tmp" without holding
//     the stream, so writers keep appending to the current file meanwhile.
//  3. It copies the current file's tail, every commit written at or after
//     the mark, behind the snapshot, in rounds and without the stream,
//     until what is left is small, and fsyncs the new file.
//  4. Holding the stream, which stops groups from being written for that
//     moment, it copies the last few commits, fsyncs again, renames the new
//     file over the old one, fsyncs the directory and appends to the new
//     file from then on.
//
// A crash leaves the old file or the new one, and both replay to the same
// state. The writers stopped only for step 4, whose work is bounded by
// what they wrote during the fsync in step 3.
//
// The snapshot claims the commits before the mark. If one of them fails,
// the checkpoint fails instead of making a failed write durable: on an
// Ordered stream a failed group gives its positions back, so the commits
// numbered after it would otherwise be read as covered.

// ErrMarked is returned by Mark while another mark is in force.
var ErrMarked = errors.New("write-ahead log already has a checkpoint mark")

// ErrCheckpoint wraps the reason a checkpoint was abandoned: a commit the
// snapshot covers failed, the stream was replaced, or the mark was used
// or cancelled already. The stream itself is unaffected and keeps its
// current file.
var ErrCheckpoint = errors.New("write-ahead log checkpoint abandoned")

// checkpointTail is the tail left for the switch, which holds the stream:
// rounds without it copy until no more than this remains.
const checkpointTail = 256 << 10

// checkpointRounds bounds the copy rounds without the stream, for writers
// that outpace the copy; the switch then copies whatever is left.
const checkpointRounds = 8

// Mark is the queue position a checkpoint's snapshot covers up to. Take it
// with Stream.Mark and use it once, with Checkpoint, or Cancel it.
type Mark struct {
	pos   uint64 // the first queue position the snapshot does not cover
	owner any

	// Where the tail starts, guarded by the stream's mu: the file offset
	// of the first record at or after pos (-1 until known) and how many
	// records the file holds before it.
	off  int64
	recs int

	mu       sync.Mutex
	err      error // why the checkpoint can no longer be used
	released bool  // used or cancelled
	release  func()
}

// Pos is the queue position of the first commit the snapshot does not
// cover: the position the next commit enqueued after Mark gets.
func (m *Mark) Pos() uint64 { return m.pos }

// Cancel drops the mark without a checkpoint, so another can be taken.
// It is a no-op on a mark already used or cancelled.
func (m *Mark) Cancel() { m.release() }

func (m *Mark) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err == nil {
		m.err = err
	}
}

// failed is why a checkpoint at m cannot go ahead, or nil.
func (m *Mark) failed() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.released:
		return fmt.Errorf("%w: the mark was used or cancelled", ErrCheckpoint)
	case m.err != nil:
		return fmt.Errorf("%w: %w", ErrCheckpoint, m.err)
	}
	return nil
}

// written notes where a group written while the mark is in force lies:
// off and recs are the file's size and records before it. The stream's mu
// is held.
func (m *Mark) written(batch []*Commit, off int64, recs int) {
	if m.off >= 0 {
		return
	}
	for _, c := range batch {
		if c.seq >= m.pos {
			m.off, m.recs = off, recs
			return
		}
		off += int64(len(c.b))
		recs += c.n
	}
}

// Mark puts a checkpoint mark at the position the next commit will get.
// The caller takes it together with a snapshot of its state that holds
// exactly the commits queued before it: under the lock it enqueues under.
// One mark is in force at a time; it lasts until Checkpoint or Cancel. A
// closed or broken stream takes a mark, and its Checkpoint fails.
func (s *Stream[T]) Mark() (*Mark, error) {
	// Only the queue's lock: a mark never waits for a group's write or
	// fsync, so a caller can take it under its own lock.
	q := s.q
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped != nil {
		return nil, q.stopped
	}
	if q.mark != nil {
		return nil, ErrMarked
	}
	m := &Mark{pos: q.next, off: -1, owner: s}
	m.release = func() {
		q.mu.Lock()
		if q.mark == m {
			q.mark = nil
		}
		q.mu.Unlock()
		m.mu.Lock()
		m.released = true
		m.mu.Unlock()
	}
	q.mark = m
	return m, nil
}

// Checkpoint switches the stream to a new file holding recs followed by
// every commit queued at or after m, while commits keep being written
// (see "Online checkpoints" above). recs must hold the state of every
// commit queued before m. Commits queued before m are written first if
// nobody has waited for them yet. The mark is used up whatever the
// outcome.
//
// When it fails, the stream keeps its current file and takes commits as
// before: a failed write of the new file leaves the old one in place. The
// exception is a failed fsync of the directory after the rename, after
// which the stream refuses appends as after a failed Replace, since the
// switch may not survive a power cut.
func (s *Stream[T]) Checkpoint(m *Mark, recs []T) error {
	if m == nil || m.owner != s {
		return fmt.Errorf("%w: the mark is not this stream's", ErrCheckpoint)
	}
	defer m.release()
	b, err := Encode(s.codec, s.max, recs...)
	if err != nil {
		return err
	}
	s.replacing.Lock()
	defer s.replacing.Unlock()
	s.mu.Lock()
	err = s.markUsable(m, false)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	tmpPath := s.path + ".tmp"
	tmp, err := s.opts.openFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	switched := false
	defer func() {
		if !switched {
			tmp.Close()
			os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	// Where the tail starts is known once every commit before the mark
	// has been written.
	s.q.settle(m.pos)
	src, err := s.opts.openFile(s.path, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer src.Close()
	from := int64(-1)
	for range checkpointRounds {
		s.mu.Lock()
		err := s.markUsable(m, true)
		off, end := m.off, s.size
		s.mu.Unlock()
		if err != nil {
			return err
		}
		if from < 0 {
			from = off
		}
		if end-from <= checkpointTail {
			break
		}
		if err := copyRange(tmp, src, from, end); err != nil {
			return err
		}
		from = end
	}
	if err := tmp.Sync(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.markUsable(m, true); err != nil {
		return err
	}
	if err := copyRange(tmp, src, from, s.size); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := rename(tmpPath, s.path); err != nil {
		return err
	}
	// The new file is the stream from here on, whatever happens next.
	switched = true
	s.f.Close()
	tail := s.size - m.off
	s.f, s.size, s.records, s.dirty = tmp, int64(len(b))+tail, len(recs)+s.records-m.recs, false
	s.stats.Checkpoints++
	if err := syncDir(filepath.Dir(s.path)); err != nil {
		s.broken = fmt.Errorf("fsync directory after checkpoint: %v", err)
		return fmt.Errorf("%w: %v", ErrUnavailable, s.broken)
	}
	return nil
}

// markUsable reports whether a checkpoint at m can still go ahead. Once
// the queue has settled up to m, it also fixes where the tail starts if no
// commit at or after m has been written yet: at the end of the file. The
// caller holds s.mu.
func (s *Stream[T]) markUsable(m *Mark, settled bool) error {
	if err := s.usable(); err != nil {
		return err
	}
	if err := m.failed(); err != nil {
		return err
	}
	if settled && m.off < 0 {
		m.off, m.recs = s.size, s.records
	}
	return nil
}

// copyRange appends src's bytes [from, to) to dst through dst's Write, in
// chunks of readChunk, so a File that wraps the new file sees every write.
func copyRange(dst io.Writer, src io.ReadSeeker, from, to int64) error {
	if to <= from {
		return nil
	}
	if _, err := src.Seek(from, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, min(to-from, readChunk))
	for left := to - from; left > 0; {
		n, err := io.ReadFull(src, buf[:min(left, int64(len(buf)))])
		if err != nil {
			return fmt.Errorf("read the log's tail: %w", err)
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			return err
		}
		left -= int64(n)
	}
	return nil
}

// settle returns once every commit queued at a position before pos has
// been written or has failed, writing them itself when nobody is.
func (q *commitQueue) settle(pos uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for (q.leading && q.leadFirst < pos) || (len(q.pending) > 0 && q.pending[0].seq < pos) {
		if q.leading {
			q.cond.Wait()
			continue
		}
		q.lead()
	}
}
