package store

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// Online checkpoints of the write-ahead log.
//
// Open compacts the log into one checkpoint record, so recovery replays the
// live state and not the history. A store that runs for long would grow
// its log without bound between restarts, so it also checkpoints while it
// serves: when the log reaches Options.CheckpointBytes (or twice its size
// after the last checkpoint, if that is larger), the next published write
// starts a checkpoint in the background, and Checkpoint runs one on
// demand.
//
// Under a read lock, which keeps writes from being numbered, the store
// takes a mark on the log (wal.Stream.Mark) and collects the relationships
// open at the newest numbered revision: in-flight writes are in the index
// as versions after the head, so the snapshot holds every write queued
// before the mark, published or not. Reads go on meanwhile. Without the
// lock it sorts them, encodes the checkpoint record and hands it to the
// log, which writes it into a new file and copies every write queued since
// the mark behind it while writers keep appending to the current file, then
// switches files in one short step (internal/platform/storage/wal,
// checkpoint.go). Recovery reads the checkpoint at its revision and the
// writes after it, the same records Open would have written.
//
// If a write the snapshot holds fails, the log abandons the checkpoint
// (wal.ErrCheckpoint) and keeps its current file; the store takes the
// failed write back as usual, and the next checkpoint starts after the
// log grows by another CheckpointBytes. A store on an MVCC
// (Options.Storage) has no log of its own to checkpoint: the MVCC
// compacts itself.

// DefaultCheckpointBytes is the log size that starts an online checkpoint
// when Options.CheckpointBytes is zero.
const DefaultCheckpointBytes = 64 << 20

// checkpointer schedules the online checkpoints of a store's log.
type checkpointer struct {
	every   int64 // Options.CheckpointBytes, resolved; <= 0 never
	at      int64 // the log size that starts the next one; guarded by s.mu
	running bool  // a background checkpoint is under way; guarded by s.mu
	wg      sync.WaitGroup

	mu   sync.Mutex // one checkpoint at a time
	last CheckpointStats
}

// CheckpointStats describes the store's online checkpoints since Open.
type CheckpointStats struct {
	Count    uint64        // checkpoints that switched the log to a new file
	Failed   uint64        // checkpoints abandoned or failed
	Revision Revision      // the revision the last successful one holds
	Bytes    int64         // the log's size right after it
	Took     time.Duration // how long it took, snapshot to switch
	Err      error         // why the last one failed, nil if it succeeded
}

func (c *checkpointer) start(every, size int64) {
	switch {
	case every == 0:
		every = DefaultCheckpointBytes
	case every < 0:
		every = 0
	}
	c.every = every
	c.next(size)
}

// next sets the size that starts the next checkpoint after one left the
// log at size bytes.
func (c *checkpointer) next(size int64) {
	c.at = max(c.every, 2*size)
}

// maybeCheckpointLocked starts a checkpoint in the background when the
// log has grown past the size that calls for one. s.mu is held.
func (s *Store) maybeCheckpointLocked() {
	if s.wal == nil || s.cp.every <= 0 || s.cp.running || s.wal.f.Size() < s.cp.at {
		return
	}
	s.cp.running = true
	s.cp.wg.Add(1)
	go func() {
		defer s.cp.wg.Done()
		err := s.Checkpoint()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.cp.running = false
		if s.wal == nil {
			return
		}
		size := s.wal.f.Size()
		if err != nil {
			// Try again after another CheckpointBytes, not at once.
			s.cp.at = size + s.cp.every
			return
		}
		s.cp.next(size)
	}()
}

// Checkpoint compacts the write-ahead log online: the log becomes one
// checkpoint record holding the relationships and schema at the newest
// numbered revision, followed by the writes queued since, while writes
// continue (see "Online checkpoints" above). A store without a log (in
// memory, or on Options.Storage) has nothing to compact and returns nil.
// When it fails the log keeps its current file and the store keeps
// serving; the error is ErrUnavailable unless the store was closed
// meanwhile (wal.ErrClosed).
func (s *Store) Checkpoint() error {
	s.cp.mu.Lock()
	defer s.cp.mu.Unlock()
	began := time.Now()
	s.mu.RLock()
	w := s.wal
	if w == nil {
		s.mu.RUnlock()
		return nil
	}
	m, err := w.f.Mark()
	if err != nil {
		s.mu.RUnlock()
		return s.checkpointDone(0, 0, began, err)
	}
	rev, t, src := s.lastLocked(), s.lastTimeLocked(), s.schemaSrc
	live := s.openAtLocked(rev, t)
	idems := s.idemCheckpointLocked(rev)
	s.mu.RUnlock()

	sortStored(live)
	rec := checkpointRecord(rev, t, src, live)
	rec.Idems = idems
	err = w.f.Checkpoint(m, []walRecord{rec})
	return s.checkpointDone(rev, w.f.Size(), began, err)
}

// checkpointDone records the outcome of a checkpoint. s.cp.mu is held.
func (s *Store) checkpointDone(rev Revision, size int64, began time.Time, err error) error {
	if err != nil {
		if errors.Is(err, wal.ErrClosed) {
			err = fmt.Errorf("store: checkpoint: %w", err)
		} else {
			err = fmt.Errorf("%w: checkpoint: %w", ErrUnavailable, err)
		}
		s.cp.last.Failed++
		s.cp.last.Err = err
		return err
	}
	s.cp.last.Count++
	s.cp.last.Revision, s.cp.last.Bytes, s.cp.last.Took, s.cp.last.Err = rev, size, time.Since(began), nil
	return nil
}

// CheckpointStats returns the counters of the store's online checkpoints.
func (s *Store) CheckpointStats() CheckpointStats {
	s.cp.mu.Lock()
	defer s.cp.mu.Unlock()
	return s.cp.last
}
