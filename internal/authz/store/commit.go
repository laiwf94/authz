package store

import (
	"errors"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// Relationship writes on a store with a write-ahead log share fsyncs with
// each other (group commit, internal/platform/storage/wal). A write is
// judged and numbered under s.mu, its record is queued on the log under
// the same lock, so records reach the file in revision order, and its
// changes go into the index at once: they are versions created after the
// head, which no snapshot read can see yet, while the next write's
// existence checks and preconditions, which look at open versions and at
// the newest numbered revision, already do. The writer then waits for the
// disk outside s.mu, so writers that arrive meanwhile are written in the
// next group with one fsync.
//
// Revisions are published (the head moves, watchers wake, the change feed
// grows) strictly in order: whichever writer finds the oldest in-flight
// write on disk publishes it and every written write after it. A writer
// returns only once its revision is published, so it reads its own write.
//
// The log is Ordered: when a group fails, every write queued behind it
// fails too and nothing numbered after the failure reaches the file. The
// writer that finds the failed write at the front of the in-flight list
// takes every in-flight write's changes back out of the index, newest
// first, fails them all, and resumes the log, so the next write takes the
// failed write's revision and nothing that failed is read, replayed or
// returned by Changes.
//
// An outcome judged on in-flight writes that do not reach the disk would
// be wrong, so a write that finds nothing to change, or a conflict or an
// unmet precondition, while others are in flight, waits for them before it
// answers, and judges again if any failed.
//
// Schema writes and Close are rare: they wait until nothing is in flight
// and keep new writes out meanwhile (quiesceLocked), so a schema change is
// never judged against unpublished relationships nor a relationship write
// against a schema that may not commit.
//
// A store on an MVCC (Options.Storage) does the same through the MVCC's
// own commit queue (storage.Pipeliner, internal/platform/diskstore):
// under s.mu a write is judged on the rows at the head with the newest
// in-flight change of each relationship on top (s.pending, the MVCC's
// counterpart of the versions an in-flight write puts in the index), and
// numbered by the MVCC, which judges its conditions after every commit
// numbered before it, so revisions follow s.mu. The commit is conditioned
// on the scope's time row having been last written by the newest commit
// the store numbered (kvEnqueue): when an in-flight commit fails, the
// MVCC fails every commit behind it and takes them back, and a write
// judged on them then fails its condition, waits for the in-flight
// writes to settle and is judged again. Revisions of other writers of the
// MVCC leave gaps between the store's. An MVCC that is not a Pipeliner
// (internal/platform/storage/memstore) commits at once under s.mu.
//
// A store kept only in memory commits under s.mu: it has no disk to wait
// for.

// inflightWrite is a write numbered and queued on the log or the MVCC
// whose outcome has not been published yet.
type inflightWrite struct {
	rev     Revision
	t       int64
	changes []Change
	done    bool  // the log has reported on it; guarded by s.mu
	err     error // its failure, once done
	settled chan struct{}
	// idem is the write's idempotency record, nil for none, and drops the
	// keys of expired idempotency rows its MVCC commit deletes.
	idem  *idemRecord
	drops []string
}

// errRequeue tells a writer to judge its write again: the log refused it
// because an earlier group failed, and the in-flight writes have settled.
var errRequeue = errors.New("store: write must be judged again")

// lastLocked is the newest numbered revision: the last in-flight write's,
// or the head.
func (s *Store) lastLocked() Revision {
	if n := len(s.inflight); n > 0 {
		return s.inflight[n-1].rev
	}
	return s.head
}

// lastTimeLocked is the commit time of the newest numbered revision.
func (s *Store) lastTimeLocked() int64 {
	if n := len(s.inflight); n > 0 {
		return s.inflight[n-1].t
	}
	return s.headTimeLocked()
}

// commitUnlock makes changes, judged at commit time t after the newest
// numbered revision, the next revision, with idem, when not nil, as its
// idempotency record, and returns it once it is published. It is called
// with s.mu held and returns with it released. errRequeue means the write
// was not queued and must be judged again.
func (s *Store) commitUnlock(t int64, changes []Change, idem *idemRecord) (Revision, error) {
	if s.wal == nil && s.kv == nil {
		defer s.mu.Unlock()
		prev := s.head
		rev, err := s.persistLocked(t, changes, nil)
		if err != nil {
			return 0, err
		}
		s.applyChanges(rev, t, changes)
		if idem != nil {
			idem.rev = rev
			s.idemAddLocked(idem)
		}
		s.commitLocked(prev, rev)
		return rev, nil
	}
	var drops []string
	if s.kv != nil {
		drops = s.idemTakeDropsLocked(idemKey(idem))
	}
	rev, wait, err := s.enqueueLocked(t, changes, idem, drops)
	if err != nil {
		s.idemReturnDropsLocked(drops)
		if s.mustRejudge(err) && len(s.inflight) > 0 {
			// The write was judged on in-flight writes that failed, or
			// a group failed and the writes behind it have not been
			// taken back yet: once they are, judge it again.
			if _, ok := s.settleUnlock(); ok {
				return 0, s.queueErr(err)
			}
			return 0, errRequeue
		}
		s.mu.Unlock()
		return 0, s.queueErr(err)
	}
	for i := range changes {
		changes[i].Revision = rev
	}
	if s.kv != nil {
		s.kvQueue(rev, changes)
	} else {
		s.indexChanges(rev, changes)
	}
	if idem != nil {
		idem.rev = rev
		s.idemAddLocked(idem)
	}
	w := &inflightWrite{rev: rev, t: t, changes: changes, settled: make(chan struct{}), idem: idem, drops: drops}
	s.inflight = append(s.inflight, w)
	s.mu.Unlock()

	werr := wait()
	s.mu.Lock()
	if !w.done {
		w.done, w.err = true, werr
	}
	s.publishLocked()
	s.mu.Unlock()
	<-w.settled
	if w.err != nil {
		return 0, s.queueErr(w.err)
	}
	return rev, nil
}

// enqueueLocked numbers changes, judged at commit time t, as the
// revision after the newest numbered one and queues them on the log or
// the MVCC with idempotency record idem (nil for none) and, on the MVCC,
// the deletes of the expired idempotency rows drops. wait reports whether
// they reached the disk.
func (s *Store) enqueueLocked(t int64, changes []Change, idem *idemRecord, drops []string) (Revision, func() error, error) {
	if s.kv != nil {
		return s.kvEnqueue(t, changes, nil, idem, drops)
	}
	rev := s.lastLocked() + 1
	for i := range changes {
		changes[i].Revision = rev
	}
	rec := walRecord{Rev: rev, Time: s.logTimeLocked(t, changes), Type: recWrite, Changes: changes}
	if idem != nil {
		rec.Idem = idem.wal(false)
	}
	c, err := s.wal.f.Enqueue(rec)
	if err != nil {
		return 0, nil, err
	}
	return rev, c.Wait, nil
}

// mustRejudge says whether a write queued with err may succeed when
// judged again once the in-flight writes settle: the log refused it
// because an earlier group failed, or the MVCC found the scope's last
// commit is no longer the one the write was judged after.
func (s *Store) mustRejudge(err error) bool {
	if s.kv != nil {
		return errors.Is(err, storage.ErrConflict)
	}
	return errors.Is(err, wal.ErrAborted)
}

// queueErr is the store's error for a write the log or the MVCC failed.
func (s *Store) queueErr(err error) error {
	if s.kv != nil {
		if errors.Is(err, ErrUnavailable) {
			return err
		}
		return storageErr(err)
	}
	return fmt.Errorf("%w: write-ahead log: %w", ErrUnavailable, err)
}

// publishLocked publishes the in-flight writes at the front of the list
// that the log has written, in revision order, and takes every in-flight
// write back when the front one failed.
func (s *Store) publishLocked() {
	for len(s.inflight) > 0 && s.inflight[0].done {
		w := s.inflight[0]
		if w.err != nil {
			s.abortLocked(w.err)
			return
		}
		s.inflight[0] = nil
		s.inflight = s.inflight[1:]
		if len(s.inflight) == 0 {
			s.inflight = nil
		}
		prev := s.head
		s.setTimeLocked(w.rev, w.t)
		s.head = w.rev
		if s.kv != nil {
			// The MVCC holds the changes and their feed.
			s.kvUnqueue(w.rev, w.changes)
			s.kvPublished(w.rev)
		} else {
			s.changes = append(s.changes, w.changes...)
		}
		s.commitLocked(prev, w.rev)
		close(w.settled)
	}
	s.maybeCheckpointLocked()
}

// abortLocked fails every in-flight write after the oldest one failed
// with err. The ordered log has failed all of them: the ones in the
// failed group and the ones queued behind it. Their changes leave the
// index newest first, and the log takes writes again from the failed
// write's revision. On an MVCC, which fails and takes back the commits
// behind a failed one itself, only their pending changes go.
func (s *Store) abortLocked(err error) {
	aborted := fmt.Errorf("%w: %w", wal.ErrAborted, err)
	for i := len(s.inflight) - 1; i >= 0; i-- {
		w := s.inflight[i]
		if s.kv != nil {
			s.kvUnqueue(w.rev, w.changes)
		} else {
			s.unindexChanges(w.rev, w.changes)
		}
		if w.idem != nil {
			s.idemRemoveLocked(w.idem)
		}
		s.idemReturnDropsLocked(w.drops)
		if !w.done || w.err == nil {
			w.done, w.err = true, aborted
		}
		close(w.settled)
	}
	s.inflight = nil
	if s.wal != nil {
		s.wal.f.Resume()
	}
}

// settleUnlock is called with s.mu held by a write whose answer rests on
// the in-flight writes. It releases s.mu, waits until they have all been
// published or failed, and returns the revision the answer holds at and
// whether they were all published; when they were not, the write must be
// judged again.
func (s *Store) settleUnlock() (Revision, bool) {
	n := len(s.inflight)
	if n == 0 {
		head := s.head
		s.mu.Unlock()
		return head, true
	}
	w := s.inflight[n-1]
	s.mu.Unlock()
	<-w.settled
	// Writes publish in order and fail together, so the last one's
	// outcome is everyone's.
	return w.rev, w.err == nil
}

// quiesceLocked waits until no write is in flight, holding s.mu when it
// returns, and keeps new writes from starting until the returned release
// is called, with s.mu held.
func (s *Store) quiesceLocked() (release func()) {
	s.awaitBarrierLocked()
	b := make(chan struct{})
	s.barrier = b
	for n := len(s.inflight); n > 0; n = len(s.inflight) {
		ch := s.inflight[n-1].settled
		s.mu.Unlock()
		<-ch
		s.mu.Lock()
	}
	return func() {
		s.barrier = nil
		close(b)
	}
}

// awaitBarrierLocked waits, holding s.mu when it returns, while a schema
// write or Close keeps writes out.
func (s *Store) awaitBarrierLocked() {
	for s.barrier != nil {
		ch := s.barrier
		s.mu.Unlock()
		<-ch
		s.mu.Lock()
	}
}

// indexChanges puts the changes of revision rev into the index: a touch
// closes the open version, if any, and opens one with the change's expiry
// and caveat; a delete closes the open version.
func (s *Store) indexChanges(rev Revision, changes []Change) {
	for _, c := range changes {
		r := c.Relationship
		objs := s.byType[r.ResourceType]
		if objs == nil {
			objs = map[string]map[string]*entry{}
			s.byType[r.ResourceType] = objs
		}
		ok := objectKey(r.ResourceID, r.Relation)
		subs := objs[ok]
		if subs == nil {
			subs = map[string]*entry{}
			objs[ok] = subs
		}
		sk := subjectKey(r)
		e := subs[sk]
		if v, ok := e.open(); ok {
			v.deleted = rev
			if v.expires != 0 {
				s.expiring--
			}
		}
		if c.Op == OpTouch {
			if e == nil {
				e = &entry{rel: r}
				subs[sk] = e
			}
			exp := expiryNano(c.ExpiresAt)
			e.versions = append(e.versions, version{created: rev, expires: exp, caveat: c.cav})
			if exp != 0 {
				s.expiring++
			}
		}
	}
}

// unindexChanges takes the changes of revision rev, the newest in the
// index, back out of it: the version it opened goes and the version it
// closed is open again. A version garbage collection already dropped
// (expired, so nothing could see it) is skipped.
func (s *Store) unindexChanges(rev Revision, changes []Change) {
	for _, c := range changes {
		r := c.Relationship
		objs := s.byType[r.ResourceType]
		ok := objectKey(r.ResourceID, r.Relation)
		subs := objs[ok]
		sk := subjectKey(r)
		e := subs[sk]
		if e == nil {
			continue
		}
		kept := e.versions[:0]
		for _, v := range e.versions {
			if v.created == rev {
				if v.deleted == 0 && v.expires != 0 {
					s.expiring--
				}
				continue
			}
			if v.deleted == rev {
				v.deleted = 0
				if v.expires != 0 {
					s.expiring++
				}
			}
			kept = append(kept, v)
		}
		clear(e.versions[len(kept):])
		e.versions = kept
		if len(kept) == 0 {
			delete(subs, sk)
			if len(subs) == 0 {
				delete(objs, ok)
				if len(objs) == 0 {
					delete(s.byType, r.ResourceType)
				}
			}
		}
	}
}
