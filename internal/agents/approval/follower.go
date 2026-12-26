package approval

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Followers. A follower's store reads the approvals of a scope from an
// MVCC that replication keeps in step with a leader's (see
// internal/platform/replication), where the leader's store, opened by
// OpenStorage, is the only writer. It loads the scope's rows when it
// opens, and Sync takes in the rows each replicated batch put or deleted
// since, through the scope's change feed (tenant.Store.Changes), so a
// decision made on the leader wakes the calls waiting for it on the
// follower as soon as the follower has applied the batch that wrote it.
// When the follower's MVCC no longer holds the history Sync would read (a
// checkpoint replaced it), Sync loads the scope's rows again.
//
// The writes a call makes are the leader's: Begin and Consume ask the
// Leader, so the leader's lock still decides which call opens a request
// and which one uses a grant, whichever gateway the calls arrive at. Begin
// then waits, up to FollowerOptions.Wait, until the follower has applied
// the revision the leader answered at, so Wait and Get find the request
// it opened; past that it returns the leader's answer anyway, and Wait on
// a request the follower does not hold yet answers OutcomePending. A
// decision is an administrator's write on the leader's admin API:
// DecideAs fails with ErrReadOnly.

// ErrReadOnly is a decision on a follower's store: decisions are made on
// the leader.
var ErrReadOnly = errors.New("approval: a follower's approvals are decided on its leader")

// ErrNotFollower is Sync on a store that is not a follower's.
var ErrNotFollower = errors.New("approval: the store is not a follower's")

// Leader makes a follower's writes on the leader's store: Begin and
// Consume as Store.Begin and Store.Consume, each with the leader's
// revision once it answered, which the follower waits for. An error from
// Begin that is not ErrTooMany is reported to the caller as
// ErrUnavailable; an error from Consume makes it false.
type Leader interface {
	Begin(ctx context.Context, b Binding) (Request, Outcome, storage.Revision, error)
	Consume(ctx context.Context, id string) (bool, storage.Revision, error)
}

// FollowerOptions configures a follower's store.
type FollowerOptions struct {
	// Leader makes the follower's writes. Required.
	Leader Leader
	// Wait bounds how long Begin waits for the follower to apply the
	// leader's revision; zero is DefaultFollowerWait.
	Wait time.Duration
	// Timeout bounds each request to the leader; zero is
	// DefaultLeaderTimeout.
	Timeout time.Duration
}

// DefaultFollowerWait is FollowerOptions.Wait's default.
const DefaultFollowerWait = 2 * time.Second

// DefaultLeaderTimeout is FollowerOptions.Timeout's default.
const DefaultLeaderTimeout = 10 * time.Second

// OpenFollower returns a follower's store of the approvals of scope in ts,
// which replication keeps in step with the leader's MVCC. It writes
// nothing to ts. cfg's limits are the leader's to apply; its Now says when
// requests the follower holds have expired. ts must scope
// storage.SpaceApprovals, and the scope must exist and be enabled.
func OpenFollower(ts *tenant.Store, scope tenant.Scope, cfg Config, o FollowerOptions) (*Store, error) {
	if o.Leader == nil {
		return nil, errors.New("approval: a follower needs its leader")
	}
	if o.Wait <= 0 {
		o.Wait = DefaultFollowerWait
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultLeaderTimeout
	}
	s := withDefaults(cfg)
	s.kv, s.scope, s.follower, s.applied = ts, scope, &o, make(chan struct{})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// reloadLocked replaces the requests held with those of the scope at the
// head of the MVCC. An entry that is still there is updated in place, so
// a call waiting on it wakes when it is decided.
func (s *Store) reloadLocked() error {
	var (
		bad  error
		rev  storage.Revision
		rows []Request
	)
	err := s.kv.View(s.scope, func(tx *tenant.Tx) error {
		rev = tx.Revision()
		return tx.Scan(storage.SpaceApprovals, nil, func(parts []string, value []byte) bool {
			q, err := decodeRequest(parts, value)
			if err != nil {
				bad = fmt.Errorf("approval: the approvals of %s are damaged: %w", s.scope, err)
				return false
			}
			rows = append(rows, q)
			return true
		})
	})
	if bad != nil {
		return bad
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	seen := make(map[string]bool, len(rows))
	for _, q := range rows {
		seen[q.ID] = true
		s.takeLocked(q)
	}
	for id, e := range s.byID {
		if !seen[id] {
			s.dropLocked(e)
		}
	}
	s.advanceLocked(rev)
	return nil
}

// takeLocked holds q, a request as its row on the leader stores it. A
// request already held is updated in place and its waiters woken when q
// decides it.
func (s *Store) takeLocked(q Request) {
	if e, ok := s.byID[q.ID]; ok {
		wasPending := e.Status == Pending
		e.Request = q
		if wasPending && q.Status != Pending {
			close(e.done)
		}
		return
	}
	e := &entry{Request: q, key: Binding{AgentID: q.AgentID, Tool: q.Tool, ArgsHash: q.ArgsHash}.key(), done: make(chan struct{})}
	if q.Status != Pending {
		close(e.done)
	}
	if old, ok := s.byBinding[e.key]; ok && old.ID != q.ID {
		// The leader holds one live request a binding; the older row
		// is about to be deleted there.
		if less(q, old.Request) {
			s.byID[e.ID] = e
			return
		}
	}
	s.byID[e.ID] = e
	s.byBinding[e.key] = e
}

// dropLocked forgets e, which the leader deleted, and wakes its waiters,
// who find it gone.
func (s *Store) dropLocked(e *entry) {
	s.removeLocked(e)
	if e.Status == Pending {
		close(e.done)
	}
}

// advanceLocked records that the follower has taken in rev, and wakes
// those waiting for it.
func (s *Store) advanceLocked(rev storage.Revision) {
	if rev <= s.synced {
		return
	}
	s.synced = rev
	close(s.applied)
	s.applied = make(chan struct{})
}

// Sync takes in the requests of the scope that the batches committed to
// the follower's MVCC since the last Sync put or deleted, and returns the
// revision it has taken in. A call waiting for a request decided on the
// leader is woken when Sync returns. It reads the scope's rows again when
// the MVCC no longer holds the history it needs, after a checkpoint
// replaced it.
func (s *Store) Sync() (storage.Revision, error) {
	if s.follower == nil {
		return 0, ErrNotFollower
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changes, next, err := s.kv.Changes(s.scope, storage.SpaceApprovals, s.synced, 0)
	if errors.Is(err, storage.ErrCompacted) || errors.Is(err, storage.ErrFutureRevision) {
		err := s.reloadLocked()
		return s.synced, err
	}
	if err != nil {
		return s.synced, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	for _, c := range changes {
		for _, row := range c.Rows {
			if len(row.Parts) != 2 || row.Parts[0] != "request" {
				continue
			}
			if row.Delete {
				if e, ok := s.byID[row.Parts[1]]; ok {
					s.dropLocked(e)
				}
				continue
			}
			q, err := decodeRequest(row.Parts, row.Value)
			if err != nil {
				// What came before this batch is taken in; the batch
				// is read again by the next Sync.
				s.advanceLocked(c.Revision - 1)
				return s.synced, fmt.Errorf("approval: the approvals of %s are damaged at revision %d: %w", s.scope, c.Revision, err)
			}
			s.takeLocked(q)
		}
		s.advanceLocked(c.Revision)
	}
	s.advanceLocked(next)
	return s.synced, nil
}

// Synced is the revision of the follower's MVCC the store has taken in;
// zero for a store that is not a follower's.
func (s *Store) Synced() storage.Revision {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.synced
}

// waitSynced waits until the store has taken in rev, for at most the
// follower's Wait, and reports whether it has.
func (s *Store) waitSynced(rev storage.Revision) bool {
	t := time.NewTimer(s.follower.Wait)
	defer t.Stop()
	for {
		s.mu.Lock()
		ok, ch := s.synced >= rev, s.applied
		s.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-ch:
		case <-t.C:
			return false
		}
	}
}

// beginOnLeader is Begin on a follower.
func (s *Store) beginOnLeader(b Binding) (Request, Outcome, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.follower.Timeout)
	defer cancel()
	q, out, rev, err := s.follower.Leader.Begin(ctx, b)
	if err != nil {
		if errors.Is(err, ErrTooMany) {
			return Request{}, 0, ErrTooMany
		}
		return Request{}, 0, fmt.Errorf("%w: the leader: %v", ErrUnavailable, err)
	}
	switch {
	case q.ID == "", out < OutcomePending || out > OutcomeDenied:
		return Request{}, 0, fmt.Errorf("%w: the leader answered without a request", ErrUnavailable)
	}
	s.waitSynced(rev)
	return q, out, nil
}

// consumeOnLeader is Consume on a follower: the leader uses the grant up,
// and the follower forgets it at once rather than when the delete
// arrives.
func (s *Store) consumeOnLeader(id string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), s.follower.Timeout)
	defer cancel()
	ok, _, err := s.follower.Leader.Consume(ctx, id)
	if err != nil || !ok {
		return false
	}
	s.mu.Lock()
	if e, held := s.byID[id]; held {
		s.removeLocked(e)
	}
	s.mu.Unlock()
	return true
}
