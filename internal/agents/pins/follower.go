package pins

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Followers. A follower's store reads the pins of a scope from an MVCC
// that replication keeps in step with a leader's (see
// internal/platform/replication), where the leader's store, opened by
// OpenStorage, is the only writer. It loads the scope's rows when it
// opens, and Sync takes in the rows each replicated batch wrote since,
// through the scope's change feed (tenant.Store.Changes), so a definition
// an administrator approved on the leader is trusted on the follower as
// soon as it has applied the batch that wrote it. When the follower's
// MVCC no longer holds the history Sync would read (a checkpoint replaced
// it), Sync loads the scope's rows again.
//
// Observe answers from the copy when the definition is the trusted one,
// or the one already quarantined, which is what an upstream serves almost
// every time: nothing is written then. Any other definition (a new name,
// a change, a return to the trusted definition) is a write, and the
// follower sends it to its Leader, whose store decides it as it decides
// its own observations, so a definition a follower sees change is
// quarantined for every gateway. Observe then waits, up to
// FollowerOptions.Wait, until the follower has applied the revision the
// leader answered at, so Trusted agrees with the answer. Approve is an
// administrator's write on the leader's admin API, and fails with
// ErrReadOnly.

// ErrReadOnly is Approve on a follower's store: definitions are approved
// on the leader.
var ErrReadOnly = errors.New("pins: a follower's pins are approved on its leader")

// ErrNotFollower is Sync on a store that is not a follower's.
var ErrNotFollower = errors.New("pins: the store is not a follower's")

// Leader makes a follower's writes on the leader's store: Observe as
// View.Observe of kind on the leader, with the leader's revision once it
// answered, which the follower waits for.
type Leader interface {
	Observe(ctx context.Context, kind Kind, name string, canonical []byte) (trusted, newlyQuarantined bool, rev storage.Revision, err error)
}

// FollowerOptions configures a follower's store.
type FollowerOptions struct {
	// Leader makes the follower's writes. Required.
	Leader Leader
	// Wait bounds how long Observe waits for the follower to apply the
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

// ValidKind reports whether k is a kind this version pins.
func ValidKind(k Kind) bool { return k.valid() }

// OpenFollower returns a follower's store of the pins of scope in ts,
// which replication keeps in step with the leader's MVCC. It writes
// nothing to ts. ts must scope storage.SpacePins, and the scope must exist
// and be enabled.
func OpenFollower(ts *tenant.Store, scope tenant.Scope, o FollowerOptions) (*Store, error) {
	if o.Leader == nil {
		return nil, errors.New("pins: a follower needs its leader")
	}
	if o.Wait <= 0 {
		o.Wait = DefaultFollowerWait
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultLeaderTimeout
	}
	s := &Store{pins: map[key]*Pin{}, now: time.Now, kv: ts, scope: scope, follower: &o, applied: make(chan struct{})}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// reloadLocked replaces the pins held with those of the scope at the head
// of the MVCC.
func (s *Store) reloadLocked() error {
	var rev storage.Revision
	pins := map[key]*Pin{}
	var bad error
	err := s.kv.View(s.scope, func(tx *tenant.Tx) error {
		rev = tx.Revision()
		return tx.Scan(storage.SpacePins, nil, func(parts []string, value []byte) bool {
			p, err := decodePin(parts, value)
			if err != nil {
				bad = fmt.Errorf("pins: the pins of %s are damaged: %w", s.scope, err)
				return false
			}
			pins[keyOf(&p)] = &p
			return true
		})
	})
	if bad != nil {
		return bad
	}
	if err != nil {
		return fmt.Errorf("pins: %w", err)
	}
	s.pins = pins
	s.advanceLocked(rev)
	return nil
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

// Sync takes in the pins of the scope that the batches committed to the
// follower's MVCC since the last Sync wrote, and returns the revision it
// has taken in. It reads the scope's rows again when the MVCC no longer
// holds the history it needs, after a checkpoint replaced it.
func (s *Store) Sync() (storage.Revision, error) {
	if s.follower == nil {
		return 0, ErrNotFollower
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changes, next, err := s.kv.Changes(s.scope, storage.SpacePins, s.synced, 0)
	if errors.Is(err, storage.ErrCompacted) || errors.Is(err, storage.ErrFutureRevision) {
		err := s.reloadLocked()
		return s.synced, err
	}
	if err != nil {
		return s.synced, fmt.Errorf("pins: %w", err)
	}
	for _, c := range changes {
		for _, row := range c.Rows {
			if len(row.Parts) != 2 {
				continue
			}
			if row.Delete {
				delete(s.pins, key{Kind(row.Parts[0]), row.Parts[1]})
				continue
			}
			p, err := decodePin(row.Parts, row.Value)
			if err != nil {
				// What came before this batch is taken in; the batch
				// is read again by the next Sync.
				s.advanceLocked(c.Revision - 1)
				return s.synced, fmt.Errorf("pins: the pins of %s are damaged at revision %d: %w", s.scope, c.Revision, err)
			}
			s.pins[keyOf(&p)] = &p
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

// observeOnFollower is View.Observe on a follower.
func (v View) observeOnFollower(name string, canonical []byte) (trusted bool, newlyQuarantined bool, err error) {
	s := v.s
	h := Hash(canonical)
	s.mu.Lock()
	p, ok := s.pins[key{v.kind, name}]
	switch {
	case ok && p.Hash == h && p.PendingHash == "":
		s.mu.Unlock()
		return true, false, nil
	case ok && p.PendingHash == h:
		s.mu.Unlock()
		return false, false, nil
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), s.follower.Timeout)
	defer cancel()
	trusted, newly, rev, err := s.follower.Leader.Observe(ctx, v.kind, name, bytes.Clone(canonical))
	if err != nil {
		return false, false, fmt.Errorf("pins: the leader: %w", err)
	}
	s.waitSynced(rev)
	return trusted, newly, nil
}
