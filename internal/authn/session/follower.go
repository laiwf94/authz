package session

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Followers. A follower's store reads the sessions of a scope from an
// MVCC that replication keeps in step with a leader's (see
// internal/platform/replication), where the leader's session store is the
// only writer. It loads the scope's rows when it opens, and Sync takes in
// the rows each replicated batch put or deleted since, through the
// scope's change feed (tenant.Store.Changes), so a sign-in or a
// revocation on the leader reaches the follower's lookups as soon as the
// follower has applied the batch that wrote it. When the follower's MVCC
// no longer holds the history Sync would read (a checkpoint replaced it),
// Sync loads the scope's rows again.
//
// A lookup on a follower refreshes the session's idle timer in memory,
// as on a leader, and keeps the touch, at most one a touchInterval per
// session, for TakeTouches: its owner sends them to the leader, whose
// Touch stores them, and the stored last-seen time comes back through
// replication. A session the follower has touched more recently than
// the leader has stored keeps the follower's time. Every other write
// (a sign-in, a revocation, a confirmation by the identity provider)
// fails with ErrReadOnly and changes nothing: it is the leader's to make.

// ErrReadOnly is a write to a follower's store other than a lookup's
// touch.
var ErrReadOnly = errors.New("session: a follower's sessions are written by its leader")

// ErrFollowerStorage is Options.Follower without Options.Storage.
var ErrFollowerStorage = errors.New("session: a follower reads its sessions from Options.Storage")

// ErrNotFollower is Sync or TakeTouches on a store that is not a
// follower's.
var ErrNotFollower = errors.New("session: the store is not a follower's")

// MaxTouchSkew is how far ahead of the leader's clock a touch Touch
// takes may be: a later one is stored at the leader's time instead.
const MaxTouchSkew = 5 * time.Second

// Touch is a lookup of session ID at At on a follower, for its leader.
type Touch struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

// openFollower loads every session of scope in ts at its head.
func (s *Store) openFollower(ts *tenant.Store, scope tenant.Scope) error {
	s.kv, s.scope, s.follower, s.touches = ts, scope, true, map[string]time.Time{}
	if _, err := s.reloadLocked(); err != nil {
		return err
	}
	return nil
}

// reloadLocked replaces the sessions held with those of the scope at the
// head of the MVCC, keeping what the follower knows that the rows do not:
// later last-seen times and consistency tokens.
func (s *Store) reloadLocked() (storage.Revision, error) {
	var (
		rp  replayer
		bad error
		rev storage.Revision
	)
	err := s.kv.View(s.scope, func(tx *tenant.Tx) error {
		rev = tx.Revision()
		return tx.Scan(storage.SpaceSessions, nil, func(parts []string, value []byte) bool {
			rec, err := decodeSession(parts, value)
			if err != nil {
				bad = fmt.Errorf("session: the sessions of %s are damaged: %w", s.scope, err)
				return false
			}
			_ = rp.apply(rec) // apply never fails
			return true
		})
	})
	if bad != nil {
		return s.synced, bad
	}
	if err != nil {
		return s.synced, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	old := s.byID
	s.byID, s.bySubject, s.bySID = map[string]*Session{}, map[string]map[string]bool{}, map[string]map[string]bool{}
	now := s.opts.Now()
	for _, sess := range rp.sessions() {
		s.take(sess, old[sess.ID], now)
	}
	for id := range s.touches {
		if _, ok := s.byID[id]; !ok {
			delete(s.touches, id)
		}
	}
	s.synced = rev
	return rev, nil
}

// take holds sess, a session as its row stores it, in place of old, the
// follower's copy of it (nil when it had none), if it is live.
func (s *Store) take(sess, old *Session, now time.Time) {
	if old != nil {
		if old.LastSeen.After(sess.LastSeen) {
			sess.LastSeen = old.LastSeen
		}
		if old.persistedSeen.After(sess.persistedSeen) {
			sess.persistedSeen = old.persistedSeen
		}
		sess.consistency, sess.consistencyRev = old.consistency, old.consistencyRev
	}
	if s.live(sess, now) {
		s.index(sess)
	}
}

// Sync takes in the sessions of the scope that the batches committed to
// the follower's MVCC since the last Sync put or deleted, and returns the
// revision it has taken in. A session deleted on the leader stops working
// here when Sync returns. It reads the scope's rows again when the MVCC
// no longer holds the history it needs, after a checkpoint replaced it.
func (s *Store) Sync() (storage.Revision, error) {
	if !s.follower {
		return 0, ErrNotFollower
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changes, next, err := s.kv.Changes(s.scope, storage.SpaceSessions, s.synced, 0)
	if errors.Is(err, storage.ErrCompacted) || errors.Is(err, storage.ErrFutureRevision) {
		return s.reloadLocked()
	}
	if err != nil {
		return s.synced, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	now := s.opts.Now()
	for _, c := range changes {
		for _, row := range c.Rows {
			if len(row.Parts) != 2 || row.Parts[0] != "session" {
				continue
			}
			id := row.Parts[1]
			old := s.byID[id]
			if old != nil {
				s.unindex(old)
			}
			if row.Delete {
				delete(s.touches, id)
				continue
			}
			rec, err := decodeSession(row.Parts, row.Value)
			if err != nil {
				// What came before this batch is taken in; the batch is
				// read again by the next Sync.
				if old != nil {
					s.index(old)
				}
				s.synced = c.Revision - 1
				return s.synced, fmt.Errorf("session: the sessions of %s are damaged at revision %d: %w", s.scope, c.Revision, err)
			}
			s.take(fromCreate(rec), old, now)
		}
		s.synced = c.Revision
	}
	s.synced = next
	return next, nil
}

// keepTouches is append on a follower: it keeps the touches of recs for
// TakeTouches and refuses any other record.
func (s *Store) keepTouches(recs []record) error {
	for _, rec := range recs {
		if rec.Op != opTouch {
			return ErrReadOnly
		}
	}
	for _, rec := range recs {
		if rec.Time.After(s.touches[rec.ID]) {
			s.touches[rec.ID] = rec.Time
		}
	}
	return nil
}

// TakeTouches hands over the touches the follower's lookups kept since
// the last call, in id order, and forgets them. A caller that could not
// deliver them gives them back with KeepTouches.
func (s *Store) TakeTouches() ([]Touch, error) {
	if !s.follower {
		return nil, ErrNotFollower
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Touch, 0, len(s.touches))
	for id, at := range s.touches {
		out = append(out, Touch{ID: id, At: at})
	}
	clear(s.touches)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// KeepTouches gives back touches TakeTouches handed over that could not
// be delivered, for the next TakeTouches. A touch of a session the
// follower no longer holds is dropped.
func (s *Store) KeepTouches(ts []Touch) error {
	if !s.follower {
		return ErrNotFollower
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range ts {
		if _, ok := s.byID[t.ID]; ok && t.At.After(s.touches[t.ID]) {
			s.touches[t.ID] = t.At
		}
	}
	return nil
}

// Touch stores the lookups a follower made, on the leader's store: each
// live session's last-seen time moves forward to its touch, never back
// and never more than MaxTouchSkew past the leader's clock, which is used
// instead. Touches of sessions that ended or that the store does not hold
// are passed over. Like a lookup's own touch, the write is not fsynced.
// It returns how many sessions it moved forward.
func (s *Store) Touch(ts []Touch) (int, error) {
	if s.follower {
		return 0, ErrReadOnly
	}
	now := s.opts.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var (
		recs  []record
		moved []*Session
	)
	for _, t := range ts {
		sess, ok := s.byID[t.ID]
		if !ok || !s.live(sess, now) {
			continue
		}
		at := t.At
		if at.After(now.Add(MaxTouchSkew)) {
			at = now
		}
		if !at.After(sess.LastSeen) {
			continue
		}
		sess.LastSeen = at
		recs = append(recs, record{Op: opTouch, ID: t.ID, Time: at})
		moved = append(moved, sess)
	}
	if len(recs) == 0 {
		return 0, nil
	}
	if err := s.append(false, recs...); err != nil {
		return 0, err
	}
	for _, sess := range moved {
		sess.persistedSeen = sess.LastSeen
	}
	return len(recs), nil
}
