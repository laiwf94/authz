package session

import (
	"errors"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Sessions in a storage.MVCC, through tenant transactions. This layout is
// part of the on-disk format.
//
// Each live session is one row of a tenant or organization in
// storage.SpaceSessions, with the parts ("session", id), whose value is the
// session as JSON, exactly the create record that a compaction of the
// session log writes for it (without the log's checksum framing). The key is
// the scope's prefix and then those parts (see package tenant), so a store
// reads and writes its own scope's sessions and no other's. Every change is
// one transaction that puts or deletes the rows it touches, with the deletes
// of every session that expired or was revoked since the last commit:
//
//   - a login puts its session and deletes the sessions it evicts;
//   - a touch and a confirmation by the identity provider put the session
//     again with its new last-seen time, refresh token or confirmation time;
//   - a revocation deletes the session.
//
// As with the log, logins, revocations and rotated refresh tokens are
// durable when the call returns, as durable as the MVCC makes a commit;
// touches and plain confirmations are committed too, but losing one only
// makes a session expire or come due sooner. A transaction also checks that
// the scope is still enabled, so once a tenant or organization is disabled
// no login succeeds and each of its sessions stops working at its next
// stored touch, at most a touchInterval later. The store never compacts the
// MVCC: whoever owns it does, since other key spaces may share it.
//
// Sessions written before tenancy, one unscoped key ("session", id) each,
// are moved into the default tenant by tenant.New the first time a tenant
// store scoping SpaceSessions opens the MVCC.

// sessionParts is a session's row.
func sessionParts(id string) []string { return []string{"session", id} }

// testStorage, when set by a test, gives every Open without Options.Storage
// an MVCC in place of memory and the log at path ("" when in memory only),
// owned by the store, which keeps its sessions in the default tenant, so the
// package's tests run on storage as well.
var testStorage func(path string) (storage.MVCC, error)

// ErrStorageAndPath is Options with both Storage and Path set.
var ErrStorageAndPath = errors.New("session: Options.Storage and Options.Path are exclusive")

// ownedTenants returns a tenant store over m, which the session store owns,
// with the default tenant made sure of: what Open uses under testStorage.
// It closes m when it fails.
func ownedTenants(m storage.MVCC) (*tenant.Store, error) {
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err == nil {
		_, err = ts.EnsureTenant(tenant.Default)
	}
	if err != nil {
		m.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return ts, nil
}

// openStorage loads every session of scope in ts into s. Sessions that
// expired while the store was closed are dropped and their rows deleted; a
// failure to delete them does not stop the store from opening, and the next
// commit tries again.
func (s *Store) openStorage(ts *tenant.Store, scope tenant.Scope, own bool) error {
	s.kv, s.scope, s.ownKV, s.dead = ts, scope, own, map[string]struct{}{}
	var (
		rp  replayer
		bad error
	)
	err := ts.View(scope, func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceSessions, nil, func(parts []string, value []byte) bool {
			rec, err := decodeSession(parts, value)
			if err != nil {
				bad = fmt.Errorf("session: the sessions of %s are damaged: %w", scope, err)
				return false
			}
			_ = rp.apply(rec) // apply never fails
			return true
		})
	})
	if bad != nil {
		return bad
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	now := s.opts.Now()
	for _, sess := range rp.sessions() {
		if s.live(sess, now) {
			s.index(sess)
		} else {
			s.dead[sess.ID] = struct{}{}
		}
	}
	if len(s.dead) > 0 {
		_ = s.commitLocked(nil) // keeps dead on failure
	}
	return nil
}

// decodeSession reads one stored session and checks it against its row.
func decodeSession(parts []string, value []byte) (record, error) {
	if len(value) > maxRecordBytes {
		return record{}, fmt.Errorf("row %q: %d bytes, over the %d-byte limit", parts, len(value), maxRecordBytes)
	}
	rec, err := codec.Unmarshal(value)
	if err != nil {
		return record{}, fmt.Errorf("row %q: %w", parts, err)
	}
	if rec.Op != opCreate {
		return record{}, fmt.Errorf("row %q holds a %q record", parts, rec.Op)
	}
	if err := validate(rec); err != nil {
		return record{}, fmt.Errorf("row %q: %w", parts, err)
	}
	if len(parts) != 2 || parts[0] != "session" || parts[1] != rec.Session.ID {
		return record{}, fmt.Errorf("row %q holds session %q", parts, rec.Session.ID)
	}
	return rec, nil
}

// encodeSession is a session's stored value: rec, a create record, as JSON.
// A value over maxRecordBytes is refused, as the log refuses the record.
func encodeSession(rec record) ([]byte, error) {
	v, err := codec.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if len(v) > maxRecordBytes {
		return nil, fmt.Errorf("%w: session %s is %d bytes, over %d", wal.ErrTooLarge, rec.Session.ID, len(v), maxRecordBytes)
	}
	return v, nil
}

// storedRecord is the create record that rec, a log record of a live
// session, leaves stored: the session as it stands with rec applied. It
// reports false for a record that leaves nothing to put (a revocation, or a
// change to a session no longer held).
func (s *Store) storedRecord(rec record) (record, bool) {
	switch rec.Op {
	case opCreate:
		return rec, true
	case opTouch:
		sess, ok := s.byID[rec.ID]
		if !ok {
			return record{}, false
		}
		cp := *sess
		if rec.Time.After(cp.LastSeen) {
			cp.LastSeen = rec.Time
		}
		return createRecord(&cp), true
	case opRevalidate:
		sess, ok := s.byID[rec.ID]
		if !ok {
			return record{}, false
		}
		cp := *sess
		if rec.Refresh != "" {
			cp.refresh = rec.Refresh
		}
		if rec.Time.After(cp.revalidated) {
			cp.revalidated = rec.Time
		}
		return createRecord(&cp), true
	}
	return record{}, false
}

// commitLocked commits recs, log records as append takes them, with the
// deletes of every dead session, as one transaction. Nothing is written when
// it fails, and the dead sessions stay for the next commit.
func (s *Store) commitLocked(recs []record) error {
	type put struct {
		id    string
		value []byte
	}
	var (
		puts    []put
		revoked []string
		touched []*Session
	)
	for _, rec := range recs {
		if rec.Op == opRevoke {
			revoked = append(revoked, rec.ID)
			continue
		}
		st, ok := s.storedRecord(rec)
		if !ok {
			continue
		}
		v, err := encodeSession(st)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		puts = append(puts, put{st.Session.ID, v})
		if sess := s.byID[st.Session.ID]; sess != nil {
			touched = append(touched, sess)
		}
	}
	if len(puts) == 0 && len(revoked) == 0 && len(s.dead) == 0 {
		return nil
	}
	if _, err := s.kv.Update(s.scope, func(tx *tenant.Tx) error {
		for id := range s.dead {
			if err := tx.Delete(storage.SpaceSessions, sessionParts(id)...); err != nil {
				return err
			}
		}
		for _, id := range revoked {
			if err := tx.Delete(storage.SpaceSessions, sessionParts(id)...); err != nil {
				return err
			}
		}
		for _, p := range puts {
			if err := tx.Put(storage.SpaceSessions, p.value, sessionParts(p.id)...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	clear(s.dead)
	// The stored value now holds each session's last-seen time, so the
	// next touch is due a touchInterval after it.
	for _, sess := range touched {
		sess.persistedSeen = sess.LastSeen
	}
	return nil
}
