package session

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// Sessions in a storage.MVCC. This layout is part of the on-disk format.
//
// Each live session is one key in storage.SpaceSessions, the tuple
// ("session", id), whose value is the session as JSON, exactly the create
// record that a compaction of the session log writes for it (without the
// log's checksum framing). Every change is one commit that puts or deletes
// the keys it touches, with the deletes of every session that expired or was
// revoked since the last commit:
//
//   - a login puts its session and deletes the sessions it evicts;
//   - a touch and a confirmation by the identity provider put the session
//     again with its new last-seen time, refresh token or confirmation time;
//   - a revocation deletes the session.
//
// As with the log, logins, revocations and rotated refresh tokens are
// durable when the call returns, as durable as the MVCC makes a commit;
// touches and plain confirmations are committed too, but losing one only
// makes a session expire or come due sooner. The store never compacts the
// MVCC: whoever owns it does, since other key spaces may share it.

// sessionKey is a session's key.
func sessionKey(id string) []byte { return storage.SpaceSessions.Key("session", id) }

// testStorage, when set by a test, gives every Open without Options.Storage
// an MVCC in place of memory and the log at path ("" when in memory only),
// owned by the store, so the package's tests run on storage as well.
var testStorage func(path string) (storage.MVCC, error)

// ErrStorageAndPath is Options with both Storage and Path set.
var ErrStorageAndPath = errors.New("session: Options.Storage and Options.Path are exclusive")

// openStorage loads every session in m's sessions key space into s. Sessions
// that expired while the store was closed are dropped and their keys deleted;
// a failure to delete them does not stop the store from opening, and the next
// commit tries again.
func (s *Store) openStorage(m storage.MVCC, own bool) error {
	s.kv, s.ownKV, s.dead = m, own, map[string]struct{}{}
	r, err := m.Snapshot(m.Head())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	var (
		rp  replayer
		bad error
	)
	err = r.Scan(storage.SpaceSessions.Range(), func(it storage.Item) bool {
		rec, err := decodeSession(it.Key, it.Value)
		if err != nil {
			bad = fmt.Errorf("session: the sessions key space is damaged: %w", err)
			return false
		}
		_ = rp.apply(rec) // apply never fails
		return true
	})
	if bad != nil {
		return bad
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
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

// decodeSession reads one stored session and checks it against its key.
func decodeSession(key, value []byte) (record, error) {
	if len(value) > maxRecordBytes {
		return record{}, fmt.Errorf("key %q: %d bytes, over the %d-byte limit", key, len(value), maxRecordBytes)
	}
	rec, err := codec.Unmarshal(value)
	if err != nil {
		return record{}, fmt.Errorf("key %q: %w", key, err)
	}
	if rec.Op != opCreate {
		return record{}, fmt.Errorf("key %q holds a %q record", key, rec.Op)
	}
	if err := validate(rec); err != nil {
		return record{}, fmt.Errorf("key %q: %w", key, err)
	}
	if !bytes.Equal(key, sessionKey(rec.Session.ID)) {
		return record{}, fmt.Errorf("key %q holds session %q", key, rec.Session.ID)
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
// deletes of every dead session, as one batch. Nothing is written when it
// fails, and the dead sessions stay for the next commit.
func (s *Store) commitLocked(recs []record) error {
	var b storage.Batch
	for id := range s.dead {
		b.Delete(sessionKey(id))
	}
	var put []*Session
	for _, rec := range recs {
		if rec.Op == opRevoke {
			b.Delete(sessionKey(rec.ID))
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
		b.Put(sessionKey(st.Session.ID), v)
		if sess := s.byID[st.Session.ID]; sess != nil {
			put = append(put, sess)
		}
	}
	if b.Len() == 0 {
		return nil
	}
	if _, err := s.kv.Commit(&b); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	clear(s.dead)
	// The stored value now holds each session's last-seen time, so the
	// next touch is due a touchInterval after it.
	for _, sess := range put {
		sess.persistedSeen = sess.LastSeen
	}
	return nil
}
