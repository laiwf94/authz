package approval

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Approvals in a storage.MVCC. This layout is part of the on-disk format.
//
// Each live request is one key in storage.SpaceApprovals, the tuple
// ("request", id), whose value is the request as JSON, exactly the request
// of a "put" record in the approval log. Opening, deciding, using and
// forgetting a request is one commit: the put or delete of its key, with
// the deletes of every request that expired or was used since the last
// commit. A grant's use is therefore durable when Consume returns true for
// it, as durable as the MVCC makes a commit (a disk store fsyncs it unless
// told otherwise). The store never compacts the MVCC: whoever owns it does,
// since other key spaces may share it.

// requestKey is a request's key.
func requestKey(id string) []byte { return storage.SpaceApprovals.Key("request", id) }

// testStorage, when set by a test, gives New and Open an MVCC in place of
// memory and the log at path ("" for New), owned by the store, so the
// package's tests run on storage as well.
var testStorage func(path string) (storage.MVCC, error)

// OpenStorage returns a store kept in m's approvals key space, loading the
// requests already there. Requests that expired while the store was closed
// are dropped and their keys deleted; a failure to delete them does not
// stop the store from opening, and the next commit tries again. The store
// must be the only writer of the approvals key space and does not close m.
func OpenStorage(m storage.MVCC, cfg Config) (*Store, error) { return openStorage(m, cfg, false) }

func openStorage(m storage.MVCC, cfg Config, own bool) (*Store, error) {
	s := withDefaults(cfg)
	s.kv, s.ownKV, s.dead = m, own, map[string]struct{}{}
	if err := s.load(); err != nil {
		if own {
			m.Close()
		}
		return nil, err
	}
	s.sweepLocked(s.cfg.Now())
	if len(s.dead) > 0 {
		_ = s.commitLocked(record{}) // keeps dead on failure
	}
	return s, nil
}

// load reads every request in the key space at the head.
func (s *Store) load() error {
	r, err := s.kv.Snapshot(s.kv.Head())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	var bad error
	err = r.Scan(storage.SpaceApprovals.Range(), func(it storage.Item) bool {
		q, err := decodeRequest(it.Key, it.Value)
		if err != nil {
			bad = fmt.Errorf("approval: the approvals key space is damaged: %w", err)
			return false
		}
		e := &entry{Request: q, key: Binding{AgentID: q.AgentID, Tool: q.Tool, ArgsHash: q.ArgsHash}.key(), done: make(chan struct{})}
		if q.Status != Pending {
			close(e.done)
		}
		if old, ok := s.byBinding[e.key]; ok {
			// Two live requests for one binding: memory only ever
			// holds one, so keep the newer and forget the other.
			if less(e.Request, old.Request) {
				s.dead[e.ID] = struct{}{}
				return true
			}
			s.removeLocked(old)
		}
		s.byID[e.ID] = e
		s.byBinding[e.key] = e
		return true
	})
	if bad != nil {
		return bad
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

// decodeRequest reads one stored request and checks it against its key.
func decodeRequest(key, value []byte) (Request, error) {
	var q Request
	dec := json.NewDecoder(bytes.NewReader(value))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		return Request{}, fmt.Errorf("key %q: %w", key, err)
	}
	if dec.More() {
		return Request{}, fmt.Errorf("key %q: trailing data after the request", key)
	}
	if err := validRecord(record{Op: opPut, Request: &q}); err != nil {
		return Request{}, fmt.Errorf("key %q: %w", key, err)
	}
	if !bytes.Equal(key, requestKey(q.ID)) {
		return Request{}, fmt.Errorf("key %q holds request %q", key, q.ID)
	}
	return q, nil
}

// commitLocked commits r, with the deletes of every dead request, as one
// batch. A zero r commits only the deletes. Nothing is written when it
// fails, and the dead requests stay for the next commit.
func (s *Store) commitLocked(r record) error {
	var b storage.Batch
	for id := range s.dead {
		b.Delete(requestKey(id))
	}
	if r.Op == opPut {
		v, err := json.Marshal(r.Request)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		b.Put(requestKey(r.Request.ID), v)
	}
	// A use (opUsed) needs no mutation of its own: Consume removed the
	// grant, which put it among the dead.
	if b.Len() == 0 {
		return nil
	}
	if _, err := s.kv.Commit(&b); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	clear(s.dead)
	return nil
}
