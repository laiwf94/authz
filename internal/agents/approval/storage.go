package approval

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Approvals in a storage.MVCC, through tenant transactions. This layout
// is part of the on-disk format.
//
// Each live request is one row of a tenant or organization in
// storage.SpaceApprovals, with the parts ("request", id), whose value is
// the request as JSON, exactly the request of a "put" record in the
// approval log. The key is the scope's prefix and then those parts (see
// package tenant), so a store reads and writes its own scope's requests
// and no other's. Opening, deciding, using and forgetting a request is
// one transaction: the put or delete of its row, with the deletes of
// every request that expired or was used since the last commit. A grant's
// use is therefore durable when Consume returns true for it, as durable
// as the MVCC makes a commit (a disk store fsyncs it unless told
// otherwise). The store never compacts the MVCC: whoever owns it does,
// since other key spaces may share it.
//
// Requests written before tenancy, one unscoped key ("request", id) each,
// are moved into the default tenant by tenant.New the first time a tenant
// store scoping SpaceApprovals opens the MVCC.

// requestParts is a request's row.
func requestParts(id string) []string { return []string{"request", id} }

// testStorage, when set by a test, gives New and Open an MVCC in place of
// memory and the log at path ("" for New), owned by the store, so the
// package's tests run on storage as well.
var testStorage func(path string) (storage.MVCC, error)

// OpenStorage returns a store kept in the approvals of scope in ts,
// loading the requests already there. Requests that expired while the
// store was closed are dropped and their rows deleted; a failure to delete
// them does not stop the store from opening, and the next commit tries
// again. The store must be the only writer of the scope's approvals. ts
// must scope storage.SpaceApprovals, and the scope must exist and be
// enabled.
func OpenStorage(ts *tenant.Store, scope tenant.Scope, cfg Config) (*Store, error) {
	return openStorage(ts, scope, cfg, false)
}

// openOwned opens a store in the default tenant of m, which it owns and
// closes, as New and Open do under testStorage.
func openOwned(m storage.MVCC, cfg Config) (*Store, error) {
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceApprovals}})
	if err == nil {
		_, err = ts.EnsureTenant(tenant.Default)
	}
	if err != nil {
		m.Close()
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return openStorage(ts, tenant.In(tenant.Default), cfg, true)
}

func openStorage(ts *tenant.Store, scope tenant.Scope, cfg Config, own bool) (*Store, error) {
	s := withDefaults(cfg)
	s.kv, s.scope, s.ownKV, s.dead = ts, scope, own, map[string]struct{}{}
	if err := s.load(); err != nil {
		if own {
			ts.MVCC().Close()
		}
		return nil, err
	}
	s.sweepLocked(s.cfg.Now())
	if len(s.dead) > 0 {
		_ = s.commitLocked(record{}) // keeps dead on failure
	}
	return s, nil
}

// load reads every request of the scope.
func (s *Store) load() error {
	var bad error
	err := s.kv.View(s.scope, func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceApprovals, nil, func(parts []string, value []byte) bool {
			q, err := decodeRequest(parts, value)
			if err != nil {
				bad = fmt.Errorf("approval: the approvals of %s are damaged: %w", s.scope, err)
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
	})
	if bad != nil {
		return bad
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

// decodeRequest reads one stored request and checks it against its row.
func decodeRequest(parts []string, value []byte) (Request, error) {
	var q Request
	dec := json.NewDecoder(bytes.NewReader(value))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		return Request{}, fmt.Errorf("row %q: %w", parts, err)
	}
	if dec.More() {
		return Request{}, fmt.Errorf("row %q: trailing data after the request", parts)
	}
	if err := validRecord(record{Op: opPut, Request: &q}); err != nil {
		return Request{}, fmt.Errorf("row %q: %w", parts, err)
	}
	if len(parts) != 2 || parts[0] != "request" || parts[1] != q.ID {
		return Request{}, fmt.Errorf("row %q holds request %q", parts, q.ID)
	}
	return q, nil
}

// commitLocked commits r, with the deletes of every dead request, as one
// batch. A zero r commits only the deletes. Nothing is written when it
// fails, and the dead requests stay for the next commit.
func (s *Store) commitLocked(r record) error {
	var put []byte
	if r.Op == opPut {
		v, err := json.Marshal(r.Request)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		put = v
	}
	// A use (opUsed) needs no mutation of its own: Consume removed the
	// grant, which put it among the dead.
	if put == nil && len(s.dead) == 0 {
		return nil
	}
	if _, err := s.kv.Update(s.scope, func(tx *tenant.Tx) error {
		for id := range s.dead {
			if err := tx.Delete(storage.SpaceApprovals, requestParts(id)...); err != nil {
				return err
			}
		}
		if put != nil {
			return tx.Put(storage.SpaceApprovals, put, requestParts(r.Request.ID)...)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	clear(s.dead)
	return nil
}

// CopyTo writes every live request s holds into the approvals of scope in
// ts, in one transaction, and returns how many it wrote. It writes
// nothing and returns 0 when the scope already holds a request, so a copy
// made once is not made again over requests decided since. It moves an
// approval log into a storage.MVCC: open the log with Open, copy it, and
// then open the scope with OpenStorage. ts must scope
// storage.SpaceApprovals, and the scope must exist and be enabled.
func (s *Store) CopyTo(ts *tenant.Store, scope tenant.Scope) (int, error) {
	list := s.List()
	vals := make(map[string][]byte, len(list))
	for _, q := range list {
		v, err := json.Marshal(q)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		vals[q.ID] = v
	}
	n := 0
	if _, err := ts.Update(scope, func(tx *tenant.Tx) error {
		n = 0
		held := false
		if err := tx.Scan(storage.SpaceApprovals, nil, func([]string, []byte) bool {
			held = true
			return false
		}); err != nil || held {
			return err
		}
		for id, v := range vals {
			if err := tx.Put(storage.SpaceApprovals, v, requestParts(id)...); err != nil {
				return err
			}
			n++
		}
		return nil
	}); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return n, nil
}
