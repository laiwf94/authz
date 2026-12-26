package pins

import (
	"fmt"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Pins in a storage.MVCC, through tenant transactions. This layout is part
// of the on-disk format.
//
// Each pin is one row of a tenant or organization in storage.SpacePins,
// with the parts (kind, name) and a tool's kind empty, whose value is the
// pin as one pin log record holds it: compact JSON without HTML escaping,
// so each definition is stored as the exact bytes its hash covers. The
// key is the scope's prefix and then those parts (see package tenant), so
// a store reads and writes its own scope's pins and no other's. Every
// change to a pin is one transaction on its row, as durable as the MVCC
// makes a commit (a disk store fsyncs it unless told otherwise). A commit
// that fails writes nothing; a pin whose change memory kept anyway (a
// quarantine) is written again by the next commit, as the pin log's
// resync does. Pins are never deleted. The store never compacts the MVCC:
// whoever owns it does, since other key spaces may share it.
//
// Pins written before tenancy, one key (kind, name) per pin with no scope,
// are moved into the default tenant by tenant.New the first time a tenant
// store scoping SpacePins opens the MVCC.

// pinParts is the row of the pin for kind and name.
func pinParts(k key) []string { return []string{string(k.kind), k.name} }

// testStorage, when set by a test, gives Open an MVCC in place of memory
// and the pin log at path, owned by the store, so the package's tests run
// on storage as well.
var testStorage func(path string) (storage.MVCC, error)

// OpenStorage returns a store kept in the pins of scope in ts, loading the
// pins already there. The store must be the only writer of the scope's
// pins. ts must scope storage.SpacePins, and the scope must exist and be
// enabled.
func OpenStorage(ts *tenant.Store, scope tenant.Scope, now func() time.Time) (*Store, error) {
	return openStorage(ts, scope, now, false)
}

// openOwned opens a store in the default tenant of m, which it owns and
// closes, as Open does under testStorage.
func openOwned(m storage.MVCC, now func() time.Time) (*Store, error) {
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpacePins}})
	if err == nil {
		_, err = ts.EnsureTenant(tenant.Default)
	}
	if err != nil {
		m.Close()
		return nil, fmt.Errorf("pins: %w", err)
	}
	return openStorage(ts, tenant.In(tenant.Default), now, true)
}

func openStorage(ts *tenant.Store, scope tenant.Scope, now func() time.Time, own bool) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	s := &Store{pins: map[key]*Pin{}, now: now, kv: ts, scope: scope, ownKV: own, unsaved: map[key]struct{}{}}
	if err := s.load(); err != nil {
		if own {
			ts.MVCC().Close()
		}
		return nil, err
	}
	return s, nil
}

// load reads every pin of the scope.
func (s *Store) load() error {
	var bad error
	err := s.kv.View(s.scope, func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpacePins, nil, func(parts []string, value []byte) bool {
			p, err := decodePin(parts, value)
			if err != nil {
				bad = fmt.Errorf("pins: the pins of %s are damaged: %w", s.scope, err)
				return false
			}
			s.pins[keyOf(&p)] = &p
			return true
		})
	})
	if bad != nil {
		return bad
	}
	if err != nil {
		return fmt.Errorf("pins: %w", err)
	}
	return nil
}

// decodePin reads one stored pin and checks it against its row.
func decodePin(parts []string, value []byte) (Pin, error) {
	p, err := codec{}.Unmarshal(value)
	if err != nil {
		return Pin{}, fmt.Errorf("row %q: %w", parts, err)
	}
	if err := valid(p); err != nil {
		return Pin{}, fmt.Errorf("row %q: %w", parts, err)
	}
	if !p.Kind.valid() {
		return Pin{}, fmt.Errorf("row %q: an entry has an unknown kind %q", parts, p.Kind)
	}
	if want := pinParts(keyOf(&p)); len(parts) != 2 || parts[0] != want[0] || parts[1] != want[1] {
		return Pin{}, fmt.Errorf("row %q holds the %s %q", parts, p.Kind, p.Tool)
	}
	return p, nil
}

// commitLocked makes p, the new state of one pin, durable, with every pin
// an earlier failed commit left unsaved. When it fails, p's key joins
// those: whatever memory then holds for it is written next time.
func (s *Store) commitLocked(p *Pin) error {
	k := keyOf(p)
	s.unsaved[k] = struct{}{}
	vals := make(map[key][]byte, len(s.unsaved))
	for k := range s.unsaved {
		cur, ok := s.pins[k]
		if k == keyOf(p) {
			cur, ok = p, true
		}
		if !ok {
			continue // a new pin whose first write failed is forgotten
		}
		v, err := codec{}.Marshal(*cur)
		if err != nil {
			return fmt.Errorf("pins: %w", err)
		}
		vals[k] = v
	}
	if _, err := s.kv.Update(s.scope, func(tx *tenant.Tx) error {
		for k, v := range vals {
			if err := tx.Put(storage.SpacePins, v, pinParts(k)...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("pins: %w", err)
	}
	clear(s.unsaved)
	return nil
}

// CopyTo writes every pin s holds, of every kind, into the pins of scope
// in ts, in one transaction, and returns how many it wrote. It writes
// nothing and returns 0 when the scope already holds a pin, so a copy
// made once is not made again over pins changed since. It moves a pin
// file into a storage.MVCC: open the file with Open, copy it, and then
// open the scope with OpenStorage. ts must scope storage.SpacePins, and
// the scope must exist and be enabled.
func (s *Store) CopyTo(ts *tenant.Store, scope tenant.Scope) (int, error) {
	s.mu.Lock()
	vals := make(map[key][]byte, len(s.pins))
	for k, p := range s.pins {
		v, err := codec{}.Marshal(*p)
		if err != nil {
			s.mu.Unlock()
			return 0, fmt.Errorf("pins: %w", err)
		}
		vals[k] = v
	}
	s.mu.Unlock()
	n := 0
	if _, err := ts.Update(scope, func(tx *tenant.Tx) error {
		n = 0
		held := false
		if err := tx.Scan(storage.SpacePins, nil, func([]string, []byte) bool {
			held = true
			return false
		}); err != nil || held {
			return err
		}
		for k, v := range vals {
			if err := tx.Put(storage.SpacePins, v, pinParts(k)...); err != nil {
				return err
			}
			n++
		}
		return nil
	}); err != nil {
		return 0, fmt.Errorf("pins: %w", err)
	}
	return n, nil
}
