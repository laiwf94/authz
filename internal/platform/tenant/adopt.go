package tenant

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Rows written before tenancy. A key space that a track filled before it
// used tenant transactions holds its rows unscoped, as the space byte and
// the row's parts:
//
//	unscoped   <space> <parts...>                -> value
//	scoped     <space> tenant org <parts...>     -> value
//
// The two layouts cannot be told apart by looking at a key, since a part
// of an unscoped row may be a valid tenant ID. So every space a Store
// scopes carries a marker in SpaceMeta, ("tenancy", space name) -> "1",
// written once, by the first New over the MVCC: if the marker is missing,
// every row in the space is unscoped and New moves it into the Default
// tenant, creating that tenant when it moved a row, in the same commit as
// the marker. After that New only reads the marker. A space that is
// adopted holds nothing but scoped rows, so the move never runs twice and
// never touches a row a Tx wrote.
//
// The move is one commit, so it either happens completely or not at all;
// it is meant for the spaces of a node's own state (approvals, pins and
// the like), whose rows fit in one batch.

// markerValue is the marker's value: version 1 of the scoped layout.
var markerValue = []byte("1")

func markerKey(sp storage.Space) []byte {
	return storage.SpaceMeta.Key("tenancy", sp.String())
}

// Adopted returns how many unscoped rows New moved into the Default tenant
// for space sp: zero when the space was already scoped or held nothing.
func (s *Store) Adopted(sp storage.Space) int { return s.adopted[sp] }

// adopt scopes space sp if it is not scoped yet; see above.
func (s *Store) adopt(sp storage.Space) error {
	mk := markerKey(sp)
	for attempt := 0; ; attempt++ {
		r, err := s.head()
		if err != nil {
			return err
		}
		if _, ok, err := r.Get(mk); err != nil || ok {
			return err
		}
		var b storage.Batch
		conds := []storage.Condition{{Key: mk, Kind: storage.MustNotExist}}
		dst := append([]byte{byte(sp)}, scopePrefix(In(Default))...)
		n := 0
		var kerr error
		err = r.Scan(sp.Range(), func(it storage.Item) bool {
			k := append(bytes.Clone(dst), it.Key[1:]...)
			if kerr = storage.ValidateKey(k); kerr != nil {
				kerr = fmt.Errorf("tenant: moving row %q of space %s into the %s tenant: %w", it.Key, sp, Default, kerr)
				return false
			}
			b.Put(k, it.Value)
			b.Delete(it.Key)
			n++
			return true
		})
		if err == nil {
			err = kerr
		}
		if err != nil {
			return err
		}
		if n > 0 {
			if _, ok, err := r.Get(tenantKey(Default)); err != nil {
				return err
			} else if !ok {
				v, err := json.Marshal(Tenant{ID: Default, Created: s.clk.Now().UTC()})
				if err != nil {
					return err
				}
				b.Put(tenantKey(Default), v)
				conds = append(conds, storage.Condition{Key: tenantKey(Default), Kind: storage.MustNotExist})
			}
		}
		b.Put(mk, markerValue)
		_, err = s.m.Commit(&b, conds...)
		if err == nil {
			s.adopted[sp] = n
			return nil
		}
		if !errors.Is(err, storage.ErrConflict) || attempt >= s.retries {
			return err
		}
		// Another New adopted the space, or created the default
		// tenant, in between: read again.
	}
}

// EnsureTenant returns tenant id, creating it when it does not exist: the
// way a single-tenant configuration makes sure of the Default tenant.
// It writes nothing when the tenant exists.
func (s *Store) EnsureTenant(id string) (Tenant, error) {
	t, err := s.Tenant(id)
	if !errors.Is(err, ErrNotFound) {
		return t, err
	}
	t, err = s.CreateTenant(Tenant{ID: id})
	if errors.Is(err, ErrExists) {
		return s.Tenant(id) // created in between
	}
	return t, err
}
