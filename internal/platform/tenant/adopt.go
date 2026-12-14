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
// scopes carries a marker in SpaceMeta, ("tenancy", space name), written
// by the first New over the MVCC: if the marker is missing, every row in
// the space is unscoped and New moves it into the Default tenant, creating
// that tenant when the space holds a row. After that New only reads the
// marker. A space that is adopted holds nothing but scoped rows, so the
// move never runs twice and never touches a row a Tx wrote. Every commit
// that moves a row creates the Default tenant if it is missing.
//
// A space can hold more rows than one commit should (an authorization
// store's relationships), so the move goes in batches of
// Options.AdoptBatch rows, in key order, and the marker records how far it
// has got:
//
//	"1"              the space is scoped
//	"0" <last key>   the move is under way; the unscoped rows after
//	                 <last key> have still to move
//
// Moved rows all start with the Default tenant's prefix D, which sorts
// among the unscoped keys, so the rows to move are told from the moved
// ones by range: the first commit moves every unscoped row under D (rows
// whose first parts are "default" and "", which no track writes, but
// which are not ruled out), and from then on every key under D is a moved
// row and every key outside D after the recorded one is still to move.
// Each commit moves a batch, records its last key and is conditioned on
// the marker it read, so a New that stops part way (a crash, a failed
// write) leaves a consistent space that the next New carries on with, and
// two New calls at once share the work without moving a row twice. Before
// the first commit New reads the whole space once and refuses, moving
// nothing, if a row would be too long once scoped. The Stores that New
// returns see the space only once the marker says it is scoped.

// markerValue is the marker's value: version 1 of the scoped layout.
var markerValue = []byte("1")

// markerMoving starts the marker of a space whose move is under way.
const markerMoving = '0'

// DefaultAdoptBatch is how many rows one adoption commit moves, unless
// Options.AdoptBatch says otherwise.
const DefaultAdoptBatch = 10000

func markerKey(sp storage.Space) []byte {
	return storage.SpaceMeta.Key("tenancy", sp.String())
}

// Adopted returns how many unscoped rows New moved into the Default tenant
// for space sp: zero when the space was already scoped or held nothing.
// When another New moved part of the space at the same time, or an earlier
// New stopped part way, it counts only the rows this New moved.
func (s *Store) Adopted(sp storage.Space) int { return s.adopted[sp] }

// adopt scopes space sp if it is not scoped yet; see above.
func (s *Store) adopt(sp storage.Space) error {
	mk := markerKey(sp)
	dst := append([]byte{byte(sp)}, scopePrefix(In(Default))...)
	conflicts := 0
	for {
		r, err := s.head()
		if err != nil {
			return err
		}
		it, ok, err := r.Get(mk)
		if err != nil {
			return err
		}
		var b storage.Batch
		var cond storage.Condition
		var conds []storage.Condition
		n := 0
		var rest storage.Range // where the batch's rows outside dst start
		switch {
		case ok && bytes.Equal(it.Value, markerValue):
			return nil
		case ok && len(it.Value) > 1 && it.Value[0] == markerMoving:
			cond = storage.Condition{Key: mk, Kind: storage.ModRevisionIs, Revision: it.ModRevision}
			rest = storage.Range{Start: append(bytes.Clone(it.Value[1:]), 0), End: storage.PrefixEnd([]byte{byte(sp)})}
		case ok:
			return fmt.Errorf("%w: tenancy marker %q of space %s", ErrInvalid, it.Value, sp)
		default:
			cond = storage.Condition{Key: mk, Kind: storage.MustNotExist}
			if err := checkLengths(r, sp, dst); err != nil {
				return err
			}
			// Every unscoped row under dst moves in the first commit.
			if err := r.Scan(storage.Prefix(dst), func(it storage.Item) bool {
				move(&b, dst, it)
				n++
				return true
			}); err != nil {
				return err
			}
			rest = sp.Range()
		}

		var last []byte
		more := false
		for _, rg := range outside(rest, dst) {
			if more {
				break
			}
			if err := r.Scan(rg, func(it storage.Item) bool {
				if n >= s.adoptBatch {
					more = true
					return false
				}
				move(&b, dst, it)
				last = it.Key
				n++
				return true
			}); err != nil {
				return err
			}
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
		switch {
		case !more:
			b.Put(mk, markerValue)
		case last != nil:
			b.Put(mk, append([]byte{markerMoving}, last...))
		default:
			// The first commit's rows under dst filled the batch.
			b.Put(mk, append([]byte{markerMoving}, byte(sp)))
		}
		_, err = s.m.Commit(&b, append(conds, cond)...)
		if err == nil {
			s.adopted[sp] += n
			conflicts = 0
			continue
		}
		if !errors.Is(err, storage.ErrConflict) || conflicts >= s.retries {
			return err
		}
		// Another New moved a batch, or the whole space, in between:
		// read again.
		conflicts++
	}
}

// move adds to b the move of unscoped row it into the Default tenant,
// whose keys start with dst.
func move(b *storage.Batch, dst []byte, it storage.Item) {
	b.Put(append(bytes.Clone(dst), it.Key[1:]...), it.Value)
	b.Delete(it.Key)
}

// checkLengths fails if a row of space sp would exceed the key size once
// moved under dst.
func checkLengths(r storage.Reader, sp storage.Space, dst []byte) error {
	var kerr error
	err := r.Scan(sp.Range(), func(it storage.Item) bool {
		if k := len(dst) + len(it.Key) - 1; k > storage.MaxKeySize {
			kerr = fmt.Errorf("tenant: moving row %.40q of space %s into the %s tenant: %w: key of %d bytes exceeds %d", it.Key, sp, Default, storage.ErrInvalid, k, storage.MaxKeySize)
			return false
		}
		return true
	})
	if err == nil {
		err = kerr
	}
	return err
}

// outside splits rg, which has a Start, into the ranges of it that are not
// under prefix p, in key order.
func outside(rg storage.Range, p []byte) []storage.Range {
	pe := storage.PrefixEnd(p)
	var out []storage.Range
	if bytes.Compare(rg.Start, p) < 0 {
		out = append(out, storage.Range{Start: rg.Start, End: p})
	}
	start := rg.Start
	if bytes.Compare(start, pe) < 0 {
		start = pe
	}
	if rg.End == nil || bytes.Compare(start, rg.End) < 0 {
		out = append(out, storage.Range{Start: start, End: rg.End})
	}
	return out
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

// Scopes reports whether the store scopes space sp.
func (s *Store) Scopes(sp storage.Space) bool { return s.spaces[sp] }

// ScopedSince returns the revision from which space sp holds only scoped
// rows: the commit that wrote its tenancy marker, which is the last commit
// of its adoption when New moved rows into the Default tenant. At an
// earlier revision the space's rows were in the unscoped layout, so a read
// of a scope there (ViewAt) does not see rows that were adopted later: a
// track that reads history reads it from this revision on.
func (s *Store) ScopedSince(sp storage.Space) (storage.Revision, error) {
	if !s.spaces[sp] {
		return 0, fmt.Errorf("%w: space %s is not scoped by this store", ErrInvalid, sp)
	}
	r, err := s.head()
	if err != nil {
		return 0, err
	}
	it, ok, err := r.Get(markerKey(sp))
	if err != nil {
		return 0, err
	}
	if !ok || !bytes.Equal(it.Value, markerValue) {
		return 0, fmt.Errorf("%w: space %s has no tenancy marker", ErrInvalid, sp)
	}
	return it.ModRevision, nil
}
