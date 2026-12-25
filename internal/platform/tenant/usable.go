package tenant

import (
	"strings"
	"sync"
	"sync/atomic"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// changeBatch is how many committed batches Usable reads from the MVCC's
// change feed at a time while it catches up.
const changeBatch = 256

// usableCache remembers which scopes were found usable, so that Usable,
// which a Resolver calls on every request, answers from memory instead of
// reading the registry records: at 10,000 tenants a point read is most of
// what tenant routing costs (#91).
//
// An answer is valid only while no commit has written the registry
// (SpaceTenants) since it was read. Rather than watch the store, Usable
// catches up with its change feed when the head has moved: seen is the
// revision the feed has been read to, and changed the newest revision at
// or below seen that wrote the registry. An answer read at revision at is
// still valid at the head h when seen >= h and changed <= at: no commit in
// (at, h] wrote the registry. The feed's recent batches are in memory in
// both stores, so catching up costs a scan of the keys each commit wrote,
// once per commit, by whichever request gets there first; a request that
// finds another catching up reads the records itself rather than wait.
// Every commit that writes the registry, through this Store or any other
// writer of the MVCC such as a replica's, therefore makes the next Usable
// of every scope read its records again. Only usable scopes are
// remembered, so names that are not registered cannot grow the cache, and
// it is emptied when the registry changes, so deleted scopes leave it.
type usableCache struct {
	seen, changed atomic.Uint64 // storage.Revision

	catchUp sync.Mutex // held by the request reading the feed

	mu sync.RWMutex
	m  map[Scope]*usable
}

// usable is a scope found usable at revision at, and its Slot.
type usable struct {
	at   storage.Revision
	slot Slot
}

func (c *usableCache) init(head storage.Revision) {
	c.seen.Store(uint64(head))
	c.changed.Store(uint64(head))
	c.m = map[Scope]*usable{}
}

// Slot is where the caller of Check keeps state of its own for a usable
// scope, such as a server's session store for it, beside the registry's
// remembered answer, so that one lookup per request finds both without
// reading memory of the caller's for the scope. A Slot lasts while the
// answer does: after the registry changes, Check makes a new, empty one.
// What a Slot holds is therefore a cache, which its owner must be able to
// find again elsewhere.
type Slot struct {
	// Value and Aux are the caller's: two values it keeps for the scope,
	// each always of one concrete type.
	Value, Aux atomic.Value

	addr atomic.Pointer[address] // the Resolver's, for the scope's address
}

// Usable reports whether scope exists and is enabled at the head: nil, or
// an error wrapping ErrInvalid, ErrNotFound or ErrDisabled. It is what a
// Resolver checks every request's scope with, so it opens no transaction,
// and once a scope has been found usable it answers from memory until a
// commit writes the registry (see usableCache): a read of the head, a
// check of the change feed when the head has moved, and a map lookup.
// Otherwise it costs a point read of each record, decoded only when it
// changed.
func (s *Store) Usable(scope Scope) error {
	_, err := s.Check(scope)
	return err
}

// Check is Usable that also returns the scope's Slot, for a Resolver's
// ResolverOptions.Check.
func (s *Store) Check(scope Scope) (*Slot, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	c := &s.usable
	h := s.m.Head()
	if s.caughtUp(h) {
		changed := storage.Revision(c.changed.Load())
		c.mu.RLock()
		u := c.m[scope]
		c.mu.RUnlock()
		if u != nil && u.at >= changed {
			return &u.slot, nil
		}
	}
	r, err := s.head()
	if err != nil {
		return nil, err
	}
	if _, _, _, _, err := s.scopeState(r, scope); err != nil {
		return nil, err
	}
	u := &usable{at: r.Revision()}
	// scope's IDs may be part of a request's path or host: the cache
	// keeps copies, not the request's strings.
	scope = Scope{Tenant: strings.Clone(scope.Tenant), Org: strings.Clone(scope.Org)}
	c.mu.Lock()
	if old := c.m[scope]; old != nil && old.at >= u.at {
		u = old // a concurrent check got there first, as fresh
	} else {
		c.m[scope] = u
	}
	c.mu.Unlock()
	return &u.slot, nil
}

// caughtUp reports whether the change feed has been read to at least h,
// reading it there unless another request is already doing so.
func (s *Store) caughtUp(h storage.Revision) bool {
	c := &s.usable
	if storage.Revision(c.seen.Load()) >= h {
		return true
	}
	if !c.catchUp.TryLock() {
		return false
	}
	defer c.catchUp.Unlock()
	seen, changed := storage.Revision(c.seen.Load()), storage.Revision(c.changed.Load())
	start := changed
	for seen < h {
		batch, err := s.m.Changes(seen, changeBatch)
		if err != nil || len(batch) == 0 {
			// The feed no longer reaches back to seen (the store was
			// compacted) or cannot be read: every answer read before h
			// may be stale.
			seen, changed = h, h
			break
		}
		for _, ch := range batch {
			if writesRegistry(ch) {
				changed = ch.Revision
			}
		}
		seen = batch[len(batch)-1].Revision
	}
	if changed != start {
		// Every remembered answer is stale now; start again, so the
		// cache holds only scopes that are still registered.
		c.mu.Lock()
		c.m = map[Scope]*usable{}
		c.mu.Unlock()
	}
	// changed first: a reader that sees the new seen sees this changed or
	// a newer one.
	c.changed.Store(uint64(changed))
	c.seen.Store(uint64(seen))
	return seen >= h
}

// writesRegistry reports whether ch writes a tenant or organization
// record.
func writesRegistry(ch storage.Change) bool {
	for _, m := range ch.Mutations {
		if len(m.Key) > 0 && m.Key[0] == byte(storage.SpaceTenants) {
			return true
		}
	}
	return false
}
