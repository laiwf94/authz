// Package tenantconfig keeps each tenant's own sign-on configuration
// objects, its identity providers and its apps (with the access rules
// they hold), in the platform store instead of the configuration file.
//
// A tenant with providers of its own is served with them in place of the
// file's providers, and one with apps of its own with them in place of the
// file's apps; what it has none of it takes from the file. The
// organizations of a tenant are served with their tenant's objects. The
// file stays the source of everything else (public URL, session timeouts,
// keys) and seeds objects: the gateway stores each object a tenant lists
// in tenancy.tenants when it starts (Seed).
//
// Every write is checked: the tenant's objects after it, composed with the
// file, must pass every rule the file is checked with
// (config.Config.Scoped), so the store never holds a set of objects the
// gateway would refuse to serve. Writes to one tenant are serialized by a
// per-tenant sequence row, so two writes that are each valid alone cannot
// commit together into an invalid set.
//
// Keys, in storage.SpaceConfig under the tenant's scope (no organization):
//
//	"provider" id  -> config.Provider as JSON, as written
//	"app" id       -> config.App as JSON, as written
//	"seq"          -> the number of writes committed, as JSON
//
// Objects are kept as written, not normalized, so a stored object reads
// back as it was given; Config normalizes them as the file is normalized.
// Client secrets are never stored: a provider names them with
// client_secret_env or client_secret_file, as in the file.
package tenantconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

const (
	kindProvider = "provider"
	kindApp      = "app"
	seqKey       = "seq"
)

// Errors returned by the package, wrapped with detail. A write refused by
// the configuration's rules wraps ErrInvalid and the config.Problems that
// say why (errors.As). Errors of the tenant registry (tenant.ErrNotFound,
// tenant.ErrDisabled, tenant.ErrInvalid) are returned as they are.
var (
	ErrInvalid  = errors.New("tenantconfig: invalid configuration")
	ErrNotFound = errors.New("tenantconfig: no such object")
)

// Objects are one tenant's own configuration objects, each list in ID
// order. An empty list is taken from the file.
type Objects struct {
	Providers []config.Provider `json:"providers"`
	Apps      []config.App      `json:"apps"`
}

// Empty reports whether the tenant has no objects of its own.
func (o Objects) Empty() bool { return len(o.Providers) == 0 && len(o.Apps) == 0 }

// Store keeps tenants' configuration objects in a tenant.Store, which
// must scope storage.SpaceConfig. It is safe for concurrent use.
type Store struct {
	ts     *tenant.Store
	getenv func(string) string

	mu       sync.Mutex
	onChange []func(tenantID string)
}

// OnChange registers fn to be called after every write that changed a
// tenant's objects has committed, with the tenant's ID, so a server
// serving the tenant can build its configuration again. A write that
// changes nothing, or is refused, calls nothing. fn is called on the
// writer's goroutine and must not write to the store.
func (s *Store) OnChange(fn func(tenantID string)) {
	s.mu.Lock()
	s.onChange = append(s.onChange, fn)
	s.mu.Unlock()
}

func (s *Store) changed(tenantID string) {
	s.mu.Lock()
	fns := slices.Clone(s.onChange)
	s.mu.Unlock()
	for _, fn := range fns {
		fn(tenantID)
	}
}

// New returns a Store over ts. getenv resolves the client_secret_env of
// providers when objects are checked; nil treats every variable as empty.
func New(ts *tenant.Store, getenv func(string) string) (*Store, error) {
	if ts == nil {
		return nil, fmt.Errorf("%w: nil tenant store", tenant.ErrInvalid)
	}
	// A store that does not scope the space refuses every transaction
	// on it; find that out now rather than at the first request.
	if err := ts.View(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
		_, _, err := tx.Get(storage.SpaceConfig, seqKey)
		return err
	}); err != nil && !errors.Is(err, tenant.ErrNotFound) {
		return nil, fmt.Errorf("tenantconfig: %w", err)
	}
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	return &Store{ts: ts, getenv: getenv}, nil
}

// scopeOf is the scope a tenant's objects are kept in.
func scopeOf(tenantID string) (tenant.Scope, error) {
	sc := tenant.In(tenantID)
	return sc, sc.Validate()
}

// Objects returns the tenant's own objects.
func (s *Store) Objects(tenantID string) (Objects, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Objects{}, err
	}
	var o Objects
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		var err error
		o, err = read(tx)
		return err
	})
	return o, err
}

// Config returns the configuration scope sc, which must exist and be
// enabled, is served with: base itself
// when the scope's tenant has no objects of its own, else base composed
// with them (config.Config.Scoped). A composition the rules refuse, which
// a change to the file can cause after the objects were written (a file
// app naming a provider the tenant's own providers lack), is an error
// wrapping ErrInvalid; the scope cannot be served until the file or the
// objects change.
func (s *Store) Config(base *config.Config, sc tenant.Scope) (*config.Config, error) {
	// An organization must exist and be enabled, as its tenant must.
	if sc.Org != "" {
		if err := s.ts.Usable(sc); err != nil {
			return nil, err
		}
	}
	o, err := s.Objects(sc.Tenant)
	if err != nil {
		return nil, err
	}
	if o.Empty() {
		return base, nil
	}
	r := base.Scoped(o.Providers, o.Apps, s.getenv)
	if err := r.Problems.Err(); err != nil {
		return nil, fmt.Errorf("%w: tenant %s: %w", ErrInvalid, sc.Tenant, err)
	}
	return r.Config, nil
}

// PutProvider stores p as one of the tenant's providers, replacing the one
// with its ID, if the tenant's objects after it pass base's rules.
func (s *Store) PutProvider(base *config.Config, tenantID string, p config.Provider) (storage.Revision, error) {
	return s.change(base, tenantID, func(o *Objects) error {
		o.Providers = put(o.Providers, p, func(x config.Provider) string { return x.ID })
		return nil
	})
}

// PutApp stores a as one of the tenant's apps, replacing the one with its
// ID, if the tenant's objects after it pass base's rules.
func (s *Store) PutApp(base *config.Config, tenantID string, a config.App) (storage.Revision, error) {
	return s.change(base, tenantID, func(o *Objects) error {
		o.Apps = put(o.Apps, a, func(x config.App) string { return x.ID })
		return nil
	})
}

// DeleteProvider removes the tenant's provider id, if the tenant's
// objects after it pass base's rules: a provider an app of the tenant
// still accepts stays. Removing the last one serves the tenant with the
// file's providers again.
func (s *Store) DeleteProvider(base *config.Config, tenantID, id string) (storage.Revision, error) {
	return s.change(base, tenantID, func(o *Objects) error {
		var ok bool
		if o.Providers, ok = remove(o.Providers, id, func(x config.Provider) string { return x.ID }); !ok {
			return fmt.Errorf("%w: provider %q of tenant %s", ErrNotFound, id, tenantID)
		}
		return nil
	})
}

// DeleteApp removes the tenant's app id, if the tenant's objects after it
// pass base's rules. Removing the last one serves the tenant with the
// file's apps again.
func (s *Store) DeleteApp(base *config.Config, tenantID, id string) (storage.Revision, error) {
	return s.change(base, tenantID, func(o *Objects) error {
		var ok bool
		if o.Apps, ok = remove(o.Apps, id, func(x config.App) string { return x.ID }); !ok {
			return fmt.Errorf("%w: app %q of tenant %s", ErrNotFound, id, tenantID)
		}
		return nil
	})
}

// Replace makes objs the tenant's own objects, all of them: stored
// objects it does not list are removed, in the same commit, checked as
// every write is. It is how a tenant moves from the file's providers and
// apps to its own, which one object at a time cannot do: the tenant's
// first provider replaces the file's providers the file's apps accept,
// and an app accepting a provider the file lacks is refused. Empty objs
// removes every object, serving the tenant as the file says. Two objects
// of one kind with the same ID are refused.
func (s *Store) Replace(base *config.Config, tenantID string, objs Objects) (storage.Revision, error) {
	if err := unique(objs); err != nil {
		return 0, err
	}
	return s.change(base, tenantID, func(o *Objects) error {
		o.Providers, o.Apps = nil, nil
		for _, p := range objs.Providers {
			o.Providers = put(o.Providers, p, func(x config.Provider) string { return x.ID })
		}
		for _, a := range objs.Apps {
			o.Apps = put(o.Apps, a, func(x config.App) string { return x.ID })
		}
		return nil
	})
}

// unique refuses objects of one kind that share an ID.
func unique(o Objects) error {
	seen := map[string]bool{}
	for _, p := range o.Providers {
		if seen[p.ID] {
			return fmt.Errorf("%w: provider %q is listed twice", ErrInvalid, p.ID)
		}
		seen[p.ID] = true
	}
	clear(seen)
	for _, a := range o.Apps {
		if seen[a.ID] {
			return fmt.Errorf("%w: app %q is listed twice", ErrInvalid, a.ID)
		}
		seen[a.ID] = true
	}
	return nil
}

// Seed stores the objects the file lists for a tenant: each one is
// stored, replacing the stored object with its ID, and stored objects the
// file does not list are kept. It writes nothing when every listed object
// is stored as listed already, so starting the gateway again changes
// nothing, and it is one commit otherwise, checked as every write is.
func (s *Store) Seed(base *config.Config, tenantID string, seed Objects) (storage.Revision, error) {
	return s.change(base, tenantID, func(o *Objects) error {
		for _, p := range seed.Providers {
			o.Providers = put(o.Providers, p, func(x config.Provider) string { return x.ID })
		}
		for _, a := range seed.Apps {
			o.Apps = put(o.Apps, a, func(x config.App) string { return x.ID })
		}
		return nil
	})
}

// change applies edit to the tenant's objects in one transaction, checks
// the result against base and writes the objects that changed with the
// next sequence number. When nothing changed it writes nothing.
func (s *Store) change(base *config.Config, tenantID string, edit func(*Objects) error) (storage.Revision, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return 0, err
	}
	if base == nil {
		return 0, fmt.Errorf("%w: no file configuration to check against", ErrInvalid)
	}
	wrote := false
	rev, err := s.ts.Update(sc, func(tx *tenant.Tx) error {
		wrote = false
		// Reading the sequence makes the commit conditional on it, and
		// every write moves it: writes to one tenant commit one after
		// another, each checked against the objects the one before left.
		seq, err := readSeq(tx)
		if err != nil {
			return err
		}
		cur, err := read(tx)
		if err != nil {
			return err
		}
		next := Objects{Providers: slices.Clone(cur.Providers), Apps: slices.Clone(cur.Apps)}
		if err := edit(&next); err != nil {
			return err
		}
		writes, err := diff(cur, next)
		if err != nil {
			return err
		}
		if len(writes) == 0 {
			return nil
		}
		if !next.Empty() {
			if err := base.Scoped(next.Providers, next.Apps, s.getenv).Problems.Err(); err != nil {
				return fmt.Errorf("%w: tenant %s: %w", ErrInvalid, tenantID, err)
			}
		}
		for _, w := range writes {
			if w.value == nil {
				err = tx.Delete(storage.SpaceConfig, w.kind, w.id)
			} else {
				err = tx.Put(storage.SpaceConfig, w.value, w.kind, w.id)
			}
			if err != nil {
				return err
			}
		}
		wrote = true
		return tx.Put(storage.SpaceConfig, strconv.AppendUint(nil, seq+1, 10), seqKey)
	})
	if err == nil && wrote {
		s.changed(tenantID)
	}
	return rev, err
}

// write is one row change: value nil deletes the row.
type write struct {
	kind, id string
	value    []byte
}

// diff lists the rows that turn cur into next.
func diff(cur, next Objects) ([]write, error) {
	var out []write
	for _, k := range []kindRows{
		rowsOf(kindProvider, cur.Providers, next.Providers, func(p config.Provider) string { return p.ID }),
		rowsOf(kindApp, cur.Apps, next.Apps, func(a config.App) string { return a.ID }),
	} {
		if k.err != nil {
			return nil, k.err
		}
		for _, id := range sortedKeys(k.cur, k.next) {
			o, n := k.cur[id], k.next[id]
			switch {
			case n == nil:
				out = append(out, write{kind: k.kind, id: id})
			case !bytes.Equal(o, n):
				out = append(out, write{kind: k.kind, id: id, value: n})
			}
		}
	}
	return out, nil
}

// kindRows are the encoded rows of one kind before and after a change,
// by ID.
type kindRows struct {
	kind      string
	cur, next map[string][]byte
	err       error
}

func rowsOf[T any](kind string, cur, next []T, id func(T) string) (r kindRows) {
	r.kind = kind
	encode := func(list []T) map[string][]byte {
		m := make(map[string][]byte, len(list))
		for _, x := range list {
			b, err := json.Marshal(x)
			if err != nil && r.err == nil {
				r.err = fmt.Errorf("tenantconfig: encoding %s %q: %w", kind, id(x), err)
			}
			m[id(x)] = b
		}
		return m
	}
	r.cur, r.next = encode(cur), encode(next)
	return r
}

func sortedKeys(a, b map[string][]byte) []string {
	out := make([]string, 0, len(a)+len(b))
	for k := range a {
		out = append(out, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// read returns the objects stored in tx's scope, each list in ID order.
func read(tx *tenant.Tx) (Objects, error) {
	var (
		o   Objects
		bad error
	)
	err := tx.Scan(storage.SpaceConfig, nil, func(parts []string, value []byte) bool {
		if len(parts) != 2 {
			return true // the sequence row
		}
		switch parts[0] {
		case kindProvider:
			var p config.Provider
			if bad = decode(value, &p, parts); bad == nil {
				o.Providers = append(o.Providers, p)
			}
		case kindApp:
			var a config.App
			if bad = decode(value, &a, parts); bad == nil {
				o.Apps = append(o.Apps, a)
			}
		}
		return bad == nil
	})
	if err == nil {
		err = bad
	}
	slices.SortFunc(o.Providers, func(a, b config.Provider) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(o.Apps, func(a, b config.App) int { return strings.Compare(a.ID, b.ID) })
	return o, err
}

func decode(value []byte, v any, parts []string) error {
	if err := json.Unmarshal(value, v); err != nil {
		return fmt.Errorf("tenantconfig: stored %s %q: %w", parts[0], parts[1], err)
	}
	return nil
}

func readSeq(tx *tenant.Tx) (uint64, error) {
	v, ok, err := tx.Get(storage.SpaceConfig, seqKey)
	if err != nil || !ok {
		return 0, err
	}
	n, err := strconv.ParseUint(string(v), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("tenantconfig: stored sequence %q: %w", v, err)
	}
	return n, nil
}

// put replaces the element with x's ID, or inserts x in ID order.
func put[T any](list []T, x T, id func(T) string) []T {
	i, found := slices.BinarySearchFunc(list, id(x), func(e T, k string) int { return strings.Compare(id(e), k) })
	if found {
		list[i] = x
		return list
	}
	return slices.Insert(list, i, x)
}

// remove deletes the element with ID k; ok is false when there is none.
func remove[T any](list []T, k string, id func(T) string) ([]T, bool) {
	i, found := slices.BinarySearchFunc(list, k, func(e T, k string) int { return strings.Compare(id(e), k) })
	if !found {
		return list, false
	}
	return slices.Delete(list, i, i+1), true
}
