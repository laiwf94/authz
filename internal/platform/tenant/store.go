package tenant

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// DefaultRetries is how many times Update runs its function again after a
// conflicting commit, unless Options.Retries says otherwise.
const DefaultRetries = 8

// Options configures a Store.
type Options struct {
	// Spaces are the key spaces whose rows the store scopes. At least one
	// is required; SpaceMeta and SpaceTenants cannot be scoped.
	Spaces []storage.Space
	// Clock stamps the creation of tenants and organizations. Nil is the
	// wall clock.
	Clock clock.Clock
	// Retries is how many times Update runs again after a conflict: zero
	// is DefaultRetries, negative is never. Adoption by New retries a
	// conflicting commit as many times in a row.
	Retries int
	// AdoptBatch is how many rows written before tenancy one commit of New
	// moves into the Default tenant (see Adopted): zero or less is
	// DefaultAdoptBatch.
	AdoptBatch int
}

// Store is the tenant registry and the source of scoped transactions over
// one storage.MVCC. It is safe for concurrent use.
type Store struct {
	m          storage.MVCC
	spaces     [256]bool
	clk        clock.Clock
	retries    int
	adoptBatch int
	adopted    map[storage.Space]int

	statesMu sync.RWMutex
	states   map[string]recordState // by record key; see recordState

	usable usableCache
}

// New returns a Store over m. The first New over an MVCC moves the rows
// each of its spaces held before tenancy into the Default tenant (see
// Adopted), so New reads, and may write, the MVCC.
func New(m storage.MVCC, o Options) (*Store, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalid)
	}
	if len(o.Spaces) == 0 {
		return nil, fmt.Errorf("%w: no key spaces to scope", ErrInvalid)
	}
	s := &Store{m: m, clk: clock.Or(o.Clock), retries: o.Retries, adopted: map[storage.Space]int{}, states: map[string]recordState{}}
	s.usable.init(m.Head())
	for _, sp := range o.Spaces {
		if sp == storage.SpaceMeta || sp == storage.SpaceTenants {
			return nil, fmt.Errorf("%w: space %s cannot be scoped by tenant", ErrInvalid, sp)
		}
		s.spaces[sp] = true
	}
	s.adoptBatch = o.AdoptBatch
	if s.adoptBatch <= 0 {
		s.adoptBatch = DefaultAdoptBatch
	}
	switch {
	case s.retries == 0:
		s.retries = DefaultRetries
	case s.retries < 0:
		s.retries = 0
	}
	for sp := range s.spaces {
		if s.spaces[sp] {
			if err := s.adopt(storage.Space(sp)); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

// MVCC is the store underneath.
func (s *Store) MVCC() storage.MVCC { return s.m }

func tenantKey(id string) []byte      { return storage.SpaceTenants.Key("t", id) }
func orgKey(tenant, id string) []byte { return storage.SpaceTenants.Key("o", tenant, id) }

// scopePrefix is the part of every row key a scope owns after the space
// byte: the tenant and the organization, tuple encoded.
func scopePrefix(sc Scope) []byte {
	b := storage.AppendString(nil, sc.Tenant)
	return storage.AppendString(b, sc.Org)
}

// CreateTenant registers t. Created is set from the clock when zero.
func (s *Store) CreateTenant(t Tenant) (Tenant, error) {
	if err := ValidID(t.ID); err != nil {
		return Tenant{}, err
	}
	if t.Created.IsZero() {
		t.Created = s.clk.Now().UTC()
	}
	v, err := json.Marshal(t)
	if err != nil {
		return Tenant{}, err
	}
	var b storage.Batch
	b.Put(tenantKey(t.ID), v)
	if _, err := s.m.Commit(&b, storage.Condition{Key: tenantKey(t.ID), Kind: storage.MustNotExist}); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			return Tenant{}, fmt.Errorf("%w: tenant %q", ErrExists, t.ID)
		}
		return Tenant{}, err
	}
	return t, nil
}

// Tenant returns the tenant id.
func (s *Store) Tenant(id string) (Tenant, error) {
	r, err := s.head()
	if err != nil {
		return Tenant{}, err
	}
	t, _, err := readTenant(r, id)
	return t, err
}

// Tenants returns every tenant in ID order.
func (s *Store) Tenants() ([]Tenant, error) {
	r, err := s.head()
	if err != nil {
		return nil, err
	}
	var out []Tenant
	var derr error
	err = r.Scan(storage.SpaceTenants.Range("t"), func(it storage.Item) bool {
		var t Tenant
		if derr = json.Unmarshal(it.Value, &t); derr != nil {
			derr = fmt.Errorf("%w: tenant record %q: %v", ErrInvalid, it.Key, derr)
			return false
		}
		out = append(out, t)
		return true
	})
	if err == nil {
		err = derr
	}
	return out, err
}

// UpdateTenant changes tenant id's display name or disabled flag through
// fn. The ID and creation time cannot change.
func (s *Store) UpdateTenant(id string, fn func(*Tenant) error) (Tenant, error) {
	for attempt := 0; ; attempt++ {
		r, err := s.head()
		if err != nil {
			return Tenant{}, err
		}
		t, rev, err := readTenant(r, id)
		if err != nil {
			return Tenant{}, err
		}
		nt := t
		if err := fn(&nt); err != nil {
			return Tenant{}, err
		}
		if nt.ID != t.ID || !nt.Created.Equal(t.Created) {
			return Tenant{}, fmt.Errorf("%w: a tenant's ID and creation time cannot change", ErrInvalid)
		}
		v, err := json.Marshal(nt)
		if err != nil {
			return Tenant{}, err
		}
		var b storage.Batch
		b.Put(tenantKey(id), v)
		_, err = s.m.Commit(&b, storage.Condition{Key: tenantKey(id), Kind: storage.ModRevisionIs, Revision: rev})
		if err == nil {
			return nt, nil
		}
		if !errors.Is(err, storage.ErrConflict) || attempt >= s.retries {
			return Tenant{}, err
		}
	}
}

// DeleteTenant removes tenant id, its organizations and every row it has
// in the store's spaces. It first disables the tenant, so no transaction
// commits to it afterwards, then deletes what the tenant holds in one
// batch.
func (s *Store) DeleteTenant(id string) error {
	if _, err := s.UpdateTenant(id, func(t *Tenant) error { t.Disabled = true; return nil }); err != nil {
		return err
	}
	return s.deleteDisabled(tenantKey(id), func(r storage.Reader) (storage.Revision, error) {
		t, rev, err := readTenant(r, id)
		if err == nil && !t.Disabled {
			err = fmt.Errorf("%w: tenant %q was enabled again while it was being deleted", storage.ErrConflict, id)
		}
		return rev, err
	}, func(r storage.Reader, b *storage.Batch) error {
		del := func(it storage.Item) bool { b.Delete(it.Key); return true }
		if err := r.Scan(storage.SpaceTenants.Range("o", id), del); err != nil {
			return err
		}
		return s.scanRows(r, storage.AppendString(nil, id), del)
	})
}

// scanRows visits every row in the store's spaces whose key continues
// with prefix after the space byte.
func (s *Store) scanRows(r storage.Reader, prefix []byte, fn func(storage.Item) bool) error {
	for sp := range s.spaces {
		if !s.spaces[sp] {
			continue
		}
		k := append([]byte{byte(sp)}, prefix...)
		if err := r.Scan(storage.Prefix(k), fn); err != nil {
			return err
		}
	}
	return nil
}

// CreateOrg registers o in its tenant, which must exist and be enabled.
func (s *Store) CreateOrg(o Organization) (Organization, error) {
	if err := o.Scope().Validate(); err != nil {
		return Organization{}, err
	}
	if o.Created.IsZero() {
		o.Created = s.clk.Now().UTC()
	}
	v, err := json.Marshal(o)
	if err != nil {
		return Organization{}, err
	}
	for attempt := 0; ; attempt++ {
		r, err := s.head()
		if err != nil {
			return Organization{}, err
		}
		t, trev, err := readTenant(r, o.Tenant)
		if err != nil {
			return Organization{}, err
		}
		if t.Disabled {
			return Organization{}, fmt.Errorf("%w: tenant %q", ErrDisabled, o.Tenant)
		}
		if _, ok, err := r.Get(orgKey(o.Tenant, o.ID)); err != nil {
			return Organization{}, err
		} else if ok {
			return Organization{}, fmt.Errorf("%w: organization %q", ErrExists, o.Scope())
		}
		var b storage.Batch
		b.Put(orgKey(o.Tenant, o.ID), v)
		_, err = s.m.Commit(&b,
			storage.Condition{Key: tenantKey(o.Tenant), Kind: storage.ModRevisionIs, Revision: trev},
			storage.Condition{Key: orgKey(o.Tenant, o.ID), Kind: storage.MustNotExist})
		if err == nil {
			return o, nil
		}
		if !errors.Is(err, storage.ErrConflict) || attempt >= s.retries {
			return Organization{}, err
		}
	}
}

// Org returns organization id of tenant.
func (s *Store) Org(tenant, id string) (Organization, error) {
	r, err := s.head()
	if err != nil {
		return Organization{}, err
	}
	o, _, err := readOrg(r, tenant, id)
	return o, err
}

// Orgs returns the organizations of tenant in ID order.
func (s *Store) Orgs(tenant string) ([]Organization, error) {
	r, err := s.head()
	if err != nil {
		return nil, err
	}
	if _, _, err := readTenant(r, tenant); err != nil {
		return nil, err
	}
	var out []Organization
	var derr error
	err = r.Scan(storage.SpaceTenants.Range("o", tenant), func(it storage.Item) bool {
		var o Organization
		if derr = json.Unmarshal(it.Value, &o); derr != nil {
			derr = fmt.Errorf("%w: organization record %q: %v", ErrInvalid, it.Key, derr)
			return false
		}
		out = append(out, o)
		return true
	})
	if err == nil {
		err = derr
	}
	return out, err
}

// UpdateOrg changes organization id of tenant's display name or disabled
// flag through fn. The tenant, ID and creation time cannot change.
func (s *Store) UpdateOrg(tenant, id string, fn func(*Organization) error) (Organization, error) {
	for attempt := 0; ; attempt++ {
		r, err := s.head()
		if err != nil {
			return Organization{}, err
		}
		o, rev, err := readOrg(r, tenant, id)
		if err != nil {
			return Organization{}, err
		}
		no := o
		if err := fn(&no); err != nil {
			return Organization{}, err
		}
		if no.Tenant != o.Tenant || no.ID != o.ID || !no.Created.Equal(o.Created) {
			return Organization{}, fmt.Errorf("%w: an organization's tenant, ID and creation time cannot change", ErrInvalid)
		}
		v, err := json.Marshal(no)
		if err != nil {
			return Organization{}, err
		}
		var b storage.Batch
		b.Put(orgKey(tenant, id), v)
		_, err = s.m.Commit(&b, storage.Condition{Key: orgKey(tenant, id), Kind: storage.ModRevisionIs, Revision: rev})
		if err == nil {
			return no, nil
		}
		if !errors.Is(err, storage.ErrConflict) || attempt >= s.retries {
			return Organization{}, err
		}
	}
}

// DeleteOrg removes organization id of tenant and every row it has in the
// store's spaces, the same way DeleteTenant does: disabled first, then
// deleted in one batch.
func (s *Store) DeleteOrg(tenant, id string) error {
	if _, err := s.UpdateOrg(tenant, id, func(o *Organization) error { o.Disabled = true; return nil }); err != nil {
		return err
	}
	return s.deleteDisabled(orgKey(tenant, id), func(r storage.Reader) (storage.Revision, error) {
		o, rev, err := readOrg(r, tenant, id)
		if err == nil && !o.Disabled {
			err = fmt.Errorf("%w: organization %q was enabled again while it was being deleted", storage.ErrConflict, InOrg(tenant, id))
		}
		return rev, err
	}, func(r storage.Reader, b *storage.Batch) error {
		return s.scanRows(r, scopePrefix(InOrg(tenant, id)), func(it storage.Item) bool { b.Delete(it.Key); return true })
	})
}

// deleteDisabled deletes a disabled tenant's or organization's record and
// what collect adds to the batch, read at one snapshot, if the record is
// still the version read. A transaction that conditioned its commit on an
// earlier version of the record conflicted when it was disabled, and one
// that read the disabled record refused to run, so nothing in the scope
// changes between the snapshot and the commit.
func (s *Store) deleteDisabled(key []byte, read func(storage.Reader) (storage.Revision, error), collect func(storage.Reader, *storage.Batch) error) error {
	r, err := s.head()
	if err != nil {
		return err
	}
	rev, err := read(r)
	if err != nil {
		return err
	}
	var b storage.Batch
	b.Delete(key)
	if err := collect(r, &b); err != nil {
		return err
	}
	_, err = s.m.Commit(&b, storage.Condition{Key: key, Kind: storage.ModRevisionIs, Revision: rev})
	if errors.Is(err, storage.ErrConflict) {
		return fmt.Errorf("%w: %q changed while it was being deleted; delete it again", storage.ErrConflict, key)
	}
	return err
}

func (s *Store) head() (storage.Reader, error) {
	for {
		r, err := s.m.Snapshot(s.m.Head())
		if !errors.Is(err, storage.ErrCompacted) {
			return r, err
		}
	}
}

func readTenant(r storage.Reader, id string) (Tenant, storage.Revision, error) {
	if err := ValidID(id); err != nil {
		return Tenant{}, 0, err
	}
	it, ok, err := r.Get(tenantKey(id))
	if err != nil {
		return Tenant{}, 0, err
	}
	if !ok {
		return Tenant{}, 0, fmt.Errorf("%w: tenant %q", ErrNotFound, id)
	}
	var t Tenant
	if err := json.Unmarshal(it.Value, &t); err != nil || t.ID != id {
		return Tenant{}, 0, fmt.Errorf("%w: tenant record %q is damaged", ErrInvalid, id)
	}
	return t, it.ModRevision, nil
}

func readOrg(r storage.Reader, tenant, id string) (Organization, storage.Revision, error) {
	if err := InOrg(tenant, id).Validate(); err != nil {
		return Organization{}, 0, err
	}
	it, ok, err := r.Get(orgKey(tenant, id))
	if err != nil {
		return Organization{}, 0, err
	}
	if !ok {
		return Organization{}, 0, fmt.Errorf("%w: organization %q", ErrNotFound, InOrg(tenant, id))
	}
	var o Organization
	if err := json.Unmarshal(it.Value, &o); err != nil || o.Tenant != tenant || o.ID != id {
		return Organization{}, 0, fmt.Errorf("%w: organization record %q is damaged", ErrInvalid, InOrg(tenant, id))
	}
	return o, it.ModRevision, nil
}
