package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// scopedStore opens a store on scope of ts.
func scopedStore(t *testing.T, ts *tenant.Store, scope tenant.Scope, c clock.Clock) *Store {
	t.Helper()
	s, err := Open(Options{Storage: ts, Scope: scope, Clock: c})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestTenantsShareOneStorage keeps two tenants and an organization of one
// of them in one disk store, with writes interleaved: each store starts at
// revision 0, reads, lists and watches only its own relationships and
// schema at every revision, skips the revisions the others committed, and
// finds everything again after a restart.
func TestTenantsShareOneStorage(t *testing.T) {
	inChild(t)
	dir := t.TempDir()
	c := clock.NewFake(t0)
	m, err := diskstore.Open(dir, smallDisk)
	if err != nil {
		t.Fatal(err)
	}
	ts := tenants(t, m)
	if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "sales"}); err != nil {
		t.Fatal(err)
	}
	scopes := []tenant.Scope{tenant.In(tenant.Default), tenant.In("acme"), tenant.InOrg("acme", "sales")}
	open := func() []*Store {
		var out []*Store
		for _, sc := range scopes {
			out = append(out, scopedStore(t, ts, sc, c))
		}
		return out
	}
	stores := open()
	for i, s := range stores {
		if s.Head() != 0 || s.MinRevision() != 0 {
			t.Fatalf("scope %s opened at head %d min %d", scopes[i], s.Head(), s.MinRevision())
		}
		// The organization's schema has no groups, so a group
		// relationship written to the others is refused there.
		src := testSchema
		if i == 2 {
			src = "definition user {}\n\ndefinition doc {\n  relation viewer: user\n}\n"
		}
		if rev, err := s.WriteSchema(src); err != nil || rev == 0 {
			t.Fatalf("schema of %s: %d %v", scopes[i], rev, err)
		}
	}
	if _, err := stores[2].Write([]Update{{Op: OpTouch, Relationship: mustRel(t, "group:g#member@user:x")}}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the organization took a relationship only the tenants' schema allows: %v", err)
	}

	// Every store writes doc:shared and a document of its own in turn,
	// so each one's revisions have gaps where the others wrote.
	revs := make([][]Revision, len(stores))
	for round := range 5 {
		c.Advance(time.Second)
		for i, s := range stores {
			u := []Update{
				{Op: OpTouch, Relationship: mustRel(t, fmt.Sprintf("doc:shared#viewer@user:s%d_r%d", i, round))},
				{Op: OpTouch, Relationship: mustRel(t, fmt.Sprintf("doc:only%d#viewer@user:r%d", i, round))},
			}
			if round == 4 {
				u = append(u, Update{Op: OpDelete, Relationship: mustRel(t, fmt.Sprintf("doc:shared#viewer@user:s%d_r0", i))})
			}
			rev, err := s.Write(u, nil)
			if err != nil {
				t.Fatal(err)
			}
			revs[i] = append(revs[i], rev)
		}
	}
	type view struct {
		shared []string
		ids    []string
		at     time.Time
	}
	read := func(s *Store) (map[Revision]view, []Change) {
		out := map[Revision]view{}
		for rev := s.MinRevision(); rev <= s.Head(); rev++ {
			var v view
			v.shared = direct(t, s, rev, "doc", "shared", "viewer")
			ids, err := s.ObjectIDs(rev, "doc")
			if err != nil {
				t.Fatal(err)
			}
			v.ids = ids
			v.at = mustTime(t, s, rev)
			out[rev] = v
		}
		ch, err := s.Changes(s.MinRevision(), 0)
		if err != nil {
			t.Fatal(err)
		}
		return out, ch
	}
	views := make([]map[Revision]view, len(stores))
	changes := make([][]Change, len(stores))
	for i, s := range stores {
		views[i], changes[i] = read(s)
		for round, rev := range revs[i] {
			if round > 0 && rev != revs[i][round-1]+Revision(len(stores)) {
				t.Fatalf("scope %s committed revisions %v, not one in %d", scopes[i], revs[i], len(stores))
			}
			v := views[i][rev]
			want := round + 1
			if round == 4 {
				want--
			}
			if len(v.shared) != want || !reflect.DeepEqual(v.ids, []string{fmt.Sprintf("only%d", i), "shared"}) {
				t.Fatalf("scope %s at %d: %v %v", scopes[i], rev, v.shared, v.ids)
			}
			for _, r := range v.shared {
				if !strings.HasPrefix(r, fmt.Sprintf("user:s%d_", i)) {
					t.Fatalf("scope %s reads %s, another scope's", scopes[i], r)
				}
			}
			// The revisions the others committed read as this one.
			if round < 4 {
				for gap := rev + 1; gap < revs[i][round+1]; gap++ {
					if g := views[i][gap]; !reflect.DeepEqual(g, v) {
						t.Fatalf("scope %s: revision %d in a gap reads %v, not %v", scopes[i], gap, g, v)
					}
				}
			}
		}
		if n := len(changes[i]); n != 11 {
			t.Fatalf("scope %s has %d changes, want 11", scopes[i], n)
		}
		for _, ch := range changes[i] {
			if ch.Relationship.ResourceID != "shared" && ch.Relationship.ResourceID != fmt.Sprintf("only%d", i) {
				t.Fatalf("scope %s watches %v", scopes[i], ch)
			}
		}
		page, err := s.Changes(revs[i][0]-1, 1)
		if err != nil || len(page) != 2 || page[0].Revision != revs[i][0] {
			t.Fatalf("scope %s first page: %v %v", scopes[i], page, err)
		}
	}
	heads := []Revision{}
	for _, s := range stores {
		heads = append(heads, s.Head())
		s.Close()
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	m, err = diskstore.Open(dir, smallDisk)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ts = tenants(t, m)
	for i, s := range open() {
		if s.Head() != heads[i] {
			t.Fatalf("scope %s reopened at %d, closed at %d", scopes[i], s.Head(), heads[i])
		}
		v, ch := read(s)
		if !reflect.DeepEqual(v, views[i]) || !reflect.DeepEqual(ch, changes[i]) {
			t.Fatalf("scope %s reads differently after the restart", scopes[i])
		}
		// The next write carries on after every scope's last revision.
		rev, err := s.Write([]Update{{Op: OpTouch, Relationship: mustRel(t, "doc:after#viewer@user:x")}}, nil)
		if err != nil || rev <= heads[i] || storage.Revision(rev)+s.base != m.Head() {
			t.Fatalf("scope %s wrote at %d after a restart: %v", scopes[i], rev, err)
		}
	}
}

// TestTenantDisabled refuses reads and writes of a disabled tenant or
// organization, with an error that says so, and serves them again once
// it is enabled. Deleting a tenant deletes its relationships and schema.
func TestTenantDisabled(t *testing.T) {
	inChild(t)
	m := memstore.New()
	ts := tenants(t, m)
	if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	s := scopedStore(t, ts, tenant.In("acme"), nil)
	withSchema(t, s)
	rev := write(t, s, OpTouch, "doc:a#viewer@user:x")
	other := scopedStore(t, ts, tenant.In(tenant.Default), nil)
	withSchema(t, other)

	if _, err := ts.UpdateTenant("acme", func(tn *tenant.Tenant) error { tn.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"ReadDirect": func() error { _, err := s.ReadDirect(rev, "doc", "a", "viewer"); return err }(),
		"Read":       func() error { _, _, err := s.Read(rev, Filter{ResourceType: "doc"}, "", 10); return err }(),
		"ObjectIDs":  func() error { _, err := s.ObjectIDs(rev, "doc"); return err }(),
		"Changes":    func() error { _, err := s.Changes(0, 0); return err }(),
		"Write": func() error {
			_, err := s.Write([]Update{{Op: OpTouch, Relationship: mustRel(t, "doc:b#viewer@user:x")}}, nil)
			return err
		}(),
		"WriteSchema": func() error { _, err := s.WriteSchema(testSchema + "\ndefinition extra {}\n"); return err }(),
		"Open":        func() error { _, err := Open(Options{Storage: ts, Scope: tenant.In("acme")}); return err }(),
	} {
		if !errors.Is(err, ErrUnavailable) || !errors.Is(err, tenant.ErrDisabled) {
			t.Errorf("%s on a disabled tenant: %v", name, err)
		}
	}
	// The other tenant carries on.
	write(t, other, OpTouch, "doc:a#viewer@user:y")

	if _, err := ts.UpdateTenant("acme", func(tn *tenant.Tenant) error { tn.Disabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if got := direct(t, s, rev, "doc", "a", "viewer"); len(got) != 1 {
		t.Fatalf("enabled again, reads %v", got)
	}
	rev2 := write(t, s, OpTouch, "doc:b#viewer@user:x")
	if rev2 <= rev {
		t.Fatalf("write after enabling at %d, before at %d", rev2, rev)
	}

	// An organization disabled is refused the same way.
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "sales"}); err != nil {
		t.Fatal(err)
	}
	org := scopedStore(t, ts, tenant.InOrg("acme", "sales"), nil)
	withSchema(t, org)
	if _, err := ts.UpdateOrg("acme", "sales", func(o *tenant.Organization) error { o.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := org.ReadDirect(org.Head(), "doc", "a", "viewer"); !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("read of a disabled organization: %v", err)
	}
	if got := direct(t, s, s.Head(), "doc", "a", "viewer"); len(got) != 1 {
		t.Fatalf("the organization's tenant reads %v", got)
	}

	if err := ts.DeleteTenant("acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadDirect(s.Head(), "doc", "a", "viewer"); !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("read of a deleted tenant: %v", err)
	}
	if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	again := scopedStore(t, ts, tenant.In("acme"), nil)
	if sc, _ := again.Schema(); sc != nil || again.Head() != 0 {
		t.Fatalf("a tenant created again under a deleted one's ID opens at %d with schema %v", again.Head(), sc)
	}
	if got := direct(t, other, other.Head(), "doc", "a", "viewer"); len(got) != 1 {
		t.Fatalf("the default tenant lost its relationships: %v", got)
	}
}

// legacyWrite commits one batch as the store wrote it before tenancy:
// unscoped relationship keys and schema rows, revision for revision.
func legacyWrite(t *testing.T, m storage.MVCC, at time.Time, src string, touch []string, del []string) {
	t.Helper()
	var b storage.Batch
	for _, r := range touch {
		b.Put(storage.SpaceRelationships.Key(relParts(mustRel(t, r))...), nil)
	}
	for _, r := range del {
		b.Delete(storage.SpaceRelationships.Key(relParts(mustRel(t, r))...))
	}
	if src != "" {
		b.Put(storage.SpaceSchemas.Key("schema"), []byte(src))
	}
	b.Put(storage.SpaceSchemas.Key("time"), binary.BigEndian.AppendUint64(nil, uint64(at.UnixNano())))
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}
}

// TestStorageBeforeTenancy opens a storage the store filled before
// tenancy: its relationships, schema and commit times move into the
// default tenant in batches, its revisions stay the MVCC's (base 0), and
// its history starts where the move finished, since the default tenant
// does not see the rows at revisions before it.
func TestStorageBeforeTenancy(t *testing.T) {
	inChild(t)
	m := memstore.New()
	src := canonical(t, testSchema)
	legacyWrite(t, m, t0, src, nil, nil)
	var all []string
	for i := range 7 {
		var touch []string
		for j := range 3 {
			touch = append(touch, fmt.Sprintf("doc:d%d#viewer@user:u%d", i, j))
		}
		all = append(all, touch...)
		legacyWrite(t, m, t0.Add(time.Duration(i+1)*time.Second), "", touch, nil)
	}
	legacyWrite(t, m, t0.Add(10*time.Second), "", nil, []string{"doc:d0#viewer@user:u0"})
	all = all[1:]
	oldHead := m.Head()

	ts, err := tenant.New(m, tenant.Options{Spaces: Spaces, AdoptBatch: 5})
	if err != nil {
		t.Fatal(err)
	}
	if n := ts.Adopted(storage.SpaceRelationships); n != len(all) {
		t.Fatalf("adopted %d relationships, want %d", n, len(all))
	}
	s := scopedStore(t, ts, tenant.Scope{}, nil)
	since, err := ts.ScopedSince(storage.SpaceSchemas)
	if err != nil {
		t.Fatal(err)
	}
	if s.base != 0 || s.Head() != Revision(m.Head()) || s.MinRevision() != Revision(since) || since <= oldHead {
		t.Fatalf("opened with base %d head %d min %d; MVCC head %d, scoped since %d, old head %d", s.base, s.Head(), s.MinRevision(), m.Head(), since, oldHead)
	}
	if _, src2 := s.Schema(); src2 != src {
		t.Fatalf("schema %q", src2)
	}
	if at := mustTime(t, s, s.Head()); !at.Equal(t0.Add(10 * time.Second)) {
		t.Fatalf("head commit time %s", at)
	}
	got, _, err := s.Read(s.Head(), Filter{ResourceType: "doc"}, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range got {
		names = append(names, r.String())
	}
	want := append([]string{}, all...)
	if len(names) != len(want) {
		t.Fatalf("reads %d relationships, want %d: %v", len(names), len(want), names)
	}
	if _, err := s.ReadDirect(s.MinRevision()-1, "doc", "d1", "viewer"); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("a read from before the move finished: %v", err)
	}
	// It writes on from there, and keeps no base: its revisions are
	// still the MVCC's.
	rev := write(t, s, OpTouch, "doc:new#viewer@user:x")
	if rev != Revision(m.Head()) {
		t.Fatalf("wrote at %d, MVCC head %d", rev, m.Head())
	}
	s2 := scopedStore(t, ts, tenant.Scope{}, nil)
	if s2.base != 0 || s2.Head() != rev || s2.MinRevision() != Revision(since) {
		t.Fatalf("reopened with base %d head %d min %d", s2.base, s2.Head(), s2.MinRevision())
	}
}

func canonical(t *testing.T, src string) string {
	t.Helper()
	s, err := Open(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteSchema(src); err != nil {
		t.Fatal(err)
	}
	_, c := s.Schema()
	return c
}
