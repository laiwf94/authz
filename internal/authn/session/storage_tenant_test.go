package session

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

func openScoped(t *testing.T, ts *tenant.Store, scope tenant.Scope, c *clock) *Store {
	t.Helper()
	s, err := Open(Options{Storage: ts, Scope: scope, IdleTimeout: time.Hour, AbsoluteTimeout: 8 * time.Hour, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Two tenants and an organization inside one of them, over one disk store,
// keep separate sessions: the same user signs in to each, every store sees
// only its own sessions before and after a restart, revoking and sweeping in
// one never touches another's rows, and the rows of each sit under its own
// scope.
func TestStorageTenantsAreSeparate(t *testing.T) {
	dir := t.TempDir()
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts := tenantsOn(t, m)
	for _, id := range []string{"acme", "globex"} {
		if _, err := ts.CreateTenant(tenant.Tenant{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "sales"}); err != nil {
		t.Fatal(err)
	}
	scopes := []tenant.Scope{tenant.In(tenant.Default), tenant.In("acme"), tenant.In("globex"), tenant.InOrg("acme", "sales")}
	c := &clock{t: time.Unix(1_000_000, 0)}

	stores := map[tenant.Scope]*Store{}
	mine := map[tenant.Scope]map[string]bool{}
	secrets := map[tenant.Scope][]string{}
	for _, sc := range scopes {
		stores[sc] = openScoped(t, ts, sc, c)
		mine[sc] = map[string]bool{}
		for i := 0; i < 5; i++ {
			// The same identities in every scope.
			sec, sess, err := stores[sc].CreateWith(policy.Identity{Provider: "corp", Subject: fmt.Sprint("u", i)}, Extra{SID: "sid-1", Refresh: "r-" + sc.String()})
			if err != nil {
				t.Fatal(err)
			}
			mine[sc][sess.ID] = true
			secrets[sc] = append(secrets[sc], sec)
		}
	}
	check := func(when string) {
		t.Helper()
		for _, sc := range scopes {
			got := storedIn(t, ts, sc)
			if len(got) != len(mine[sc]) {
				t.Fatalf("%s: %s stores %d sessions, want %d", when, sc, len(got), len(mine[sc]))
			}
			for id, rec := range got {
				if !mine[sc][id] || rec.Refresh != "r-"+sc.String() {
					t.Fatalf("%s: %s holds session %s of another scope", when, sc, id)
				}
			}
			s := stores[sc]
			if s.Len() != len(mine[sc]) {
				t.Fatalf("%s: %s holds %d sessions, want %d", when, sc, s.Len(), len(mine[sc]))
			}
			for _, other := range scopes {
				if other == sc {
					continue
				}
				for id := range mine[other] {
					if _, ok := s.Get(id); ok {
						t.Fatalf("%s: %s sees session %s of %s", when, sc, id, other)
					}
				}
				for _, sec := range secrets[other] {
					if _, err := s.Lookup(sec); !errors.Is(err, ErrNotFound) {
						t.Fatalf("%s: %s accepted a cookie of %s: %v", when, sc, other, err)
					}
				}
			}
		}
	}
	check("before restart")

	// Ending sessions in one scope leaves the others' rows alone.
	acme := tenant.In("acme")
	if n, err := stores[acme].RevokeSubject("corp", "u0"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	delete(mine[acme], IDFromSecret(secrets[acme][0]))
	if got, err := stores[acme].EndProviderSessions("corp", "", "sid-1"); err != nil || len(got) != 4 {
		t.Fatalf("back-channel logout in acme: %d %v", len(got), err)
	}
	clear(mine[acme])
	check("after acme's logouts")

	for _, s := range stores {
		s.Close()
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if m, err = diskstore.Open(dir, diskstore.Options{}); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ts = tenantsOn(t, m)
	for _, sc := range scopes {
		stores[sc] = openScoped(t, ts, sc, c)
	}
	check("after restart")

	// Expiry in one scope is swept from that scope only.
	c.add(2 * time.Hour)
	org := tenant.InOrg("acme", "sales")
	if err := stores[org].Sweep(); err != nil {
		t.Fatal(err)
	}
	if len(storedIn(t, ts, org)) != 0 {
		t.Fatal("sweep left the organization's expired sessions")
	}
	if got := storedIn(t, ts, tenant.In(tenant.Default)); len(got) != 5 {
		t.Fatalf("sweeping the organization deleted the default tenant's rows: %d left", len(got))
	}

	// Every row lies under its scope's prefix.
	r, err := m.Snapshot(m.Head())
	if err != nil {
		t.Fatal(err)
	}
	err = r.Scan(storage.SpaceSessions.Range(), func(it storage.Item) bool {
		_, parts, err := storage.SplitKey(it.Key)
		if err != nil || len(parts) != 4 || parts[2] != "session" {
			t.Fatalf("row %q is not a scoped session row: %q %v", it.Key, parts, err)
		}
		sc := tenant.Scope{Tenant: parts[0], Org: parts[1]}
		if sc.Validate() != nil || storedIn(t, ts, sc)[parts[3]].Session == nil {
			t.Fatalf("row %q is outside a valid scope", it.Key)
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A disabled tenant or organization fails closed: its store refuses to
// open, no login succeeds, a revocation still ends the session at once, and
// each session stops working at its next stored touch. Enabling the scope
// again brings back the sessions that were not ended, and the revocation
// reaches the store with the next commit. Other scopes keep working.
func TestStorageDisabledScope(t *testing.T) {
	for _, sc := range []tenant.Scope{tenant.In("acme"), tenant.InOrg("acme", "sales")} {
		t.Run(sc.String(), func(t *testing.T) {
			m := memstore.New()
			ts := tenantsOn(t, m)
			if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme"}); err != nil {
				t.Fatal(err)
			}
			if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "sales"}); err != nil {
				t.Fatal(err)
			}
			setDisabled := func(v bool) {
				t.Helper()
				var err error
				if sc.IsOrg() {
					_, err = ts.UpdateOrg(sc.Tenant, sc.Org, func(o *tenant.Organization) error { o.Disabled = v; return nil })
				} else {
					_, err = ts.UpdateTenant(sc.Tenant, func(x *tenant.Tenant) error { x.Disabled = v; return nil })
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			c := &clock{t: time.Unix(1_000_000, 0)}
			s := openScoped(t, ts, sc, c)
			other := openScoped(t, ts, tenant.In(tenant.Default), c)
			a, _, _ := s.Create(alice(), time.Time{})
			_, bSess, _ := s.Create(policy.Identity{Provider: "corp", Subject: "bob"}, time.Time{})
			o, _, _ := other.Create(alice(), time.Time{})

			setDisabled(true)
			if _, err := Open(Options{Storage: ts, Scope: sc, Now: c.now}); !errors.Is(err, tenant.ErrDisabled) || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("open on a disabled scope: %v", err)
			}
			if _, _, err := s.Create(alice(), time.Time{}); !errors.Is(err, tenant.ErrDisabled) {
				t.Fatalf("login in a disabled scope: %v", err)
			}
			if ok, err := s.Revoke(bSess.ID); !ok || !errors.Is(err, tenant.ErrDisabled) {
				t.Fatalf("revoke in a disabled scope: %v %v", ok, err)
			}
			if _, ok := s.Get(bSess.ID); ok {
				t.Fatal("a revocation in a disabled scope left the session working")
			}
			if _, err := s.Lookup(a); err != nil {
				t.Fatalf("a use before the touch is due: %v", err)
			}
			c.add(touchInterval)
			if _, err := s.Lookup(a); !errors.Is(err, tenant.ErrDisabled) {
				t.Fatalf("a use once the touch is due: %v", err)
			}
			if _, err := other.Lookup(o); err != nil {
				t.Fatalf("another scope stopped working: %v", err)
			}
			if _, _, err := other.Create(alice(), time.Time{}); err != nil {
				t.Fatalf("another scope's login: %v", err)
			}

			setDisabled(false)
			if _, err := s.Lookup(a); err != nil {
				t.Fatalf("a use after enabling again: %v", err)
			}
			got := storedIn(t, ts, sc)
			if _, ok := got[bSess.ID]; ok || len(got) != 1 {
				t.Fatalf("stored after enabling again: %d sessions, revoked kept %v", len(got), ok)
			}
			if !got[IDFromSecret(a)].Session.LastSeen.Equal(c.now()) {
				t.Fatal("the touch was not stored after enabling again")
			}
		})
	}
}

// Sessions stored before tenancy, one unscoped ("session", id) key each,
// open in the default tenant with every field they carry; the move happens
// once, and the store then writes only scoped rows.
func TestStorageAdoptsUnscopedSessions(t *testing.T) {
	dir := t.TempDir()
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Unix(1_000_000, 0)}
	authAt := c.now().Add(-time.Minute)
	var b storage.Batch
	var want []view
	ref := &Store{byID: map[string]*Session{}}
	for i := 0; i < 50; i++ {
		id := policy.Identity{Provider: "corp", Subject: fmt.Sprint("u", i), Email: fmt.Sprint("u", i, "@example.com"),
			Groups: []string{"eng"}, Claims: map[string][]string{"tenant": {"acme"}}}
		sess := &Session{ID: fmt.Sprintf("%032x", i+1), Identity: id, CreatedAt: c.now(), LastSeen: c.now(),
			ExpiresAt: c.now().Add(time.Hour), refresh: fmt.Sprint("sealed-", i), revalidated: c.now(),
			sid: fmt.Sprint("sid-", i), device: "Firefox on Linux", ip: "192.0.2.1", authTime: authAt, acr: "urn:mfa", stepUp: "paths[0]"}
		v, err := encodeSession(createRecord(sess))
		if err != nil {
			t.Fatal(err)
		}
		// The layout before tenancy.
		b.Put(storage.SpaceSessions.Key("session", sess.ID), v)
		ref.byID[sess.ID] = sess
		want = append(want, viewOf(ref, *sess))
	}
	other := storage.SpaceApprovals.Key("request", "apr_1")
	b.Put(other, []byte("theirs"))
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}

	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if n := ts.Adopted(storage.SpaceSessions); n != 50 {
		t.Fatalf("adopted %d sessions, want 50", n)
	}
	s := openScoped(t, ts, tenant.In(tenant.Default), c)
	if got := views(s); !reflect.DeepEqual(got, want) {
		t.Fatalf("adopted sessions:\n got %+v\nwant %+v", got, want)
	}
	if got, err := s.EndProviderSessions("corp", "", "sid-7"); err != nil || len(got) != 1 {
		t.Fatalf("by sid after adoption: %d %v", len(got), err)
	}
	if _, _, err := s.Create(alice(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	m, err = diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ts, err = tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if n := ts.Adopted(storage.SpaceSessions); n != 0 {
		t.Fatalf("a second open moved %d rows again", n)
	}
	if got := openScoped(t, ts, tenant.In(tenant.Default), c).Len(); got != 50 {
		t.Fatalf("after restart: %d sessions, want 50", got)
	}
	r, _ := m.Snapshot(m.Head())
	err = r.Scan(storage.SpaceSessions.Range(), func(it storage.Item) bool {
		if _, parts, _ := storage.SplitKey(it.Key); len(parts) != 4 || parts[0] != tenant.Default || parts[1] != "" {
			t.Fatalf("an unscoped row is left: %q", it.Key)
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if it, ok, err := r.Get(other); !ok || err != nil || string(it.Value) != "theirs" {
		t.Fatalf("another key space changed: %q %v %v", it.Value, ok, err)
	}
}

// Open refuses a scope that is malformed or missing and a tenant store that
// does not scope the sessions key space, and closes nothing it was given.
func TestStorageScopeChecks(t *testing.T) {
	m := memstore.New()
	ts := tenantsOn(t, m)
	c := &clock{t: time.Unix(1_000_000, 0)}
	for name, sc := range map[string]tenant.Scope{
		"empty":    {},
		"invalid":  tenant.In("Not A Label"),
		"org only": {Org: "sales"},
	} {
		if _, err := Open(Options{Storage: ts, Scope: sc, Now: c.now}); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("%s scope: %v", name, err)
		}
	}
	if _, err := Open(Options{Storage: ts, Scope: tenant.In("missing"), Now: c.now}); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("missing tenant: %v", err)
	}
	if _, err := Open(Options{Storage: ts, Scope: tenant.InOrg(tenant.Default, "missing"), Now: c.now}); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("missing organization: %v", err)
	}
	approvals, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceApprovals}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Storage: approvals, Scope: tenant.In(tenant.Default), Now: c.now}); err == nil || !strings.Contains(err.Error(), "not scoped") {
		t.Errorf("a tenant store without the sessions space: %v", err)
	}
	if _, err := m.Commit(new(storage.Batch).Put([]byte{1}, nil)); err != nil {
		t.Fatalf("a refused open closed the store it was given: %v", err)
	}

	// The seam's owned tenant store: a failing MVCC fails Open and is
	// closed.
	f := &failing{MVCC: memstore.New()}
	f.fail.Store(true)
	defer func(prev func(string) (storage.MVCC, error)) { testStorage = prev }(testStorage)
	testStorage = func(string) (storage.MVCC, error) { return f, nil }
	if _, err := Open(Options{Now: c.now}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open over a failing store: %v", err)
	}
	if _, err := f.MVCC.Commit(new(storage.Batch).Put([]byte{1}, nil)); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("the owned store was left open: %v", err)
	}
}
