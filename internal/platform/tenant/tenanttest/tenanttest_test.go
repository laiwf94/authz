package tenanttest

import (
	"reflect"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

func newStore(t *testing.T) (*tenant.Store, storage.MVCC) {
	t.Helper()
	m := memstore.New()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceMembers}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"acme", "globex"} {
		if _, err := ts.EnsureTenant(id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "eng"}); err != nil {
		t.Fatal(err)
	}
	return ts, m
}

func put(t *testing.T, ts *tenant.Store, sc tenant.Scope, sp storage.Space, value string, parts ...string) {
	t.Helper()
	if _, err := ts.Update(sc, func(tx *tenant.Tx) error { return tx.Put(sp, []byte(value), parts...) }); err != nil {
		t.Fatal(err)
	}
}

func snap(t *testing.T, ts *tenant.Store) Rows {
	t.Helper()
	r, err := Snapshot(ts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSnapshotAndChanged(t *testing.T) {
	ts, _ := newStore(t)
	acme, eng, globex := tenant.In("acme"), tenant.InOrg("acme", "eng"), tenant.In("globex")
	put(t, ts, acme, storage.SpaceSessions, "a", "s1")
	put(t, ts, eng, storage.SpaceMembers, "m", "corp", "alice")
	put(t, ts, globex, storage.SpaceSessions, "g", "s1")
	before := snap(t, ts)

	// Rows are filed under the scope their key names; an organization's
	// rows are not its tenant's.
	if rows := before[Owner{Space: storage.SpaceSessions, Scoped: true, Scope: acme}]; len(rows) != 1 {
		t.Fatalf("acme's sessions: %v", rows)
	}
	if rows := before[Owner{Space: storage.SpaceMembers, Scoped: true, Scope: eng}]; len(rows) != 1 {
		t.Fatalf("eng's members: %v", rows)
	}
	if rows := before[Owner{Space: storage.SpaceMembers, Scoped: true, Scope: acme}]; len(rows) != 0 {
		t.Fatalf("acme's members: %v", rows)
	}
	if rows := before[Owner{Space: storage.SpaceTenants}]; len(rows) == 0 {
		t.Fatal("the registry is not read")
	}

	// A write in acme is allowed in acme and nowhere else.
	put(t, ts, acme, storage.SpaceSessions, "a2", "s1")
	put(t, ts, acme, storage.SpaceSessions, "b", "s2")
	after := snap(t, ts)
	if got := Changed(before, after, acme); len(got) != 0 {
		t.Fatalf("allowed acme: %v", got)
	}
	want := []Owner{{Space: storage.SpaceSessions, Scoped: true, Scope: acme}}
	if got := Changed(before, after, eng, globex); !reflect.DeepEqual(got, want) {
		t.Fatalf("allowed eng and globex: %v", got)
	}
	d := Describe(before, after, want[0])
	if !strings.Contains(d, "added") || !strings.Contains(d, "changed") || strings.Contains(d, "removed") {
		t.Fatalf("describe: %s", d)
	}

	// A removed row counts, and so does a whole owner appearing or going.
	if _, err := ts.Update(globex, func(tx *tenant.Tx) error { return tx.Delete(storage.SpaceSessions, "s1") }); err != nil {
		t.Fatal(err)
	}
	put(t, ts, eng, storage.SpaceSessions, "e", "s1")
	last := snap(t, ts)
	got := Changed(after, last, acme)
	if len(got) != 2 || got[0].Scope != eng || got[1].Scope != globex {
		t.Fatalf("changed: %v", got)
	}
	if d := Describe(after, last, got[1]); !strings.Contains(d, "removed") {
		t.Fatalf("describe: %s", d)
	}
	if d := Describe(last, last, got[1]); !strings.HasSuffix(d, "unchanged") {
		t.Fatalf("describe: %s", d)
	}

	// The registry is never allowed.
	if _, err := ts.EnsureTenant("hooli"); err != nil {
		t.Fatal(err)
	}
	got = Changed(last, snap(t, ts), acme, eng, globex)
	if len(got) != 1 || got[0].Scoped || got[0].String() != "tenants (unscoped)" {
		t.Fatalf("registry: %v", got)
	}
}

func TestSnapshotRefusesUnownedRows(t *testing.T) {
	ts, m := newStore(t)
	for name, key := range map[string][]byte{
		"no tenant":       {byte(storage.SpaceSessions), 'x'},
		"no organization": storage.AppendString([]byte{byte(storage.SpaceSessions)}, "acme"),
		"bad scope":       storage.AppendString(storage.AppendString([]byte{byte(storage.SpaceSessions)}, "Acme"), ""),
	} {
		b := &storage.Batch{}
		b.Put(key, []byte("v"))
		if _, err := m.Commit(b); err != nil {
			t.Fatal(err)
		}
		if _, err := Snapshot(ts); err == nil {
			t.Errorf("%s: no error", name)
		}
		b = &storage.Batch{}
		b.Delete(key)
		if _, err := m.Commit(b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Snapshot(ts); err != nil {
		t.Fatal(err)
	}
}

func TestMarkers(t *testing.T) {
	acme, globex := tenant.In("acme"), tenant.In("globex")
	m := Markers{}
	for _, c := range []struct {
		sc tenant.Scope
		mk string
	}{{acme, "sess-a"}, {acme, "sess-a"}, {globex, "sess-g"}} {
		if err := m.Add(c.sc, c.mk); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Add(globex, "sess-a"); err == nil {
		t.Fatal("a marker of two scopes")
	}
	if err := m.Add(globex, ""); err == nil {
		t.Fatal("an empty marker")
	}
	body := []byte(`{"sessions":["sess-a","sess-g"]}`)
	if got := m.Leaks(body, acme); !reflect.DeepEqual(got, []string{"sess-g (globex)"}) {
		t.Fatalf("leaks at acme: %v", got)
	}
	if got := m.Leaks(body, acme, globex); len(got) != 0 {
		t.Fatalf("leaks at both: %v", got)
	}
}
