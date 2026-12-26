package tenant_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

var spaces = []storage.Space{storage.SpaceRelationships, storage.SpaceSessions, storage.SpaceApprovals}

func newStore(t testing.TB, m storage.MVCC) *tenant.Store {
	t.Helper()
	if m == nil {
		m = memstore.New()
	}
	s, err := tenant.New(m, tenant.Options{Spaces: spaces, Clock: clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustTenant(t testing.TB, s *tenant.Store, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if _, err := s.CreateTenant(tenant.Tenant{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
}

func mustOrg(t testing.TB, s *tenant.Store, tn string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if _, err := s.CreateOrg(tenant.Organization{Tenant: tn, ID: id}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestValidID(t *testing.T) {
	for _, id := range []string{"a", "default", "acme-corp", "0", "a1-b2", strings.Repeat("x", 63)} {
		if err := tenant.ValidID(id); err != nil {
			t.Errorf("ValidID(%q) = %v", id, err)
		}
	}
	for _, id := range []string{"", "-a", "a-", "A", "acme_corp", "acme.corp", "a/b", "a\x00", "é", strings.Repeat("x", 64)} {
		if err := tenant.ValidID(id); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("ValidID(%q) = %v, want ErrInvalid", id, err)
		}
	}
}

func TestScope(t *testing.T) {
	if got := tenant.In("acme").String(); got != "acme" {
		t.Errorf("In = %q", got)
	}
	sc := tenant.InOrg("acme", "eng")
	if got := sc.String(); got != "acme/eng" || !sc.IsOrg() || sc.TenantScope() != tenant.In("acme") {
		t.Errorf("InOrg = %q %v %v", got, sc.IsOrg(), sc.TenantScope())
	}
	if err := (tenant.Scope{Org: "eng"}).Validate(); err == nil {
		t.Error("scope without a tenant is valid")
	}
	if err := tenant.InOrg("acme", "Eng").Validate(); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("bad organization = %v", err)
	}
	ctx := context.Background()
	if _, ok := tenant.FromContext(ctx); ok {
		t.Error("scope in an empty context")
	}
	if got, ok := tenant.FromContext(tenant.WithScope(ctx, sc)); !ok || got != sc {
		t.Errorf("FromContext = %v %v", got, ok)
	}
}

func TestNew(t *testing.T) {
	m := memstore.New()
	for _, o := range []tenant.Options{{}, {Spaces: []storage.Space{storage.SpaceMeta}}, {Spaces: []storage.Space{storage.SpaceTenants}}} {
		if _, err := tenant.New(m, o); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("New(%v) = %v", o.Spaces, err)
		}
	}
	if _, err := tenant.New(nil, tenant.Options{Spaces: spaces}); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("New(nil) = %v", err)
	}
	s := newStore(t, m)
	if s.MVCC() != m {
		t.Error("MVCC is not the store given")
	}
}

func TestRegistry(t *testing.T) {
	s := newStore(t, nil)
	created := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	got, err := s.CreateTenant(tenant.Tenant{ID: "acme", DisplayName: "Acme"})
	if err != nil || !got.Created.Equal(created) {
		t.Fatalf("CreateTenant = %+v, %v", got, err)
	}
	if _, err := s.CreateTenant(tenant.Tenant{ID: "acme"}); !errors.Is(err, tenant.ErrExists) {
		t.Errorf("second CreateTenant = %v", err)
	}
	if _, err := s.CreateTenant(tenant.Tenant{ID: "Acme"}); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("CreateTenant(Acme) = %v", err)
	}
	mustTenant(t, s, tenant.Default)
	ts, err := s.Tenants()
	if err != nil || len(ts) != 2 || ts[0].ID != "acme" || ts[1].ID != tenant.Default || ts[0].DisplayName != "Acme" {
		t.Fatalf("Tenants = %+v, %v", ts, err)
	}
	if _, err := s.Tenant("nope"); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("Tenant(nope) = %v", err)
	}
	if _, err := s.UpdateTenant("acme", func(t *tenant.Tenant) error { t.ID = "other"; return nil }); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("changing the ID = %v", err)
	}
	if _, err := s.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Created = t.Created.Add(time.Hour); return nil }); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("changing the creation time = %v", err)
	}
	boom := errors.New("boom")
	if _, err := s.UpdateTenant("acme", func(*tenant.Tenant) error { return boom }); err != boom {
		t.Errorf("UpdateTenant error = %v", err)
	}
	if got, err := s.UpdateTenant("acme", func(t *tenant.Tenant) error { t.DisplayName = "Acme Inc"; return nil }); err != nil || got.DisplayName != "Acme Inc" {
		t.Errorf("UpdateTenant = %+v, %v", got, err)
	}
	if got, err := s.Tenant("acme"); err != nil || got.DisplayName != "Acme Inc" {
		t.Errorf("Tenant = %+v, %v", got, err)
	}

	// Organizations.
	o, err := s.CreateOrg(tenant.Organization{Tenant: "acme", ID: "eng", DisplayName: "Engineering"})
	if err != nil || o.Scope() != tenant.InOrg("acme", "eng") || !o.Created.Equal(created) {
		t.Fatalf("CreateOrg = %+v, %v", o, err)
	}
	mustOrg(t, s, "acme", "sales")
	if _, err := s.CreateOrg(tenant.Organization{Tenant: "acme", ID: "eng"}); !errors.Is(err, tenant.ErrExists) {
		t.Errorf("second CreateOrg = %v", err)
	}
	if _, err := s.CreateOrg(tenant.Organization{Tenant: "nope", ID: "eng"}); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("CreateOrg in a missing tenant = %v", err)
	}
	if _, err := s.CreateOrg(tenant.Organization{Tenant: "acme", ID: "x_y"}); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("CreateOrg(x_y) = %v", err)
	}
	if os, err := s.Orgs("acme"); err != nil || len(os) != 2 || os[0].ID != "eng" || os[1].ID != "sales" {
		t.Errorf("Orgs = %+v, %v", os, err)
	}
	if os, err := s.Orgs(tenant.Default); err != nil || len(os) != 0 {
		t.Errorf("Orgs(default) = %+v, %v", os, err)
	}
	if _, err := s.Orgs("nope"); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("Orgs(nope) = %v", err)
	}
	if got, err := s.Org("acme", "eng"); err != nil || got.DisplayName != "Engineering" {
		t.Errorf("Org = %+v, %v", got, err)
	}
	if _, err := s.Org("acme", "nope"); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("Org(nope) = %v", err)
	}
	if _, err := s.UpdateOrg("acme", "eng", func(o *tenant.Organization) error { o.Tenant = tenant.Default; return nil }); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("moving an organization = %v", err)
	}
	if _, err := s.UpdateOrg("acme", "eng", func(*tenant.Organization) error { return boom }); err != boom {
		t.Errorf("UpdateOrg error = %v", err)
	}

	// A disabled tenant takes no new organizations and no transactions,
	// nor do its organizations; enabling it again restores both.
	if _, err := s.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateOrg(tenant.Organization{Tenant: "acme", ID: "ops"}); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("CreateOrg in a disabled tenant = %v", err)
	}
	for _, sc := range []tenant.Scope{tenant.In("acme"), tenant.InOrg("acme", "eng")} {
		if err := s.View(sc, func(*tenant.Tx) error { return nil }); !errors.Is(err, tenant.ErrDisabled) {
			t.Errorf("View(%s) of a disabled tenant = %v", sc, err)
		}
		if _, err := s.Update(sc, func(*tenant.Tx) error { return nil }); !errors.Is(err, tenant.ErrDisabled) {
			t.Errorf("Update(%s) of a disabled tenant = %v", sc, err)
		}
	}
	if _, err := s.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateOrg("acme", "eng", func(o *tenant.Organization) error { o.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(tenant.InOrg("acme", "eng"), func(*tenant.Tx) error { return nil }); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("View of a disabled organization = %v", err)
	}
	if err := s.View(tenant.InOrg("acme", "sales"), func(*tenant.Tx) error { return nil }); err != nil {
		t.Errorf("View of another organization = %v", err)
	}
	for _, sc := range []tenant.Scope{tenant.In("nope"), tenant.InOrg("acme", "nope"), tenant.InOrg("acme", "Bad")} {
		if err := s.View(sc, func(*tenant.Tx) error { return nil }); err == nil {
			t.Errorf("View(%s) ran", sc)
		}
	}
}

func TestTx(t *testing.T) {
	s := newStore(t, nil)
	mustTenant(t, s, "acme")
	sc := tenant.In("acme")
	rev, err := s.Update(sc, func(tx *tenant.Tx) error {
		if tx.Scope() != sc {
			t.Errorf("Scope = %v", tx.Scope())
		}
		for _, k := range []string{"b", "a", "c"} {
			if err := tx.Put(storage.SpaceSessions, []byte("v"+k), "user", k); err != nil {
				return err
			}
		}
		if err := tx.Put(storage.SpaceSessions, []byte("other"), "group", "x"); err != nil {
			return err
		}
		// Reads see the transaction's own writes.
		if v, ok, err := tx.Get(storage.SpaceSessions, "user", "a"); err != nil || !ok || string(v) != "va" {
			t.Errorf("Get own write = %q %v %v", v, ok, err)
		}
		return nil
	})
	if err != nil || rev == 0 {
		t.Fatalf("Update = %d, %v", rev, err)
	}
	scan := func(tx *tenant.Tx, prefix ...string) []string {
		var out []string
		if err := tx.Scan(storage.SpaceSessions, prefix, func(parts []string, v []byte) bool {
			out = append(out, strings.Join(parts, ",")+"="+string(v))
			return true
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	err = s.View(sc, func(tx *tenant.Tx) error {
		if tx.Revision() != rev {
			t.Errorf("Revision = %d, want %d", tx.Revision(), rev)
		}
		if got := scan(tx, "user"); !slices.Equal(got, []string{"a=va", "b=vb", "c=vc"}) {
			t.Errorf("Scan(user) = %q", got)
		}
		if got := scan(tx); !slices.Equal(got, []string{"group,x=other", "user,a=va", "user,b=vb", "user,c=vc"}) {
			t.Errorf("Scan() = %q", got)
		}
		if err := tx.Put(storage.SpaceSessions, nil, "x"); !errors.Is(err, tenant.ErrReadOnly) {
			t.Errorf("Put in View = %v", err)
		}
		if err := tx.Delete(storage.SpaceSessions, "x"); !errors.Is(err, tenant.ErrReadOnly) {
			t.Errorf("Delete in View = %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Scans merge the transaction's writes: a new row before, between and
	// after the stored ones, a replaced row and a deleted one.
	_, err = s.Update(sc, func(tx *tenant.Tx) error {
		for _, k := range []string{"0", "bb", "d"} {
			if err := tx.Put(storage.SpaceSessions, []byte("n"+k), "user", k); err != nil {
				return err
			}
		}
		if err := tx.Put(storage.SpaceSessions, []byte("new"), "user", "a"); err != nil {
			return err
		}
		if err := tx.Delete(storage.SpaceSessions, "user", "c"); err != nil {
			return err
		}
		if err := tx.Delete(storage.SpaceSessions, "user", "never"); err != nil {
			return err
		}
		if _, ok, err := tx.Get(storage.SpaceSessions, "user", "c"); ok || err != nil {
			t.Errorf("Get deleted = %v %v", ok, err)
		}
		want := []string{"0=n0", "a=new", "b=vb", "bb=nbb", "d=nd"}
		if got := scan(tx, "user"); !slices.Equal(got, want) {
			t.Errorf("Scan in Update = %q, want %q", got, want)
		}
		// Stopping early stops on stored and own rows alike.
		for n := 1; n <= len(want); n++ {
			var got []string
			if err := tx.Scan(storage.SpaceSessions, []string{"user"}, func(p []string, _ []byte) bool {
				got = append(got, p[0])
				return len(got) < n
			}); err != nil || len(got) != n {
				t.Errorf("Scan stopping after %d = %q, %v", n, got, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.View(sc, func(tx *tenant.Tx) error {
		if got := scan(tx, "user"); !slices.Equal(got, []string{"0=n0", "a=new", "b=vb", "bb=nbb", "d=nd"}) {
			t.Errorf("Scan after commit = %q", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// An Update that writes nothing commits nothing; one that fails
	// commits nothing either.
	head := s.MVCC().Head()
	if rev, err := s.Update(sc, func(*tenant.Tx) error { return nil }); err != nil || rev != head {
		t.Errorf("empty Update = %d, %v", rev, err)
	}
	boom := errors.New("boom")
	if _, err := s.Update(sc, func(tx *tenant.Tx) error {
		_ = tx.Put(storage.SpaceSessions, []byte("x"), "user", "boom")
		return boom
	}); err != boom || s.MVCC().Head() != head {
		t.Errorf("failed Update = %v, head %d", err, s.MVCC().Head())
	}

	// Misuse.
	var kept *tenant.Tx
	_, err = s.Update(sc, func(tx *tenant.Tx) error {
		kept = tx
		if err := tx.Put(storage.SpaceSchemas, nil, "x"); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("Put in an unscoped space = %v", err)
		}
		if _, _, err := tx.Get(storage.SpaceTenants, "t", "acme"); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("Get in the registry = %v", err)
		}
		if err := tx.Scan(storage.SpaceMeta, nil, func([]string, []byte) bool { return true }); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("Scan of meta = %v", err)
		}
		if err := tx.Put(storage.SpaceSessions, nil); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("Put without parts = %v", err)
		}
		if err := tx.Put(storage.SpaceSessions, nil, strings.Repeat("k", storage.MaxKeySize)); !errors.Is(err, storage.ErrInvalid) {
			t.Errorf("Put of a long key = %v", err)
		}
		if err := tx.Put(storage.SpaceSessions, make([]byte, storage.MaxValueSize+1), "big"); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("Put of a large value = %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := kept.Get(storage.SpaceSessions, "user", "a"); !errors.Is(err, tenant.ErrFinished) {
		t.Errorf("Get after Update = %v", err)
	}
	if err := kept.Put(storage.SpaceSessions, nil, "user", "a"); !errors.Is(err, tenant.ErrFinished) {
		t.Errorf("Put after Update = %v", err)
	}
	if err := kept.Delete(storage.SpaceSessions, "user", "a"); !errors.Is(err, tenant.ErrFinished) {
		t.Errorf("Delete after Update = %v", err)
	}
	if err := kept.Scan(storage.SpaceSessions, nil, func([]string, []byte) bool { return true }); !errors.Is(err, tenant.ErrFinished) {
		t.Errorf("Scan after Update = %v", err)
	}
}

// Every row a Tx writes lands under its scope's prefix, and no Tx reads
// another scope's rows, whatever the parts: random writes and deletes in
// random tenants and organizations, with parts made of the bytes the tuple
// encoding uses and of other scopes' IDs, compared after every step with a
// model kept per scope. Run on the memory store and the disk store.
func TestIsolation(t *testing.T) {
	for _, name := range []string{"memstore", "diskstore"} {
		t.Run(name, func(t *testing.T) {
			var m storage.MVCC = memstore.New()
			if name == "diskstore" {
				d, err := diskstore.Open(t.TempDir(), diskstore.Options{MemtableSize: 4 << 10})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { d.Close() })
				m = d
			}
			isolation(t, m, 2000)
		})
	}
}

func isolation(t *testing.T, m storage.MVCC, steps int) {
	s := newStore(t, m)
	// Tenants whose IDs are prefixes of each other, and organizations
	// named like tenants.
	tenants := []string{"a", "ab", "a-b", "default", "b"}
	mustTenant(t, s, tenants...)
	var scopes []tenant.Scope
	for _, tn := range tenants {
		scopes = append(scopes, tenant.In(tn))
		for _, o := range []string{"a", "ab", "default"} {
			mustOrg(t, s, tn, o)
			scopes = append(scopes, tenant.InOrg(tn, o))
		}
	}
	model := map[tenant.Scope]map[storage.Space]map[string]string{}
	for _, sc := range scopes {
		model[sc] = map[storage.Space]map[string]string{}
		for _, sp := range spaces {
			model[sc][sp] = map[string]string{}
		}
	}
	rng := rand.New(rand.NewPCG(7, 91))
	alphabet := []string{"", "a", "ab", "b", "default", "\x00", "\x00\x01", "\x00\xff", "\xff", "a\x00\x01ab", "\x01"}
	randParts := func() []string {
		n := 1 + rng.IntN(3)
		p := make([]string, n)
		for i := range p {
			p[i] = alphabet[rng.IntN(len(alphabet))] + alphabet[rng.IntN(len(alphabet))]
		}
		return p
	}
	for step := 0; step < steps; step++ {
		sc := scopes[rng.IntN(len(scopes))]
		sp := spaces[rng.IntN(len(spaces))]
		parts := randParts()
		key := strings.Join(parts, "\x1f")
		val := fmt.Sprintf("%s|%d", sc, step)
		del := rng.IntN(4) == 0
		if _, err := s.Update(sc, func(tx *tenant.Tx) error {
			if del {
				return tx.Delete(sp, parts...)
			}
			return tx.Put(sp, []byte(val), parts...)
		}); err != nil {
			t.Fatal(err)
		}
		if del {
			delete(model[sc][sp], key)
		} else {
			model[sc][sp][key] = val
		}
		if step%50 != 0 && step != steps-1 {
			continue
		}
		for _, sc := range scopes {
			if err := s.View(sc, func(tx *tenant.Tx) error {
				for _, sp := range spaces {
					got := map[string]string{}
					if err := tx.Scan(sp, nil, func(p []string, v []byte) bool {
						got[strings.Join(p, "\x1f")] = string(v)
						return true
					}); err != nil {
						return err
					}
					if len(got) != len(model[sc][sp]) {
						t.Fatalf("step %d: %s %s has %d rows, want %d", step, sc, sp, len(got), len(model[sc][sp]))
					}
					for k, v := range model[sc][sp] {
						if got[k] != v {
							t.Fatalf("step %d: %s %s row %q = %q, want %q", step, sc, sp, k, got[k], v)
						}
						gv, ok, err := tx.Get(sp, strings.Split(k, "\x1f")...)
						if err != nil || !ok || string(gv) != v {
							t.Fatalf("step %d: %s Get %q = %q %v %v", step, sc, k, gv, ok, err)
						}
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Every key in the store is the registry, a space's tenancy marker or
	// a row whose first two tuple elements are a registered scope.
	r, err := m.Snapshot(m.Head())
	if err != nil {
		t.Fatal(err)
	}
	known := map[tenant.Scope]bool{}
	for _, sc := range scopes {
		known[sc] = true
	}
	if err := r.Scan(storage.All, func(it storage.Item) bool {
		sp, parts, err := storage.SplitKey(it.Key)
		if err != nil || sp == storage.SpaceTenants {
			return err == nil
		}
		if sp == storage.SpaceMeta {
			if len(parts) != 2 || parts[0] != "tenancy" || string(it.Value) != "1" {
				t.Fatalf("meta row %q (%q) is not a tenancy marker", it.Key, it.Value)
			}
			return true
		}
		if len(parts) < 3 || !known[tenant.Scope{Tenant: parts[0], Org: parts[1]}] || !strings.HasPrefix(string(it.Value), (tenant.Scope{Tenant: parts[0], Org: parts[1]}).String()+"|") {
			t.Fatalf("row %q (%q) is not under its scope", it.Key, it.Value)
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
}

// Concurrent read-modify-writes of one row lose nothing: Get's revision is
// checked at commit and the loser runs again.
func TestUpdateRetriesConflicts(t *testing.T) {
	s := newStore(t, nil)
	mustTenant(t, s, "acme")
	sc := tenant.In("acme")
	const workers, each = 8, 50
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	s2, err := tenant.New(s.MVCC(), tenant.Options{Spaces: spaces, Retries: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if _, err := s2.Update(sc, func(tx *tenant.Tx) error {
					v, _, err := tx.Get(storage.SpaceApprovals, "counter")
					if err != nil {
						return err
					}
					n := 0
					if len(v) > 0 {
						fmt.Sscan(string(v), &n)
					}
					return tx.Put(storage.SpaceApprovals, []byte(fmt.Sprint(n+1)), "counter")
				}); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if err := s.View(sc, func(tx *tenant.Tx) error {
		v, _, err := tx.Get(storage.SpaceApprovals, "counter")
		if string(v) != fmt.Sprint(workers*each) {
			t.Errorf("counter = %q, want %d", v, workers*each)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// With no retries a conflict is returned.
	s0, err := tenant.New(s.MVCC(), tenant.Options{Spaces: spaces, Retries: -1})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s0.Update(sc, func(tx *tenant.Tx) error {
		if _, _, err := tx.Get(storage.SpaceApprovals, "counter"); err != nil {
			return err
		}
		// Another writer gets in first.
		if _, err := s.Update(sc, func(tx *tenant.Tx) error { return tx.Put(storage.SpaceApprovals, []byte("0"), "counter") }); err != nil {
			return err
		}
		return tx.Put(storage.SpaceApprovals, []byte("x"), "counter")
	})
	if !errors.Is(err, storage.ErrConflict) {
		t.Errorf("Update without retries = %v, want ErrConflict", err)
	}
}

// Deleting a tenant or an organization while transactions write to it
// leaves none of its rows behind, and the other scopes untouched.
func TestDeleteWhileWriting(t *testing.T) {
	for round := 0; round < 20; round++ {
		s := newStore(t, nil)
		mustTenant(t, s, "acme", "other")
		mustOrg(t, s, "acme", "eng", "sales")
		mustOrg(t, s, "other", "eng")
		write := func(sc tenant.Scope, i int) error {
			_, err := s.Update(sc, func(tx *tenant.Tx) error {
				return tx.Put(storage.SpaceSessions, []byte("v"), "row", fmt.Sprint(i))
			})
			return err
		}
		victims := []tenant.Scope{tenant.InOrg("acme", "eng")}
		if round%2 == 1 {
			victims = []tenant.Scope{tenant.In("acme"), tenant.InOrg("acme", "eng"), tenant.InOrg("acme", "sales")}
		}
		all := append(victims, tenant.In("other"), tenant.InOrg("other", "eng"))
		if round%2 == 0 {
			all = append(all, tenant.InOrg("acme", "sales"), tenant.In("acme"))
		}
		for _, sc := range all {
			if err := write(sc, -1); err != nil {
				t.Fatal(err)
			}
		}
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for _, sc := range all {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					if err := write(sc, i); err != nil && !errors.Is(err, tenant.ErrNotFound) && !errors.Is(err, tenant.ErrDisabled) {
						t.Error(err)
						return
					}
				}
			}()
		}
		for i := 0; i < 20; i++ {
			if err := write(victims[0], 1000+i); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		if round%2 == 1 {
			err = s.DeleteTenant("acme")
		} else {
			err = s.DeleteOrg("acme", "eng")
		}
		close(stop)
		wg.Wait()
		if err != nil {
			t.Fatal(err)
		}
		for _, sc := range victims {
			if err := s.View(sc, func(*tenant.Tx) error { return nil }); !errors.Is(err, tenant.ErrNotFound) {
				t.Fatalf("View(%s) after delete = %v", sc, err)
			}
		}
		r, _ := s.MVCC().Snapshot(s.MVCC().Head())
		left := map[tenant.Scope]bool{}
		r.Scan(storage.SpaceSessions.Range(), func(it storage.Item) bool {
			_, parts, _ := storage.SplitKey(it.Key)
			sc := tenant.Scope{Tenant: parts[0], Org: parts[1]}
			if slices.Contains(victims, sc) {
				t.Errorf("row %q of deleted %s left", it.Key, sc)
			}
			left[sc] = true
			return true
		})
		for _, sc := range all {
			if !slices.Contains(victims, sc) && !left[sc] {
				t.Fatalf("the rows of %s went too", sc)
			}
		}
		if round%2 == 0 {
			if _, err := s.Org("acme", "sales"); err != nil {
				t.Fatalf("sibling organization: %v", err)
			}
		}
	}
}

func TestDeleteErrors(t *testing.T) {
	s := newStore(t, nil)
	if err := s.DeleteTenant("nope"); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("DeleteTenant(nope) = %v", err)
	}
	if err := s.DeleteOrg("nope", "eng"); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("DeleteOrg(nope, eng) = %v", err)
	}
	mustTenant(t, s, "acme")
	mustOrg(t, s, "acme", "eng")
	if err := s.DeleteTenant("acme"); err != nil {
		t.Fatal(err)
	}
	if ts, err := s.Tenants(); err != nil || len(ts) != 0 {
		t.Errorf("Tenants after delete = %v, %v", ts, err)
	}
	// A deleted ID can be registered again, empty.
	mustTenant(t, s, "acme")
	if os, err := s.Orgs("acme"); err != nil || len(os) != 0 {
		t.Errorf("Orgs of a new tenant = %v, %v", os, err)
	}
}

// Damaged registry records are reported, not trusted.
func TestDamagedRegistry(t *testing.T) {
	s := newStore(t, nil)
	mustTenant(t, s, "acme")
	mustOrg(t, s, "acme", "eng")
	put := func(k []byte, v string) {
		var b storage.Batch
		b.Put(k, []byte(v))
		if _, err := s.MVCC().Commit(&b); err != nil {
			t.Fatal(err)
		}
	}
	put(storage.SpaceTenants.Key("o", "acme", "eng"), `{"tenant":"other","id":"eng"}`)
	if _, err := s.Org("acme", "eng"); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("Org with another tenant's record = %v", err)
	}
	put(storage.SpaceTenants.Key("o", "acme", "eng"), `{`)
	if _, err := s.Orgs("acme"); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("Orgs with a damaged record = %v", err)
	}
	put(storage.SpaceTenants.Key("t", "acme"), `{"id":"other"}`)
	if err := s.View(tenant.In("acme"), func(*tenant.Tx) error { return nil }); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("View with a mismatched record = %v", err)
	}
	put(storage.SpaceTenants.Key("t", "acme"), `[`)
	if _, err := s.Tenants(); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("Tenants with a damaged record = %v", err)
	}
}

func BenchmarkViewGet(b *testing.B) {
	s := newStore(b, nil)
	mustTenant(b, s, "acme")
	mustOrg(b, s, "acme", "eng")
	sc := tenant.InOrg("acme", "eng")
	if _, err := s.Update(sc, func(tx *tenant.Tx) error {
		for i := 0; i < 1000; i++ {
			if err := tx.Put(storage.SpaceSessions, []byte("value"), "user", fmt.Sprint(i)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := s.View(sc, func(tx *tenant.Tx) error {
			_, ok, err := tx.Get(storage.SpaceSessions, "user", "500")
			if !ok {
				return errors.New("missing")
			}
			return err
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUpdatePut(b *testing.B) {
	s := newStore(b, nil)
	mustTenant(b, s, "acme")
	sc := tenant.In("acme")
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		i++
		if _, err := s.Update(sc, func(tx *tenant.Tx) error {
			return tx.Put(storage.SpaceSessions, []byte("value"), "user", "u"+fmt.Sprint(i%1000))
		}); err != nil {
			b.Fatal(err)
		}
	}
}

// Every operation reports a store that fails.
func TestClosedStore(t *testing.T) {
	m := memstore.New()
	s := newStore(t, m)
	mustTenant(t, s, "acme")
	mustOrg(t, s, "acme", "eng")
	m.Close()
	closed := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, storage.ErrClosed) {
			t.Errorf("%s on a closed store = %v", name, err)
		}
	}
	_, err := s.CreateTenant(tenant.Tenant{ID: "b"})
	closed("CreateTenant", err)
	_, err = s.Tenant("acme")
	closed("Tenant", err)
	_, err = s.Tenants()
	closed("Tenants", err)
	_, err = s.UpdateTenant("acme", func(*tenant.Tenant) error { return nil })
	closed("UpdateTenant", err)
	closed("DeleteTenant", s.DeleteTenant("acme"))
	_, err = s.CreateOrg(tenant.Organization{Tenant: "acme", ID: "b"})
	closed("CreateOrg", err)
	_, err = s.Org("acme", "eng")
	closed("Org", err)
	_, err = s.Orgs("acme")
	closed("Orgs", err)
	_, err = s.UpdateOrg("acme", "eng", func(*tenant.Organization) error { return nil })
	closed("UpdateOrg", err)
	closed("DeleteOrg", s.DeleteOrg("acme", "eng"))
	closed("View", s.View(tenant.In("acme"), func(*tenant.Tx) error { return nil }))
	_, err = s.Update(tenant.In("acme"), func(*tenant.Tx) error { return nil })
	closed("Update", err)
}

// hooked runs a function before each commit, once, to let a test get a
// commit in between a read and a write.
type hooked struct {
	storage.MVCC
	before func()
	after  func()
	fail   func(*storage.Batch) error
}

func (h *hooked) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	if f := h.before; f != nil {
		h.before = nil
		f()
	}
	if h.fail != nil {
		if err := h.fail(b); err != nil {
			return 0, err
		}
	}
	rev, err := h.MVCC.Commit(b, conds...)
	if f := h.after; f != nil {
		h.after = nil
		f()
	}
	return rev, err
}

// failingReader fails reads after a number of them.
type failingReader struct {
	storage.Reader
	left *int
}

var errRead = errors.New("read failed")

func (r failingReader) Get(k []byte) (storage.Item, bool, error) {
	if *r.left <= 0 {
		return storage.Item{}, false, errRead
	}
	*r.left--
	return r.Reader.Get(k)
}

func (r failingReader) Scan(rg storage.Range, fn func(storage.Item) bool) error {
	if *r.left <= 0 {
		return errRead
	}
	*r.left--
	return r.Reader.Scan(rg, fn)
}

type failingMVCC struct {
	storage.MVCC
	left int
}

func (f *failingMVCC) Snapshot(rev storage.Revision) (storage.Reader, error) {
	r, err := f.MVCC.Snapshot(rev)
	return failingReader{r, &f.left}, err
}

func TestRaces(t *testing.T) {
	m := memstore.New()
	h := &hooked{MVCC: m}
	s := newStore(t, h)
	direct := newStore(t, m)
	mustTenant(t, s, "acme")
	mustOrg(t, s, "acme", "eng")

	// A registry update that loses a race reads again and keeps both.
	h.before = func() {
		if _, err := direct.UpdateTenant("acme", func(t *tenant.Tenant) error { t.DisplayName = "Acme"; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = !t.Disabled; t.Disabled = false; return nil }); err != nil || got.DisplayName != "Acme" {
		t.Errorf("UpdateTenant after a race = %+v, %v", got, err)
	}
	h.before = func() {
		if _, err := direct.UpdateOrg("acme", "eng", func(o *tenant.Organization) error { o.DisplayName = "Eng"; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.UpdateOrg("acme", "eng", func(*tenant.Organization) error { return nil }); err != nil || got.DisplayName != "Eng" {
		t.Errorf("UpdateOrg after a race = %+v, %v", got, err)
	}
	// An organization created while its tenant changes is created.
	h.before = func() {
		if _, err := direct.UpdateTenant("acme", func(t *tenant.Tenant) error { t.DisplayName = "Acme 2"; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateOrg(tenant.Organization{Tenant: "acme", ID: "ops"}); err != nil {
		t.Errorf("CreateOrg after a race = %v", err)
	}
	// One created in a tenant disabled meanwhile is refused.
	h.before = func() {
		if _, err := direct.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = true; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateOrg(tenant.Organization{Tenant: "acme", ID: "late"}); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("CreateOrg in a tenant disabled meanwhile = %v", err)
	}
	// A transaction on a tenant disabled meanwhile is refused at commit.
	if _, err := direct.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	h.before = func() {
		if _, err := direct.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = true; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Update(tenant.In("acme"), func(tx *tenant.Tx) error { return tx.Put(storage.SpaceSessions, nil, "x") }); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("Update of a tenant disabled meanwhile = %v", err)
	}
	if _, err := direct.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = false; return nil }); err != nil {
		t.Fatal(err)
	}

	// A delete whose scope is enabled again, or changed, between disabling
	// and deleting gives up and says so.
	h.after = func() {
		if _, err := direct.UpdateOrg("acme", "eng", func(o *tenant.Organization) error { o.Disabled = false; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteOrg("acme", "eng"); !errors.Is(err, storage.ErrConflict) {
		t.Errorf("DeleteOrg of an organization enabled again = %v", err)
	}
	h.after = func() {
		h.before = func() {
			if _, err := direct.UpdateTenant("acme", func(t *tenant.Tenant) error { t.DisplayName = "changed"; return nil }); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.DeleteTenant("acme"); !errors.Is(err, storage.ErrConflict) {
		t.Errorf("DeleteTenant of a tenant changed meanwhile = %v", err)
	}
	if err := s.DeleteTenant("acme"); err != nil {
		t.Errorf("DeleteTenant again = %v", err)
	}

	// Commit failures other than conflicts are returned at once.
	boom := errors.New("disk full")
	h.fail = func(*storage.Batch) error { return boom }
	if _, err := s.CreateTenant(tenant.Tenant{ID: "x"}); err != boom {
		t.Errorf("CreateTenant on a failing commit = %v", err)
	}
	h.fail = nil
	mustTenant(t, s, "x")
	mustOrg(t, s, "x", "o")
	h.fail = func(*storage.Batch) error { return boom }
	for name, err := range map[string]error{
		"UpdateTenant": func() error {
			_, err := s.UpdateTenant("x", func(*tenant.Tenant) error { return nil })
			return err
		}(),
		"CreateOrg": func() error {
			_, err := s.CreateOrg(tenant.Organization{Tenant: "x", ID: "p"})
			return err
		}(),
		"UpdateOrg": func() error {
			_, err := s.UpdateOrg("x", "o", func(*tenant.Organization) error { return nil })
			return err
		}(),
		"Update": func() error {
			_, err := s.Update(tenant.In("x"), func(tx *tenant.Tx) error { return tx.Put(storage.SpaceSessions, nil, "x") })
			return err
		}(),
	} {
		if err != boom {
			t.Errorf("%s on a failing commit = %v", name, err)
		}
	}
	h.fail = nil

	// Reads that fail part way.
	for left := 0; left < 6; left++ {
		f := &failingMVCC{MVCC: m, left: 1 << 20}
		fs := newStore(t, f)
		f.left = left
		errs := []error{
			fs.DeleteTenant("x"),
			fs.DeleteOrg("x", "o"),
			fs.View(tenant.InOrg("x", "o"), func(tx *tenant.Tx) error {
				_, _, err := tx.Get(storage.SpaceSessions, "a")
				if err == nil {
					err = tx.Scan(storage.SpaceSessions, nil, func([]string, []byte) bool { return true })
				}
				return err
			}),
		}
		_, err := fs.CreateOrg(tenant.Organization{Tenant: "x", ID: "q"})
		errs = append(errs, err)
		for i, err := range errs {
			if err != nil && !errors.Is(err, errRead) && !errors.Is(err, tenant.ErrExists) {
				t.Errorf("left %d, call %d: %v", left, i, err)
			}
		}
		// Put the tenant and organization back as they were.
		ds := newStore(t, m)
		if _, err := ds.CreateTenant(tenant.Tenant{ID: "x"}); err != nil && !errors.Is(err, tenant.ErrExists) {
			t.Fatal(err)
		}
		if _, err := ds.UpdateTenant("x", func(t *tenant.Tenant) error { t.Disabled = false; return nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := ds.CreateOrg(tenant.Organization{Tenant: "x", ID: "o"}); err != nil && !errors.Is(err, tenant.ErrExists) {
			t.Fatal(err)
		}
		if _, err := ds.UpdateOrg("x", "o", func(o *tenant.Organization) error { o.Disabled = false; return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

// TestScanAfter checks that a scan resumes past a row and every row that
// extends it, merges the transaction's own writes and deletes past that
// point, stays inside its scope, and that after may sort between rows or
// past the last.
func TestScanAfter(t *testing.T) {
	s := newStore(t, nil)
	mustTenant(t, s, "acme", "acmf")
	sc := tenant.In("acme")
	if _, err := s.Update(sc, func(tx *tenant.Tx) error {
		for _, parts := range [][]string{{"u", "a"}, {"u", "b"}, {"u", "b", "x"}, {"u", "b\x00"}, {"u", "c"}, {"u", "d"}, {"v", "a"}} {
			if err := tx.Put(storage.SpaceSessions, []byte("1"), parts...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(tenant.In("acmf"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceSessions, []byte("1"), "u", "e")
	}); err != nil {
		t.Fatal(err)
	}
	scan := func(tx *tenant.Tx, after string) []string {
		var got []string
		if err := tx.ScanAfter(storage.SpaceSessions, []string{"u"}, after, func(p []string, _ []byte) bool {
			got = append(got, strings.Join(p, "/"))
			return true
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if err := s.View(sc, func(tx *tenant.Tx) error {
		for _, c := range []struct {
			after string
			want  []string
		}{
			{"", []string{"a", "b", "b/x", "b\x00", "c", "d"}},
			{"a", []string{"b", "b/x", "b\x00", "c", "d"}},
			{"b", []string{"b\x00", "c", "d"}},
			{"bb", []string{"c", "d"}},
			{"d", nil},
			{"z", nil},
		} {
			if got := scan(tx, c.after); !slices.Equal(got, c.want) {
				t.Errorf("ScanAfter(%q) = %q, want %q", c.after, got, c.want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(sc, func(tx *tenant.Tx) error {
		if err := tx.Delete(storage.SpaceSessions, "u", "c"); err != nil {
			return err
		}
		for _, k := range []string{"a0", "cc"} {
			if err := tx.Put(storage.SpaceSessions, []byte("2"), "u", k); err != nil {
				return err
			}
		}
		if got, want := scan(tx, "b"), []string{"b\x00", "cc", "d"}; !slices.Equal(got, want) {
			t.Errorf("ScanAfter(b) with own writes = %q, want %q", got, want)
		}
		if got, want := scan(tx, "a"), []string{"a0", "b", "b/x", "b\x00", "cc", "d"}; !slices.Equal(got, want) {
			t.Errorf("ScanAfter(a) with own writes = %q, want %q", got, want)
		}
		var n int
		if err := tx.ScanAfter(storage.SpaceSessions, []string{"u"}, "", func([]string, []byte) bool { n++; return n < 2 }); err != nil || n != 2 {
			t.Errorf("stopping ScanAfter: n = %d, %v", n, err)
		}
		return errors.New("roll back")
	}); err == nil {
		t.Fatal("rolled-back update committed")
	}
	if err := s.View(sc, func(tx *tenant.Tx) error {
		return tx.ScanAfter(storage.SpaceMeta, nil, "", func([]string, []byte) bool { return true })
	}); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("ScanAfter of an unscoped space: %v", err)
	}
}
