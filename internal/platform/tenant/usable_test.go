package tenant_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

func setDisabled(t *testing.T, s *tenant.Store, id string, disabled bool) {
	t.Helper()
	if _, err := s.UpdateTenant(id, func(tn *tenant.Tenant) error { tn.Disabled = disabled; return nil }); err != nil {
		t.Fatal(err)
	}
}

// TestCheckRemembers (#91): Check answers a usable scope from memory with
// the same Slot until the registry changes, and every registry change,
// to any scope, is seen by the next Check of every scope.
func TestCheckRemembers(t *testing.T) {
	s := resolverStore(t)
	acme := tenant.In("acme")
	sl, err := s.Check(acme)
	if err != nil || sl == nil {
		t.Fatalf("Check(acme) = %v, %v", sl, err)
	}
	if sl.Value.Load() != nil || sl.Aux.Load() != nil {
		t.Fatalf("a new slot holds %v and %v", sl.Value.Load(), sl.Aux.Load())
	}
	sl.Value.Store("acme's")
	sl.Aux.Store(1)
	again, err := s.Check(acme)
	if err != nil || again != sl || again.Value.Load() != "acme's" || again.Aux.Load() != 1 {
		t.Fatalf("second Check = %p (%v), %v; want the first slot %p", again, again.Value.Load(), err, sl)
	}
	// A write outside the registry keeps the answer.
	if _, err := s.Update(acme, func(tx *tenant.Tx) error { return tx.Put(storage.SpaceSessions, []byte("v"), "s1") }); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.Check(acme); again != sl {
		t.Fatal("a session write dropped the remembered answer")
	}
	// A change to another tenant's record drops it: the slot is new.
	setDisabled(t, s, "globex", true)
	fresh, err := s.Check(acme)
	if err != nil || fresh == sl || fresh.Value.Load() != nil || fresh.Aux.Load() != nil {
		t.Fatalf("after a registry change: %p (%v), %v", fresh, fresh.Value.Load(), err)
	}
	if err := s.Usable(tenant.In("globex")); !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("disabled globex: %v", err)
	}
	// Disabling, enabling and deleting are seen at once.
	setDisabled(t, s, "acme", true)
	for _, sc := range []tenant.Scope{acme, tenant.InOrg("acme", "eng")} {
		if _, err := s.Check(sc); !errors.Is(err, tenant.ErrDisabled) {
			t.Fatalf("%s of a disabled tenant: %v", sc, err)
		}
	}
	setDisabled(t, s, "acme", false)
	if err := s.Usable(tenant.InOrg("acme", "eng")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateOrg("acme", "eng", func(o *tenant.Organization) error { o.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOrg("acme", "eng"); err != nil {
		t.Fatal(err)
	}
	if err := s.Usable(tenant.InOrg("acme", "eng")); !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("deleted organization: %v", err)
	}
	if err := s.Usable(acme); err != nil {
		t.Fatal(err)
	}
	// Refusals are not remembered as usable, and invalid scopes are
	// refused before anything is read.
	for sc, want := range map[tenant.Scope]error{tenant.In("nope"): tenant.ErrNotFound, tenant.In("Nope"): tenant.ErrInvalid,
		tenant.In("initech"): tenant.ErrDisabled} {
		for range 2 {
			if sl, err := s.Check(sc); sl != nil || !errors.Is(err, want) {
				t.Fatalf("%s: %v, %v; want %v", sc, sl, err, want)
			}
		}
	}
}

// TestCheckSeesOtherWriters (#91): a registry change committed by another
// writer of the same MVCC, such as a second Store or a replica applying
// its leader's commits, is seen by the next Check, also after the MVCC
// was compacted past the revision the change feed was last read to.
func TestCheckSeesOtherWriters(t *testing.T) {
	m := memstore.New()
	s := newStore(t, m)
	mustTenant(t, s, "acme", "globex")
	other := newStore(t, m)
	acme := tenant.In("acme")
	if err := s.Usable(acme); err != nil {
		t.Fatal(err)
	}
	setDisabled(t, other, "acme", true)
	if err := s.Usable(acme); !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("after another store disabled acme: %v", err)
	}
	setDisabled(t, other, "acme", false)
	if err := s.Usable(acme); err != nil {
		t.Fatal(err)
	}
	// The feed no longer reaches back to what s read last: s treats every
	// answer as stale.
	setDisabled(t, other, "acme", true)
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	if err := s.Usable(acme); !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("after compaction: %v", err)
	}
	// A raw commit to a tenant record, as a replica applies one.
	setDisabled(t, other, "acme", false)
	if err := s.Usable(acme); err != nil {
		t.Fatal(err)
	}
	var b storage.Batch
	b.Delete(storage.SpaceTenants.Key("t", "acme"))
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}
	if err := s.Usable(acme); !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("after its record was deleted under the store: %v", err)
	}
	if err := s.Usable(tenant.In("globex")); err != nil {
		t.Fatal(err)
	}
}

// TestCheckConcurrent (#91): checks racing registry changes from another
// store never answer from a stale entry once the changes have settled,
// and a slot is shared by the checks of one answer. Run with -race.
func TestCheckConcurrent(t *testing.T) {
	m := memstore.New()
	s := newStore(t, m)
	var ids []string
	for i := range 40 {
		ids = append(ids, fmt.Sprintf("t%02d", i))
	}
	mustTenant(t, s, ids...)
	other := newStore(t, m)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := g; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if sl, err := s.Check(tenant.In(ids[i%len(ids)])); err == nil {
					sl.Value.Store(ids[i%len(ids)])
				}
			}
		}()
	}
	for i := range 200 {
		setDisabled(t, other, ids[i%len(ids)], i%3 == 0)
	}
	close(stop)
	wg.Wait()
	for i, id := range ids {
		want := error(nil)
		if last := len(ids)*((200-1-i)/len(ids)) + i; last%3 == 0 {
			want = tenant.ErrDisabled
		}
		sl, err := s.Check(tenant.In(id))
		if !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Fatalf("%s: %v, want %v", id, err, want)
		}
		if err == nil {
			if v := sl.Value.Load(); v != nil && v != id {
				t.Fatalf("%s's slot holds %v", id, v)
			}
		}
	}
}

// TestResolveWithCheck (#91): a resolver with Check resolves every request
// as one with Usable does and hands back the scope's slot, and the public
// URL and cookie it keeps in the slot are the ones each request should
// get, as requests to one scope move between hosts and paths.
func TestResolveWithCheck(t *testing.T) {
	s := resolverStore(t)
	plain, err := tenant.NewResolver(resolverOptions(s))
	if err != nil {
		t.Fatal(err)
	}
	o := resolverOptions(s)
	o.Check = s.Check
	checked, err := tenant.NewResolver(o)
	if err != nil {
		t.Fatal(err)
	}
	// A second resolver on the same store with another public URL shares
	// the slots and must not take the first one's addresses.
	o.PublicURL, o.CookieName = "https://id.example.net", "__Host-other"
	other, err := tenant.NewResolver(o)
	if err != nil {
		t.Fatal(err)
	}
	o.Check = nil
	plainOther, err := tenant.NewResolver(o)
	if err != nil {
		t.Fatal(err)
	}
	reqs := [][2]string{
		{"acme.login.example.com", "/login"}, {"acme.login.example.com", "/login"},
		{"ACME.Login.Example.com.:8443", "/auth"}, {"acme.login.example.com", "/t/acme/x"},
		{"login.example.com", "/t/acme/x"}, {"login.example.com", "/t/acme/o/eng/x"},
		{"eng.acme.test", "/x"}, {"login.example.com", "/login?login_hint=bob@eng.acme.com"},
		{"login.example.com", "/x"}, {"login.example.com", "/t/default/x"}, {"login.example.com", "/x"},
		{"login.example.com", "/t/acme/x"}, {"acme.login.example.com", "/login"},
		{"login.example.com", "/t/initech/x"}, {"login.example.com", "/t/nope/x"},
	}
	// Each request goes to one or both of the resolvers that share the
	// slots, each compared with its twin without Check: first to each
	// alone, so one keeps its addresses from request to request, then to
	// both in turn.
	pairs := map[string][][2]*tenant.Resolver{
		"checked": {{plain, checked}}, "other": {{plainOther, other}},
		"both": {{plain, checked}, {plainOther, other}},
	}
	for _, run := range []string{"checked", "other", "both", "checked"} {
		for _, hp := range reqs {
			for _, rvs := range pairs[run] {
				r := httptest.NewRequest("GET", "https://x"+hp[1], nil)
				r.Host = hp[0]
				want, wantPath, wantErr := rvs[0].Resolve(r)
				got, path, err := rvs[1].Resolve(r)
				if (err == nil) != (wantErr == nil) || (err != nil && err.Error() != wantErr.Error()) {
					t.Fatalf("%s %s%s: %v, want %v", run, hp[0], hp[1], err, wantErr)
				}
				if err != nil {
					if got.Slot != nil {
						t.Fatalf("%s%s: a refusal with a slot", hp[0], hp[1])
					}
					continue
				}
				if got.Slot == nil {
					t.Fatalf("%s%s: no slot", hp[0], hp[1])
				}
				got.Slot = nil
				if got != want || path != wantPath {
					t.Fatalf("%s %s%s:\ngot  %+v %q\nwant %+v %q", run, hp[0], hp[1], got, path, want, wantPath)
				}
			}
		}
	}
}

// TestRouted (#91): the request a Resolver's handler sees has the
// resolution in its context and the path without the tenant prefix,
// escaped as it was; RoutedTo writes the URL where it is told to.
func TestRouted(t *testing.T) {
	res := tenant.Resolution{Scope: tenant.In("acme")}
	type key struct{}
	base := context.WithValue(context.Background(), key{}, "kept")
	ctx := tenant.WithResolution(base, res)
	for _, c := range []struct {
		target, path      string
		wantPath, wantRaw string
		wantEscaped       string
		sameURL           bool
	}{
		{"/t/acme/login", "/login", "/login", "", "/login", false},
		{"/t/acme/a%2Fb", "/a%2Fb", "/a/b", "/a%2Fb", "/a%2Fb", false},
		{"/t/acme/a%20b", "/a%20b", "/a b", "", "/a%20b", false},
		{"/login", "/login", "/login", "", "/login", true},
	} {
		r := httptest.NewRequest("GET", "https://x"+c.target, nil).WithContext(context.Background())
		var u url.URL
		for _, dst := range []*url.URL{nil, &u} {
			r2 := tenant.RoutedTo(r, ctx, c.path, dst)
			if r2 == r || r2.Context() != ctx {
				t.Fatalf("%s: not a copy with the context", c.target)
			}
			if c.sameURL {
				if r2.URL != r.URL {
					t.Fatalf("%s: URL copied though the path is the same", c.target)
				}
				continue
			}
			if dst != nil && r2.URL != dst {
				t.Fatalf("%s: URL not written to the one given", c.target)
			}
			if r2.URL.Path != c.wantPath || r2.URL.RawPath != c.wantRaw || r2.URL.EscapedPath() != c.wantEscaped {
				t.Fatalf("%s: %q %q %q", c.target, r2.URL.Path, r2.URL.RawPath, r2.URL.EscapedPath())
			}
			if r.URL.EscapedPath() != c.target {
				t.Fatalf("%s: the request's own URL changed to %q", c.target, r.URL.EscapedPath())
			}
		}
		if got := tenant.Routed(r, ctx, c.path); got.URL.EscapedPath() != c.wantEscaped {
			t.Fatalf("Routed %s: %q", c.target, got.URL.EscapedPath())
		}
	}
	// Both lookups find the resolution; other keys reach the parent.
	if sc, ok := tenant.FromContext(ctx); !ok || sc != res.Scope {
		t.Fatalf("FromContext = %v, %v", sc, ok)
	}
	if got, ok := tenant.ResolutionFrom(ctx); !ok || got != res {
		t.Fatalf("ResolutionFrom = %+v, %v", got, ok)
	}
	if ctx.Value(key{}) != "kept" {
		t.Fatal("the parent's value is lost")
	}
	if _, ok := tenant.ResolutionFrom(tenant.WithScope(base, res.Scope)); ok {
		t.Fatal("a scope alone is a resolution")
	}
	if sc, ok := tenant.FromContext(tenant.WithScope(base, res.Scope)); !ok || sc != res.Scope {
		t.Fatalf("FromContext(WithScope) = %v, %v", sc, ok)
	}
	if _, ok := tenant.FromContext(base); ok {
		t.Fatal("a scope in a context without one")
	}
}
