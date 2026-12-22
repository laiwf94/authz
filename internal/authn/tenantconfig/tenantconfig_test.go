package tenantconfig_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/tenantconfig"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

const fileDoc = `{
  "public_url": "https://auth.example.com",
  "tenancy": {"path_prefix": "/t"},
  "providers": [
    {"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"}
  ],
  "apps": [
    {"id": "app", "hosts": ["app.example.com"], "providers": ["corp"], "allow": {"groups": ["eng"]}}
  ]
}`

func getenv(k string) string {
	if k == "SECRET" || k == "ACME_SECRET" {
		return "s3cret"
	}
	return ""
}

func baseConfig(t testing.TB) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(fileDoc), getenv)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newStores(t testing.TB, m storage.MVCC) (*tenant.Store, *tenantconfig.Store) {
	t.Helper()
	if m == nil {
		m = memstore.New()
	}
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceConfig}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{tenant.Default, "acme", "globex"} {
		if _, err := ts.EnsureTenant(id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "eng"}); err != nil && !errors.Is(err, tenant.ErrExists) {
		t.Fatal(err)
	}
	cs, err := tenantconfig.New(ts, getenv)
	if err != nil {
		t.Fatal(err)
	}
	return ts, cs
}

func oidcProvider(id string) config.Provider {
	return config.Provider{ID: id, Type: config.ProviderOIDC, Issuer: "https://" + id + ".example.com", ClientID: id,
		ClientSecretEnv: "ACME_SECRET"}
}

func app(id, host string, providers ...string) config.App {
	return config.App{ID: id, Hosts: []string{host}, Providers: providers, Allow: config.Allow{AnyUser: true}}
}

func ids[T any](list []T, id func(T) string) string {
	var out []string
	for _, x := range list {
		out = append(out, id(x))
	}
	return strings.Join(out, ",")
}

func providerIDs(ps []config.Provider) string {
	return ids(ps, func(p config.Provider) string { return p.ID })
}
func appIDs(as []config.App) string { return ids(as, func(a config.App) string { return a.ID }) }

// TestObjects writes a tenant's providers and apps and serves each scope
// with the objects of its tenant, the file filling in what a tenant has
// none of.
func TestObjects(t *testing.T) {
	base := baseConfig(t)
	_, cs := newStores(t, nil)

	// Nothing stored: every scope is served with the file itself.
	for _, sc := range []tenant.Scope{tenant.In(tenant.Default), tenant.In("acme"), tenant.InOrg("acme", "eng")} {
		cfg, err := cs.Config(base, sc)
		if err != nil || cfg != base {
			t.Fatalf("%s: %v %p", sc, err, cfg)
		}
	}

	// An app of its own using the file's provider.
	if _, err := cs.PutApp(base, "acme", app("wiki", "Wiki.Acme.com", "corp")); err != nil {
		t.Fatal(err)
	}
	cfg, err := cs.Config(base, tenant.In("acme"))
	if err != nil {
		t.Fatal(err)
	}
	if providerIDs(cfg.Providers) != "corp" || appIDs(cfg.Apps) != "wiki" || cfg.Apps[0].Hosts[0] != "wiki.acme.com" ||
		cfg.Providers[0].ClientSecret != "s3cret" || cfg.PublicURL != base.PublicURL {
		t.Fatalf("acme config %+v", cfg)
	}
	// Its organizations are served with it; other tenants are not.
	if org, err := cs.Config(base, tenant.InOrg("acme", "eng")); err != nil || appIDs(org.Apps) != "wiki" {
		t.Fatalf("acme/eng: %v %+v", err, org)
	}
	if _, err := cs.Config(base, tenant.InOrg("acme", "ops")); !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("an organization the registry lacks: %v", err)
	}
	if other, err := cs.Config(base, tenant.In("globex")); err != nil || other != base {
		t.Fatalf("globex: %v", err)
	}
	// Stored as written: the host keeps its case until composed.
	o, err := cs.Objects("acme")
	if err != nil || len(o.Providers) != 0 || appIDs(o.Apps) != "wiki" || o.Apps[0].Hosts[0] != "Wiki.Acme.com" {
		t.Fatalf("objects %+v %v", o, err)
	}

	// A provider of its own, then an app switched to it: the file's
	// provider is no longer the tenant's.
	if _, err := cs.PutProvider(base, "acme", oidcProvider("okta")); err == nil {
		t.Fatal("a provider set that drops the one the tenant's app accepts was stored")
	} else if !errors.Is(err, tenantconfig.ErrInvalid) {
		t.Fatal(err)
	} else {
		var ps config.Problems
		if !errors.As(err, &ps) || !strings.Contains(ps.Error(), `unknown provider "corp"`) {
			t.Fatalf("problems of %v", err)
		}
	}
	if _, err := cs.PutApp(base, "acme", app("wiki", "wiki.acme.com", "corp", "okta")); err == nil {
		t.Fatal("an app naming an unknown provider was stored")
	}
	if _, err := cs.PutProvider(base, "acme", oidcProvider("corp")); err != nil {
		t.Fatal(err) // the tenant's own "corp", keeping the app valid
	}
	if _, err := cs.PutProvider(base, "acme", oidcProvider("okta")); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.PutApp(base, "acme", app("wiki", "wiki.acme.com", "okta")); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.PutApp(base, "acme", app("crm", "crm.acme.com", "okta", "corp")); err != nil {
		t.Fatal(err)
	}
	cfg, err = cs.Config(base, tenant.In("acme"))
	if err != nil {
		t.Fatal(err)
	}
	if providerIDs(cfg.Providers) != "corp,okta" || appIDs(cfg.Apps) != "crm,wiki" || cfg.Providers[0].Issuer != "https://corp.example.com" {
		t.Fatalf("acme config %+v", cfg)
	}

	// A provider an app accepts cannot go; once no app does, it can.
	if _, err := cs.DeleteProvider(base, "acme", "corp"); !errors.Is(err, tenantconfig.ErrInvalid) {
		t.Fatalf("delete of a provider in use: %v", err)
	}
	if _, err := cs.DeleteApp(base, "acme", "crm"); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.DeleteProvider(base, "acme", "corp"); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.DeleteProvider(base, "acme", "corp"); !errors.Is(err, tenantconfig.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if _, err := cs.DeleteApp(base, "acme", "nope"); !errors.Is(err, tenantconfig.ErrNotFound) {
		t.Fatalf("delete of a missing app: %v", err)
	}
	// The last app goes: the file's app comes back, and needs the
	// file's provider, which the tenant's own providers lack.
	if _, err := cs.DeleteApp(base, "acme", "wiki"); !errors.Is(err, tenantconfig.ErrInvalid) {
		t.Fatalf("delete leaving the file's app without its provider: %v", err)
	}

	// Invalid objects are refused with the file's rules.
	for _, p := range []config.Provider{
		{ID: "Bad!", Type: config.ProviderOIDC, Issuer: "https://x.example.com", ClientID: "x", ClientSecretEnv: "ACME_SECRET"},
		{ID: "plain", Type: config.ProviderOIDC, Issuer: "http://x.example.com", ClientID: "x", ClientSecretEnv: "ACME_SECRET"},
		{ID: "nosecret", Type: config.ProviderOIDC, Issuer: "https://x.example.com", ClientID: "x", ClientSecretEnv: "UNSET"},
		{ID: "ldap", Type: "ldap"},
	} {
		if _, err := cs.PutProvider(base, "acme", p); !errors.Is(err, tenantconfig.ErrInvalid) {
			t.Errorf("provider %s: %v", p.ID, err)
		}
	}
	if _, err := cs.PutApp(base, "acme", app("other", "wiki.acme.com", "okta")); !errors.Is(err, tenantconfig.ErrInvalid) {
		t.Errorf("an app on another app's host: %v", err)
	}
	if o, err := cs.Objects("acme"); err != nil || providerIDs(o.Providers) != "okta" || appIDs(o.Apps) != "wiki" {
		t.Fatalf("refused writes changed the objects: %+v %v", o, err)
	}
}

// TestObjectsRefused covers scopes and arguments the store refuses.
func TestObjectsRefused(t *testing.T) {
	base := baseConfig(t)
	ts, cs := newStores(t, nil)
	if _, err := cs.PutApp(base, "nobody", app("wiki", "wiki.acme.com", "corp")); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
	if _, err := cs.PutApp(base, "Acme", app("wiki", "wiki.acme.com", "corp")); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("invalid tenant: %v", err)
	}
	if _, err := cs.Objects("acme/eng"); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("an organization's objects: %v", err)
	}
	if _, err := cs.PutApp(nil, "acme", app("wiki", "wiki.acme.com", "corp")); !errors.Is(err, tenantconfig.ErrInvalid) {
		t.Errorf("no file configuration: %v", err)
	}
	if _, err := cs.PutApp(base, "acme", app("wiki", "wiki.acme.com", "corp")); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.UpdateTenant("acme", func(x *tenant.Tenant) error { x.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Config(base, tenant.In("acme")); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("disabled tenant's config: %v", err)
	}
	if _, err := cs.DeleteApp(base, "acme", "wiki"); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("disabled tenant's write: %v", err)
	}
	if _, err := tenantconfig.New(nil, nil); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("nil tenant store: %v", err)
	}
	// A tenant store that does not scope the space is refused up front.
	only, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := only.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	if _, err := tenantconfig.New(only, nil); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("a store without the config space: %v", err)
	}
}

// TestConfigAfterFileChange refuses to serve a tenant whose stored objects
// no longer compose with a changed file.
func TestConfigAfterFileChange(t *testing.T) {
	base := baseConfig(t)
	_, cs := newStores(t, nil)
	if _, err := cs.PutApp(base, "acme", app("wiki", "wiki.acme.com", "corp")); err != nil {
		t.Fatal(err)
	}
	changed, err := config.Parse([]byte(strings.ReplaceAll(fileDoc, `"corp"`, `"main"`)), getenv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Config(changed, tenant.In("acme")); !errors.Is(err, tenantconfig.ErrInvalid) ||
		!strings.Contains(err.Error(), `unknown provider "corp"`) {
		t.Fatalf("config after the file dropped the tenant's provider: %v", err)
	}
	// The default tenant, with nothing stored, is the file.
	if cfg, err := cs.Config(changed, tenant.In(tenant.Default)); err != nil || cfg != changed {
		t.Fatalf("default: %v", err)
	}
}

// TestSeed stores what the file lists, keeps what it does not, and writes
// nothing when started again with the same file.
func TestSeed(t *testing.T) {
	base := baseConfig(t)
	dir := t.TempDir()
	open := func() (*diskstore.Store, *tenantconfig.Store) {
		d, err := diskstore.Open(dir, diskstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, cs := newStores(t, d)
		return d, cs
	}
	d, cs := open()
	seed := tenantconfig.Objects{Providers: []config.Provider{oidcProvider("okta")},
		Apps: []config.App{app("wiki", "wiki.acme.com", "okta")}}
	r1, err := cs.Seed(base, "acme", seed)
	if err != nil {
		t.Fatal(err)
	}
	// Added by hand between starts.
	if _, err := cs.PutApp(base, "acme", app("crm", "crm.acme.com", "okta")); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	d, cs = open()
	defer d.Close()
	head := d.Head()
	r2, err := cs.Seed(base, "acme", seed)
	if err != nil {
		t.Fatal(err)
	}
	if r2 != head || d.Head() != head || r2 <= r1 {
		t.Fatalf("seeding the same objects again wrote: %d -> %d (first seed %d)", head, d.Head(), r1)
	}
	o, err := cs.Objects("acme")
	if err != nil || providerIDs(o.Providers) != "okta" || appIDs(o.Apps) != "crm,wiki" {
		t.Fatalf("objects %+v %v", o, err)
	}
	// A changed file object replaces the stored one; the rest stay.
	seed.Apps[0].Allow = config.Allow{Groups: []string{"eng"}}
	if _, err := cs.Seed(base, "acme", seed); err != nil {
		t.Fatal(err)
	}
	o, err = cs.Objects("acme")
	if err != nil || appIDs(o.Apps) != "crm,wiki" || o.Apps[1].Allow.AnyUser || len(o.Apps[1].Allow.Groups) != 1 {
		t.Fatalf("objects %+v %v", o, err)
	}
	// A seed the rules refuse is refused whole.
	bad := tenantconfig.Objects{Apps: []config.App{app("ok", "ok.acme.com", "okta"), app("bad", "bad.acme.com", "ghost")}}
	if _, err := cs.Seed(base, "acme", bad); !errors.Is(err, tenantconfig.ErrInvalid) {
		t.Fatalf("bad seed: %v", err)
	}
	if o, _ := cs.Objects("acme"); appIDs(o.Apps) != "crm,wiki" {
		t.Fatalf("a refused seed stored %s", appIDs(o.Apps))
	}
}

// TestConcurrentWrites never commits two writes that are each valid alone
// but not together: a provider removed while an app switches to it.
func TestConcurrentWrites(t *testing.T) {
	base := baseConfig(t)
	for round := range 30 {
		_, cs := newStores(t, nil)
		tn := "acme"
		if _, err := cs.Seed(base, tn, tenantconfig.Objects{
			Providers: []config.Provider{oidcProvider("p1"), oidcProvider("p2")},
			Apps:      []config.App{app("wiki", "wiki.acme.com", "p2")}}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, errs[0] = cs.PutApp(base, tn, app("wiki", "wiki.acme.com", "p1"))
		}()
		go func() {
			defer wg.Done()
			_, errs[1] = cs.DeleteProvider(base, tn, "p1")
		}()
		wg.Wait()
		if errs[0] == nil && errs[1] == nil {
			t.Fatalf("round %d: both writes committed", round)
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, tenantconfig.ErrInvalid) {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if _, err := cs.Config(base, tenant.In(tn)); err != nil {
			t.Fatalf("round %d: stored objects do not compose: %v", round, err)
		}
	}
}

// TestIsolation keeps one tenant's objects out of every other scope, and
// stores no client secret.
func TestIsolation(t *testing.T) {
	base := baseConfig(t)
	ts, cs := newStores(t, nil)
	if _, err := cs.Seed(base, "acme", tenantconfig.Objects{Providers: []config.Provider{oidcProvider("corp")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.PutApp(base, "globex", app("erp", "erp.globex.com", "corp")); err != nil {
		t.Fatal(err)
	}
	a, _ := cs.Config(base, tenant.In("acme"))
	g, _ := cs.Config(base, tenant.In("globex"))
	if a.Providers[0].Issuer != "https://corp.example.com" || appIDs(a.Apps) != "app" ||
		g.Providers[0].Issuer != "https://idp.example.com" || appIDs(g.Apps) != "erp" {
		t.Fatalf("acme %+v / globex %+v", a, g)
	}
	// Every stored row is under its tenant's scope, and none holds the secret.
	rows := 0
	err := storage.Head(ts.MVCC()).Scan(storage.SpaceConfig.Range(), func(it storage.Item) bool {
		rows++
		if strings.Contains(string(it.Value), "s3cret") {
			t.Errorf("a stored row holds the client secret: %s", it.Value)
		}
		return true
	})
	if err != nil || rows != 4 { // a provider, an app and two sequences
		t.Fatalf("%d rows: %v", rows, err)
	}
	for _, tn := range []string{"acme", "globex", tenant.Default} {
		o, err := cs.Objects(tn)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(o)
		switch tn {
		case "acme":
			if len(o.Apps) != 0 || providerIDs(o.Providers) != "corp" {
				t.Errorf("acme %s", b)
			}
		case "globex":
			if len(o.Providers) != 0 || appIDs(o.Apps) != "erp" {
				t.Errorf("globex %s", b)
			}
		default:
			if !o.Empty() {
				t.Errorf("%s %s", tn, b)
			}
		}
	}
}

// TestCorruptRows reports a stored row that does not decode instead of
// serving or overwriting around it.
func TestCorruptRows(t *testing.T) {
	base := baseConfig(t)
	for _, c := range []struct {
		parts []string
		value string
		want  string
	}{
		{[]string{"provider", "okta"}, "{", `stored provider "okta"`},
		{[]string{"app", "wiki"}, `{"hosts": 1}`, `stored app "wiki"`},
		{[]string{"seq"}, "x", `stored sequence "x"`},
	} {
		t.Run(c.want, func(t *testing.T) {
			ts, cs := newStores(t, nil)
			if _, err := ts.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
				return tx.Put(storage.SpaceConfig, []byte(c.value), c.parts...)
			}); err != nil {
				t.Fatal(err)
			}
			_, err := cs.PutApp(base, "acme", app("crm", "crm.acme.com", "corp"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("write over a corrupt row: %v", err)
			}
			if c.parts[0] != "seq" {
				if _, err := cs.Config(base, tenant.In("acme")); err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("config with a corrupt row: %v", err)
				}
			}
		})
	}
}

// TestOnChange (#91): every registered function is told the tenant of
// each committed write that changed its objects, and nothing of a write
// that changed nothing or was refused.
func TestOnChange(t *testing.T) {
	base := baseConfig(t)
	_, cs := newStores(t, nil)
	var (
		mu  sync.Mutex
		got []string
	)
	for i := range 2 {
		cs.OnChange(func(id string) {
			mu.Lock()
			got = append(got, fmt.Sprint(i, id))
			mu.Unlock()
		})
	}
	want := func(w ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(got, w) {
			t.Fatalf("told %q, want %q", got, w)
		}
		got = nil
	}
	if _, err := cs.PutApp(base, "acme", app("wiki", "wiki.acme.com", "corp")); err != nil {
		t.Fatal(err)
	}
	want("0acme", "1acme")
	// The same app again changes nothing.
	if _, err := cs.PutApp(base, "acme", app("wiki", "wiki.acme.com", "corp")); err != nil {
		t.Fatal(err)
	}
	want()
	// Refused: an app naming a provider nobody has.
	if _, err := cs.PutApp(base, "globex", app("wiki", "wiki.globex.com", "nope")); !errors.Is(err, tenantconfig.ErrInvalid) {
		t.Fatalf("refused write: %v", err)
	}
	if _, err := cs.DeleteApp(base, "globex", "wiki"); !errors.Is(err, tenantconfig.ErrNotFound) {
		t.Fatalf("missing app: %v", err)
	}
	want()
	if _, err := cs.Seed(base, "globex", tenantconfig.Objects{Apps: []config.App{app("wiki", "wiki.globex.com", "corp")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.DeleteApp(base, "acme", "wiki"); err != nil {
		t.Fatal(err)
	}
	want("0globex", "1globex", "0acme", "1acme")
}

// TestReplace (#91): Replace sets a tenant's objects to exactly those
// given in one checked commit, which is how a tenant moves from the
// file's providers to its own: one object at a time cannot, since its
// first provider would strand the file's apps.
func TestReplace(t *testing.T) {
	base := baseConfig(t)
	_, cs := newStores(t, nil)
	changes := 0
	cs.OnChange(func(string) { changes++ })

	// The first provider of its own alone strands the file's app.
	if _, err := cs.PutProvider(base, "acme", oidcProvider("own")); !errors.Is(err, tenantconfig.ErrInvalid) {
		t.Fatalf("lone provider: %v", err)
	}
	own := tenantconfig.Objects{Providers: []config.Provider{oidcProvider("own"), oidcProvider("aux")},
		Apps: []config.App{app("wiki", "wiki.acme.com", "own")}}
	if _, err := cs.Replace(base, "acme", own); err != nil {
		t.Fatal(err)
	}
	o, err := cs.Objects("acme")
	if err != nil || providerIDs(o.Providers) != "aux,own" || appIDs(o.Apps) != "wiki" {
		t.Fatalf("after replace: %+v %v", o, err)
	}
	// The same set again writes nothing.
	if _, err := cs.Replace(base, "acme", own); err != nil || changes != 1 {
		t.Fatalf("same set: %v, %d changes", err, changes)
	}
	// Objects it does not list are removed.
	if _, err := cs.Replace(base, "acme", tenantconfig.Objects{Providers: own.Providers[:1], Apps: []config.App{app("wiki", "wiki.acme.com", "own")}}); err != nil {
		t.Fatal(err)
	}
	if o, _ = cs.Objects("acme"); providerIDs(o.Providers) != "own" {
		t.Fatalf("not removed: %+v", o)
	}
	// A set that does not compose, or names an ID twice, changes nothing.
	for name, objs := range map[string]tenantconfig.Objects{
		"stranded app": {Providers: []config.Provider{oidcProvider("aux")}, Apps: []config.App{app("wiki", "wiki.acme.com", "own")}},
		"twice":        {Providers: []config.Provider{oidcProvider("own"), oidcProvider("own")}},
		"apps twice":   {Apps: []config.App{app("a", "a.acme.com", "corp"), app("a", "b.acme.com", "corp")}},
	} {
		var ps config.Problems
		_, err := cs.Replace(base, "acme", objs)
		if !errors.Is(err, tenantconfig.ErrInvalid) || (name == "stranded app" && !errors.As(err, &ps)) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if o, _ = cs.Objects("acme"); providerIDs(o.Providers) != "own" || appIDs(o.Apps) != "wiki" || changes != 2 {
		t.Fatalf("refused sets changed %+v (%d changes)", o, changes)
	}
	// Other tenants are untouched; an empty set serves acme as the file
	// says.
	if o, _ = cs.Objects("globex"); !o.Empty() {
		t.Fatalf("globex %+v", o)
	}
	if _, err := cs.Replace(base, "acme", tenantconfig.Objects{}); err != nil {
		t.Fatal(err)
	}
	if cfg, err := cs.Config(base, tenant.In("acme")); err != nil || cfg != base {
		t.Fatalf("emptied: %v %p", err, cfg)
	}
	if _, err := cs.Replace(base, "initech", own); !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("unknown tenant: %v", err)
	}
}
