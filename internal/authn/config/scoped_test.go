package config

import (
	"reflect"
	"strings"
	"testing"
)

// TestScoped composes a tenant's own providers and apps with the file and
// checks the result with the file's rules, leaving the file's
// configuration as it was.
func TestScoped(t *testing.T) {
	doc := withTenancy(`{"path_prefix": "/t", "tenants": [{"id": "acme",
	  "providers": [{"id": "acme-idp", "type": "oidc", "issuer": "https://idp.acme.com", "client_id": "a", "client_secret_env": "SECRET"}],
	  "apps": [{"id": "wiki", "hosts": ["Wiki.Acme.com"], "providers": ["acme-idp"], "allow": {"any_user": true}}]}]}`)
	r := Check([]byte(doc), getenvSecret)
	expect(t, r.Problems)
	base := r.Config
	before := Check([]byte(doc), getenvSecret).Config
	seed := base.Tenancy.Tenants[0]

	// Both lists replaced.
	sr := base.Scoped(seed.Providers, seed.Apps, getenvSecret)
	expect(t, sr.Problems)
	sc := sr.Config
	if len(sc.Providers) != 1 || sc.Providers[0].ID != "acme-idp" || sc.Providers[0].ClientSecret != "s3cret" ||
		sc.Providers[0].DisplayName != "acme-idp" {
		t.Fatalf("providers %+v", sc.Providers)
	}
	if len(sc.Apps) != 1 || sc.Apps[0].Hosts[0] != "wiki.acme.com" || sc.Apps[0].DefaultURL != "https://wiki.acme.com/" {
		t.Fatalf("apps %+v", sc.Apps)
	}
	if sc.PublicURL != base.PublicURL || sc.Session != base.Session || sc.Tenancy.PathPrefix != "/t" ||
		len(sc.Tenancy.Tenants) != 1 || sc.Tenancy.Tenants[0].Providers != nil || sc.Tenancy.Tenants[0].Apps != nil {
		t.Fatalf("scoped config %+v", sc)
	}
	if !reflect.DeepEqual(base, before) {
		t.Fatal("Scoped changed the file's configuration")
	}

	// Nothing of its own: the file's configuration again.
	sr = base.Scoped(nil, nil, getenvSecret)
	expect(t, sr.Problems)
	if sr.Config.Providers[0].ID != "corp" || sr.Config.Apps[0].ID != "app" {
		t.Fatalf("inherited %+v %+v", sr.Config.Providers, sr.Config.Apps)
	}

	// Providers only: the file's app must still find its provider.
	expect(t, base.Scoped(seed.Providers, nil, getenvSecret).Problems,
		want{"$.providers[0]", SeverityWarning, "provider acme-idp is not used by any app"},
		want{"$.apps[0].providers[0]", SeverityError, `unknown provider "corp"`})
	// Apps only, using the file's provider.
	own := []App{{ID: "wiki", Hosts: []string{"wiki.acme.com"}, Providers: []string{"corp"}, Allow: Allow{AnyUser: true}}}
	expect(t, base.Scoped(nil, own, getenvSecret).Problems)
	// An invalid object is located in the composed document.
	bad := []Provider{{ID: "Bad!", Type: "oidc", Issuer: "http://idp", ClientID: "x"}}
	got := base.Scoped(bad, own, getenvSecret).Problems
	found := false
	for _, p := range got {
		found = found || (p.Path == "$.providers[0].id" && p.Severity == SeverityError)
	}
	if !found {
		t.Fatalf("problems %s", dump(got))
	}
}

// TestTenantObjectProblems reports each problem of a tenant's seeded
// objects at the object, and an error they cause in the file's settings
// at that setting, naming the tenant.
func TestTenantObjectProblems(t *testing.T) {
	const idp = `{"id": "acme-idp", "type": "oidc", "issuer": "https://idp.acme.com", "client_id": "a", "client_secret_env": "SECRET"}`
	for _, c := range []struct {
		tenants string
		wants   []want
	}{
		{`[{"id": "acme", "providers": [` + idp + `], "apps": [{"id": "wiki", "hosts": ["wiki.acme.com"], "providers": ["acme-idp"], "allow": {"any_user": true}}]}]`, nil},
		{`[{"id": "acme", "providers": [{"id": "x", "type": "oidc", "issuer": "http://idp.acme.com", "client_id": "a", "client_secret_env": "NOPE"}],
		    "apps": [{"id": "wiki", "hosts": ["wiki.acme.com"], "providers": ["x", "ghost"], "allow": {"any_user": true}}]}]`, []want{
			{"$.tenancy.tenants[0].providers[0].issuer", SeverityError, "https"},
			{"$.tenancy.tenants[0].providers[0].client_secret_env", SeverityError, "NOPE"},
			{"$.tenancy.tenants[0].apps[0].providers[1]", SeverityError, `unknown provider "ghost"`}}},
		// Own providers without the one the file's app accepts.
		{`[{"id": "acme", "providers": [` + idp + `]}]`, []want{
			{"$.tenancy.tenants[0].providers[0]", SeverityWarning, "not used by any app"},
			{"$.apps[0].providers[0]", SeverityError, `with tenant "acme"'s own objects: unknown provider "corp"`}}},
		{`[{"id": "acme", "apps": [{"id": "wiki", "hosts": ["wiki.acme.com", "Wiki.acme.com"], "providers": ["corp"]}]}]`, []want{
			{"$.tenancy.tenants[0].apps[0].allow", SeverityWarning, "nobody is allowed"},
			{"$.tenancy.tenants[0].apps[0].hosts[1]", SeverityWarning, "(also $.tenancy.tenants[0].apps[0].hosts[0])"}}},
		{`[{"id": "acme", "apps": [{"id": "wiki", "hosts": ["wiki.acme.com"], "providers": ["corp"], "allow": {"any_user": true}, "unknown": 1}]}]`, []want{
			{"$.tenancy.tenants[0].apps[0].unknown", SeverityError, "unknown"}}},
	} {
		t.Run(c.tenants, func(t *testing.T) {
			expect(t, checkDoc(t, withTenancy(`{"path_prefix": "/t", "tenants": `+c.tenants+`}`)), c.wants...)
		})
	}

	// Objects are checked once the rest of the file is free of errors.
	doc := strings.Replace(withTenancy(`{"path_prefix": "/t", "tenants": [{"id": "acme", "providers": [{"id": "Bad!"}]}]}`),
		`"https://auth.example.com"`, `"http://auth.example.com"`, 1)
	for _, p := range checkDoc(t, doc) {
		if strings.HasPrefix(p.Path, "$.tenancy.tenants[0].providers") {
			t.Fatalf("seeded objects checked in a file with errors: %s", dump(checkDoc(t, doc)))
		}
	}
}
