package config

import (
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/tenant"
)

func withTenancy(section string) string {
	return strings.Replace(goodDoc, `"public_url": "https://auth.example.com",`,
		`"public_url": "https://auth.example.com", "tenancy": `+section+`,`, 1)
}

// TestTenancySection reads a full tenancy section and builds the resolver
// it describes.
func TestTenancySection(t *testing.T) {
	doc := withTenancy(`{"host_suffix": "login.example.com", "path_prefix": "/t",
	  "hosts": {"login.acme.com": "acme", "eng.acme.com": "acme/eng"},
	  "login_hint_domains": {"acme.com": "acme"},
	  "tenants": [{"id": "acme", "display_name": "Acme", "organizations": [{"id": "eng", "display_name": "Engineering"}]},
	              {"id": "globex", "disabled": true}]}`)
	r := Check([]byte(doc), getenvSecret)
	expect(t, r.Problems)
	ten := r.Config.Tenancy
	if !ten.Enabled() || ten.Default() != tenant.Default || ten.Hosts["eng.acme.com"] != "acme/eng" ||
		len(ten.Tenants) != 2 || ten.Tenants[0].Organizations[0].DisplayName != "Engineering" || !ten.Tenants[1].Disabled {
		t.Fatalf("tenancy %+v", ten)
	}
	o := ten.ResolverOptions(r.Config.PublicURL, "wicket")
	if o.Default != tenant.Default || len(o.LoginHintPaths) != 1 || o.LoginHintPaths[0] != "/login" {
		t.Fatalf("resolver options %+v", o)
	}
	rv, err := tenant.NewResolver(o)
	if err != nil {
		t.Fatal(err)
	}
	if def, ok := rv.Default(); !ok || def != tenant.In(tenant.Default) {
		t.Fatalf("default %v %v", def, ok)
	}

	// require_tenant leaves the resolver without a default; the
	// gateway's own sessions are still default_tenant's.
	r = Check([]byte(withTenancy(`{"path_prefix": "/t", "require_tenant": true, "tenants": [{"id": "acme"}]}`)), getenvSecret)
	expect(t, r.Problems)
	if o := r.Config.Tenancy.ResolverOptions(r.Config.PublicURL, "wicket"); o.Default != "" || o.LoginHintPaths != nil {
		t.Fatalf("resolver options %+v", o)
	}
	r = Check([]byte(withTenancy(`{"path_prefix": "/t", "default_tenant": "main"}`)), getenvSecret)
	expect(t, r.Problems)
	if r.Config.Tenancy.Default() != "main" || r.Config.Tenancy.ResolverOptions(r.Config.PublicURL, "wicket").Default != "main" {
		t.Fatalf("default %q", r.Config.Tenancy.Default())
	}

	// Without the section nothing changes.
	r = Check([]byte(goodDoc), getenvSecret)
	if r.Config.Tenancy.Enabled() {
		t.Fatal("tenancy enabled without a section")
	}
}

// TestTenancyProblems reports each problem at the setting it concerns.
func TestTenancyProblems(t *testing.T) {
	const tn = `"tenants": [{"id": "acme", "organizations": [{"id": "eng"}]}]`
	for _, c := range []struct {
		section string
		wants   []want
	}{
		{`{"tenants": [{"id": "acme"}]}`, []want{{"$.tenancy", SeverityError, "names no way to resolve a tenant"}}},
		{`{"host_suffix": "localhost", ` + tn + `}`, []want{{"$.tenancy.host_suffix", SeverityError, `host suffix "localhost" is not a domain name`}}},
		{`{"hosts": {"Login.Acme.com": "acme", "login.acme.com": "acme"}, ` + tn + `}`,
			[]want{{`$.tenancy.hosts["login.acme.com"]`, SeverityError, "is listed twice"}}},
		{`{"hosts": {"auth.example.com": "acme"}, ` + tn + `}`,
			[]want{{`$.tenancy.hosts["auth.example.com"]`, SeverityError, "is public_url's host"}}},
		{`{"hosts": {"x_y.example.com": "acme"}, ` + tn + `}`,
			[]want{{`$.tenancy.hosts["x_y.example.com"]`, SeverityError, "is not a host name"}}},
		{`{"hosts": {"a.example.com": "Acme"}, ` + tn + `}`,
			[]want{{`$.tenancy.hosts["a.example.com"]`, SeverityError, "lowercase letters"}}},
		{`{"path_prefix": "t", ` + tn + `}`, []want{{"$.tenancy.path_prefix", SeverityError, `use segments such as "/t"`}}},
		{`{"path_prefix": "/login/t", ` + tn + `}`, []want{{"$.tenancy.path_prefix", SeverityError, "would hide the gateway's /login"}}},
		{`{"login_hint_domains": {"acme": "acme"}, ` + tn + `}`,
			[]want{{"$.tenancy.login_hint_domains.acme", SeverityError, "is not a domain name"}}},
		{`{"path_prefix": "/t", "default_tenant": "-x"}`, []want{{"$.tenancy.default_tenant", SeverityError, "lowercase letters"}}},
		{`{"path_prefix": "/t", "default_tenant": "main", "require_tenant": true}`,
			[]want{{"$.tenancy.default_tenant", SeverityWarning, "only the admin API"}}},
		{`{"path_prefix": "/t", "tenants": [{"id": "acme"}, {"id": "acme"}, {"id": ""}]}`, []want{
			{"$.tenancy.tenants[1].id", SeverityError, `tenant "acme" is listed twice`},
			{"$.tenancy.tenants[2].id", SeverityError, "empty ID"}}},
		{`{"path_prefix": "/t", "tenants": [{"id": "default", "disabled": true}]}`,
			[]want{{"$.tenancy.tenants[0].disabled", SeverityError, "cannot be disabled"}}},
		{`{"path_prefix": "/t", "tenants": [{"id": "acme", "display_name": "` + strings.Repeat("x", 65) + `",
		   "organizations": [{"id": "eng"}, {"id": "eng"}, {"id": "Q", "display_name": "` + strings.Repeat("y", 65) + `"}]}]}`, []want{
			{"$.tenancy.tenants[0].display_name", SeverityError, "at most 64"},
			{"$.tenancy.tenants[0].organizations[1].id", SeverityError, `organization "eng" is listed twice`},
			{"$.tenancy.tenants[0].organizations[2].id", SeverityError, "lowercase letters"},
			{"$.tenancy.tenants[0].organizations[2].display_name", SeverityError, "at most 64"}}},
		{`{"hosts": {"a.example.com": "globex", "b.example.com": "acme/ops"}, "login_hint_domains": {"acme.com": "acme/eng"}, ` + tn + `}`, []want{
			{`$.tenancy.hosts["a.example.com"]`, SeverityWarning, `tenant "globex" is not in tenancy.tenants`},
			{`$.tenancy.hosts["b.example.com"]`, SeverityWarning, `organization "acme/ops" is not in tenancy.tenants`}}},
		{`{"hosts": {"a.example.com": "acme", "a.example.com": "acme"}, ` + tn + `}`,
			[]want{{`$.tenancy.hosts["a.example.com"]`, SeverityError, `duplicate key "a.example.com"`}}},
		{`{"path_prefix": "/t", "hosts": ["a.example.com"], ` + tn + `}`, []want{{"$.tenancy.hosts", SeverityError, "an object"}}},
		{`{"path_prefix": "/t", "hosts": {"a.example.com": 1}, ` + tn + `}`, []want{{`$.tenancy.hosts["a.example.com"]`, SeverityError, "a string"}}},
	} {
		t.Run(c.section, func(t *testing.T) {
			expect(t, checkDoc(t, withTenancy(c.section)), c.wants...)
		})
	}

	// A configured entity ID is the default tenant's only; without one
	// there is nothing to say.
	saml := `{
  "public_url": "https://auth.example.com",
  "tenancy": {"path_prefix": "/t"},
  "providers": [{"id": "s", "type": "saml", "idp_metadata_file": "x", "entity_id": "https://auth.example.com/saml"}],
  "apps": [{"id": "app", "hosts": ["app.example.com"], "providers": ["s"], "allow": {"groups": ["eng"]}}]
}`
	samlWarning := func(doc string) bool {
		for _, p := range checkDoc(t, doc) {
			if p.Path == "$.providers[0].entity_id" && p.Severity == SeverityWarning &&
				strings.Contains(p.Message, "default tenant's service provider") && strings.Contains(p.Message, "/saml/s/metadata") {
				return true
			}
		}
		return false
	}
	if !samlWarning(saml) {
		t.Fatalf("no entity_id warning: %s", dump(checkDoc(t, saml)))
	}
	if derived := strings.Replace(saml, `, "entity_id": "https://auth.example.com/saml"`, "", 1); samlWarning(derived) {
		t.Fatalf("a warning without entity_id: %s", dump(checkDoc(t, derived)))
	}
}
