package fakeidp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadConfigTenants: issuer_template and user_tenants make a
// multi-tenant provider with every demo user in a tenant; a tenant map
// without a template, a user who is not a demo user or a demo user left
// out is refused.
func TestLoadConfigTenants(t *testing.T) {
	load := func(doc string) (string, []string, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "fakeidp.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(p, func(string) string { return "" })
		var tenants []string
		for _, u := range cfg.Users {
			tenants = append(tenants, u.Username+"="+u.Tenant)
		}
		return cfg.IssuerTemplate, tenants, err
	}
	tmpl, tenants, err := load(`{"issuer": "https://127.0.0.1", "issuer_template": "https://127.0.0.1/{tenantid}/v2.0",
	  "user_tenants": {"alice": "contoso", "bob": "fabrikam", "carol": "northwind"}}`)
	if err != nil || tmpl != "https://127.0.0.1/{tenantid}/v2.0" ||
		strings.Join(tenants, " ") != "alice=contoso bob=fabrikam carol=northwind" {
		t.Fatalf("%q %v %v", tmpl, tenants, err)
	}
	if _, tenants, err := load(`{"issuer": "https://127.0.0.1"}`); err != nil || tenants != nil {
		t.Fatalf("single tenant: %v %v", tenants, err)
	}
	for _, c := range []struct{ doc, want string }{
		{`{"issuer": "https://127.0.0.1", "user_tenants": {"alice": "contoso"}}`, "user_tenants needs issuer_template"},
		{`{"issuer": "https://127.0.0.1", "issuer_template": "https://127.0.0.1/{tenantid}", "user_tenants": {"mallory": "x"}}`,
			`there is no demo user "mallory"`},
	} {
		if _, _, err := load(c.doc); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.doc, err, c.want)
		}
	}
	// A demo user without a tenant is refused when the provider starts.
	p := filepath.Join(t.TempDir(), "fakeidp.json")
	os.WriteFile(p, []byte(`{"issuer": "https://127.0.0.1", "issuer_template": "https://127.0.0.1/{tenantid}", "user_tenants": {"alice": "contoso"}}`), 0o600)
	var out strings.Builder
	if code := Run(t.Context(), []string{"-config", p, "-addr", "127.0.0.1:0"}, func(string) string { return "" }, nil, nil, &out); code != 1 ||
		!strings.Contains(out.String(), "user bob has no tenant") {
		t.Fatalf("%d %s", code, out.String())
	}
}
