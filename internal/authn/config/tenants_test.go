package config

import (
	"strings"
	"testing"
)

// TestTenantSettings validates issuer_template, tenants and tenant_claim
// (#88): each problem is reported at the setting it concerns.
func TestTenantSettings(t *testing.T) {
	with := func(s string) string {
		return strings.Replace(goodDoc, `"client_id": "c"`, `"client_id": "c", `+s, 1)
	}
	tpl := `"issuer_template": "https://login.example.com/{tenantid}/v2.0"`
	r := Check([]byte(with(tpl+`, "tenants": ["9188040d-6c67-4c5b-b112-36a304b66dad", "contoso"], "tenant_claim": "org"`)), getenvSecret)
	expect(t, r.Problems)
	if p := r.Config.Providers[0]; p.IssuerTemplate != "https://login.example.com/{tenantid}/v2.0" ||
		strings.Join(p.Tenants, ",") != "9188040d-6c67-4c5b-b112-36a304b66dad,contoso" || p.TenantClaim != "org" {
		t.Fatalf("provider %+v", p)
	}
	expect(t, checkDoc(t, with(tpl+`, "tenants": ["contoso"]`)))
	expect(t, checkDoc(t, with(`"tenants": ["contoso"]`)), want{"$.providers[0].tenants", SeverityError, "only used with issuer_template"})
	expect(t, checkDoc(t, with(`"tenant_claim": "tid"`)), want{"$.providers[0].tenant_claim", SeverityError, "only used with issuer_template"})
	expect(t, checkDoc(t, with(tpl)), want{"$.providers[0].tenants", SeverityError, "needs an allow-list of tenants"})
	expect(t, checkDoc(t, with(tpl+`, "tenants": ["contoso", "../x"]`)), want{"$.providers[0].tenants", SeverityError, `"../x" is not 1-64 letters`})
	expect(t, checkDoc(t, with(tpl+`, "tenants": ["contoso", "contoso"]`)), want{"$.providers[0].tenants", SeverityError, `"contoso" is listed twice`})
	expect(t, checkDoc(t, with(`"issuer_template": "https://login.example.com/common", "tenants": ["contoso"]`)),
		want{"$.providers[0].issuer_template", SeverityError, "must contain {tenantid} exactly once, not 0 times"})
	expect(t, checkDoc(t, with(`"issuer_template": "http://login.example.com/{tenantid}", "tenants": ["contoso"]`)),
		want{"$.providers[0].issuer_template", SeverityError, "is not an https URL"})
	expect(t, checkDoc(t, with(tpl+`, "tenants": ["contoso"], "tenant_claim": "a b"`)),
		want{"$.providers[0].tenant_claim", SeverityError, "is not 1-64 printable ASCII"})

	saml := `{
  "public_url": "https://auth.example.com",
  "providers": [{"id": "s", "type": "saml", "idp_metadata_file": "x", "entity_id": "https://auth.example.com/saml",
    "issuer_template": "https://login.example.com/{tenantid}", "tenants": ["contoso"], "tenant_claim": "tid"}],
  "apps": [{"id": "app", "hosts": ["app.example.com"], "providers": ["s"], "allow": {"groups": ["eng"]}}]
}`
	seen := map[string]bool{}
	for _, p := range checkDoc(t, saml) {
		if strings.Contains(p.Message, "OpenID Connect setting") {
			seen[p.Path] = true
		}
	}
	for _, k := range []string{"issuer_template", "tenants", "tenant_claim"} {
		if !seen["$.providers[0]."+k] {
			t.Fatalf("%s on a saml provider not reported: %v", k, seen)
		}
	}
}
