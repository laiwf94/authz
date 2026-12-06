package config

import (
	"strings"
	"testing"
)

// TestPARSettings validates par and par_fallback (#88).
func TestPARSettings(t *testing.T) {
	with := func(s string) string {
		return strings.Replace(goodDoc, `"client_id": "c"`, `"client_id": "c", `+s, 1)
	}
	r := Check([]byte(with(`"par": "always", "par_fallback": "redirect"`)), getenvSecret)
	expect(t, r.Problems)
	if p := r.Config.Providers[0]; p.PAR != "always" || p.PARFallback != "redirect" {
		t.Fatalf("provider %+v", p)
	}
	for _, s := range []string{`"par": "auto"`, `"par": "never"`, `"par": "never", "par_fallback": "refuse"`, `"par_fallback": "redirect"`} {
		expect(t, checkDoc(t, with(s)))
	}
	expect(t, checkDoc(t, with(`"par": "sometimes"`)), want{"$.providers[0].par", SeverityError, `"sometimes" is not one of auto, always, never`})
	expect(t, checkDoc(t, with(`"par_fallback": "retry"`)), want{"$.providers[0].par_fallback", SeverityError, `"retry" is not one of refuse, redirect`})
	expect(t, checkDoc(t, with(`"par": "never", "par_fallback": "redirect"`)),
		want{"$.providers[0].par_fallback", SeverityError, `only used when requests are pushed, not with par "never"`})

	saml := `{
  "public_url": "https://auth.example.com",
  "providers": [{"id": "s", "type": "saml", "idp_metadata_file": "x", "entity_id": "https://auth.example.com/saml", "par": "always", "par_fallback": "refuse"}],
  "apps": [{"id": "app", "hosts": ["app.example.com"], "providers": ["s"], "allow": {"groups": ["eng"]}}]
}`
	seen := map[string]bool{}
	for _, p := range checkDoc(t, saml) {
		if strings.Contains(p.Message, "OpenID Connect setting") {
			seen[p.Path] = true
		}
	}
	if !seen["$.providers[0].par"] || !seen["$.providers[0].par_fallback"] {
		t.Fatalf("PAR settings on a saml provider not reported: %v", seen)
	}
}
