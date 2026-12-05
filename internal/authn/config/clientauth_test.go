package config

import (
	"strings"
	"testing"
)

// TestCheckPrivateKeyJWT covers the settings of client_auth
// "private_key_jwt" (#88).
func TestCheckPrivateKeyJWT(t *testing.T) {
	keyed := strings.Replace(goodDoc, `"client_id": "c", "client_secret_env": "SECRET"`,
		`"client_id": "c", "client_auth": "private_key_jwt"`, 1)
	r := Check([]byte(keyed), getenvSecret)
	expect(t, r.Problems)
	if p := r.Config.Providers[0]; p.ClientKeyAlgorithm() != "ES256" || p.ClientSecret != "" {
		t.Fatalf("provider %+v", p)
	}
	full := strings.Replace(keyed, `"private_key_jwt"`, `"private_key_jwt", "client_key_alg": "RS256", "client_assertion_audience": "issuer"`, 1)
	r = Check([]byte(full), getenvSecret)
	expect(t, r.Problems)
	if p := r.Config.Providers[0]; p.ClientKeyAlgorithm() != "RS256" || p.ClientAssertionAudience != "issuer" {
		t.Fatalf("provider %+v", p)
	}

	withSecret := strings.Replace(goodDoc, `"client_id": "c"`, `"client_id": "c", "client_auth": "private_key_jwt"`, 1)
	expect(t, checkDoc(t, withSecret), want{"$.providers[0].client_auth", SeverityError, "never sent"})
	badAlg := strings.Replace(keyed, `"private_key_jwt"`, `"private_key_jwt", "client_key_alg": "HS256"`, 1)
	expect(t, checkDoc(t, badAlg), want{"$.providers[0].client_key_alg", SeverityError, `"HS256" is not one of ES256, RS256, EdDSA`})
	badAud := strings.Replace(keyed, `"private_key_jwt"`, `"private_key_jwt", "client_assertion_audience": "anyone"`, 1)
	expect(t, checkDoc(t, badAud), want{"$.providers[0].client_assertion_audience", SeverityError, "not one of token_endpoint, issuer"})
	stray := strings.Replace(goodDoc, `"client_id": "c"`, `"client_id": "c", "client_key_alg": "ES256", "client_assertion_audience": "issuer"`, 1)
	expect(t, checkDoc(t, stray),
		want{"$.providers[0].client_key_alg", SeverityError, "only used with"},
		want{"$.providers[0].client_assertion_audience", SeverityError, "only used with"})

	saml := `{
  "public_url": "https://auth.example.com",
  "providers": [{"id": "s", "type": "saml", "idp_metadata_file": "x", "entity_id": "https://auth.example.com/saml", "client_key_alg": "ES256"}],
  "apps": [{"id": "app", "hosts": ["app.example.com"], "providers": ["s"], "allow": {"groups": ["eng"]}}]
}`
	found := false
	for _, p := range checkDoc(t, saml) {
		found = found || (p.Path == "$.providers[0].client_key_alg" && strings.Contains(p.Message, "OpenID Connect setting"))
	}
	if !found {
		t.Fatalf("client_key_alg on a saml provider not refused:\n%s", dump(checkDoc(t, saml)))
	}
}
