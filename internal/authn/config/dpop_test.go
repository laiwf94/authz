package config

import (
	"slices"
	"testing"
	"time"
)

func TestDPoP(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [{"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"}],
  "apps": [
    {"id": "api", "hosts": ["api.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://api.example.com"],
       "dpop": {"required": true, "nonce": true, "nonce_lifetime": "2m", "max_age": "30s", "algorithms": ["ES256", "EdDSA"]}}}
  ]
}`
	r := Check([]byte(doc), getenvSecret)
	expect(t, r.Problems)
	d := r.Config.Apps[0].Bearer.DPoP
	if !d.Required || !d.Nonce || time.Duration(d.NonceLifetime) != 2*time.Minute || time.Duration(d.MaxAge) != 30*time.Second ||
		!slices.Equal(d.Algorithms, []string{"ES256", "EdDSA"}) {
		t.Fatalf("dpop %+v", d)
	}
}

func TestDPoPProblems(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [{"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"}],
  "apps": [
    {"id": "a", "hosts": ["a.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://a.example.com"],
       "dpop": {"max_age": "20m", "nonce_lifetime": "1s", "algorithms": ["HS256", "ES256", "ES256", "none"]}}},
    {"id": "b", "hosts": ["b.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://b.example.com"], "dpop": {"max_age": "500ms", "nonce_lifetime": "1m", "algorithms": []}}},
    {"id": "c", "hosts": ["c.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"dpop": {"required": true}}}
  ]
}`
	expect(t, checkDoc(t, doc),
		want{"$.apps[0].bearer.dpop.max_age", SeverityError, "between 1s and 10m0s"},
		want{"$.apps[0].bearer.dpop.nonce_lifetime", SeverityError, "between 10s and 1h0m0s"},
		want{"$.apps[0].bearer.dpop.algorithms[0]", SeverityError, `"HS256" is not allowed`},
		want{"$.apps[0].bearer.dpop.algorithms[2]", SeverityWarning, "listed twice"},
		want{"$.apps[0].bearer.dpop.algorithms[3]", SeverityError, `"none" is not allowed`},
		want{"$.apps[1].bearer.dpop.max_age", SeverityError, "between 1s and 10m0s"},
		want{"$.apps[1].bearer.dpop.nonce_lifetime", SeverityWarning, "has no effect without nonce"},
		want{"$.apps[1].bearer.dpop.algorithms", SeverityError, "lists no algorithm"},
		want{"$.apps[2].bearer.dpop", SeverityWarning, "has no effect without bearer.audiences"},
	)
}
