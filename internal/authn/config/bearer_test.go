package config

import (
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
)

func TestBearer(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [
    {"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"}
  ],
  "apps": [
    {"id": "api", "hosts": ["api.example.com"], "providers": ["corp"],
     "bearer": {"audiences": ["https://api.example.com", "https://billing.example.com"], "max_lifetime": "1h"},
     "allow": {"groups": ["staff"], "scopes": ["api"]},
     "paths": [
       {"path": "/docs", "methods": ["GET"], "allow": {"scopes": ["docs:read"]}},
       {"path": "/billing", "allow": {"scopes": ["billing"], "audiences": ["https://billing.example.com"]}}
     ]}
  ]
}`
	r := Check([]byte(doc), getenvSecret)
	// A rule with scopes and no lists is not "nobody is allowed".
	expect(t, r.Problems)
	a := r.Config.Apps[0]
	if !a.Bearer.Enabled() || time.Duration(a.Bearer.MaxLifetime) != time.Hour {
		t.Fatalf("bearer %+v", a.Bearer)
	}
	p, err := a.Policy()
	if err != nil {
		t.Fatal(err)
	}
	tok := func(scopes []string, auds ...string) *policy.Identity {
		return &policy.Identity{Provider: "corp", Subject: "svc", Token: true, Scopes: scopes, Audiences: auds}
	}
	staff := &policy.Identity{Provider: "corp", Subject: "bob", Groups: []string{"staff"}}
	for _, c := range []struct {
		path   string
		id     *policy.Identity
		ok     bool
		reason string
	}{
		{"/docs/a", tok([]string{"docs:read"}, "https://api.example.com"), true, policy.Allowed},
		{"/docs/a", tok(nil, "https://api.example.com"), false, policy.DeniedScope},
		{"/docs/a", staff, false, policy.DeniedNoMatch},
		{"/billing", tok([]string{"billing"}, "https://api.example.com"), false, policy.DeniedAudience},
		{"/billing", tok([]string{"billing"}, "https://billing.example.com"), true, policy.Allowed},
		{"/", staff, true, policy.Allowed},
		{"/", tok([]string{"api"}), false, policy.DeniedNoMatch}, // the token's subject is not in staff
	} {
		if ok, reason := p.Decide("GET", c.path, c.id); ok != c.ok || reason != c.reason {
			t.Errorf("%s for %+v: %v %s, want %v %s", c.path, c.id, ok, reason, c.ok, c.reason)
		}
	}
}

func TestBearerProblems(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [
    {"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"},
    {"id": "saml", "type": "saml", "idp_metadata_file": "testdata/idp-metadata.xml", "entity_id": "https://auth.example.com/saml"}
  ],
  "apps": [
    {"id": "api", "hosts": ["api.example.com"], "providers": ["corp"],
     "bearer": {"audiences": ["https://api.example.com", "", "https://api.example.com"], "max_lifetime": "-1m"},
     "allow": {"scopes": ["ok", "bad scope"], "audiences": ["https://other.example.com"]}},
    {"id": "web", "hosts": ["web.example.com"], "providers": ["corp"], "bearer": {"max_lifetime": "1h"},
     "allow": {"any_user": true},
     "paths": [{"path": "/x", "allow": {"scopes": ["x"]}}]},
    {"id": "sso", "hosts": ["sso.example.com"], "providers": ["saml"], "bearer": {"audiences": ["https://sso.example.com"]},
     "allow": {"any_user": true}}
  ]
}`
	expect(t, checkDoc(t, doc),
		want{"$.apps[0].bearer.audiences[1]", SeverityError, "an audience is 1 to 512 bytes"},
		want{"$.apps[0].bearer.audiences[2]", SeverityWarning, "listed twice"},
		want{"$.apps[0].bearer.max_lifetime", SeverityError, "invalid duration"},
		want{"$.apps[0].allow.scopes[1]", SeverityError, `"bad scope" is not a scope`},
		want{"$.apps[0].allow.audiences[0]", SeverityError, "is not one of bearer.audiences"},
		want{"$.apps[1].bearer.max_lifetime", SeverityWarning, "has no effect without bearer.audiences"},
		want{"$.apps[1].paths[0].allow", SeverityError, "set bearer.audiences to accept them"},
		want{"$.apps[2].bearer.audiences", SeverityError, "OpenID Connect providers"},
	)
}
