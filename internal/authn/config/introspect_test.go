package config

import (
	"testing"
	"time"
)

func TestIntrospection(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [
    {"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET",
     "introspection": {"endpoint": "https://idp.example.com/oauth2/introspect", "cache_ttl": "30s", "negative_ttl": "5s", "cache_entries": 500}}
  ],
  "apps": [
    {"id": "api", "hosts": ["api.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://api.example.com"], "introspect": "corp"}}
  ]
}`
	r := Check([]byte(doc), getenvSecret)
	expect(t, r.Problems)
	in := r.Config.Providers[0].Introspection
	if in.Endpoint != "https://idp.example.com/oauth2/introspect" || time.Duration(in.CacheTTL) != 30*time.Second ||
		time.Duration(in.NegativeTTL) != 5*time.Second || in.CacheEntries != 500 || r.Config.Apps[0].Bearer.Introspect != "corp" {
		t.Fatalf("introspection %+v bearer %+v", in, r.Config.Apps[0].Bearer)
	}
}

func TestIntrospectionProblems(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [
    {"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET",
     "introspection": {"endpoint": "http://idp.example.com/introspect", "cache_ttl": "2h", "negative_ttl": "10m", "cache_entries": -1}},
    {"id": "pub", "type": "oidc", "issuer": "https://pub.example.com", "client_id": "p", "client_auth": "none"},
    {"id": "other", "type": "oidc", "issuer": "https://other.example.com", "client_id": "o", "client_secret_env": "SECRET"},
    {"id": "saml", "type": "saml", "idp_metadata_file": "testdata/idp-metadata.xml", "entity_id": "https://auth.example.com/saml",
     "introspection": {"cache_ttl": "1m"}}
  ],
  "apps": [
    {"id": "a", "hosts": ["a.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://a.example.com"], "introspect": "other"}},
    {"id": "b", "hosts": ["b.example.com"], "providers": ["corp", "pub"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://b.example.com"], "introspect": "pub"}},
    {"id": "c", "hosts": ["c.example.com"], "providers": ["corp", "saml", "other"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://c.example.com"], "introspect": "saml"}},
    {"id": "d", "hosts": ["d.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"introspect": "corp"}},
    {"id": "e", "hosts": ["e.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://e.example.com"], "introspect": "nobody"}}
  ]
}`
	expect(t, checkDoc(t, doc),
		want{"$.providers[0].introspection.endpoint", SeverityError, "absolute https URL"},
		want{"$.providers[0].introspection.cache_ttl", SeverityError, "at most 1h0m0s"},
		want{"$.providers[0].introspection.negative_ttl", SeverityError, "at most 5m0s"},
		want{"$.providers[0].introspection.cache_entries", SeverityError, "between 0"},
		want{"$.providers[3].introspection", SeverityError, "OpenID Connect setting on a saml provider"},
		want{"$.apps[0].bearer.introspect", SeverityError, `"other" is not one of the app's providers`},
		want{"$.apps[1].bearer.introspect", SeverityError, "introspection needs the client's credentials"},
		want{"$.apps[2].bearer.introspect", SeverityError, "not an OpenID Connect provider"},
		want{"$.apps[3].bearer.introspect", SeverityWarning, "has no effect without bearer.audiences"},
		want{"$.apps[4].bearer.introspect", SeverityError, `"nobody" is not one of the app's providers`},
	)
}

// cache_entries is the first whole-number setting: a fraction or a string
// is reported at its key, and the rest of the file is still checked.
func TestIntrospectionEntriesType(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [
    {"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET",
     "introspection": {"cache_entries": 1.5}},
    {"id": "two", "type": "oidc", "issuer": "https://two.example.com", "client_id": "c", "client_secret_env": "SECRET",
     "introspection": {"cache_entries": "many"}}
  ],
  "apps": [{"id": "a", "hosts": ["a.example.com"], "providers": ["corp", "two"], "allow": {"any_user": true}}]
}`
	expect(t, checkDoc(t, doc),
		want{"$.providers[0].introspection.cache_entries", SeverityError, "must be a whole number, not a number"},
		want{"$.providers[1].introspection.cache_entries", SeverityError, "must be a whole number, not a string"},
	)
}
