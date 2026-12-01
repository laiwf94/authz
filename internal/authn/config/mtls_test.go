package config

import "testing"

func TestMTLS(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [{"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"}],
  "apps": [
    {"id": "api", "hosts": ["api.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://api.example.com"], "mtls": {"format": "escaped-pem", "header": "X-Client-Cert", "required": true}}},
    {"id": "envoy", "hosts": ["envoy.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://envoy.example.com"], "mtls": {"format": "xfcc"}}}
  ]
}`
	r := Check([]byte(doc), getenvSecret)
	expect(t, r.Problems)
	if m := r.Config.Apps[0].Bearer.MTLS; m != (MTLS{Format: MTLSFormatEscapedPEM, Header: "X-Client-Cert", Required: true}) {
		t.Fatalf("mtls %+v", m)
	}
	if m := r.Config.Apps[1].Bearer.MTLS; m != (MTLS{Format: MTLSFormatXFCC}) {
		t.Fatalf("mtls %+v", m)
	}
	for f, h := range map[string]string{MTLSFormatRFC9440: "Client-Cert", MTLSFormatEscapedPEM: "X-SSL-Client-Cert",
		MTLSFormatBase64DER: "X-Forwarded-Tls-Client-Cert", MTLSFormatXFCC: "X-Forwarded-Client-Cert"} {
		if got := DefaultMTLSHeader(f); got != h {
			t.Errorf("%s: %s, want %s", f, got, h)
		}
	}
}

func TestMTLSProblems(t *testing.T) {
	doc := `{
  "public_url": "https://auth.example.com",
  "providers": [{"id": "corp", "type": "oidc", "issuer": "https://idp.example.com", "client_id": "c", "client_secret_env": "SECRET"}],
  "apps": [
    {"id": "a", "hosts": ["a.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://a.example.com"], "mtls": {"format": "der", "header": "X Cert"}}},
    {"id": "b", "hosts": ["b.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://b.example.com"], "mtls": {"required": true}}},
    {"id": "c", "hosts": ["c.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://c.example.com"], "mtls": {"format": "rfc9440", "header": "authorization"}}},
    {"id": "d", "hosts": ["d.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"audiences": ["https://d.example.com"], "mtls": {"format": "xfcc", "header": "DPoP"}}},
    {"id": "e", "hosts": ["e.example.com"], "providers": ["corp"], "allow": {"any_user": true},
     "bearer": {"mtls": {"format": "rfc9440"}}}
  ]
}`
	expect(t, checkDoc(t, doc),
		want{"$.apps[0].bearer.mtls.format", SeverityError, `"der" is not a certificate format`},
		want{"$.apps[0].bearer.mtls.header", SeverityError, "not an HTTP header name"},
		want{"$.apps[1].bearer.mtls.format", SeverityError, "is required"},
		want{"$.apps[2].bearer.mtls.header", SeverityError, "carries something else"},
		want{"$.apps[3].bearer.mtls.header", SeverityError, "carries something else"},
		want{"$.apps[4].bearer.mtls", SeverityWarning, "has no effect without bearer.audiences"},
	)
}
