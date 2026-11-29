package oidc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
)

const apiAudience = "https://api.example"

func accessClaims(op *testOP) map[string]any {
	now := op.clk.now().Unix()
	return map[string]any{"iss": op.srv.URL, "aud": apiAudience, "sub": "alice", "client_id": "svc",
		"jti": "t-1", "iat": now, "exp": now + 300, "scope": "docs:read docs:write",
		"email": "Alice@Example.com", "groups": []string{"eng"}, "dept": "rd"}
}

func accessToken(t testing.TB, claims map[string]any) string {
	return token(t, "RS256", opKey, testKid, map[string]any{"typ": "at+jwt"}, claims)
}

func TestVerifyAccessToken(t *testing.T) {
	op := newOP(t)
	p := op.provider(t, func(c *Config) { c.Claims = []string{"dept"} })
	ctx := context.Background()
	c := accessClaims(op)
	c["auth_time"] = op.clk.now().Unix() - 60
	c["acr"] = "mfa"
	at, err := p.VerifyAccessToken(ctx, accessToken(t, c), AccessOptions{Audiences: []string{"https://x", apiAudience}})
	if err != nil {
		t.Fatal(err)
	}
	id := at.Identity
	if !id.Token || id.Provider != "corp" || id.Subject != "alice" || id.ClientID != "svc" || id.Email != "alice@example.com" ||
		strings.Join(id.Groups, ",") != "eng" || strings.Join(id.Scopes, " ") != "docs:read docs:write" ||
		strings.Join(id.Audiences, ",") != apiAudience || strings.Join(id.Claims["dept"], ",") != "rd" {
		t.Fatalf("identity %+v", id)
	}
	if at.Auth.ACR != "mfa" || at.Auth.Time.Unix() != op.clk.now().Unix()-60 || at.Expiry.Unix() != op.clk.now().Unix()+300 {
		t.Fatalf("auth %+v expiry %v", at.Auth, at.Expiry)
	}
	if p.Issuer() != op.srv.URL {
		t.Fatal("Issuer")
	}
	// No scope claim is an empty scope list, never nil, so a token
	// identity always reads as one.
	delete(c, "scope")
	at, err = p.VerifyAccessToken(ctx, accessToken(t, c), AccessOptions{Audiences: []string{apiAudience}})
	if err != nil || at.Identity.Scopes == nil || len(at.Identity.Scopes) != 0 {
		t.Fatalf("no scope: %+v %v", at, err)
	}
}

func TestVerifyAccessTokenRefusals(t *testing.T) {
	op := newOP(t)
	p := op.provider(t, nil)
	ctx := context.Background()
	o := AccessOptions{Audiences: []string{apiAudience}}
	with := func(k string, v any) map[string]any { m := accessClaims(op); m[k] = v; return m }
	idToken := accessClaims(op)
	idToken["aud"], idToken["nonce"] = "client", "n"
	now := op.clk.now().Unix()
	cases := []struct {
		name, token, reason string
	}{
		{"opaque token", "2YotnFZFEjr1zCsicMWpAA", ReasonAccessTokenPrefix + jose.ReasonMalformedToken},
		{"ID token", token(t, "RS256", opKey, testKid, nil, idToken), ReasonAccessTokenPrefix + jose.ReasonTokenType},
		{"other API", accessToken(t, with("aud", "https://other.example")), ReasonAccessTokenPrefix + jose.ReasonAudience},
		{"other issuer", accessToken(t, with("iss", "https://evil.example")), ReasonAccessTokenPrefix + jose.ReasonIssuer},
		{"wrong key", token(t, "RS256", otherKey, testKid, map[string]any{"typ": "at+jwt"}, accessClaims(op)), ReasonAccessTokenPrefix + jose.ReasonSignature},
		{"ES256 not configured", token(t, "PS384", opKey, testKid, map[string]any{"typ": "at+jwt"}, accessClaims(op)), ReasonAccessTokenPrefix + jose.ReasonAlgorithm},
		{"unknown kid", token(t, "RS256", opKey, "k9", map[string]any{"typ": "at+jwt"}, accessClaims(op)), ReasonUnknownKey},
		{"lives two days", accessToken(t, with("exp", now+48*3600)), ReasonAccessTokenPrefix + jose.ReasonLifetime},
		{"sub with a newline", accessToken(t, with("sub", "a\nb")), ReasonAccessTokenPrefix + jose.ReasonMalformed},
		{"long client_id", accessToken(t, with("client_id", strings.Repeat("c", 300))), ReasonAccessTokenPrefix + jose.ReasonMalformed},
		{"bad groups", accessToken(t, with("groups", 5)), ReasonAccessTokenPrefix + jose.ReasonMalformed},
		{"bad acr", accessToken(t, with("acr", 5)), ReasonAccessTokenPrefix + jose.ReasonMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			at, err := p.VerifyAccessToken(ctx, c.token, o)
			var oe *Error
			if err == nil || !errors.As(err, &oe) || oe.Reason != c.reason {
				t.Fatalf("got %+v %v, want %s", at, err, c.reason)
			}
		})
	}
	// MaxLifetime overrides the default.
	short := AccessOptions{Audiences: o.Audiences, MaxLifetime: time.Minute}
	var oe *Error
	if _, err := p.VerifyAccessToken(ctx, accessToken(t, accessClaims(op)), short); !errors.As(err, &oe) ||
		oe.Reason != ReasonAccessTokenPrefix+jose.ReasonLifetime {
		t.Fatalf("short lifetime: %v", err)
	}
}

// A JWKS outage is reported as one, not as a bad token, so the caller can
// answer 503 rather than 401.
func TestVerifyAccessTokenJWKSDown(t *testing.T) {
	op := newOP(t)
	op.set(func(op *testOP) { op.jwksStatus = 500 })
	p := op.provider(t, nil)
	_, err := p.VerifyAccessToken(context.Background(), accessToken(t, accessClaims(op)), AccessOptions{Audiences: []string{apiAudience}})
	var oe *Error
	if !errors.As(err, &oe) || oe.Reason != ReasonJWKS {
		t.Fatalf("got %v", err)
	}
	// Once the keys are back, a token is accepted after the refetch
	// interval; a refused algorithm never triggers a fetch.
	op.set(func(op *testOP) { op.jwksStatus = 200 })
	op.clk.add(2 * time.Minute)
	fetches := p.KeyFetches()
	tok := token(t, "HS256", []byte("x"), testKid, map[string]any{"typ": "at+jwt"}, accessClaims(op))
	if _, err := p.VerifyAccessToken(context.Background(), tok, AccessOptions{Audiences: []string{apiAudience}}); err == nil {
		t.Fatal("HS256 accepted")
	}
	if p.KeyFetches() != fetches {
		t.Fatal("a refused algorithm fetched keys")
	}
	if _, err := p.VerifyAccessToken(context.Background(), accessToken(t, accessClaims(op)), AccessOptions{Audiences: []string{apiAudience}}); err != nil {
		t.Fatal(err)
	}
}
