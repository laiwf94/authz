package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/enginetest"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/jose"
)

const (
	apiAudience   = "https://api.example.com"
	otherAudience = "https://other-api.example.com"
)

// bearerRules makes whoami an API as well as a browser app: it takes
// tokens for two audiences, lets the eng group in, has a public status
// page, documents that tokens read with docs:read and write with
// docs:write for the main audience, and an admin area that needs a
// sign-in from the last fifteen minutes.
func bearerRules(cfg map[string]any) {
	app := cfg["apps"].([]any)[0].(map[string]any)
	app["bearer"] = map[string]any{"audiences": []string{apiAudience, otherAudience}}
	app["allow"] = map[string]any{"groups": []string{"eng"}}
	app["public"] = []string{"/status"}
	app["paths"] = []any{
		map[string]any{"path": "/docs", "methods": []string{"GET"}, "allow": map[string]any{"scopes": []string{"docs:read"}}},
		map[string]any{"path": "/docs", "methods": []string{"PUT"},
			"allow": map[string]any{"groups": []string{"eng"}, "scopes": []string{"docs:write", "docs:read"}, "audiences": []string{apiAudience}}},
		map[string]any{"path": "/admin", "allow": map[string]any{"groups": []string{"eng"}},
			"step_up": map[string]any{"max_age": "15m"}},
	}
}

func bearerHarness(t *testing.T) *harness {
	t.Helper()
	return newHarness(t, harnessOpts{cfgMutate: bearerRules, adminToken: strings.Repeat("t", 32)})
}

// accessClaims are the claims of a good token for sub: the main audience,
// docs:read, the eng group and a sign-in a minute ago.
func (h *harness) accessClaims(sub string) map[string]any {
	now := h.clk.Now()
	jti := make([]byte, 8)
	rand.Read(jti)
	return map[string]any{"iss": h.idp.Issuer(), "sub": sub, "aud": apiAudience, "client_id": "reports-cli",
		"jti": hex.EncodeToString(jti), "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"scope": "docs:read", "groups": []string{"eng"}, "email": sub + "@example.com",
		"auth_time": now.Add(-time.Minute).Unix()}
}

// accessToken signs claims as the IdP would sign an RFC 9068 token;
// change edits a copy of sub's good claims first.
func (h *harness) accessToken(sub string, change func(map[string]any)) string {
	h.t.Helper()
	c := h.accessClaims(sub)
	if change != nil {
		change(c)
	}
	tok, err := h.idp.SignJWTType("at+jwt", c)
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

// bearerAuth calls forward-auth for method and path with these
// Authorization headers, as an API client behind nginx would, and returns
// the answer and its body.
func (h *harness) bearerAuth(method, path string, authz ...string) (*http.Response, string) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.public+"/auth?redirect=1", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", h.host)
	req.Header.Set("X-Forwarded-Uri", path)
	req.Header.Set("X-Forwarded-Method", method)
	req.Header.Set("Accept", "application/json")
	for _, a := range authz {
		req.Header.Add("Authorization", a)
	}
	resp, err := h.noRedirect().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// upstreamPayload decodes the claims of the X-Auth-Token an answer carries.
func upstreamPayload(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("upstream token %q", tok)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestBearerAllowed: a valid token for the eng group gets the identity
// headers a session's user gets, and an upstream token, verifiable with
// the gateway's JWKS, that names its client and scopes instead of a
// session and outlives neither the token nor the upstream lifetime. A
// token presented again gets the same upstream token.
func TestBearerAllowed(t *testing.T) {
	h := bearerHarness(t)
	tok := h.accessToken("alice", func(c map[string]any) { c["scope"] = "docs:read openid" })
	resp, body := h.bearerAuth("GET", "/reports", "Bearer "+tok)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s\nlogs:\n%s", resp.StatusCode, body, h.logs.String())
	}
	if resp.Header.Get(HeaderUser) != "alice" || resp.Header.Get(HeaderEmail) != "alice@example.com" ||
		resp.Header.Get(HeaderGroups) != "eng" || resp.Header.Get(HeaderProvider) != "corp" {
		t.Fatalf("identity headers %v", resp.Header)
	}
	up := resp.Header.Get(HeaderToken)
	ut, err := jose.Parse(up)
	if err != nil {
		t.Fatal(err)
	}
	if err := ut.Verify(jose.Key{ID: ut.Header.Kid, Public: h.signer.Public()}, []string{"ES256"}); err != nil {
		t.Fatalf("upstream token does not verify with the gateway's key: %v", err)
	}
	c := upstreamPayload(t, up)
	if c["sub"] != "alice" || c["client_id"] != "reports-cli" || c["scope"] != "docs:read openid" || c["aud"] != "whoami" ||
		c["idp"] != "corp" || c["iss"] != h.public {
		t.Fatalf("upstream claims %v", c)
	}
	if _, ok := c["sid"]; ok {
		t.Fatalf("a token caller's upstream token names a session: %v", c)
	}
	if exp := int64(c["exp"].(float64)); exp > h.clk.Now().Add(10*time.Minute).Unix() {
		t.Fatalf("upstream token outlives the access token: exp %d", exp)
	}
	// The scheme is case-insensitive, and the same token reuses its
	// upstream token.
	resp2, _ := h.bearerAuth("GET", "/reports", "bearer "+tok)
	if resp2.StatusCode != http.StatusOK || resp2.Header.Get(HeaderToken) != up {
		t.Fatalf("again: %d, same upstream token %v", resp2.StatusCode, resp2.Header.Get(HeaderToken) == up)
	}
	// A short-lived access token bounds the upstream token.
	short := h.accessToken("alice", func(c map[string]any) { c["exp"] = h.clk.Now().Add(20 * time.Second).Unix() })
	resp3, _ := h.bearerAuth("GET", "/reports", "Bearer "+short)
	if exp := int64(upstreamPayload(t, resp3.Header.Get(HeaderToken))["exp"].(float64)); exp != h.clk.Now().Add(20*time.Second).Unix() {
		t.Fatalf("upstream exp %d, want the access token's", exp)
	}
	if m := allMetrics(h); !strings.Contains(m, `wicket_bearer_tokens_total{result="valid"} 3`) ||
		!strings.Contains(m, `wicket_auth_decisions_total{decision="allowed"} 3`) {
		t.Fatalf("metrics:\n%s", m)
	}
}

// TestBearerRefusals: every token forward-auth cannot accept gets a 401
// invalid_token (or invalid_request) challenge naming its reason, is
// counted by that reason, is never redirected to a login page even with
// ?redirect=1, and is logged without the token.
func TestBearerRefusals(t *testing.T) {
	h := bearerHarness(t)
	other, err := fakeidp.New(fakeidp.Config{Issuer: h.idp.Issuer(), Now: h.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := other.SignJWTType("at+jwt", h.accessClaims("alice")) // the right kid, another key
	idToken, _ := h.idp.SignJWT(h.accessClaims("alice"))
	none := func() string {
		hb, _ := json.Marshal(map[string]string{"alg": "none", "typ": "at+jwt"})
		pb, _ := json.Marshal(h.accessClaims("alice"))
		return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb) + "."
	}()
	at := func(change func(map[string]any)) string { return h.accessToken("alice", change) }
	cases := []struct {
		name   string
		authz  []string
		reason string
	}{
		{"empty credential", []string{"Bearer "}, ReasonBearerRequest},
		{"two credentials", []string{"Bearer " + at(nil) + " x"}, ReasonBearerRequest},
		{"two headers", []string{"Bearer " + at(nil), "Bearer " + at(nil)}, ReasonBearerRequest},
		{"a bearer and a basic header", []string{"Basic YTpi", "Bearer " + at(nil)}, ReasonBearerRequest},
		{"bad characters", []string{"Bearer a<b"}, ReasonBearerRequest},
		{"opaque", []string{"Bearer 2YotnFZFEjr1zCsicMWpAA"}, oidc.ReasonAccessTokenPrefix + jose.ReasonMalformedToken},
		{"unknown issuer", []string{"Bearer " + at(func(c map[string]any) { c["iss"] = "https://evil.example" })}, ReasonBearerIssuer},
		{"ID token", []string{"Bearer " + idToken}, oidc.ReasonAccessTokenPrefix + jose.ReasonTokenType},
		{"alg none", []string{"Bearer " + none}, oidc.ReasonAccessTokenPrefix + jose.ReasonAlgorithm},
		{"forged signature", []string{"Bearer " + forged}, oidc.ReasonAccessTokenPrefix + jose.ReasonSignature},
		{"another API", []string{"Bearer " + at(func(c map[string]any) { c["aud"] = "https://payroll.example.com" })}, oidc.ReasonAccessTokenPrefix + jose.ReasonAudience},
		{"expired", []string{"Bearer " + at(func(c map[string]any) {
			c["iat"] = h.clk.Now().Add(-time.Hour).Unix()
			c["exp"] = h.clk.Now().Add(-10 * time.Minute).Unix()
		})}, oidc.ReasonAccessTokenPrefix + jose.ReasonExpired},
		{"lives two days", []string{"Bearer " + at(func(c map[string]any) { c["exp"] = h.clk.Now().Add(48 * time.Hour).Unix() })}, oidc.ReasonAccessTokenPrefix + jose.ReasonLifetime},
		{"no client_id", []string{"Bearer " + at(func(c map[string]any) { delete(c, "client_id") })}, oidc.ReasonAccessTokenPrefix + jose.ReasonMissing},
		{"DPoP-bound", []string{"Bearer " + at(func(c map[string]any) {
			c["cnf"] = map[string]string{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
		})}, ReasonBearerBound},
		{"certificate-bound", []string{"Bearer " + at(func(c map[string]any) {
			c["cnf"] = map[string]string{"x5t#S256": certThumbprint}
		})}, ReasonBearerBound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logsBefore := len(h.logs.String())
			resp, body := h.bearerAuth("GET", "/reports", c.authz...)
			wa := resp.Header.Get("WWW-Authenticate")
			if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(HeaderRedirect) != "" || resp.Header.Get(HeaderUser) != "" ||
				!strings.HasPrefix(wa, `Bearer realm="wicket", error="`) || !strings.Contains(body, `"unauthenticated"`) {
				t.Fatalf("%d %s\nWWW-Authenticate: %s", resp.StatusCode, body, wa)
			}
			code := "invalid_token"
			if c.reason == ReasonBearerRequest {
				code = "invalid_request"
			}
			if !strings.Contains(wa, `error="`+code+`"`) {
				t.Fatalf("challenge %s, want %s", wa, code)
			}
			logged := h.logs.String()[logsBefore:]
			if c.reason != "" {
				if c.reason != ReasonBearerRequest && !strings.Contains(wa, c.reason) {
					t.Fatalf("challenge %s does not name %s", wa, c.reason)
				}
				if !strings.Contains(logged, `"reason":"`+c.reason+`"`) {
					t.Fatalf("no log line with reason %s:\n%s", c.reason, logged)
				}
				if !strings.Contains(allMetrics(h), `wicket_bearer_tokens_total{result="`+c.reason+`"}`) {
					t.Fatalf("%s not counted", c.reason)
				}
			}
			for _, a := range c.authz {
				if tok := strings.TrimSpace(strings.TrimPrefix(a, "Bearer ")); len(tok) > 20 && strings.Contains(logged, tok) {
					t.Fatalf("the token was logged:\n%s", logged)
				}
			}
		})
	}
}

// TestBearerDecisions: a verified token is decided by the path rules as a
// session is, and each refusal is the Bearer answer RFC 6750 and RFC 9470
// give: 403 insufficient_scope naming the rule's scopes, 403 without a
// challenge for a rule that refuses the user, 401
// insufficient_user_authentication with max_age for a sign-in too old;
// each 403 is audited with the token's client.
func TestBearerDecisions(t *testing.T) {
	h := bearerHarness(t)
	path, _ := withAudit(t, h)
	at := func(sub string, change func(map[string]any)) string { return "Bearer " + h.accessToken(sub, change) }
	write := func(c map[string]any) { c["scope"] = "docs:read docs:write" }
	cases := []struct {
		name, method, path, authz string
		status                    int
		reason, challenge         string
	}{
		{"read docs", "GET", "/docs/plan", at("alice", nil), 200, "", ""},
		{"read docs outside eng", "GET", "/docs/plan", at("carol", func(c map[string]any) { c["groups"] = []string{"sales"} }), 200, "", ""},
		{"read docs without the scope", "GET", "/docs/plan", at("alice", func(c map[string]any) { c["scope"] = "openid" }), 403,
			policy.DeniedScope, `Bearer realm="wicket", error="insufficient_scope", error_description="the access token lacks a scope this request needs", scope="docs:read"`},
		{"write docs", "PUT", "/docs/plan", at("alice", write), 200, "", ""},
		{"write docs with read only", "PUT", "/docs/plan", at("alice", nil), 403, policy.DeniedScope, `scope="docs:write docs:read"`},
		{"write docs for the other audience", "PUT", "/docs/plan", at("alice", func(c map[string]any) {
			write(c)
			c["aud"] = otherAudience
		}), 403, policy.DeniedAudience, ""},
		{"write docs outside eng", "PUT", "/docs/plan", at("carol", func(c map[string]any) {
			write(c)
			c["groups"] = []string{"sales"}
		}), 403, policy.DeniedNoMatch, ""},
		{"app outside eng", "GET", "/reports", at("carol", func(c map[string]any) { c["groups"] = []string{"sales"} }), 403, policy.DeniedNoMatch, ""},
		{"admin, fresh sign-in", "GET", "/admin", at("alice", nil), 200, "", ""},
		{"admin, old sign-in", "GET", "/admin", at("alice", func(c map[string]any) { c["auth_time"] = h.clk.Now().Add(-time.Hour).Unix() }), 401,
			policy.StepUpMaxAge, `Bearer realm="wicket", error="insufficient_user_authentication", error_description="a more recent or stronger sign-in is required", max_age="900"`},
		{"admin, no auth_time", "GET", "/admin", at("alice", func(c map[string]any) { delete(c, "auth_time") }), 401, "", `max_age="900"`},
		{"public, no token", "GET", "/status", "", 200, "", ""},
		{"public, bad token", "GET", "/status", "Bearer 2YotnFZFEjr1zCsicMWpAA", 200, "", ""},
		{"public, good token", "GET", "/status", at("alice", nil), 200, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var authz []string
			if c.authz != "" {
				authz = []string{c.authz}
			}
			resp, body := h.bearerAuth(c.method, c.path, authz...)
			wa := resp.Header.Get("WWW-Authenticate")
			if resp.StatusCode != c.status || !strings.Contains(wa, c.challenge) || (c.challenge == "" && wa != "") {
				t.Fatalf("%d %s\nWWW-Authenticate: %s\nlogs:\n%s", resp.StatusCode, body, wa, h.logs.String())
			}
			if resp.Header.Get(HeaderRedirect) != "" {
				t.Fatal("a token caller was sent to sign in")
			}
			wantUser := c.status == 200 && !(c.path == "/status" && !strings.HasPrefix(c.authz, "Bearer ey"))
			if got := resp.Header.Get(HeaderUser) != ""; got != wantUser {
				t.Fatalf("identity headers %v, want %v", resp.Header, wantUser)
			}
		})
	}
	var denied []string
	for _, r := range byEvent(readAudit(t, path), audit.EventAccessDenied) {
		var d audit.AccessDenied
		json.Unmarshal(r.Data, &d)
		if d.ClientID != "reports-cli" || d.Provider != "corp" || d.App != "whoami" || d.Session != "" || r.Actor == "" {
			t.Fatalf("access denied record %+v %s", r.Envelope, r.Data)
		}
		denied = append(denied, d.Reason)
	}
	slices.Sort(denied)
	want := []string{policy.DeniedScope, policy.DeniedScope, policy.DeniedNoMatch, policy.DeniedNoMatch, policy.DeniedAudience}
	slices.Sort(want)
	if !slices.Equal(denied, want) {
		t.Fatalf("audited %v, want %v", denied, want)
	}
}

// TestBearerSessionsUnchanged: on an app that takes tokens, a browser
// without credentials is still sent to sign in, and learns it may send a
// token instead; a session is decided as before; a request carrying both
// is decided for its token alone. An app without bearer.audiences reads
// no Authorization header.
func TestBearerSessionsUnchanged(t *testing.T) {
	h := bearerHarness(t)
	anon := h.browser()
	resp := anon.auth("/reports", nil)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(HeaderRedirect) == "" ||
		!slices.Equal(resp.Header.Values("WWW-Authenticate"), []string{`Cookie realm="wicket"`, `Bearer realm="wicket"`,
			`DPoP realm="wicket", algs="RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 EdDSA"`}) {
		t.Fatalf("anonymous: %d %v", resp.StatusCode, resp.Header)
	}
	alice := h.browser()
	alice.loginOIDC("alice", "alice-pass", "")
	if resp := alice.auth("/reports", nil); resp.StatusCode != 200 || upstreamPayload(t, resp.Header.Get(HeaderToken))["sid"] == nil {
		t.Fatalf("alice's session: %d", resp.StatusCode)
	}
	// alice's session does not rescue a bad token, nor lend a token its
	// identity.
	if resp := alice.auth("/reports", http.Header{"Authorization": {"Bearer 2YotnFZFEjr1zCsicMWpAA"}}); resp.StatusCode != 401 {
		t.Fatalf("session with a bad token: %d", resp.StatusCode)
	}
	carol := h.accessToken("carol", func(c map[string]any) { c["groups"] = []string{"sales"} })
	if resp := alice.auth("/reports", http.Header{"Authorization": {"Bearer " + carol}}); resp.StatusCode != 403 {
		t.Fatalf("session with carol's token: %d", resp.StatusCode)
	}
	// Another scheme is not a token: the session decides.
	if resp := alice.auth("/reports", http.Header{"Authorization": {"Basic YTpi"}}); resp.StatusCode != 200 {
		t.Fatalf("session with basic credentials: %d", resp.StatusCode)
	}

	plain := newHarness(t, harnessOpts{})
	tok := plain.accessToken("alice", nil)
	resp, _ = plain.bearerAuth("GET", "/", "Bearer "+tok)
	if resp.StatusCode != http.StatusUnauthorized || !slices.Equal(resp.Header.Values("WWW-Authenticate"), []string{`Cookie realm="wicket"`}) {
		t.Fatalf("app without bearer: %d %v", resp.StatusCode, resp.Header)
	}
	if strings.Contains(allMetrics(plain), "wicket_bearer_tokens_total") {
		t.Fatal("an app without bearer counted a token")
	}
}

// TestBearerJWKSOutage: when the provider's keys cannot be fetched, a
// token is answered 503, not refused as invalid, so a client retries
// rather than throwing its token away.
func TestBearerJWKSOutage(t *testing.T) {
	h := bearerHarness(t)
	tok := h.accessToken("alice", nil)
	h.idpSrv.Close()
	resp, body := h.bearerAuth("GET", "/reports", "Bearer "+tok)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("WWW-Authenticate") != "" || !strings.Contains(body, `"unavailable"`) {
		t.Fatalf("%d %s %v", resp.StatusCode, body, resp.Header)
	}
	if m := allMetrics(h); !strings.Contains(m, `wicket_auth_decisions_total{decision="unavailable"} 1`) ||
		!regexp.MustCompile(`wicket_bearer_tokens_total\{result="(jwks_failed|discovery_failed)"\} 1`).MatchString(m) {
		t.Fatalf("metrics:\n%s", m)
	}
	if !strings.Contains(h.logs.String(), "access token keys unavailable") {
		t.Fatalf("logs:\n%s", h.logs.String())
	}
}

// TestBearerRelationshipCheck: a relationship rule asks the engine about
// the token's subject as it would about a session's user, keeping no
// consistency token, and an engine that cannot answer is a 503.
func TestBearerRelationshipCheck(t *testing.T) {
	h := newHarness(t, harnessOpts{cfgMutate: func(cfg map[string]any) {
		bearerRules(cfg)
		app := cfg["apps"].([]any)[0].(map[string]any)
		app["paths"] = append(app["paths"].([]any), map[string]any{"path": "/notes/{id}",
			"check": map[string]any{"resource": "doc:{path.id}", "permission": "view"}})
	}})
	eng := enginetest.NewLocal(t, docsSchema, engine.Options{}, "doc:plan#viewer@user:alice")
	var engErr error
	h.srv.opts.Engine = func(context.Context) (engine.Engine, error) { return eng, engErr }
	tok := "Bearer " + h.accessToken("alice", nil)
	if resp, body := h.bearerAuth("GET", "/notes/plan", tok); resp.StatusCode != 200 {
		t.Fatalf("plan: %d %s", resp.StatusCode, body)
	}
	if resp, body := h.bearerAuth("GET", "/notes/spec", tok); resp.StatusCode != 403 || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("spec: %d %s", resp.StatusCode, body)
	}
	engErr = errors.New("engine down")
	resp, body := h.bearerAuth("GET", "/notes/plan", tok)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, `"unavailable"`) ||
		!strings.Contains(h.logs.String(), "engine down") {
		t.Fatalf("engine down: %d %s", resp.StatusCode, body)
	}
	if m := allMetrics(h); !strings.Contains(m, `wicket_relationship_checks_total{result="allowed"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}
}

// TestBearerCredential: the Authorization header parser.
func TestBearerCredential(t *testing.T) {
	for _, c := range []struct {
		vals         []string
		tok          string
		present, bad bool
	}{
		{nil, "", false, false},
		{[]string{"Basic YTpi"}, "", false, false},
		{[]string{"Basic YTpi", "Digest x"}, "", false, false},
		{[]string{"DPoP abc"}, "", false, false},
		{[]string{"Bearer abc"}, "abc", true, false},
		{[]string{"BEARER  a-b.c_d~e+f/g=="}, "a-b.c_d~e+f/g==", true, false},
		{[]string{"Bearer"}, "", true, true},
		{[]string{"Bearer ="}, "", true, true},
		{[]string{"Bearer a=b"}, "", true, true},
		{[]string{"Bearer a b"}, "", true, true},
		{[]string{"Bearer " + strings.Repeat("a", maxBearerCredential+1)}, "", true, true},
		{[]string{"Bearer a", "Basic YTpi"}, "", true, true},
	} {
		r, _ := http.NewRequest("GET", "/", nil)
		for _, v := range c.vals {
			r.Header.Add("Authorization", v)
		}
		tok, present, bad := bearerCredential(r)
		if tok != c.tok || present != c.present || bad != c.bad {
			t.Errorf("%q: %q %v %v, want %q %v %v", c.vals, tok, present, bad, c.tok, c.present, c.bad)
		}
	}
}

// TestExplainAgreesWithForwardAuthForTokens: POST /admin/explain with an
// access_token answers what forward-auth answers that token, status and
// challenge, changing no metric; an identity marked as a token is decided
// as one; and an access token on an app that takes none is no credential.
func TestExplainAgreesWithForwardAuthForTokens(t *testing.T) {
	h := bearerHarness(t)
	tokens := map[string]string{
		"good":      h.accessToken("alice", nil),
		"writer":    h.accessToken("alice", func(c map[string]any) { c["scope"] = "docs:read docs:write" }),
		"no scope":  h.accessToken("alice", func(c map[string]any) { c["scope"] = "openid" }),
		"sales":     h.accessToken("carol", func(c map[string]any) { c["groups"] = []string{"sales"} }),
		"old":       h.accessToken("alice", func(c map[string]any) { c["auth_time"] = h.clk.Now().Add(-time.Hour).Unix() }),
		"other aud": h.accessToken("alice", func(c map[string]any) { c["aud"] = otherAudience; c["scope"] = "docs:read docs:write" }),
		"wrong aud": h.accessToken("alice", func(c map[string]any) { c["aud"] = "https://payroll.example.com" }),
		"bound": h.accessToken("alice", func(c map[string]any) {
			c["cnf"] = map[string]string{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
		}),
		"opaque":     "2YotnFZFEjr1zCsicMWpAA",
		"bad syntax": "a<b",
	}
	reqs := []struct{ method, path string }{{"GET", "/reports"}, {"GET", "/docs/plan"}, {"PUT", "/docs/plan"}, {"GET", "/admin"}, {"GET", "/status"}}
	seen := map[string]bool{}
	for name, tok := range tokens {
		for _, r := range reqs {
			before := decisionMetrics(h) + bearerMetrics(h)
			body, _ := json.Marshal(map[string]string{"url": "https://" + h.host + r.path, "method": r.method, "access_token": tok})
			code, out, raw := h.explainCall(string(body))
			if code != 200 {
				t.Fatalf("%s: %d %s", body, code, raw)
			}
			if decisionMetrics(h)+bearerMetrics(h) != before {
				t.Fatalf("%s %s %s: explaining counted", name, r.method, r.path)
			}
			resp, _ := h.bearerAuth(r.method, r.path, "Bearer "+tok)
			if resp.StatusCode != out.Status || resp.Header.Get("WWW-Authenticate") != out.Challenge {
				t.Errorf("%s %s %s: forward-auth %d %q, explain %d %q (%s %s)", name, r.method, r.path, resp.StatusCode,
					resp.Header.Get("WWW-Authenticate"), out.Status, out.Challenge, out.Decision, out.Reason)
			}
			if out.Status == 200 && r.path != "/status" && (out.Identity == nil || !out.Identity.Token || out.Identity.ClientID != "reports-cli") {
				t.Errorf("%s: explained identity %+v", name, out.Identity)
			}
			seen[out.Decision] = true
		}
	}
	for _, d := range []string{"allowed", "public", "forbidden", "unauthenticated", "step_up"} {
		if !seen[d] {
			t.Errorf("no %s answer compared", d)
		}
	}

	// An identity that says it is a token is decided as one.
	id := `{"url":"https://` + h.host + `/docs/plan","method":"PUT","identity":{"provider":"corp","sub":"alice","groups":["eng"],` +
		`"token":true,"client_id":"reports-cli","scopes":["docs:read"],"audiences":["` + apiAudience + `"]}}`
	if _, out, raw := h.explainCall(id); out.Status != 403 || out.Reason != policy.DeniedScope || !strings.Contains(out.Challenge, `scope="docs:write docs:read"`) {
		t.Fatalf("token identity: %s", raw)
	}
	for _, bad := range []string{
		`"identity":{"provider":"corp","sub":"alice","scopes":["docs:read"]}`,
		`"identity":{"provider":"corp","sub":"alice","token":true}`,
		`"identity":{"provider":"corp","sub":"alice","token":true,"client_id":"c","scopes":["a b"]}`,
		`"identity":{"provider":"corp","sub":"alice","token":true,"client_id":"c","audiences":[""]}`,
		`"identity":{"provider":"corp","sub":"alice"},"access_token":"abc"`,
		`"session":"` + strings.Repeat("a", 32) + `","access_token":"abc"`,
		`"access_token":"` + strings.Repeat("a", maxBearerCredential+1) + `"`,
	} {
		if code, _, raw := h.explainCall(`{"url":"https://` + h.host + `/","` + bad[1:] + `}`); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, code, raw)
		}
	}
	// The open app takes no tokens: the token is no credential there.
	body, _ := json.Marshal(map[string]string{"url": "https://open.example.com/", "access_token": tokens["good"]})
	if _, out, raw := h.explainCall(string(body)); out.Status != 401 || out.LoginURL == "" || out.Challenge != "" {
		t.Fatalf("open app: %s", raw)
	}
}

// certThumbprint is a well-formed x5t#S256 (RFC 8705 section 3.1).
var certThumbprint = func() string {
	sum := sha256.Sum256([]byte("a client certificate"))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}()

// allMetrics is the gateway's metrics, read without the admin token.
func allMetrics(h *harness) string {
	var buf bytes.Buffer
	if err := h.srv.m.Write(&buf); err != nil {
		h.t.Fatal(err)
	}
	return buf.String()
}

func bearerMetrics(h *harness) string {
	var out []string
	for _, l := range strings.Split(allMetrics(h), "\n") {
		if strings.HasPrefix(l, "wicket_bearer_tokens_total") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// FuzzBearerCredential: whatever Authorization headers arrive, the parser
// returns a token only when there is exactly one header, in the Bearer
// scheme, whose credential is one well-formed b64token; and a token it
// returns is never empty, never holds a space and fits in a JWS.
func FuzzBearerCredential(f *testing.F) {
	for _, s := range []string{"Bearer abc", "bearer  a.b.c", "Basic YTpi", "Bearer", "Bearer a b", "Bearer ===", "DPoP x\nBearer y"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, _ := http.NewRequest("GET", "/", nil)
		vals := strings.Split(s, "\n")
		for _, v := range vals {
			r.Header.Add("Authorization", v)
		}
		tok, present, bad := bearerCredential(r)
		if tok != "" && (!present || bad) {
			t.Fatalf("%q: token %q with present %v bad %v", s, tok, present, bad)
		}
		if !present || bad {
			return
		}
		if len(vals) != 1 || tok == "" || strings.ContainsAny(tok, " \t") || len(tok) > maxBearerCredential || !isB64Token(tok) {
			t.Fatalf("%q: accepted %q", s, tok)
		}
		if scheme, rest, _ := strings.Cut(s, " "); !strings.EqualFold(scheme, "Bearer") || strings.TrimLeft(rest, " ") != tok {
			t.Fatalf("%q: token %q is not the header's credential", s, tok)
		}
	})
}
