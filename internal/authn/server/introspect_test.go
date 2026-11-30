package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// introspectRules are bearerRules with the corp provider asked about
// every token that is not an RFC 9068 JWT, at the IdP's /introspect, its
// answers cached for 30 seconds and its inactive ones for 5.
func introspectRules(cfg map[string]any) {
	bearerRules(cfg)
	corp := cfg["providers"].([]any)[0].(map[string]any)
	corp["introspection"] = map[string]any{"endpoint": corp["issuer"].(string) + "/introspect",
		"cache_ttl": "30s", "negative_ttl": "5s"}
	app := cfg["apps"].([]any)[0].(map[string]any)
	app["bearer"].(map[string]any)["introspect"] = "corp"
}

func introspectHarness(t *testing.T) *harness {
	t.Helper()
	return newHarness(t, harnessOpts{cfgMutate: introspectRules, adminToken: strings.Repeat("t", 32)})
}

// opaqueToken registers sub's good claims, changed by change, as an
// opaque token at the IdP.
func (h *harness) opaqueToken(sub string, change func(map[string]any)) string {
	c := h.accessClaims(sub)
	delete(c, "jti")
	if change != nil {
		change(c)
	}
	return h.idp.IssueOpaque(c)
}

// TestBearerIntrospection: an opaque token is checked by asking the
// provider, then decided and answered as a JWT access token is: identity
// headers and an upstream token that does not outlive it, a scope refusal
// with its challenge. Presented again it is answered from the cache; an
// RFC 9068 JWT is still verified with the provider's keys, and a JWT of
// another type is introspected.
func TestBearerIntrospection(t *testing.T) {
	h := introspectHarness(t)
	tok := h.opaqueToken("alice", func(c map[string]any) { c["scope"] = "docs:read openid" })
	resp, body := h.bearerAuth("GET", "/reports", "Bearer "+tok)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s\nlogs:\n%s", resp.StatusCode, body, h.logs.String())
	}
	if resp.Header.Get(HeaderUser) != "alice" || resp.Header.Get(HeaderEmail) != "alice@example.com" ||
		resp.Header.Get(HeaderGroups) != "eng" || resp.Header.Get(HeaderProvider) != "corp" {
		t.Fatalf("identity headers %v", resp.Header)
	}
	up := upstreamPayload(t, resp.Header.Get(HeaderToken))
	if up["sub"] != "alice" || up["client_id"] != "reports-cli" || up["scope"] != "docs:read openid" {
		t.Fatalf("upstream claims %v", up)
	}
	if exp := int64(up["exp"].(float64)); exp > h.clk.Now().Add(10*time.Minute).Unix() {
		t.Fatalf("upstream token outlives the access token: exp %d", exp)
	}
	// Again, and on a path that needs a scope it lacks: one call in all.
	if resp, _ := h.bearerAuth("GET", "/reports", "Bearer "+tok); resp.StatusCode != http.StatusOK {
		t.Fatalf("again: %d", resp.StatusCode)
	}
	resp, _ = h.bearerAuth("PUT", "/docs/a", "Bearer "+tok)
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusForbidden ||
		!strings.Contains(wa, `error="insufficient_scope"`) || !strings.Contains(wa, `scope="docs:write docs:read"`) {
		t.Fatalf("PUT: %d %s", resp.StatusCode, wa)
	}
	if n := h.idp.Introspections(); n != 1 {
		t.Fatalf("%d introspections", n)
	}
	// An RFC 9068 JWT never reaches the introspection endpoint.
	if resp, _ := h.bearerAuth("GET", "/reports", "Bearer "+h.accessToken("alice", nil)); resp.StatusCode != http.StatusOK ||
		h.idp.Introspections() != 1 {
		t.Fatalf("JWT: %d, %d introspections", resp.StatusCode, h.idp.Introspections())
	}
	// A JWT of another type (as some providers issue access tokens) is
	// introspected; this IdP does not know it, so it is inactive.
	plain, err := h.idp.SignJWT(h.accessClaims("alice"))
	if err != nil {
		t.Fatal(err)
	}
	resp, _ = h.bearerAuth("GET", "/reports", "Bearer "+plain)
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusUnauthorized ||
		!strings.Contains(wa, oidc.ReasonAccessTokenPrefix+jose.ReasonInactive) || h.idp.Introspections() != 2 {
		t.Fatalf("typ JWT: %d %s", resp.StatusCode, wa)
	}
	m := allMetrics(h)
	for _, want := range []string{
		`wicket_bearer_introspections_total{source="provider"} 2`,
		`wicket_bearer_introspections_total{source="cache"} 2`,
		`wicket_bearer_tokens_total{result="valid"} 4`,
		`wicket_bearer_tokens_total{result="access_token_inactive"} 1`,
	} {
		if !strings.Contains(m, want) {
			t.Fatalf("no %s in metrics:\n%s", want, m)
		}
	}
	if strings.Contains(h.logs.String(), tok) {
		t.Fatal("the opaque token was logged")
	}
}

// TestBearerIntrospectionRevoked: a token revoked at the provider is
// accepted only while its answer is cached (cache_ttl, 30s here), and an
// answer is never reused past the token's exp.
func TestBearerIntrospectionRevoked(t *testing.T) {
	h := introspectHarness(t)
	tok := h.opaqueToken("alice", nil)
	if resp, _ := h.bearerAuth("GET", "/reports", "Bearer "+tok); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d", resp.StatusCode)
	}
	h.idp.RevokeOpaque(tok)
	h.clk.Advance(29 * time.Second)
	if resp, _ := h.bearerAuth("GET", "/reports", "Bearer "+tok); resp.StatusCode != http.StatusOK {
		t.Fatalf("inside cache_ttl: %d", resp.StatusCode)
	}
	h.clk.Advance(time.Second)
	resp, body := h.bearerAuth("GET", "/reports", "Bearer "+tok)
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusUnauthorized ||
		wa != `Bearer realm="wicket", error="invalid_token", error_description="the access token was refused: access_token_inactive"` {
		t.Fatalf("after cache_ttl: %d %s %s", resp.StatusCode, wa, body)
	}

	// Ten seconds left: cached for ten seconds, not thirty.
	short := h.opaqueToken("alice", func(c map[string]any) { c["exp"] = h.clk.Now().Add(10 * time.Second).Unix() })
	if resp, _ := h.bearerAuth("GET", "/reports", "Bearer "+short); resp.StatusCode != http.StatusOK {
		t.Fatalf("short: %d", resp.StatusCode)
	}
	n := h.idp.Introspections()
	h.clk.Advance(10 * time.Second)
	if resp, _ := h.bearerAuth("GET", "/reports", "Bearer "+short); resp.StatusCode != http.StatusUnauthorized ||
		h.idp.Introspections() != n+1 {
		t.Fatalf("past exp: %d, %d introspections", resp.StatusCode, h.idp.Introspections()-n)
	}
}

// TestBearerIntrospectionInactive: an unknown token is refused as
// inactive, and asked about again only once negative_ttl has passed.
func TestBearerIntrospectionInactive(t *testing.T) {
	h := introspectHarness(t)
	for range 3 {
		resp, _ := h.bearerAuth("GET", "/reports", "Bearer 2YotnFZFEjr1zCsicMWpAA")
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(HeaderRedirect) != "" ||
			!strings.Contains(resp.Header.Get("WWW-Authenticate"), "access_token_inactive") {
			t.Fatalf("%d %v", resp.StatusCode, resp.Header)
		}
	}
	if n := h.idp.Introspections(); n != 1 {
		t.Fatalf("%d introspections", n)
	}
	h.clk.Advance(5 * time.Second)
	h.bearerAuth("GET", "/reports", "Bearer 2YotnFZFEjr1zCsicMWpAA")
	if n := h.idp.Introspections(); n != 2 {
		t.Fatalf("after negative_ttl: %d introspections", n)
	}
	// A public path ignores a refused token, as it does a bad JWT.
	if resp, _ := h.bearerAuth("GET", "/status", "Bearer 2YotnFZFEjr1zCsicMWpAA"); resp.StatusCode != http.StatusOK ||
		resp.Header.Get(HeaderUser) != "" {
		t.Fatalf("public: %d", resp.StatusCode)
	}
}

// TestBearerIntrospectionOutage: an introspection endpoint that cannot
// answer is a 503 the client retries, not a refused token, and the
// failure is not cached: the token is accepted once it is back.
func TestBearerIntrospectionOutage(t *testing.T) {
	h := introspectHarness(t)
	tok := h.opaqueToken("alice", nil)
	h.idp.SetIntrospectionDown(true)
	resp, body := h.bearerAuth("GET", "/reports", "Bearer "+tok)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("WWW-Authenticate") != "" || !strings.Contains(body, `"unavailable"`) {
		t.Fatalf("%d %s %v", resp.StatusCode, body, resp.Header)
	}
	if m := allMetrics(h); !strings.Contains(m, `wicket_bearer_tokens_total{result="introspection_failed"} 1`) ||
		!strings.Contains(m, `wicket_auth_decisions_total{decision="unavailable"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}
	if !strings.Contains(h.logs.String(), "access token introspection unavailable") {
		t.Fatalf("logs:\n%s", h.logs.String())
	}
	h.idp.SetIntrospectionDown(false)
	if resp, _ := h.bearerAuth("GET", "/reports", "Bearer "+tok); resp.StatusCode != http.StatusOK {
		t.Fatalf("back: %d", resp.StatusCode)
	}
}

// TestExplainIntrospectedTokens: POST /admin/explain introspects a token
// as forward-auth does and gives the same answer, counting nothing.
func TestExplainIntrospectedTokens(t *testing.T) {
	h := introspectHarness(t)
	tokens := map[string]string{
		"good":    h.opaqueToken("alice", nil),
		"writer":  h.opaqueToken("alice", func(c map[string]any) { c["scope"] = "docs:read docs:write" }),
		"sales":   h.opaqueToken("carol", func(c map[string]any) { c["groups"] = []string{"sales"} }),
		"unknown": "2YotnFZFEjr1zCsicMWpAA",
	}
	for name, tok := range tokens {
		for _, r := range []struct{ method, path string }{{"GET", "/reports"}, {"PUT", "/docs/plan"}} {
			before := bearerMetrics(h)
			body, _ := json.Marshal(map[string]string{"url": "https://" + h.host + r.path, "method": r.method, "access_token": tok})
			code, out, raw := h.explainCall(string(body))
			if code != 200 || bearerMetrics(h) != before {
				t.Fatalf("%s: %d %s (counted: %v)", body, code, raw, bearerMetrics(h) != before)
			}
			resp, _ := h.bearerAuth(r.method, r.path, "Bearer "+tok)
			if resp.StatusCode != out.Status || resp.Header.Get("WWW-Authenticate") != out.Challenge {
				t.Errorf("%s %s %s: forward-auth %d %q, explain %d %q", name, r.method, r.path, resp.StatusCode,
					resp.Header.Get("WWW-Authenticate"), out.Status, out.Challenge)
			}
		}
	}
	h.idp.SetIntrospectionDown(true)
	body, _ := json.Marshal(map[string]string{"url": "https://" + h.host + "/reports", "access_token": h.opaqueToken("bob", nil)})
	if _, out, raw := h.explainCall(string(body)); out.Status != http.StatusServiceUnavailable || out.Reason != oidc.ReasonIntrospection {
		t.Fatalf("outage: %s", raw)
	}
}
