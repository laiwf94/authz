package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// TestBearerMultiTenant (#88): an app whose provider is multi-tenant takes
// bearer tokens from each allowed tenant's issuer as that tenant's users,
// routes a token from an unlisted tenant to the provider so it is refused
// as such, and refuses a token whose tenant and issuer disagree.
func TestBearerMultiTenant(t *testing.T) {
	const allowed, other, unlisted = "9188040d-6c67-4c5b-b112-36a304b66dad", "contoso", "fabrikam"
	var template string
	h := newHarness(t, harnessOpts{adminToken: strings.Repeat("t", 32), cfgMutate: func(cfg map[string]any) {
		bearerRules(cfg)
		p := cfg["providers"].([]any)[0].(map[string]any)
		template = p["issuer"].(string) + "/tenants/" + oidc.TenantPlaceholder
		p["issuer_template"] = template
		p["tenants"] = []string{allowed, other}
	}})
	from := func(tenant, iss string) func(map[string]any) {
		return func(c map[string]any) {
			c["tid"] = tenant
			c["iss"] = oidc.TenantIssuer(template, iss)
		}
	}
	for _, tenant := range []string{allowed, other} {
		resp, body := h.bearerAuth("GET", "/reports", "Bearer "+h.accessToken("alice", from(tenant, tenant)))
		if resp.StatusCode != http.StatusOK || resp.Header.Get(HeaderUser) != tenant+"/alice" || resp.Header.Get(HeaderProvider) != "corp" {
			t.Fatalf("%s: %d %s %v\nlogs:\n%s", tenant, resp.StatusCode, body, resp.Header, h.logs.String())
		}
		if sub := upstreamPayload(t, resp.Header.Get(HeaderToken))["sub"]; sub != tenant+"/alice" {
			t.Fatalf("upstream sub %v", sub)
		}
	}
	cases := []struct {
		name, tok, reason string
	}{
		{"unlisted tenant", h.accessToken("alice", from(unlisted, unlisted)), oidc.ReasonAccessTokenPrefix + oidc.ReasonTenantNotAllowed},
		{"no tenant", h.accessToken("alice", func(c map[string]any) { from(allowed, allowed)(c); delete(c, "tid") }), oidc.ReasonAccessTokenPrefix + oidc.ReasonTenantMissing},
		{"another tenant's issuer", h.accessToken("alice", from(allowed, other)), oidc.ReasonAccessTokenPrefix + jose.ReasonIssuer},
		{"an unlisted tenant's issuer", h.accessToken("alice", from(allowed, unlisted)), oidc.ReasonAccessTokenPrefix + jose.ReasonIssuer},
		{"the discovery issuer", h.accessToken("alice", func(c map[string]any) { c["tid"] = allowed }), ReasonBearerIssuer},
		{"another issuer", h.accessToken("alice", func(c map[string]any) { c["tid"] = allowed; c["iss"] = "https://evil.example/tenants/" + allowed }), ReasonBearerIssuer},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logsBefore := len(h.logs.String())
			resp, body := h.bearerAuth("GET", "/reports", "Bearer "+c.tok)
			wa := resp.Header.Get("WWW-Authenticate")
			if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(wa, `error="invalid_token"`) || !strings.Contains(wa, c.reason) {
				t.Fatalf("%d %s\nWWW-Authenticate: %s", resp.StatusCode, body, wa)
			}
			if logged := h.logs.String()[logsBefore:]; !strings.Contains(logged, `"reason":"`+c.reason+`"`) {
				t.Fatalf("no log line with reason %s:\n%s", c.reason, logged)
			}
			if !strings.Contains(allMetrics(h), `wicket_bearer_tokens_total{result="`+c.reason+`"}`) {
				t.Fatalf("%s not counted", c.reason)
			}
		})
	}
}
