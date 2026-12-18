package server

import (
	"fmt"
	"net/url"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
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

// TestSessionOfRemovedTenant (#274): a reload that drops a tenant from a
// multi-tenant provider's allow-list signs that tenant's users out at once.
// Their next forward-auth request is unauthenticated, the session ends as
// tenant_not_allowed in the audit log and the ended counter, and the
// sessions page and /admin/explain no longer know it. The users of the
// tenants that stay keep their sessions.
func TestSessionOfRemovedTenant(t *testing.T) {
	const kept, dropped = "contoso", "fabrikam"
	h := newHarness(t, harnessOpts{allow: `{"any_user":true}`, adminToken: strings.Repeat("t", 32), cfgMutate: func(cfg map[string]any) {
		p := cfg["providers"].([]any)[0].(map[string]any)
		p["issuer_template"] = p["issuer"].(string) + "/tenants/" + oidc.TenantPlaceholder
		p["tenants"] = []string{kept, dropped}
	}})
	signedIn := func(subject string) *browser {
		secret, _, err := h.sessions.Create(policy.Identity{Provider: "corp", Subject: subject}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		b := h.browser()
		u, _ := url.Parse(h.public)
		b.jar.SetCookies(u, []*http.Cookie{{Name: sessionCookieName(h.srv.rt.Load()),
			Value: h.srv.keys.Seal(purposeSession, []byte(secret)), Path: "/", Secure: true}})
		return b
	}
	stay, leave := signedIn(kept+"/alice"), signedIn(dropped+"/bob")
	for name, b := range map[string]*browser{"kept": stay, "dropped": leave} {
		if code := b.auth("/", nil).StatusCode; code != http.StatusOK {
			t.Fatalf("%s tenant before the reload: %d", name, code)
		}
	}

	reconfigure(t, h, func(cfg map[string]any) {
		cfg["providers"].([]any)[0].(map[string]any)["tenants"] = []string{kept}
	})

	resp := leave.auth("/", nil)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(HeaderRedirect) == "" {
		t.Fatalf("session of the dropped tenant: %d, redirect %q", resp.StatusCode, resp.Header.Get(HeaderRedirect))
	}
	if code := stay.auth("/", nil).StatusCode; code != http.StatusOK {
		t.Fatalf("session of the tenant that stays: %d", code)
	}
	h.expectAudit("session_ended", oidc.ReasonTenantNotAllowed)
	if m := allMetrics(h); !strings.Contains(m, `wicket_sessions_ended_total{reason="tenant_not_allowed"} 1`) {
		t.Fatalf("session end not counted:\n%s", m)
	}
	// The session is gone, not only refused: it was ended once, and the
	// next request finds nothing to end.
	leave.auth("/", nil)
	if m := allMetrics(h); !strings.Contains(m, `wicket_sessions_ended_total{reason="tenant_not_allowed"} 1`) {
		t.Fatalf("session ended twice:\n%s", m)
	}
	if resp, _ := leave.get(h.public + "/sessions"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sessions page of the dropped tenant: %d", resp.StatusCode)
	}
	if resp, _ := stay.get(h.public + "/sessions"); resp.StatusCode != http.StatusOK {
		t.Fatalf("sessions page of the tenant that stays: %d", resp.StatusCode)
	}
}

// TestExplainSessionOfRemovedTenant (#274): /admin/explain answers for a
// session of a dropped tenant as it would for no session, and leaves the
// session alone, as an explanation changes nothing.
func TestExplainSessionOfRemovedTenant(t *testing.T) {
	const kept, dropped = "contoso", "fabrikam"
	h := newHarness(t, harnessOpts{allow: `{"any_user":true}`, adminToken: strings.Repeat("t", 32), cfgMutate: func(cfg map[string]any) {
		p := cfg["providers"].([]any)[0].(map[string]any)
		p["issuer_template"] = p["issuer"].(string) + "/tenants/" + oidc.TenantPlaceholder
		p["tenants"] = []string{kept, dropped}
	}})
	_, sess, err := h.sessions.Create(policy.Identity{Provider: "corp", Subject: dropped + "/bob"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	explain := func() map[string]any {
		body := fmt.Sprintf(`{"url":"https://%s/","session":%q}`, h.host, sess.ID)
		resp, out := h.adminDo("POST", "/admin/explain", strings.Repeat("t", 32), body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("explain: %d %v", resp.StatusCode, out)
		}
		return out
	}
	if out := explain(); out["decision"] != "allowed" {
		t.Fatalf("before the reload: %v", out)
	}
	reconfigure(t, h, func(cfg map[string]any) {
		cfg["providers"].([]any)[0].(map[string]any)["tenants"] = []string{kept}
	})
	if out := explain(); out["decision"] != "unauthenticated" {
		t.Fatalf("after the reload: %v", out)
	}
	if _, ok := h.sessions.Get(sess.ID); !ok {
		t.Fatal("explain ended the session")
	}
}
