package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// orgRulesHarness is a tenant harness whose whoami app lets in members of
// the request's organization: any member app-wide, members holding admin
// under /admin, members holding sre or oncall under /ops, and anyone
// under /pub.
func orgRulesHarness(t *testing.T) *tenantHarness {
	return newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken, cfgMutate: func(cfg map[string]any) {
		app := cfg["apps"].([]any)[0].(map[string]any)
		app["allow"] = map[string]any{"org": map[string]any{}}
		app["paths"] = []any{
			map[string]any{"path": "/admin", "allow": map[string]any{"org": map[string]any{"roles": []string{"admin"}}}},
			map[string]any{"path": "/ops", "allow": map[string]any{"org": map[string]any{"any_roles": []string{"sre", "oncall"}}}},
			map[string]any{"path": "/pub", "public": true},
		}
	}})
}

// putMember makes user a member of acme/eng with roles through the admin
// API.
func (th *tenantHarness) putMember(user string, roles ...string) {
	th.t.Helper()
	body, _ := json.Marshal(map[string]any{"roles": roles})
	if resp, out := th.adminDo("PUT", engAdmin+"/members/corp/"+user, tenantAdminToken, string(body)); resp.StatusCode != http.StatusOK {
		th.t.Fatalf("put member %s: %d %v", user, resp.StatusCode, out)
	}
}

// TestOrgRules (#91): forward-auth at an organization's address lets in
// the organization's members, holds each path rule's roles against the
// member record as it is now (a role granted or taken, or a member
// removed, counts on the next request with no new sign-in), refuses
// non-members and everyone at the tenant's own address, and audits each
// refusal with its reason.
func TestOrgRules(t *testing.T) {
	h := orgRulesHarness(t)
	eng := h.public + "/t/acme/o/eng"
	acme := h.public + "/t/acme"

	alice := h.browser()
	alice.loginAt(eng, "corp", "alice", "alice-pass")
	bob := h.browser()
	bob.loginAt(eng, "corp", "bob", "bob-pass")

	want := func(b *browser, base, path string, status int) {
		t.Helper()
		if resp := b.authSite(base, path); resp.StatusCode != status {
			t.Fatalf("%s%s: %d, want %d\nlogs:\n%s", base, path, resp.StatusCode, status, h.logs.String())
		}
	}
	// Nobody is a member yet.
	want(alice, eng, "/", http.StatusForbidden)
	h.expectAudit("access_denied", policy.DeniedNotMember)
	want(alice, eng, "/pub/x", http.StatusOK)

	h.putMember("alice", "dev")
	want(alice, eng, "/", http.StatusOK)
	want(alice, eng, "/admin/users", http.StatusForbidden)
	h.expectAudit("access_denied", policy.DeniedOrgRole)
	want(alice, eng, "/ops", http.StatusForbidden)
	want(bob, eng, "/", http.StatusForbidden)

	// A role granted counts on the next request.
	h.putMember("alice", "admin", "oncall")
	want(alice, eng, "/admin/users", http.StatusOK)
	want(alice, eng, "/ops", http.StatusOK)
	h.putMember("bob", "sre")
	want(bob, eng, "/ops", http.StatusOK)
	want(bob, eng, "/admin", http.StatusForbidden)

	// So does a role taken, and a member removed.
	h.putMember("alice", "dev")
	want(alice, eng, "/admin/users", http.StatusForbidden)
	if resp, out := h.adminDo("DELETE", engAdmin+"/members/corp/bob", tenantAdminToken, ""); resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		t.Fatalf("remove bob: %d %v", resp.StatusCode, out)
	}
	want(bob, eng, "/ops", http.StatusForbidden)
	want(bob, eng, "/", http.StatusForbidden)

	// At the tenant's own address no request is in an organization, so a
	// member of acme/eng signed in there is refused.
	carol := h.browser()
	carol.loginAt(acme, "corp", "alice", "alice-pass")
	want(carol, acme, "/", http.StatusForbidden)
	h.expectAudit("access_denied", policy.DeniedNoOrg)
	want(carol, acme, "/pub", http.StatusOK)
	// And the organization's own session does not open the tenant's.
	want(alice, acme, "/", http.StatusUnauthorized)
}

// TestOrgRulesExplain (#91): /admin/explain in an organization's scope
// reads the identity's membership, shows it in the identity and on each
// rule's org condition, and decides as forward-auth does; outside an
// organization the condition answers org_required, and an explained
// identity cannot claim a membership of its own.
func TestOrgRulesExplain(t *testing.T) {
	h := orgRulesHarness(t)
	h.putMember("alice", "dev", "sre")
	explain := func(tenantName, path, sub string) explainResponse {
		t.Helper()
		ten := ""
		if tenantName != "" {
			ten = fmt.Sprintf(`,"tenant":%q`, tenantName)
		}
		body := fmt.Sprintf(`{"url":%q,"identity":{"provider":"corp","sub":%q}%s}`, "https://"+h.host+path, sub, ten)
		code, out, raw := h.explainAt(body)
		if code != http.StatusOK {
			t.Fatalf("explain %s: %d %s", body, code, raw)
		}
		return out
	}

	out := explain("acme/eng", "/admin/x", "alice")
	if out.Status != http.StatusForbidden || out.Reason != policy.DeniedOrgRole || out.Rule != "paths[0]" || out.Tenant != "acme/eng" {
		t.Fatalf("alice at /admin: %+v", out)
	}
	if m := out.Identity.Org; m == nil || m.Org != "acme/eng" || !m.Member || strings.Join(m.Roles, ",") != "dev,sre" {
		t.Fatalf("membership: %+v", out.Identity.Org)
	}
	if len(out.Rules) != 2 {
		t.Fatalf("rules: %+v", out.Rules)
	}
	if o := out.Rules[0].Org; o == nil || o.Holds == nil || *o.Holds || o.Reason != policy.DeniedOrgRole || strings.Join(o.Roles, ",") != "admin" {
		t.Fatalf("paths[0] org: %+v", o)
	}
	if o := out.Rules[1].Org; o == nil || o.Holds == nil || !*o.Holds {
		t.Fatalf("allow org: %+v", o)
	}

	out = explain("acme/eng", "/ops", "alice")
	if out.Status != http.StatusOK || out.Decision != "allowed" {
		t.Fatalf("alice at /ops: %+v", out)
	}
	out = explain("acme/eng", "/", "bob")
	if out.Status != http.StatusForbidden || out.Reason != policy.DeniedNotMember || out.Identity.Org == nil || out.Identity.Org.Member {
		t.Fatalf("bob: %+v", out)
	}
	out = explain("acme", "/", "alice")
	if out.Status != http.StatusForbidden || out.Reason != policy.DeniedNoOrg {
		t.Fatalf("alice at acme: %+v", out)
	}
	out = explain("", "/", "alice")
	if out.Status != http.StatusForbidden || out.Reason != policy.DeniedNoOrg {
		t.Fatalf("alice without a tenant: %+v", out)
	}
	// A public path needs no membership: none is looked up for the
	// decision, though the app's conditions are still explained.
	out = explain("acme/eng", "/pub", "bob")
	if out.Status != http.StatusOK || out.Reason != policy.AllowedPublic {
		t.Fatalf("bob at /pub: %+v", out)
	}

	body := fmt.Sprintf(`{"url":%q,"tenant":"acme/eng","identity":{"provider":"corp","sub":"bob","org":{"org":"acme/eng","member":true,"roles":["admin"]}}}`,
		"https://"+h.host+"/admin")
	if code, _, raw := h.explainAt(body); code != http.StatusBadRequest || !strings.Contains(raw, "identity.org") {
		t.Fatalf("explained membership: %d %s", code, raw)
	}
}

// explainAt is explainCall with the tenancy harness's admin token.
func (th *tenantHarness) explainAt(body string) (int, explainResponse, string) {
	th.t.Helper()
	resp, out := th.adminDo("POST", "/admin/explain", tenantAdminToken, body)
	raw, _ := json.Marshal(out)
	var ex explainResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &ex); err != nil {
			th.t.Fatalf("%s: %v", raw, err)
		}
	}
	return resp.StatusCode, ex, string(raw)
}

// TestOrgMembershipLookup: the membership a rule reads is the request's
// organization's; outside one, or without an organization store, it is
// empty; a provider or subject no member can have is not a member; and
// a store that cannot be read is an error, which a decision answers as
// org_unavailable (503) rather than a denial.
func TestOrgMembershipLookup(t *testing.T) {
	ms := memstore.New()
	ts, err := tenant.New(ms, tenant.Options{Spaces: []storage.Space{storage.SpaceMembers}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant("acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "eng"}); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, harnessOpts{})
	st, err := orgs.New(ts, h.srv.opts.Keys, orgs.Options{})
	if err != nil {
		t.Fatal(err)
	}
	engScope := tenant.Scope{Tenant: "acme", Org: "eng"}
	if _, err := st.PutMember(engScope, orgs.Member{Provider: "corp", Subject: "alice", Roles: []string{"b", "a"}}); err != nil {
		t.Fatal(err)
	}
	s := &Server{opts: Options{Tenancy: &Tenancy{Orgs: st}}, m: metrics.New()}
	in := func(sc tenant.Scope) context.Context {
		return context.WithValue(context.Background(), siteKey{}, &scopeSite{res: &tenant.Resolution{Scope: sc}})
	}
	alice := &policy.Identity{Provider: "corp", Subject: "alice"}
	for name, c := range map[string]struct {
		ctx  context.Context
		s    *Server
		id   *policy.Identity
		want policy.Membership
	}{
		"member":       {in(engScope), s, alice, policy.Membership{Org: "acme/eng", Member: true, Roles: []string{"a", "b"}}},
		"not a member": {in(engScope), s, &policy.Identity{Provider: "corp", Subject: "bob"}, policy.Membership{Org: "acme/eng"}},
		"bad subject":  {in(engScope), s, &policy.Identity{Provider: "corp", Subject: strings.Repeat("x", 4096)}, policy.Membership{Org: "acme/eng"}},
		"tenant":       {in(tenant.Scope{Tenant: "acme"}), s, alice, policy.Membership{}},
		"no site":      {context.Background(), s, alice, policy.Membership{}},
		"no store":     {in(engScope), &Server{opts: Options{Tenancy: &Tenancy{}}}, alice, policy.Membership{}},
		"no tenancy":   {in(engScope), &Server{}, alice, policy.Membership{}},
	} {
		got, err := c.s.membership(c.ctx, c.id)
		if err != nil || got == nil || got.Org != c.want.Org || got.Member != c.want.Member || strings.Join(got.Roles, ",") != strings.Join(c.want.Roles, ",") {
			t.Errorf("%s: %+v %v, want %+v", name, got, err, c.want)
		}
	}

	ms.Close()
	if _, err := s.membership(in(engScope), alice); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("closed store: %v", err)
	}
	if n := s.m.Counter("wicket_org_membership_errors_total", "", "").Value(); n != 1 {
		t.Fatalf("wicket_org_membership_errors_total = %d", n)
	}
}
