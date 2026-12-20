package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/tenant"
)

const tenantAdminToken = "admin-token-for-the-tenancy-tests"

// adminSessions lists the sessions an admin call for tenant sees ("" for
// none) and returns their subjects.
func (th *tenantHarness) adminSessions(tenantName string) []string {
	th.t.Helper()
	path := "/admin/sessions"
	if tenantName != "" {
		path += "?tenant=" + url.QueryEscape(tenantName)
	}
	resp, out := th.adminDo("GET", path, tenantAdminToken, "")
	if resp.StatusCode != http.StatusOK {
		th.t.Fatalf("list %q: %d %v", tenantName, resp.StatusCode, out)
	}
	var subs []string
	for _, x := range out["sessions"].([]any) {
		subs = append(subs, x.(map[string]any)["identity"].(map[string]any)["sub"].(string))
	}
	return subs
}

// errCode is the code of an admin API error body.
func errCode(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// sessionID is the ID of the only session of sc's store.
func sessionID(t *testing.T, th *tenantHarness, sc tenant.Scope) string {
	t.Helper()
	list := th.openedStore(sc).List("", 0)
	if len(list) != 1 {
		t.Fatalf("%s holds %d sessions", sc, len(list))
	}
	return list[0].ID
}

// TestTenancyAdminSessions (#91): the admin session API works in the
// scope its tenant parameter names, lists and ends that scope's sessions
// only, audits with the tenant, and without a tenant keeps working on the
// configuration's own sessions.
func TestTenancyAdminSessions(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken})
	acme, eng := h.public+"/t/acme", h.public+"/t/acme/o/eng"
	home, a1, a2, e := h.browser(), h.browser(), h.browser(), h.browser()
	home.loginOIDC("alice", "alice-pass", "")
	a1.loginOIDCAt(acme, "alice", "alice-pass", "")
	// bob is signed in at acme/eng (the app forbids him, with 403; a
	// session that ends turns that into 401).
	e.loginOIDCAt(eng, "bob", "bob-pass", "")
	alice := h.adminSessions("")
	if len(alice) != 1 {
		t.Fatalf("default tenant: %v", alice)
	}
	sub := alice[0]
	a1ID := sessionID(t, h, tenant.In("acme"))
	a2.loginOIDCAt(acme, "alice", "alice-pass", "")

	for name, want := range map[string]int{"": 1, tenant.Default: 1, "acme": 2, "acme/eng": 1, "globex": 0} {
		if got := h.adminSessions(name); len(got) != want {
			t.Errorf("sessions of %q: %v, want %d", name, got, want)
		}
	}
	if got := h.adminSessions("acme/eng"); got[0] == sub {
		t.Fatalf("acme/eng lists alice: %v", got)
	}

	// An acme session is not found in another scope.
	for _, q := range []string{"", "?tenant=globex", "?tenant=acme/eng", "?tenant=default"} {
		if resp, out := h.adminDo("DELETE", "/admin/sessions/"+a1ID+q, tenantAdminToken, ""); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("revoke acme's session with %q: %d %v", q, resp.StatusCode, out)
		}
	}
	if resp, out := h.adminDo("DELETE", "/admin/sessions/"+a1ID+"?tenant=acme", tenantAdminToken, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke in acme: %d %v", resp.StatusCode, out)
	}
	if a1.authSite(acme, "/").StatusCode != http.StatusUnauthorized || a2.authSite(acme, "/").StatusCode != http.StatusOK {
		t.Fatal("revoking one acme session")
	}
	if !strings.Contains(h.logs.String(), `"session":"`+a1ID+`","by":"admin","tenant":"acme"`) {
		t.Fatalf("the revocation is not audited with its tenant:\n%s", h.logs.String())
	}

	// Revoking a user in a tenant leaves the same user's sessions in other
	// scopes alone.
	body := fmt.Sprintf(`{"subject":%q,"tenant":"acme"}`, sub)
	if resp, out := h.adminDo("POST", "/admin/sessions/revoke", tenantAdminToken, body); resp.StatusCode != http.StatusOK || out["revoked"] != 1.0 {
		t.Fatalf("revoke alice in acme: %d %v", resp.StatusCode, out)
	}
	if a2.authSite(acme, "/").StatusCode != http.StatusUnauthorized {
		t.Fatal("alice's acme session survived")
	}
	if c1, c2 := home.authSite(h.public, "/").StatusCode, e.authSite(eng, "/").StatusCode; c1 != http.StatusOK || c2 == http.StatusUnauthorized {
		t.Fatalf("revoking alice in acme ended another scope's session: %d %d", c1, c2)
	}
	if resp, out := h.adminDo("POST", "/admin/sessions/revoke", tenantAdminToken, fmt.Sprintf(`{"subject":%q}`, sub)); out["revoked"] != 1.0 {
		t.Fatalf("revoke alice without a tenant: %d %v", resp.StatusCode, out)
	}
	if home.authSite(h.public, "/").StatusCode != http.StatusUnauthorized || e.authSite(eng, "/").StatusCode == http.StatusUnauthorized {
		t.Fatal("revoking alice without a tenant")
	}
}

// TestTenancyAdminRefusals (#91): an admin call naming a tenant that
// cannot be served is refused as a public request to it is, never served
// in the default tenant, on every admin endpoint that takes a tenant.
func TestTenancyAdminRefusals(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken})
	if _, err := h.tenants.UpdateTenant("globex", func(tn *tenant.Tenant) error { tn.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := h.tenants.EnsureTenant("hooli"); err != nil {
		t.Fatal(err)
	}
	h.openMu.Lock()
	h.openErr = errors.New("disk full")
	h.openMu.Unlock()
	id := strings.Repeat("a", 32)
	calls := []func(name string) (*http.Response, map[string]any){
		func(name string) (*http.Response, map[string]any) {
			return h.adminDo("GET", "/admin/sessions?tenant="+url.QueryEscape(name), tenantAdminToken, "")
		},
		func(name string) (*http.Response, map[string]any) {
			return h.adminDo("DELETE", "/admin/sessions/"+id+"?tenant="+url.QueryEscape(name), tenantAdminToken, "")
		},
		func(name string) (*http.Response, map[string]any) {
			return h.adminDo("POST", "/admin/sessions/revoke", tenantAdminToken, fmt.Sprintf(`{"subject":"alice","tenant":%q}`, name))
		},
		func(name string) (*http.Response, map[string]any) {
			return h.adminDo("POST", "/admin/explain", tenantAdminToken, fmt.Sprintf(`{"url":"https://%s/","tenant":%q}`, h.host, name))
		},
	}
	for name, want := range map[string]string{
		"nope":                   "404 tenant_not_found",
		"acme/nope":              "404 tenant_not_found",
		"globex":                 "403 tenant_disabled",
		"hooli":                  "503 tenant_unavailable",
		"Acme":                   "400 invalid_argument",
		"acme/":                  "400 invalid_argument",
		"/eng":                   "400 invalid_argument",
		strings.Repeat("a", 200): "400 invalid_argument",
		"acme/eng/x":             "400 invalid_argument",
		"acme/o/eng":             "400 invalid_argument",
		"acme/e ng":              "400 invalid_argument",
	} {
		for i, call := range calls {
			resp, out := call(name)
			got := strings.Fields(want)
			if resp.StatusCode != atoi(got[0]) || errCode(out) != got[1] {
				t.Errorf("call %d for %q: %d %v, want %s", i, name, resp.StatusCode, out, want)
			}
		}
	}
	if !strings.Contains(h.logs.String(), "disk full") {
		t.Fatal("the open failure is not logged")
	}
	if h.openedStore(tenant.In("hooli")) != nil {
		t.Fatal("hooli's store opened")
	}
	// Once the store opens, the next call is served.
	h.openMu.Lock()
	h.openErr = nil
	h.openMu.Unlock()
	if got := h.adminSessions("hooli"); len(got) != 0 {
		t.Fatalf("hooli: %v", got)
	}
	// The admin API still needs its token.
	if resp, _ := h.adminDo("GET", "/admin/sessions?tenant=acme", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}

	// A gateway without tenancy refuses a tenant rather than ignoring it.
	plain := newHarness(t, harnessOpts{adminToken: tenantAdminToken})
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/admin/sessions?tenant=acme", ""},
		{"DELETE", "/admin/sessions/" + id + "?tenant=acme", ""},
		{"POST", "/admin/sessions/revoke", `{"subject":"alice","tenant":"acme"}`},
		{"POST", "/admin/explain", fmt.Sprintf(`{"url":"https://%s/","tenant":"acme"}`, plain.host)},
	} {
		if resp, out := plain.adminDo(c.method, c.path, tenantAdminToken, c.body); resp.StatusCode != http.StatusBadRequest || errCode(out) != "invalid_argument" {
			t.Errorf("%s %s without tenancy: %d %v", c.method, c.path, resp.StatusCode, out)
		}
	}
	if resp, out := plain.adminDo("GET", "/admin/sessions?tenant=", tenantAdminToken, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("an empty tenant without tenancy: %d %v", resp.StatusCode, out)
	}
}

// TestTenancyAdminExplain (#91): /admin/explain with a tenant decides in
// that scope: it finds the scope's sessions and not another's, and its
// login link is the one forward-auth at the scope's address sends.
func TestTenancyAdminExplain(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken})
	acme := h.public + "/t/acme"
	b := h.browser()
	b.loginOIDCAt(acme, "alice", "alice-pass", "")
	id := sessionID(t, h, tenant.In("acme"))
	explain := func(body string) (int, map[string]any) {
		t.Helper()
		resp, out := h.adminDo("POST", "/admin/explain", tenantAdminToken, body)
		return resp.StatusCode, out
	}
	target := "https://" + h.host + "/reports?x=1"

	code, out := explain(fmt.Sprintf(`{"url":%q,"session":%q,"tenant":"acme"}`, target, id))
	if code != http.StatusOK || out["decision"] != "allowed" || out["tenant"] != "acme" || out["session"] != id {
		t.Fatalf("acme's session in acme: %d %v", code, out)
	}
	for _, other := range []string{"", `,"tenant":"default"`, `,"tenant":"globex"`, `,"tenant":"acme/eng"`} {
		if code, out := explain(fmt.Sprintf(`{"url":%q,"session":%q%s}`, target, id, other)); code != http.StatusNotFound {
			t.Fatalf("acme's session with %q: %d %v", other, code, out)
		}
	}

	// Nobody signed in: the login link is the scope's, as forward-auth's.
	for base, name := range map[string]string{h.public: "", acme: "acme", h.public + "/t/acme/o/eng": "acme/eng", h.public + "/t/globex": "globex"} {
		body := fmt.Sprintf(`{"url":%q}`, target)
		if name != "" {
			body = fmt.Sprintf(`{"url":%q,"tenant":%q}`, target, name)
		}
		code, out := explain(body)
		if code != http.StatusOK || out["decision"] != "unauthenticated" {
			t.Fatalf("anonymous in %q: %d %v", name, code, out)
		}
		if name == "" && out["tenant"] != nil {
			t.Fatalf("no tenant named, but the answer has one: %v", out)
		}
		login, _ := out["login_url"].(string)
		if !strings.HasPrefix(login, base+"/login?") {
			t.Fatalf("login link in %q: %s", name, login)
		}
		x := h.browser()
		if got := x.authSite(base, "/reports?x=1").Header.Get(HeaderRedirect); got != login {
			t.Fatalf("in %q forward-auth sends %s, explain says %s", name, got, login)
		}
	}
}
