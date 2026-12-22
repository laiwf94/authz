package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// objectBody is v as a request body.
func objectBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// listIDs lists the IDs of the tenant's own objects of kind (providers
// or apps) through the admin API.
func (th *tenantHarness) listIDs(tid, kind string) []string {
	th.t.Helper()
	resp, out := th.adminDo("GET", "/admin/tenants/"+tid+"/"+kind, tenantAdminToken, "")
	if resp.StatusCode != http.StatusOK || out["tenant"] != tid {
		th.t.Fatalf("list %s of %s: %d %v", kind, tid, resp.StatusCode, out)
	}
	ids := []string{}
	for _, x := range out[kind].([]any) {
		ids = append(ids, x.(map[string]any)["id"].(string))
	}
	return ids
}

// auditLines counts the audit lines of event that hold every one of
// want.
func (th *tenantHarness) auditLines(event string, want ...string) int {
	n := 0
lines:
	for _, line := range strings.Split(th.logs.String(), "\n") {
		if !strings.Contains(line, `"audit":true`) || !strings.Contains(line, `"event":"`+event+`"`) {
			continue
		}
		for _, w := range want {
			if !strings.Contains(line, w) {
				continue lines
			}
		}
		n++
	}
	return n
}

// TestTenantObjectsAdmin (#91): the admin API lists, stores and removes a
// tenant's own providers and apps; a stored object serves the tenant at
// once, a write whose objects do not compose with the file is refused
// with the problems, and every write is audited with the tenant.
func TestTenantObjectsAdmin(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken})
	acme := h.public + "/t/acme"
	if !h.idp.AddClient(fakeidp.Client{ID: ownClient, Secret: clientSecret,
		RedirectURIs: []string{acme + "/callback/own", acme + "/o/eng/callback/own"}}) {
		t.Fatal("AddClient")
	}
	for _, k := range []string{"providers", "apps"} {
		if ids := h.listIDs("acme", k); len(ids) != 0 {
			t.Fatalf("acme starts with %s %v", k, ids)
		}
	}
	// Before acme has a provider of its own, "own" is no provider there.
	if c, _, _ := h.browser().startAt(acme, "own"); c == http.StatusFound {
		t.Fatal("own served before it is stored")
	}

	// acme's first provider alone would strand the file's apps, which
	// accept the file's providers: refused, with the problems.
	resp, out := h.adminDo("PUT", "/admin/tenants/acme/providers/own", tenantAdminToken, objectBody(t, h.ownProvider(nil)))
	if resp.StatusCode != http.StatusBadRequest || errCode(out) != "invalid_config" {
		t.Fatalf("lone provider: %d %v", resp.StatusCode, out)
	}
	// So acme moves to its own provider and app in one write.
	app := h.ownApp(map[string]any{"groups": []string{"nobody"}})
	resp, out = h.adminDo("PUT", "/admin/tenants/acme/config", tenantAdminToken,
		objectBody(t, map[string]any{"providers": []any{h.ownProvider(nil)}, "apps": []any{app}}))
	if resp.StatusCode != http.StatusOK || out["tenant"] != "acme" || out["revision"].(float64) == 0 || len(out["apps"].([]any)) != 1 {
		t.Fatalf("replace: %d %v", resp.StatusCode, out)
	}
	resp, out = h.adminDo("GET", "/admin/tenants/acme/config", tenantAdminToken, "")
	if resp.StatusCode != http.StatusOK || len(out["providers"].([]any)) != 1 || len(out["apps"].([]any)) != 1 {
		t.Fatalf("get config: %d %v", resp.StatusCode, out)
	}
	// One object at a time from there: the app without an id takes the
	// path's.
	app.ID, app.Allow.Groups, app.Allow.AnyUser = "", nil, true
	resp, out = h.adminDo("PUT", "/admin/tenants/acme/apps/whoami", tenantAdminToken, objectBody(t, app))
	if resp.StatusCode != http.StatusOK || out["app"].(map[string]any)["id"] != "whoami" {
		t.Fatalf("put app: %d %v", resp.StatusCode, out)
	}
	aux := h.ownProvider(func(p map[string]any) { p["id"], p["display_name"] = "aux", "Aux" })
	if resp, out = h.adminDo("PUT", "/admin/tenants/acme/providers/aux", tenantAdminToken, objectBody(t, aux)); resp.StatusCode != http.StatusOK {
		t.Fatalf("put provider: %d %v", resp.StatusCode, out)
	}
	if resp, out = h.adminDo("DELETE", "/admin/tenants/acme/providers/aux", tenantAdminToken, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("delete unused provider: %d %v", resp.StatusCode, out)
	}
	if got := h.listIDs("acme", "providers"); len(got) != 1 || got[0] != "own" {
		t.Fatalf("acme providers %v", got)
	}
	if got := h.listIDs("acme", "apps"); len(got) != 1 || got[0] != "whoami" {
		t.Fatalf("acme apps %v", got)
	}
	// acme, and its organization, are served with them now; globex and
	// the default tenant keep the file's.
	for _, site := range []string{acme, acme + "/o/eng"} {
		if c, client, redirect := h.browser().startAt(site, "own"); c != http.StatusFound || client != ownClient || redirect != site+"/callback/own" {
			t.Fatalf("login at %s: %d %s %s", site, c, client, redirect)
		}
	}
	if c, _, _ := h.browser().startAt(h.public+"/t/globex", "own"); c == http.StatusFound {
		t.Fatal("globex serves acme's provider")
	}
	if got := h.listIDs("globex", "providers"); len(got) != 0 {
		t.Fatalf("globex providers %v", got)
	}
	for _, want := range [][]string{
		{"tenant_config_written", `"kind":"config"`, `"op":"replace"`},
		{"tenant_config_written", `"kind":"app"`, `"id":"whoami"`, `"op":"put"`},
		{"tenant_config_written", `"kind":"provider"`, `"id":"aux"`, `"op":"put"`},
		{"tenant_config_written", `"kind":"provider"`, `"id":"aux"`, `"op":"delete"`},
		{"tenant_config_rejected", `"kind":"provider"`, `"id":"own"`, `"op":"put"`, `"reason":"invalid_config"`},
	} {
		if n := h.auditLines(want[0], append(want[1:], `"tenant":"acme"`)...); n != 1 {
			t.Fatalf("%v audited %d times:\n%s", want, n, h.logs.String())
		}
	}

	// Removing the provider the app accepts is refused with the problem
	// at the app, and the provider stays.
	resp, out = h.adminDo("DELETE", "/admin/tenants/acme/providers/own", tenantAdminToken, "")
	if resp.StatusCode != http.StatusBadRequest || errCode(out) != "invalid_config" {
		t.Fatalf("delete accepted provider: %d %v", resp.StatusCode, out)
	}
	ps := out["error"].(map[string]any)["problems"].([]any)
	if len(ps) == 0 || !strings.HasPrefix(ps[0].(map[string]any)["path"].(string), "$.apps[0]") ||
		ps[0].(map[string]any)["severity"] != "error" {
		t.Fatalf("problems %v", ps)
	}
	if got := h.listIDs("acme", "providers"); len(got) != 1 {
		t.Fatalf("refused delete removed it: %v", got)
	}
	if n := h.auditLines("tenant_config_rejected", `"tenant":"acme"`, `"reason":"invalid_config"`, `"id":"own"`, `"op":"delete"`); n != 1 {
		t.Fatalf("refused delete audited %d times", n)
	}
	// So is an app naming a provider acme has not got.
	bad := h.ownApp(map[string]any{"any_user": true})
	bad.Providers = []string{"missing"}
	if resp, out = h.adminDo("PUT", "/admin/tenants/acme/apps/whoami", tenantAdminToken, objectBody(t, bad)); resp.StatusCode != http.StatusBadRequest || errCode(out) != "invalid_config" {
		t.Fatalf("app naming a missing provider: %d %v", resp.StatusCode, out)
	}

	// Removing an object acme has not got is 404, audited.
	if resp, out = h.adminDo("DELETE", "/admin/tenants/acme/apps/wiki", tenantAdminToken, ""); resp.StatusCode != http.StatusNotFound || errCode(out) != "not_found" {
		t.Fatalf("delete missing app: %d %v", resp.StatusCode, out)
	}
	if n := h.auditLines("tenant_config_rejected", `"tenant":"acme"`, `"reason":"not_found"`, `"id":"wiki"`); n != 1 {
		t.Fatalf("missing delete audited %d times", n)
	}

	// The app alone cannot go (the file's apps would need the file's
	// providers); removing everything at once serves acme with the file's
	// again.
	if resp, out = h.adminDo("DELETE", "/admin/tenants/acme/apps/whoami", tenantAdminToken, ""); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete last app: %d %v", resp.StatusCode, out)
	}
	if resp, out = h.adminDo("PUT", "/admin/tenants/acme/config", tenantAdminToken, `{}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("empty config: %d %v", resp.StatusCode, out)
	}
	if c, _, _ := h.browser().startAt(acme, "own"); c == http.StatusFound {
		t.Fatal("own still served after it was removed")
	}
	if c, client, _ := h.browser().startAt(acme, "corp"); c != http.StatusFound || client != tenantClient {
		t.Fatalf("file provider at acme: %d %s", c, client)
	}
	if n := h.auditLines("tenant_config_written", `"tenant":"acme"`, `"op":"replace"`); n != 2 {
		t.Fatalf("replaces audited %d times", n)
	}
}

// TestTenantObjectsAdminRefusals (#91): calls the tenant configuration
// admin API cannot serve are refused before anything is stored.
func TestTenantObjectsAdminRefusals(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{adminToken: tenantAdminToken})
	if _, err := h.tenants.UpdateTenant("globex", func(x *tenant.Tenant) error {
		x.Disabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	good := objectBody(t, h.ownProvider(nil))
	withSecret := strings.Replace(good, `"client_secret_env":"CORP_SECRET"`, `"client_secret":"s3cr3t-value"`, 1)
	if withSecret == good {
		t.Fatal("no client_secret_env in the provider")
	}
	for _, c := range []struct {
		name, method, path, token, body, ctype string
		status                                 int
		code                                   string
	}{
		{"no token", "GET", "/admin/tenants/acme/providers", "", "", "", 401, "unauthenticated"},
		{"wrong token", "PUT", "/admin/tenants/acme/providers/own", "not-the-admin-token-at-all", good, "", 401, "unauthenticated"},
		{"bad tenant", "GET", "/admin/tenants/Acme!/providers", tenantAdminToken, "", "", 400, "invalid_argument"},
		{"organization", "GET", "/admin/tenants/acme%2Feng/apps", tenantAdminToken, "", "", 400, "invalid_argument"},
		{"unknown tenant", "GET", "/admin/tenants/initech/providers", tenantAdminToken, "", "", 404, "tenant_not_found"},
		{"unknown tenant write", "PUT", "/admin/tenants/initech/providers/own", tenantAdminToken, good, "", 404, "tenant_not_found"},
		{"disabled tenant", "PUT", "/admin/tenants/globex/providers/own", tenantAdminToken, good, "", 403, "tenant_disabled"},
		{"id mismatch", "PUT", "/admin/tenants/acme/providers/other", tenantAdminToken, good, "", 400, "invalid_argument"},
		{"client secret", "PUT", "/admin/tenants/acme/providers/own", tenantAdminToken, withSecret, "", 400, "invalid_argument"},
		{"unknown member", "PUT", "/admin/tenants/acme/apps/whoami", tenantAdminToken, `{"id":"whoami","colour":"red"}`, "", 400, "invalid_argument"},
		{"two objects", "PUT", "/admin/tenants/acme/apps/whoami", tenantAdminToken, `{"id":"whoami"} {}`, "", 400, "invalid_argument"},
		{"not JSON", "PUT", "/admin/tenants/acme/apps/whoami", tenantAdminToken, `id=whoami`, "", 400, "invalid_argument"},
		{"content type", "PUT", "/admin/tenants/acme/providers/own", tenantAdminToken, good, "text/plain", 400, "invalid_argument"},
		{"too large", "PUT", "/admin/tenants/acme/apps/whoami", tenantAdminToken,
			`{"id":"whoami","hosts":["` + strings.Repeat("a", MaxConfigObjectBody) + `"]}`, "", 413, "invalid_argument"},
		{"long id", "DELETE", "/admin/tenants/acme/apps/" + strings.Repeat("a", maxObjectIDLen+1), tenantAdminToken, "", "", 400, "invalid_argument"},
		{"invalid object", "PUT", "/admin/tenants/acme/providers/own", tenantAdminToken, `{"id":"own","type":"ldap"}`, "", 400, "invalid_config"},
		{"config unknown member", "PUT", "/admin/tenants/acme/config", tenantAdminToken, `{"providers":[],"keys":[]}`, "", 400, "invalid_argument"},
		{"config twice", "PUT", "/admin/tenants/acme/config", tenantAdminToken, `{"apps":[{"id":"a"},{"id":"a"}]}`, "", 400, "invalid_config"},
		{"config disabled", "PUT", "/admin/tenants/globex/config", tenantAdminToken, `{}`, "", 403, "tenant_disabled"},
		{"config unknown tenant", "GET", "/admin/tenants/initech/config", tenantAdminToken, "", "", 404, "tenant_not_found"},
	} {
		t.Run(c.name, func(t *testing.T) {
			req, _ := http.NewRequest(c.method, h.admin.URL+c.path, strings.NewReader(c.body))
			if c.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			if c.ctype != "" {
				req.Header.Set("Content-Type", c.ctype)
			}
			if c.token != "" {
				req.Header.Set("Authorization", "Bearer "+c.token)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			if resp.StatusCode != c.status || errCode(out) != c.code {
				t.Fatalf("%d %v, want %d %s", resp.StatusCode, out, c.status, c.code)
			}
		})
	}
	// Nothing was stored anywhere.
	for _, tid := range []string{"acme", tenant.Default} {
		for _, k := range []string{"providers", "apps"} {
			if ids := h.listIDs(tid, k); len(ids) != 0 {
				t.Fatalf("%s holds %s %v", tid, k, ids)
			}
		}
	}
	if strings.Contains(h.logs.String(), "s3cr3t-value") {
		t.Fatal("a refused secret reached the logs")
	}
}

// TestTenantObjectsAdminWithoutTenancy (#91): a server serving no
// tenants keeps no objects and says so.
func TestTenantObjectsAdminWithoutTenancy(t *testing.T) {
	h := newHarness(t, harnessOpts{adminToken: tenantAdminToken})
	resp, out := h.adminDo("GET", "/admin/tenants/default/providers", tenantAdminToken, "")
	if resp.StatusCode != http.StatusNotFound || errCode(out) != "not_found" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
}
