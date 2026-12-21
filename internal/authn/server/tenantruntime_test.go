package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/tenantconfig"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// ownClient is the client the "own" provider of acme signs in with: a
// client of its own at the identity provider, which knows acme's and its
// organization's callbacks only.
const ownClient = "wicket-acme"

// ownProvider is acme's own OpenID provider "own": the harness's identity
// provider with ownClient. change edits it before it is decoded.
func (th *tenantHarness) ownProvider(change func(p map[string]any)) config.Provider {
	th.t.Helper()
	m := map[string]any{"id": "own", "type": "oidc", "display_name": "Acme SSO", "issuer": th.idp.Issuer(),
		"client_id": ownClient, "client_secret_env": "CORP_SECRET", "userinfo": true}
	if change != nil {
		change(m)
	}
	var p config.Provider
	decodeInto(th.t, m, &p)
	return p
}

// ownApp is acme's own whoami app at the harness's host, accepting only
// the "own" provider, with allow as its access rule.
func (th *tenantHarness) ownApp(allow map[string]any) config.App {
	th.t.Helper()
	var a config.App
	decodeInto(th.t, map[string]any{"id": "whoami", "hosts": []string{th.host}, "providers": []string{"own"}, "allow": allow}, &a)
	return a
}

func decodeInto(t testing.TB, m map[string]any, v any) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// base is the file's configuration the server runs.
func (th *tenantHarness) base() *config.Config { return th.srv.rt.Load().cfg }

// seedAcme gives acme its own provider and app, and registers ownClient
// at the identity provider.
func (th *tenantHarness) seedAcme(allow map[string]any, change func(p map[string]any)) {
	th.t.Helper()
	acme := th.public + "/t/acme"
	if !th.idp.AddClient(fakeidp.Client{ID: ownClient, Secret: clientSecret,
		RedirectURIs: []string{acme + "/callback/own", acme + "/o/eng/callback/own"}}) {
		th.t.Fatal("AddClient")
	}
	if _, err := th.objects.Seed(th.base(), "acme", tenantconfig.Objects{
		Providers: []config.Provider{th.ownProvider(change)}, Apps: []config.App{th.ownApp(allow)}}); err != nil {
		th.t.Fatal(err)
	}
}

// calls is how often Tenancy.Config was asked for scope.
func (th *tenantHarness) calls(scope string) int {
	th.configMu.Lock()
	defer th.configMu.Unlock()
	return th.configCalls[scope]
}

// loginAt signs user in at the site base with provider pid and returns
// where the callback sent the browser.
func (b *browser) loginAt(base, pid, user, pass string) string {
	b.h.t.Helper()
	resp, body := b.get(base + "/login?" + url.Values{"app": {"whoami"}, "provider": {pid}}.Encode())
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("login at %s with %s: %d %s", base, pid, resp.StatusCode, body)
	}
	resp, body = b.get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("authorize form: %d %s", resp.StatusCode, body)
	}
	action, fields := formFields(body)
	fields.Set("username", user)
	fields.Set("password", pass)
	resp, body = b.post(action, fields)
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("authorize submit: %d %s", resp.StatusCode, body)
	}
	resp, body = b.get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("callback: %d %s\nlogs:\n%s", resp.StatusCode, body, b.h.logs.String())
	}
	return resp.Header.Get("Location")
}

// startAt starts a login at the site base with provider pid and returns
// the status and, for a redirect to the provider, its client_id and
// redirect_uri.
func (b *browser) startAt(base, pid string) (status int, client, redirect string) {
	b.h.t.Helper()
	resp, _ := b.get(base + "/login?" + url.Values{"app": {"whoami"}, "provider": {pid}}.Encode())
	if resp.StatusCode != http.StatusFound {
		return resp.StatusCode, "", ""
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		b.h.t.Fatal(err)
	}
	return resp.StatusCode, u.Query().Get("client_id"), u.Query().Get("redirect_uri")
}

// TestTenantOwnConfiguration (#91): a tenant with providers and apps of
// its own is served with them, at its address and its organizations',
// in place of the file's; every other tenant, and the default one, keeps
// the file's.
func TestTenantOwnConfiguration(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	h.seedAcme(map[string]any{"any_user": true}, nil)
	acme, globex := h.public+"/t/acme", h.public+"/t/globex"

	b := h.browser()
	if code, client, redirect := b.startAt(acme, "own"); code != http.StatusFound || client != ownClient || redirect != acme+"/callback/own" {
		t.Fatalf("own at acme: %d %q %q", code, client, redirect)
	}
	if code, client, redirect := b.startAt(acme+"/o/eng", "own"); code != http.StatusFound || client != ownClient || redirect != acme+"/o/eng/callback/own" {
		t.Fatalf("own at acme/eng: %d %q %q", code, client, redirect)
	}
	// The file's providers are not acme's.
	for _, pid := range []string{"corp", "partner"} {
		if code, _, _ := b.startAt(acme, pid); code == http.StatusFound {
			t.Fatalf("acme signs in with the file's %s", pid)
		}
	}
	// globex and the default tenant are served as the file says.
	for _, base := range []string{globex, h.public} {
		if code, client, _ := b.startAt(base, "corp"); code != http.StatusFound || client != tenantClient {
			t.Fatalf("corp at %s: %d %q", base, code, client)
		}
		if code, _, _ := b.startAt(base, "own"); code == http.StatusFound {
			t.Fatalf("%s signs in with acme's provider", base)
		}
	}

	// A login at acme with its own provider passes acme's own app, bob
	// included, whom the file's whoami refuses.
	bob := h.browser()
	bob.loginAt(acme, "own", "bob", "bob-pass")
	if c := bob.authSite(acme, "/").StatusCode; c != http.StatusOK {
		t.Fatalf("forward-auth at acme: %d\n%s", c, h.logs.String())
	}
	if h.openedStore(tenant.In("acme")).Len() != 1 {
		t.Fatal("the session is not in acme's store")
	}
	// The file's whoami, at globex, refuses bob (not in eng).
	g := h.browser()
	g.loginAt(globex, "corp", "bob", "bob-pass")
	if c := g.authSite(globex, "/").StatusCode; c != http.StatusForbidden {
		t.Fatalf("forward-auth at globex: %d", c)
	}
	h.expectAuditTenantLoad(t, "acme")
}

// expectAuditTenantLoad checks a config.load audit line names tenant.
func (th *tenantHarness) expectAuditTenantLoad(t *testing.T, id string) {
	t.Helper()
	for _, line := range strings.Split(th.logs.String(), "\n") {
		if strings.Contains(line, `"audit":true`) && strings.Contains(line, `"tenant":"`+id+`"`) && strings.Contains(line, `"providers":`) {
			return
		}
	}
	t.Fatalf("no configuration audit record names %s:\n%s", id, th.logs.String())
}

// TestTenantRuntimeBuiltOnce (#91): a tenant's runtime is built at its
// first request, by one build however many requests arrive together, and
// kept: organizations share their tenant's, and a tenant served as the
// file says holds the running configuration's own runtime.
func TestTenantRuntimeBuiltOnce(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	h.seedAcme(map[string]any{"any_user": true}, nil)
	if n := h.calls("acme"); n != 0 {
		t.Fatalf("built before any request: %d", n)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := h.browser()
			if c, _, _ := b.startAt(h.public+"/t/acme", "own"); c != http.StatusFound {
				t.Errorf("login: %d", c)
			}
			if c, _, _ := b.startAt(h.public+"/t/acme/o/eng", "own"); c != http.StatusFound {
				t.Errorf("login at the organization: %d", c)
			}
		}()
	}
	wg.Wait()
	if n := h.calls("acme"); n != 1 {
		t.Fatalf("acme's configuration was asked for %d times", n)
	}
	if n := h.calls("acme/eng"); n != 0 {
		t.Fatal("the organization's configuration was asked for; it is its tenant's")
	}
	h.expectAuditTenantLoad(t, "acme")

	ctx := context.Background()
	base := h.srv.rt.Load()
	g, err := h.srv.runtimeFor(ctx, "globex")
	if err != nil || g != base {
		t.Fatalf("globex is not served with the running configuration's runtime: %v", err)
	}
	a, err := h.srv.runtimeFor(ctx, "acme")
	if err != nil || a == base || a.providers["own"] == nil || a.providers["corp"] != nil {
		t.Fatalf("acme's runtime: %v", err)
	}
}

// TestTenantRuntimeSharesProviders (#91): a tenant with apps of its own
// and the file's providers is served with the running configuration's
// providers themselves, metadata and caches included, while their claims
// are the same; a provider whose claims its apps change is its own.
func TestTenantRuntimeSharesProviders(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	var open config.App
	decodeInto(t, map[string]any{"id": "whoami", "hosts": []string{h.host}, "providers": []string{"corp", "partner"},
		"allow": map[string]any{"groups": []string{"eng"}}}, &open)
	if _, err := h.objects.PutApp(h.base(), "acme", open); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base := h.srv.rt.Load()
	a, err := h.srv.runtimeFor(ctx, "acme")
	if err != nil || a == base {
		t.Fatalf("acme's runtime: %v", err)
	}
	for _, pid := range []string{"corp", "partner"} {
		if a.providers[pid] != base.providers[pid] {
			t.Fatalf("%s was built again for acme", pid)
		}
	}
	// An app whose rule reads a claim the file's apps do not: corp keeps
	// that claim for acme only, so acme's corp is its own.
	var claimApp config.App
	decodeInto(t, map[string]any{"id": "whoami", "hosts": []string{h.host}, "providers": []string{"corp", "partner"},
		"allow": map[string]any{"claims": []any{map[string]any{"claim": "department", "equals": "research"}}}}, &claimApp)
	if _, err := h.objects.PutApp(h.base(), "acme", claimApp); err != nil {
		t.Fatal(err)
	}
	if a, err = h.srv.runtimeFor(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if a.providers["corp"] == base.providers["corp"] || a.providers["partner"] == base.providers["partner"] {
		t.Fatal("a provider with other claims was shared")
	}
}

// TestTenantRuntimeRebuilt (#91): a write to a tenant's objects, and a
// reload, serve its next request with what they changed; a session that
// the change leaves valid keeps working.
func TestTenantRuntimeRebuilt(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	h.seedAcme(map[string]any{"any_user": true}, nil)
	acme := h.public + "/t/acme"
	b := h.browser()
	b.loginAt(acme, "own", "bob", "bob-pass")
	if c := b.authSite(acme, "/").StatusCode; c != http.StatusOK {
		t.Fatalf("before: %d", c)
	}
	// acme's whoami now asks for eng, which bob is not in.
	if _, err := h.objects.PutApp(h.base(), "acme", h.ownApp(map[string]any{"groups": []string{"eng"}})); err != nil {
		t.Fatal(err)
	}
	if c := b.authSite(acme, "/").StatusCode; c != http.StatusForbidden {
		t.Fatalf("after the app changed: %d", c)
	}
	if n := h.calls("acme"); n != 2 {
		t.Fatalf("acme built %d times, want 2", n)
	}
	// A write that changes nothing builds nothing again.
	if _, err := h.objects.PutApp(h.base(), "acme", h.ownApp(map[string]any{"groups": []string{"eng"}})); err != nil {
		t.Fatal(err)
	}
	b.authSite(acme, "/")
	if n := h.calls("acme"); n != 2 {
		t.Fatalf("an unchanged write rebuilt acme: %d", n)
	}
	// A reload builds every tenant again at its next request.
	if err := h.srv.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := b.authSite(acme, "/").StatusCode; c != http.StatusForbidden {
		t.Fatalf("after the reload: %d", c)
	}
	if n := h.calls("acme"); n != 3 {
		t.Fatalf("acme built %d times after a reload, want 3", n)
	}
	// acme moves its app to a copy of the file's corp and removes its own
	// provider: the session at "own" is refused, as one whose provider an
	// app no longer lists is after a reload, and corp signs in at acme.
	if _, err := h.objects.PutProvider(h.base(), "acme", h.base().Providers[0]); err != nil {
		t.Fatal(err)
	}
	var corpApp config.App
	decodeInto(t, map[string]any{"id": "whoami", "hosts": []string{h.host}, "providers": []string{"corp"},
		"allow": map[string]any{"any_user": true}}, &corpApp)
	if _, err := h.objects.PutApp(h.base(), "acme", corpApp); err != nil {
		t.Fatal(err)
	}
	if _, err := h.objects.DeleteProvider(h.base(), "acme", "own"); err != nil {
		t.Fatal(err)
	}
	if c := b.authSite(acme, "/").StatusCode; c != http.StatusForbidden {
		t.Fatalf("a session at a removed provider: %d", c)
	}
	if code, client, _ := b.startAt(acme, "corp"); code != http.StatusFound || client != tenantClient {
		t.Fatalf("corp at acme: %d %q", code, client)
	}
}

// TestTenantRuntimeUnavailable (#91): a tenant whose configuration
// cannot be built is refused with 503 tenant_unavailable and a
// Retry-After, is not asked again until tenantRetry has passed, and is
// served once it can be built; other tenants are not affected.
func TestTenantRuntimeUnavailable(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	h.seedAcme(map[string]any{"any_user": true}, nil)
	acme := h.public + "/t/acme"
	b := h.browser()
	// globex is built before the failure starts.
	if c, _, _ := b.startAt(h.public+"/t/globex", "corp"); c != http.StatusFound {
		t.Fatalf("globex: %d", c)
	}
	h.configMu.Lock()
	h.configErr = errors.New("store down")
	h.configMu.Unlock()
	for range 3 {
		resp, body := b.get(acme + "/login?app=whoami&provider=own")
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, `"tenant_unavailable"`) ||
			resp.Header.Get("Retry-After") != "5" {
			t.Fatalf("acme while its configuration fails: %d %q %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
		}
	}
	if n := h.calls("acme"); n != 1 {
		t.Fatalf("asked %d times inside tenantRetry", n)
	}
	if !strings.Contains(h.logs.String(), "store down") {
		t.Fatal("the failure is not logged")
	}
	// The admin API refuses the scope the same way.
	resp, out := h.adminDo("GET", "/admin/sessions?tenant=acme", "", "")
	if resp.StatusCode != http.StatusServiceUnavailable || jsonString(t, out) == "" {
		t.Fatalf("admin: %d", resp.StatusCode)
	}
	if c, _, _ := b.startAt(h.public+"/t/globex", "corp"); c != http.StatusFound {
		t.Fatalf("globex while acme fails: %d", c)
	}
	h.configMu.Lock()
	h.configErr = nil
	h.configMu.Unlock()
	if resp, _ := b.get(acme + "/login?app=whoami&provider=own"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("served again inside tenantRetry: %d", resp.StatusCode)
	}
	h.clk.Advance(tenantRetry)
	if c, _, _ := b.startAt(acme, "own"); c != http.StatusFound {
		t.Fatalf("acme after its configuration recovered: %d", c)
	}
	if n := h.calls("acme"); n != 2 {
		t.Fatalf("asked %d times, want 2", n)
	}
	h.expectAudit("config_load_failed", "")
}

// TestTenantRuntimeRevalidation (#91): a pass revalidates each scope's
// sessions with the providers its tenant is served with: acme's own
// provider's sessions are revalidated, at its own interval.
func TestTenantRuntimeRevalidation(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	h.seedAcme(map[string]any{"any_user": true}, func(p map[string]any) {
		p["revalidate"] = map[string]any{"interval": "1m"}
	})
	b := h.browser()
	b.loginAt(h.public+"/t/acme", "own", "alice", "alice-pass")
	ctx := context.Background()
	if res := h.srv.Revalidate(ctx); res != (RevalidateResult{}) {
		t.Fatalf("early pass: %+v", res)
	}
	h.clk.Advance(61 * time.Second)
	if res := h.srv.Revalidate(ctx); res != (RevalidateResult{Checked: 1, Confirmed: 1}) {
		t.Fatalf("pass: %+v\n%s", res, h.logs.String())
	}
	h.idp.EndSessions("alice")
	h.clk.Advance(61 * time.Second)
	if res := h.srv.Revalidate(ctx); res != (RevalidateResult{Checked: 1, Ended: 1}) {
		t.Fatalf("pass after the provider ended it: %+v", res)
	}
	if c := b.authSite(h.public+"/t/acme", "/").StatusCode; c != http.StatusUnauthorized {
		t.Fatalf("a refused session still signs in: %d", c)
	}
	// A tenant whose configuration fails is skipped, the rest revalidated.
	h.configMu.Lock()
	h.configErr = errors.New("store down")
	h.configMu.Unlock()
	if err := h.srv.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if res := h.srv.Revalidate(ctx); res.Checked != 0 {
		t.Fatalf("pass while acme fails: %+v", res)
	}
	if !strings.Contains(h.logs.String(), "revalidation skipped") {
		t.Fatal("the skipped tenant is not logged")
	}
}

// TestTenantRuntimeBackchannelLogout (#91): a tenant's own provider ends
// its sessions through back-channel logout at the tenant's address; the
// same token is refused at a tenant without that provider.
func TestTenantRuntimeBackchannelLogout(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	h.seedAcme(map[string]any{"any_user": true}, nil)
	acme := h.public + "/t/acme"
	b := h.browser()
	b.loginAt(acme, "own", "alice", "alice-pass")
	sids := h.idp.Sessions("alice")
	tok, err := h.idp.LogoutToken(ownClient, "", sids[len(sids)-1])
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ := h.postLogout("/t/globex/backchannel-logout/own", formType, form(tok))
	if code != http.StatusBadRequest || out["error_description"] != reasonLogoutProvider {
		t.Fatalf("at globex: %d %v", code, out)
	}
	if code, out, _ := h.postLogout("/t/acme/backchannel-logout/own", formType, form(tok)); code != http.StatusOK {
		t.Fatalf("at acme: %d %v", code, out)
	}
	if c := b.authSite(acme, "/").StatusCode; c != http.StatusUnauthorized {
		t.Fatalf("still signed in: %d", c)
	}
	h.wantMetrics(`wicket_backchannel_logouts_total{provider="own",result="accepted"} 1`)
}

// TestTenantRuntimeSAML (#91): a tenant's own SAML provider is a service
// provider at the tenant's address only, built with the tenant's runtime
// and its metadata fetched once, and RefreshMetadata keeps its metadata
// fresh with the file's providers'.
func TestTenantRuntimeSAML(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	fedKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	fedCert, err := fakeidp.SelfSignedCert(fedKey, "federation", h.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, h.dir, "federation.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fedCert.Raw}))
	h.idp.SetMetadataSigning(&fakeidp.MetadataSigning{Key: fedKey, Cert: fedCert, ValidUntil: h.clk.Now().Add(10 * 24 * time.Hour)})
	var p config.Provider
	decodeInto(t, map[string]any{"id": "acme-saml", "type": "saml", "display_name": "Acme SAML",
		"idp_metadata_url": h.idp.Issuer() + "/saml/metadata", "idp_metadata_refresh": "1h",
		"idp_metadata_signing_cert_file": filepath.Join(h.dir, "federation.pem")}, &p)
	var a config.App
	decodeInto(t, map[string]any{"id": "whoami", "hosts": []string{h.host}, "providers": []string{"acme-saml"},
		"allow": map[string]any{"any_user": true}}, &a)
	if _, err := h.objects.Seed(h.base(), "acme", tenantconfig.Objects{Providers: []config.Provider{p}, Apps: []config.App{a}}); err != nil {
		t.Fatal(err)
	}
	fetches := h.idp.MetadataFetches()
	acme := h.public + "/t/acme"
	for range 2 {
		resp, body := h.browser().get(acme + "/saml/acme-saml/metadata")
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `entityID="`+acme+`/saml/acme-saml/metadata"`) ||
			!strings.Contains(body, acme+"/saml/acme-saml/acs") {
			t.Fatalf("metadata at acme: %d %s", resp.StatusCode, body)
		}
	}
	if n := h.idp.MetadataFetches() - fetches; n != 1 {
		t.Fatalf("the identity provider's metadata was fetched %d times", n)
	}
	for _, base := range []string{h.public, h.public + "/t/globex"} {
		if resp, _ := h.browser().get(base + "/saml/acme-saml/metadata"); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("acme's SAML provider at %s: %d", base, resp.StatusCode)
		}
	}
	ctx := context.Background()
	if res := h.srv.RefreshMetadata(ctx); res.Due != 0 {
		t.Fatalf("refresh before due: %+v", res)
	}
	h.clk.Advance(time.Hour + time.Minute)
	if res := h.srv.RefreshMetadata(ctx); res.Due != 1 || res.Same != 1 {
		t.Fatalf("refresh of acme's provider: %+v", res)
	}
}
