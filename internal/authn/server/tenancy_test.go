package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/authn/tenantconfig"
	pclock "github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// tenantHarness is a harness whose wicket serves each public request in
// the tenant its path names: acme, globex and organization acme/eng
// besides default, resolved from the path prefix /t, over one tenant
// registry on a memstore. The harness's server, listeners, public URL and
// Options.Sessions are replaced by the tenanted ones; the identity
// provider knows the tenants' callbacks through a client of its own.
type tenantHarness struct {
	*harness
	tenants  *tenant.Store
	resolver *tenant.Resolver
	// opened are the stores the server opened through Tenancy.Sessions.
	// openErr, when set, fails the next opens; openLogs opens each scope's
	// sessions on a log file instead, so Close can be seen.
	openMu   sync.Mutex
	opened   map[tenant.Scope]*session.Store
	openErr  error
	openLogs bool
	// objects are the tenants' own providers and apps, served through
	// Tenancy.Config (config); configErr, when set, fails the next
	// builds, and configCalls counts them by tenant.
	objects     *tenantconfig.Store
	configMu    sync.Mutex
	configErr   error
	configCalls map[string]int
	// orgs keeps the organizations' members and invitations
	// (Tenancy.Orgs), on the harness's clock.
	orgs *orgs.Store
}

// harnessClock is the real clock telling the harness's time.
type harnessClock struct {
	pclock.Clock
	c *clock
}

func (hc harnessClock) Now() time.Time { return hc.c.Now() }

// tenantSites are the path prefixes of the scopes other than default.
var tenantSites = []string{"/t/acme", "/t/globex", "/t/acme/o/eng"}

const tenantClient = "wicket-tenants"

func newTenantHarness(t testing.TB, o harnessOpts) *tenantHarness {
	t.Helper()
	pub, admin := httptest.NewUnstartedServer(nil), httptest.NewUnstartedServer(nil)
	host := pub.Listener.Addr().String()
	public := "https://" + host
	mutate := o.cfgMutate
	o.cfgMutate = func(cfg map[string]any) {
		if mutate != nil {
			mutate(cfg)
		}
		cfg["public_url"] = public
		corp := cfg["providers"].([]any)[0].(map[string]any)
		corp["client_id"], corp["post_logout_redirect_url"] = tenantClient, public+"/logged-out"
		cfg["apps"].([]any)[0].(map[string]any)["hosts"] = []string{host}
	}
	h := newHarness(t, o)
	uris := []string{public + "/callback/corp"}
	for _, p := range tenantSites {
		uris = append(uris, public+p+"/callback/corp")
	}
	if !h.idp.AddClient(fakeidp.Client{ID: tenantClient, Secret: clientSecret, RedirectURIs: uris,
		PostLogoutRedirectURIs: []string{public + "/logged-out"}}) {
		t.Fatal("AddClient")
	}
	// The partner SAML provider's service provider at each scope's address.
	for _, p := range append([]string{""}, tenantSites...) {
		sp := fakeidp.ServiceProvider{EntityID: public + p + "/saml/partner/metadata", ACSURL: public + p + "/saml/partner/acs",
			SignAssertion: true, SignResponse: true, SingleLogoutURL: public + p + "/saml/partner/slo", LogoutCert: h.spCert}
		if o.encrypt {
			sp.EncryptCert = h.spCert
		}
		if o.signRequests {
			sp.RequestCert = h.spCert
		}
		if !h.idp.AddServiceProvider(sp) {
			t.Fatal("AddServiceProvider")
		}
	}
	th := &tenantHarness{harness: h, opened: map[tenant.Scope]*session.Store{}, configCalls: map[string]int{}}
	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceConfig, storage.SpaceMembers}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{tenant.Default, "acme", "globex"} {
		if _, err := ts.EnsureTenant(id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "eng"}); err != nil {
		t.Fatal(err)
	}
	th.tenants = ts
	if th.objects, err = tenantconfig.New(ts, func(k string) string {
		if k == "CORP_SECRET" {
			return clientSecret
		}
		return ""
	}); err != nil {
		t.Fatal(err)
	}
	if th.resolver, err = tenant.NewResolver(tenant.ResolverOptions{PublicURL: public, PathPrefix: "/t",
		Default: tenant.Default, CookieName: TenantCookieBase, Usable: ts.Usable, Check: ts.Check}); err != nil {
		t.Fatal(err)
	}
	sessions, err := session.Open(session.Options{Now: h.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sessions.Close() })
	so := h.srv.opts
	so.Sessions, so.Metrics = sessions, metrics.New()
	if th.orgs, err = orgs.New(ts, so.Keys, orgs.Options{Clock: harnessClock{Clock: pclock.Real(), c: h.clk}}); err != nil {
		t.Fatal(err)
	}
	so.Tenancy = &Tenancy{Resolver: th.resolver, Sessions: th.open, Config: th.config, Objects: th.objects, Orgs: th.orgs}
	srv, err := New(so)
	if err != nil {
		t.Fatal(err)
	}
	th.objects.OnChange(srv.TenantChanged)
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Error(err)
		}
	})
	pub.Config.Handler = srv.Handler()
	pub.StartTLS()
	t.Cleanup(pub.Close)
	admin.Config.Handler = srv.AdminHandler()
	admin.Start()
	t.Cleanup(admin.Close)
	h.srv, h.pub, h.admin, h.public, h.host, h.sessions = srv, pub, admin, public, host, sessions
	return th
}

// open is the harness's Tenancy.Sessions.
func (th *tenantHarness) open(sc tenant.Scope) (*session.Store, error) {
	th.openMu.Lock()
	defer th.openMu.Unlock()
	if th.openErr != nil {
		return nil, th.openErr
	}
	if th.opened[sc] != nil {
		th.t.Errorf("sessions of %s opened twice", sc)
	}
	so := session.Options{Storage: th.tenants, Scope: sc, Now: th.clk.Now}
	if th.openLogs {
		so = session.Options{Path: filepath.Join(th.dir, "sessions-"+strings.ReplaceAll(sc.String(), "/", "-")+".log"), Now: th.clk.Now}
	}
	st, err := session.Open(so)
	if err == nil {
		th.opened[sc] = st
	}
	return st, err
}

// config is the harness's Tenancy.Config.
func (th *tenantHarness) config(base *config.Config, sc tenant.Scope) (*config.Config, error) {
	th.configMu.Lock()
	th.configCalls[sc.String()]++
	err := th.configErr
	th.configMu.Unlock()
	if err != nil {
		return nil, err
	}
	return th.objects.Config(base, sc)
}

// openedStore is the store the server opened for sc, or nil.
func (th *tenantHarness) openedStore(sc tenant.Scope) *session.Store {
	th.openMu.Lock()
	defer th.openMu.Unlock()
	return th.opened[sc]
}

// loginOIDCAt is loginOIDC at the site whose public URL is base.
func (b *browser) loginOIDCAt(base, user, pass, rd string) string {
	b.h.t.Helper()
	return b.loginOIDCApp(base, "whoami", user, pass, rd)
}

// loginOIDCApp is loginOIDCAt for app.
func (b *browser) loginOIDCApp(base, app, user, pass, rd string) string {
	b.h.t.Helper()
	q := url.Values{"app": {app}, "provider": {"corp"}}
	if rd != "" {
		q.Set("rd", rd)
	}
	resp, _ := b.get(base + "/login?" + q.Encode())
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("login: status %d", resp.StatusCode)
	}
	resp, body := b.get(resp.Header.Get("Location"))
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

// authSite calls forward-auth at the site whose public URL is base, the
// way a reverse proxy configured for that tenant does, with the
// browser's cookies.
func (b *browser) authSite(base, path string) *http.Response {
	b.h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/auth", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", b.h.host)
	req.Header.Set("X-Forwarded-Uri", path)
	u, _ := url.Parse(b.h.public)
	for _, c := range b.jar.Cookies(u) {
		req.AddCookie(c)
	}
	resp, err := b.h.noRedirect().Do(req)
	if err != nil {
		b.h.t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// cookie returns the value of the browser's cookie name, or "".
func (b *browser) cookie(name string) string {
	u, _ := url.Parse(b.h.public)
	for _, c := range b.jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// TestTenancyLogin (#91): a login at a tenant's address goes round the
// provider with that tenant's redirect_uri, sets that tenant's cookie,
// keeps the session in that tenant's store, and forward-auth there
// passes an upstream token issued by the tenant's public URL. The
// default tenant keeps the configuration's URLs, cookie and store.
func TestTenancyLogin(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	acme := h.public + "/t/acme"

	b := h.browser()
	resp, _ := b.get(acme + "/login?app=whoami&provider=corp")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	authURL, _ := url.Parse(resp.Header.Get("Location"))
	if got := authURL.Query().Get("redirect_uri"); got != acme+"/callback/corp" {
		t.Fatalf("redirect_uri %q", got)
	}
	b = h.browser()
	if rd := b.loginOIDCAt(acme, "alice", "alice-pass", "https://app.example.com/x"); rd != "https://app.example.com/x" {
		t.Fatalf("returned to %q", rd)
	}
	if b.cookie("__Host-wicket.acme") == "" || b.cookie("__Host-wicket") != "" {
		t.Fatalf("cookies: %v", b.jar.Cookies(&url.URL{Scheme: "https", Host: h.host}))
	}
	if h.sessions.Len() != 0 {
		t.Fatal("a tenant's login went into the default tenant's store")
	}
	if st := h.openedStore(tenant.In("acme")); st == nil || st.Len() != 1 {
		t.Fatal("the session is not in acme's store")
	}
	h.expectAudit("login_succeeded", "")
	if !strings.Contains(h.logs.String(), `"tenant":"acme"`) {
		t.Fatal("the login's audit record does not name the tenant")
	}

	// Forward-auth at acme passes it, with acme as the token's issuer.
	resp = b.authSite(acme, "/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forward-auth at acme: %d", resp.StatusCode)
	}
	if iss := upstreamPayload(t, resp.Header.Get(HeaderToken))["iss"]; iss != acme {
		t.Fatalf("upstream issuer %v", iss)
	}
	// The default tenant and globex know nothing of it: they send the
	// browser to sign in at their own addresses.
	for base, login := range map[string]string{h.public: h.public + "/login?", h.public + "/t/globex": h.public + "/t/globex/login?"} {
		resp = b.authSite(base, "/")
		if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get(HeaderRedirect), login) {
			t.Fatalf("forward-auth at %s: %d %q", base, resp.StatusCode, resp.Header.Get(HeaderRedirect))
		}
	}

	// A login at the default tenant is as before: the configuration's
	// URLs, the plain cookie, Options.Sessions, and its own issuer.
	d := h.browser()
	d.loginOIDC("alice", "alice-pass", "")
	if d.cookie("__Host-wicket") == "" || h.sessions.Len() != 1 {
		t.Fatal("the default tenant's login")
	}
	resp = d.authSite(h.public, "/")
	if resp.StatusCode != http.StatusOK || upstreamPayload(t, resp.Header.Get(HeaderToken))["iss"] != h.public {
		t.Fatalf("forward-auth at the default tenant: %d", resp.StatusCode)
	}
	if strings.Count(h.logs.String(), `"tenant":"default"`) != 0 {
		t.Fatal("the default tenant is named in audit records")
	}

	// An organization is a scope of its own.
	o := h.browser()
	o.loginOIDCAt(acme+"/o/eng", "carol", "carol-pass", "")
	if o.cookie("__Host-wicket.acme.eng") == "" || h.openedStore(tenant.InOrg("acme", "eng")).Len() != 1 {
		t.Fatal("the organization's login")
	}
	if o.authSite(acme, "/").StatusCode != http.StatusUnauthorized || o.authSite(acme+"/o/eng", "/").StatusCode != http.StatusOK {
		t.Fatal("the organization's session is not its own")
	}
	if h.srv.sessionCount() != 3 {
		t.Fatalf("sessionCount %d", h.srv.sessionCount())
	}
}

// TestTenancyIsolation (#91): a cookie, login state or form token made
// for one scope does not open in another, under any cookie name.
func TestTenancyIsolation(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	acme, globex := h.public+"/t/acme", h.public+"/t/globex"
	b := h.browser()
	b.loginOIDCAt(acme, "alice", "alice-pass", "")
	stolen := b.cookie("__Host-wicket.acme")

	// The acme cookie's value under the default's and globex's names.
	for base, name := range map[string]string{h.public: "__Host-wicket", globex: "__Host-wicket.globex",
		acme + "/o/eng": "__Host-wicket.acme.eng"} {
		req, _ := http.NewRequest(http.MethodGet, base+"/auth", nil)
		req.Header.Set("X-Forwarded-Host", h.host)
		req.Header.Set("X-Forwarded-Uri", "/")
		req.AddCookie(&http.Cookie{Name: name, Value: stolen})
		resp, err := h.noRedirect().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("acme's cookie as %s at %s: %d", name, base, resp.StatusCode)
		}
	}

	// A login started at acme can't finish at globex: the login cookie
	// is sealed for acme.
	x := h.browser()
	resp, _ := x.get(acme + "/login?app=whoami&provider=corp")
	authURL, _ := url.Parse(resp.Header.Get("Location"))
	state := authURL.Query().Get("state")
	resp, _ = x.get(globex + "/callback/corp?code=abc&state=" + url.QueryEscape(state))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("acme's login finished at globex: %d", resp.StatusCode)
	}
	h.expectAudit("login_failed", "state_cookie_invalid")

	// acme's sign-out and sessions forms post to acme, and their tokens
	// don't work at the default tenant even with acme's cookie there.
	_, body := b.get(acme + "/logout")
	action, fields := formFields(body)
	if action != acme+"/logout" {
		t.Fatalf("sign-out form posts to %q", action)
	}
	_, body = b.get(acme + "/sessions")
	if a, _ := formFields(body); a != acme+"/sessions/end" {
		t.Fatalf("sessions form posts to %q", a)
	}
	b.jar.SetCookies(&url.URL{Scheme: "https", Host: h.host}, []*http.Cookie{{Name: "__Host-wicket", Value: stolen, Path: "/"}})
	resp, _ = b.post(h.public+"/logout", fields)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != h.public+"/logged-out" {
		t.Fatalf("default-tenant logout with acme's token: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if h.openedStore(tenant.In("acme")).Len() != 1 {
		t.Fatal("a logout at the default tenant ended acme's session")
	}
	// An Origin of another host is refused; the tenant's own is taken.
	req, _ := http.NewRequest(http.MethodPost, acme+"/logout", strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if resp := b.do(req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin logout: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, acme+"/logout", strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", h.public)
	resp = b.do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || h.openedStore(tenant.In("acme")).Len() != 0 {
		t.Fatalf("acme logout: %d", resp.StatusCode)
	}
}

// TestTenancySessionsPage (#91): the sessions page of a tenant lists and
// ends that tenant's sessions only, though the user is the same at the
// provider.
func TestTenancySessionsPage(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	acme := h.public + "/t/acme"
	home := h.browser()
	home.loginOIDC("alice", "alice-pass", "")
	a1, a2 := h.browser(), h.browser()
	a1.loginOIDCAt(acme, "alice", "alice-pass", "")
	a2.loginOIDCAt(acme, "alice", "alice-pass", "")

	_, body := a1.get(acme + "/sessions")
	if n := strings.Count(body, `name="id"`); n != 2 {
		t.Fatalf("acme's sessions page lists %d sessions", n)
	}
	action, fields := formFields(body)
	fields.Del("id")
	fields.Set("all", "others")
	resp, _ := a1.post(action, fields)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != acme+"/sessions" {
		t.Fatalf("end others: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if a2.authSite(acme, "/").StatusCode != http.StatusUnauthorized || a1.authSite(acme, "/").StatusCode != http.StatusOK {
		t.Fatal("ending acme's other sessions")
	}
	if home.authSite(h.public, "/").StatusCode != http.StatusOK || h.sessions.Len() != 1 {
		t.Fatal("ending acme's other sessions ended the default tenant's")
	}
}

// TestTenancyRefusals (#91): a request naming a missing or disabled
// tenant is refused, never served as the default tenant; a store that
// fails to open refuses with 503 and is tried again; /healthz answers at
// any address.
func TestTenancyRefusals(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	c := h.noRedirect()
	get := func(u string) (int, string) {
		t.Helper()
		resp, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(body)
	}
	if _, err := h.tenants.UpdateTenant("globex", func(tn *tenant.Tenant) error { tn.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/t/nope/login?app=whoami":        "404 tenant_not_found",
		"/t/Acme/login?app=whoami":        "404 tenant_not_found",
		"/t/globex/login?app=whoami":      "403 tenant_disabled",
		"/t/acme/o/nope/auth":             "404 tenant_not_found",
		"/t/globex/.well-known/jwks.json": "403 tenant_disabled",
	} {
		code, body := get(h.public + path)
		if got := strings.Fields(want); code != atoi(got[0]) || !strings.Contains(body, `"code":"`+got[1]+`"`) {
			t.Errorf("%s: %d %s, want %s", path, code, body, want)
		}
	}
	if code, _ := get(h.public + "/t/nope/healthz"); code != http.StatusNotFound {
		t.Fatalf("a tenant's /healthz is not resolved: %d", code)
	}
	if code, _ := get(h.public + "/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz: %d", code)
	}
	if !strings.Contains(metricsText(t, h), `wicket_tenant_refusals_total{reason="tenant_disabled"} 2`) {
		t.Fatal("refusals are not counted")
	}

	// The store does not open: 503, and the next request opens it.
	h.openMu.Lock()
	h.openErr = errors.New("disk full")
	h.openMu.Unlock()
	if code, body := get(h.public + "/t/acme/login?app=whoami"); code != http.StatusServiceUnavailable || !strings.Contains(body, "tenant_unavailable") {
		t.Fatalf("store failing to open: %d %s", code, body)
	}
	if !strings.Contains(h.logs.String(), "disk full") {
		t.Fatal("the open failure is not logged")
	}
	h.openMu.Lock()
	h.openErr = nil
	h.openMu.Unlock()
	if code, _ := get(h.public + "/t/acme/login?app=whoami&provider=corp"); code != http.StatusFound {
		t.Fatalf("after the store opens: %d", code)
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// metricsText reads the admin /metrics page.
func metricsText(t *testing.T, h *tenantHarness) string {
	t.Helper()
	resp, err := http.Get(h.admin.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// TestTenancyRevalidationAndSweep (#91): revalidation confirms and ends
// each tenant's sessions in that tenant's store with refresh tokens
// sealed for it, sweeping drops each store's expired sessions, a reload's
// timeouts reach every store, and Close closes the stores the server
// opened.
func TestTenancyRevalidationAndSweep(t *testing.T) {
	h := newTenantHarness(t, revalidating(map[string]any{"interval": "1m"}, false))
	h.openMu.Lock()
	h.openLogs = true // so Close can be seen
	h.openMu.Unlock()
	acme := h.public + "/t/acme"
	home, a := h.browser(), h.browser()
	home.loginOIDC("alice", "alice-pass", "")
	a.loginOIDCAt(acme, "carol", "carol-pass", "")
	ctx := context.Background()
	h.clk.Advance(61 * time.Second)
	if res := h.srv.Revalidate(ctx); res != (RevalidateResult{Checked: 2, Confirmed: 2}) {
		t.Fatalf("pass: %+v\n%s", res, h.logs.String())
	}
	// carol is disabled at the provider: only acme's session ends, and
	// its audit record names acme.
	h.idp.EndSessions("carol")
	h.clk.Advance(61 * time.Second)
	if res := h.srv.Revalidate(ctx); res != (RevalidateResult{Checked: 2, Confirmed: 1, Ended: 1}) {
		t.Fatalf("pass: %+v", res)
	}
	if a.authSite(acme, "/").StatusCode != http.StatusUnauthorized || home.authSite(h.public, "/").StatusCode != http.StatusOK {
		t.Fatal("revalidation ended the wrong session")
	}
	ended := false
	for _, line := range strings.Split(h.logs.String(), "\n") {
		if strings.Contains(line, `"event":"session_ended"`) && strings.Contains(line, `"tenant":"acme"`) {
			ended = true
		}
	}
	if !ended {
		t.Fatal("the ended session's audit record does not name acme")
	}

	// A refresh token sealed for the default tenant does not open in
	// acme's store.
	st := h.openedStore(tenant.In("acme"))
	alice := h.sessions.List("", 1)[0].Identity
	if _, _, err := st.CreateWithRefresh(alice, time.Time{}, h.srv.sealRefresh("", "corp", alice.Subject, "rt")); err != nil {
		t.Fatal(err)
	}
	h.clk.Advance(61 * time.Second)
	if res := h.srv.Revalidate(ctx); res.Ended != 1 {
		t.Fatalf("pass: %+v", res)
	}
	h.expectAudit("session_ended", reasonRefreshUnreadable)

	// Sweep and reload reach every store.
	g := h.browser()
	g.loginOIDCAt(h.public+"/t/globex", "alice", "alice-pass", "")
	var cfg map[string]any
	raw, err := os.ReadFile(h.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["session"] = map[string]any{"idle_timeout": "10m"}
	h.writeConfig(cfg)
	if err := h.srv.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	h.clk.Advance(11 * time.Minute)
	h.srv.Sweep()
	if n := h.openedStore(tenant.In("globex")).Len(); n != 0 {
		t.Fatalf("globex holds %d sessions after its idle timeout", n)
	}
	if err := h.srv.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Create(alice, time.Time{}); err == nil {
		t.Fatal("acme's store still writes after Close")
	}
	if _, _, err := h.sessions.Create(alice, time.Time{}); err != nil {
		t.Fatalf("Close closed Options.Sessions: %v", err)
	}
}

// TestTenancyOptions (#91): New refuses a tenancy without a resolver or
// opener, or whose resolver names cookies other than TenantCookieBase.
func TestTenancyOptions(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	opts := h.srv.opts
	other, err := tenant.NewResolver(tenant.ResolverOptions{PublicURL: h.public, PathPrefix: "/t", Default: tenant.Default,
		CookieName: "sid"})
	if err != nil {
		t.Fatal(err)
	}
	for name, ten := range map[string]*Tenancy{
		"no resolver":  {Sessions: opts.Tenancy.Sessions},
		"no opener":    {Resolver: h.resolver},
		"other cookie": {Resolver: other, Sessions: opts.Tenancy.Sessions},
	} {
		o := opts
		o.Tenancy = ten
		if _, err := New(o); err == nil {
			t.Errorf("%s: New took it", name)
		}
	}
	if err := (&Server{}).Close(); err != nil {
		t.Fatal(err)
	}
}

// TestTenancyConcurrentFirstRequests (#91): many first requests for a
// scope share one open of its store.
func TestTenancyConcurrentFirstRequests(t *testing.T) {
	h := newTenantHarness(t, harnessOpts{})
	c := h.noRedirect()
	done := make(chan int)
	for range 16 {
		go func() {
			resp, err := c.Get(h.public + "/t/globex/login?app=whoami&provider=corp")
			if err != nil {
				done <- 0
				return
			}
			resp.Body.Close()
			done <- resp.StatusCode
		}()
	}
	for range 16 {
		if code := <-done; code != http.StatusFound {
			t.Fatalf("status %d", code)
		}
	}
	if h.openedStore(tenant.In("globex")) == nil {
		t.Fatal("globex's store was not opened")
	}
}

// TestSiteCookies (#91): a scope served under the cookie domain gets a
// __Secure- cookie for that domain; one served at a host outside it
// gets a host-only __Host- cookie. Seal purposes stay within the
// keyring's limit for the longest IDs.
func TestSiteCookies(t *testing.T) {
	rt := &runtime{cfg: &config.Config{PublicURL: "https://login.example.com", CookieDomain: "example.com"}}
	for public, want := range map[string]string{
		"https://acme.login.example.com":   "__Secure-wicket.acme example.com",
		"https://example.com/t/acme":       "__Secure-wicket.acme example.com",
		"https://auth.acme.test":           "__Host-wicket.acme ",
		"https://notexample.com:8443/t/ac": "__Host-wicket.acme ",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r = r.WithContext(withSite(r, &scopeSite{res: &tenant.Resolution{Scope: tenant.In("acme"), PublicURL: public,
			Cookie: "wicket.acme"}, store: &scopeStore{tag: scopeTag(tenant.In("acme"))}}))
		st := (&Server{}).site(r, rt)
		if got := st.cookie + " " + st.domain; got != want {
			t.Errorf("%s: %q, want %q", public, got, want)
		}
		if st.origin != public[:len("https://")+strings.IndexByte(public[len("https://"):]+"/", '/')] {
			t.Errorf("%s: origin %q", public, st.origin)
		}
	}
	long := tenant.InOrg(strings.Repeat("a", tenant.MaxIDLen), strings.Repeat("b", tenant.MaxIDLen))
	if p := purposeDPoPNonce + scopeTag(long); len(p) > 64 || scopeTag(long) == scopeTag(tenant.In("a")) {
		t.Fatalf("purpose %q", p)
	}
	if originOf("no-scheme") != "no-scheme" {
		t.Fatal("originOf")
	}
}
