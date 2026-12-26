package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/server"
)

const (
	tnPublic     = "https://auth.example.com"
	tnAdminToken = "tn-admin-token-0123456789abcdefghij"
)

// tnBrowser is one user's browser in front of a running "authz gateway"
// with tenancy and the fake providers. Links at tnPublic are sent to the
// gateway's listener with that host, as the proxy in front of it would;
// every other link goes to a provider over TLS. It keeps the gateway's
// cookies by name, as a browser keeps the host-only cookies of one host.
type tnBrowser struct {
	t       *testing.T
	gateway string
	idp     *http.Client
	cookies map[string]string
}

func (b *tnBrowser) do(method, u string, form url.Values) (*http.Response, string) {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	gw := strings.HasPrefix(u, tnPublic+"/")
	target := u
	if gw {
		target = "http://" + b.gateway + strings.TrimPrefix(u, tnPublic)
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Accept", "text/html")
	c := b.idp
	if gw {
		req.Host = "auth.example.com"
		req.Header.Set("X-Forwarded-Proto", "https")
		var parts []string
		for k, v := range b.cookies {
			parts = append(parts, k+"="+v)
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
		c = http.DefaultClient
	}
	cc := *c
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := cc.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if gw {
		for _, ck := range resp.Cookies() {
			if ck.MaxAge < 0 || ck.Value == "" {
				delete(b.cookies, ck.Name)
			} else {
				b.cookies[ck.Name] = ck.Value
			}
		}
	}
	return resp, string(out)
}

func (b *tnBrowser) get(u string) (*http.Response, string) { b.t.Helper(); return b.do("GET", u, nil) }

// signInAt follows a sign-in link that the gateway sends to a provider:
// the provider's login page as user, then the gateway's callback. It
// returns where the callback sends the browser, and the client and
// redirect URI the gateway asked the provider for.
func (b *tnBrowser) signInAt(link, idpAddr, user string) (next, client, redirect string) {
	b.t.Helper()
	resp, body := b.get(link)
	authorize := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(authorize, "https://"+idpAddr+"/authorize?") {
		b.t.Fatalf("%s: %d to %q, want the provider at %s\n%.300s", link, resp.StatusCode, authorize, idpAddr, body)
	}
	au, _ := url.Parse(authorize)
	client, redirect = au.Query().Get("client_id"), au.Query().Get("redirect_uri")
	resp, body = b.get(authorize)
	action, form := runForm(body)
	if resp.StatusCode != http.StatusOK || action == "" {
		b.t.Fatalf("the provider's login page: %d %.300s", resp.StatusCode, body)
	}
	form.Set("username", user)
	form.Set("password", user+"-pass")
	resp, body = b.do("POST", action, form)
	cb := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(cb, redirect+"?") {
		b.t.Fatalf("the provider answered %d to %q: %.300s", resp.StatusCode, cb, body)
	}
	resp, body = b.get(cb)
	if resp.StatusCode != http.StatusFound {
		b.t.Fatalf("callback %s: %d %.300s", cb, resp.StatusCode, body)
	}
	return resp.Header.Get("Location"), client, redirect
}

// tnAuth asks forward-auth at the gateway's address base (a tenant's or
// an organization's) whether the cookie lets its holder open uri at the
// wiki, and returns the status and the user named.
func tnAuth(t *testing.T, gateway, base, uri, cookie string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+gateway+strings.TrimPrefix(base, tnPublic)+"/auth", nil)
	req.Host = "auth.example.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "wiki.example.com")
	req.Header.Set("X-Forwarded-Uri", uri)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get(server.HeaderUser)
}

func tnAdmin(t *testing.T, admin, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://"+admin+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tnAdminToken)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

var tnProviderLinkRe = regexp.MustCompile(`<a class="btn" href="([^"]+)">([^<]+)</a>`)

// tnProviderLinks are a page's sign-in links by provider name.
func tnProviderLinks(page string) map[string]string {
	out := map[string]string{}
	for _, m := range tnProviderLinkRe.FindAllStringSubmatch(page, -1) {
		out[html.UnescapeString(m[2])] = html.UnescapeString(m[1])
	}
	return out
}

// tnStartIdP runs "authz fakeidp" at addr with one client per entry of
// clients (client ID -> redirect URIs), every secret read from
// TN_IDP_SECRET.
func tnStartIdP(t *testing.T, dir, name, addr string, clients map[string][]string) *exec.Cmd {
	t.Helper()
	var cs []any
	for id, uris := range clients {
		cs = append(cs, map[string]any{"id": id, "secret_env": "TN_IDP_SECRET", "redirect_uris": uris})
	}
	b, _ := json.Marshal(map[string]any{"issuer": "https://" + addr, "clients": cs})
	p := filepath.Join(dir, name+".json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, logs := startChild(t, "authz", fmt.Sprintf("fakeidp -config %s -addr %s -tls-cert %s -tls-key %s",
		p, addr, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls-key.pem")), true, "TN_IDP_SECRET=idp-client-secret")
	waitLog(t, logs, "msg", "fakeidp listening")
	go func() { // keep its log pipe drained
		for range logs {
		}
	}()
	return cmd
}

// TestGatewayTenancyEndToEnd (#91) runs docs/TENANCY.md through the
// binary: "authz gateway" with a tenancy section and a data directory in
// front of two "authz fakeidp" providers, one for each of two tenants,
// acme and globex, which the file seeds with a provider and a wiki app
// of their own on one host. "authz gateway check" accepts the file. Each
// tenant offers and accepts only its own provider, with its own client
// and its own callback; a user signed in at one tenant is a stranger at
// the other. An admin invites alice to acme's engineering organization;
// she opens the link, signs in there with acme's provider, accepts, and
// the wiki's /eng rule, which needs the organization's dev role, lets
// her in at the organization's address only. The link opened at another
// organization's address is sent to acme's, and a used link is refused.
// After a restart on the data directory the sessions, the membership and
// the seeded objects are all still there, and SIGTERM stops every
// process cleanly.
func TestGatewayTenancyEndToEnd(t *testing.T) {
	dir := t.TempDir()
	gencert := exec.Command(os.Args[0], "-test.run=^$")
	gencert.Env = append(os.Environ(), "AUTHZ_TEST_MAIN_ARGS=fakeidp gencert -dir "+dir+" -hosts 127.0.0.1")
	if out, err := gencert.CombinedOutput(); err != nil {
		t.Fatalf("gencert: %v %s", err, out)
	}
	caFile := filepath.Join(dir, "ca.pem")
	acmeIdP, globexIdP := freeLoopbackAddr(t), freeLoopbackAddr(t)
	acme, eng, globex := tnPublic+"/t/acme", tnPublic+"/t/acme/o/eng", tnPublic+"/t/globex"
	idps := []*exec.Cmd{
		tnStartIdP(t, dir, "acme-idp", acmeIdP, map[string][]string{
			"staff": {tnPublic + "/callback/staff"},
			"acme":  {acme + "/callback/acme-sso", eng + "/callback/acme-sso"},
		}),
		tnStartIdP(t, dir, "globex-idp", globexIdP, map[string][]string{
			"globex": {globex + "/callback/globex-sso"},
		}),
	}

	provider := func(id, name, addr, client string) map[string]any {
		return map[string]any{"id": id, "type": "oidc", "display_name": name, "issuer": "https://" + addr,
			"client_id": client, "client_secret_env": "TN_IDP_SECRET", "ca_file": caFile}
	}
	wiki := func(pid string, extra map[string]any) map[string]any {
		app := map[string]any{"id": "wiki", "hosts": []string{"wiki.example.com"}, "providers": []string{pid},
			"allow": map[string]any{"any_user": true}}
		for k, v := range extra {
			app[k] = v
		}
		return app
	}
	cfg := map[string]any{
		"public_url": tnPublic,
		"providers":  []any{provider("staff", "Staff", acmeIdP, "staff")},
		"apps":       []any{map[string]any{"id": "home", "hosts": []string{"home.example.com"}, "providers": []string{"staff"}, "allow": map[string]any{"any_user": true}}},
		"tenancy": map[string]any{"path_prefix": "/t", "tenants": []any{
			map[string]any{"id": "acme", "display_name": "Acme",
				"organizations": []any{map[string]any{"id": "eng", "display_name": "Acme Engineering"}},
				"providers":     []any{provider("acme-sso", "Acme SSO", acmeIdP, "acme")},
				"apps": []any{wiki("acme-sso", map[string]any{"paths": []any{
					map[string]any{"path": "/eng", "allow": map[string]any{"org": map[string]any{"roles": []string{"dev"}}}},
				}})}},
			map[string]any{"id": "globex", "display_name": "Globex",
				"organizations": []any{map[string]any{"id": "ops"}},
				"providers":     []any{provider("globex-sso", "Globex SSO", globexIdP, "globex")},
				"apps":          []any{wiki("globex-sso", nil)}},
		}},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	cfgPath := filepath.Join(dir, "gateway.json")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	secret := "TN_IDP_SECRET=idp-client-secret"
	check := exec.Command(os.Args[0], "-test.run=^$")
	check.Env = append(os.Environ(), "AUTHZ_TEST_MAIN_ARGS=gateway check "+cfgPath, secret)
	if out, err := check.CombinedOutput(); err != nil || !strings.Contains(string(out), ": ok, 1 provider and 1 app") {
		t.Fatalf("gateway check: %v\n%s", err, out)
	}

	var gwCmd *exec.Cmd
	var public, admin string
	var logMu sync.Mutex
	var logged []map[string]any
	start := func() {
		t.Helper()
		var logs <-chan map[string]any
		gwCmd, logs = startChild(t, "authz", "gateway", false, "WICKET_CONFIG="+cfgPath,
			"WICKET_COOKIE_KEYS="+gatewayCookieKey, "WICKET_ADDR=127.0.0.1:0", "WICKET_ADMIN_ADDR=127.0.0.1:0",
			"WICKET_DATA_DIR="+filepath.Join(dir, "data"), "WICKET_SIGNING_KEYS=",
			"WICKET_ADMIN_TOKEN="+tnAdminToken, secret)
		l := waitLog(t, logs, "msg", "listening")
		public, admin = l["addr"].(string), l["admin_addr"].(string)
		go func() {
			for m := range logs {
				logMu.Lock()
				logged = append(logged, m)
				logMu.Unlock()
			}
		}()
	}
	// refused waits for the next audit record of a refused request, after
	// the ones already seen, and fails unless its reason is reason.
	seen := 0
	refused := func(reason string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			logMu.Lock()
			for ; seen < len(logged); seen++ {
				if m := logged[seen]; m["event"] == "access_denied" {
					logMu.Unlock()
					seen++
					if m["reason"] != reason {
						t.Fatalf("refused with %v, want %s: %v", m["reason"], reason, m)
					}
					return
				}
			}
			logMu.Unlock()
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("no refusal logged, want %s", reason)
	}
	stop := func(c *exec.Cmd) {
		t.Helper()
		if err := c.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := waitExit(t, c); err != nil {
			t.Fatalf("%v exited with %v, want a clean exit 0", c.Args, err)
		}
	}
	idpClient := tlsClient(t, caFile)
	browser := func() *tnBrowser {
		return &tnBrowser{t: t, gateway: public, idp: idpClient, cookies: map[string]string{}}
	}
	login := func(base, pid string) string {
		return base + "/login?" + url.Values{"app": {"wiki"}, "provider": {pid}}.Encode()
	}
	start()

	// Each tenant's wiki has one provider, its own, so a login that names
	// none goes straight to it with the tenant's client.
	for _, c := range []struct{ base, idp, client string }{{acme, acmeIdP, "acme"}, {globex, globexIdP, "globex"}, {tnPublic, acmeIdP, "staff"}} {
		app := "wiki"
		if c.base == tnPublic {
			app = "home"
		}
		resp, _ := browser().get(c.base + "/login?app=" + app)
		u, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusFound || u.Host != c.idp || u.Query().Get("client_id") != c.client {
			t.Fatalf("login at %s: %d to %s, want client %s at %s", c.base, resp.StatusCode, u, c.client, c.idp)
		}
	}
	// A tenant does not start a login at the other's provider.
	for _, c := range []struct{ base, pid string }{{acme, "globex-sso"}, {globex, "acme-sso"}, {acme, "staff"}} {
		if resp, _ := browser().get(login(c.base, c.pid)); resp.StatusCode == http.StatusFound {
			t.Fatalf("%s started a login at %s: %s", c.base, c.pid, resp.Header.Get("Location"))
		}
	}

	// alice signs in at acme with acme's provider, bob at globex with
	// globex's, each with the tenant's own client and callback.
	alice, bob := browser(), browser()
	if _, client, redirect := alice.signInAt(login(acme, "acme-sso"), acmeIdP, "alice"); client != "acme" || redirect != acme+"/callback/acme-sso" {
		t.Fatalf("acme asked for client %q at %q", client, redirect)
	}
	if _, client, redirect := bob.signInAt(login(globex, "globex-sso"), globexIdP, "bob"); client != "globex" || redirect != globex+"/callback/globex-sso" {
		t.Fatalf("globex asked for client %q at %q", client, redirect)
	}
	aliceAcme, bobGlobex := alice.cookies["__Host-wicket.acme"], bob.cookies["__Host-wicket.globex"]
	if aliceAcme == "" || bobGlobex == "" {
		t.Fatalf("tenant cookies: alice %v, bob %v", alice.cookies, bob.cookies)
	}
	if code, user := tnAuth(t, public, acme, "/", "__Host-wicket.acme="+aliceAcme); code != 200 || user != "alice" {
		t.Fatalf("alice at acme's wiki: %d %q", code, user)
	}
	if code, user := tnAuth(t, public, globex, "/", "__Host-wicket.globex="+bobGlobex); code != 200 || user != "bob" {
		t.Fatalf("bob at globex's wiki: %d %q", code, user)
	}
	// A session is a stranger at the other tenant, under either name.
	for _, c := range []struct{ base, cookie string }{
		{globex, "__Host-wicket.globex=" + aliceAcme}, {globex, "__Host-wicket.acme=" + aliceAcme},
		{acme, "__Host-wicket.acme=" + bobGlobex}, {eng, "__Host-wicket.acme.eng=" + aliceAcme},
	} {
		if code, _ := tnAuth(t, public, c.base, "/", c.cookie); code != http.StatusUnauthorized {
			t.Fatalf("%s with %s: %d, want 401", c.base, c.cookie[:24], code)
		}
	}
	// /eng needs the organization's dev role, which no one has at the
	// tenant's own address.
	if code, _ := tnAuth(t, public, acme, "/eng", "__Host-wicket.acme="+aliceAcme); code != 403 {
		t.Fatalf("alice at acme's /eng: %d", code)
	}
	refused("org_required")

	// An admin invites alice to acme's engineering organization.
	const engAdmin = "/admin/tenants/acme/orgs/eng"
	code, out := tnAdmin(t, admin, "POST", engAdmin+"/invitations", `{"email":"alice@example.org","roles":["dev"]}`)
	if code != http.StatusCreated {
		t.Fatalf("invite: %d %v", code, out)
	}
	link := out["url"].(string)
	inviteID := out["invitation"].(map[string]any)["id"].(string)
	if !strings.HasPrefix(link, eng+"/invitation?token=") {
		t.Fatalf("link %s is not at %s", link, eng)
	}
	// Opened at another tenant's organization, it is sent to acme's.
	tok, _ := url.Parse(link)
	if resp, _ := alice.get(globex + "/o/ops/invitation?" + tok.RawQuery); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != link {
		t.Fatalf("at globex/ops: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// alice's acme session does not reach the organization's address:
	// the page offers acme's provider to sign in there.
	resp, page := alice.get(link)
	links := tnProviderLinks(page)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Join Acme Engineering") || len(links) != 1 || links["Acme SSO"] == "" {
		t.Fatalf("invitation page: %d %v %s", resp.StatusCode, links, page)
	}
	next, client, redirect := alice.signInAt(links["Acme SSO"], acmeIdP, "alice")
	if next != link || client != "acme" || redirect != eng+"/callback/acme-sso" {
		t.Fatalf("the sign-in from the page went back to %s, client %q at %q", next, client, redirect)
	}
	aliceEng := alice.cookies["__Host-wicket.acme.eng"]
	if aliceEng == "" {
		t.Fatalf("no session at the organization's address: %v", alice.cookies)
	}
	if code, _ := tnAuth(t, public, eng, "/eng", "__Host-wicket.acme.eng="+aliceEng); code != 403 {
		t.Fatalf("alice at eng's /eng before accepting: %d", code)
	}
	refused("org_not_member")
	resp, page = alice.get(link)
	action, form := runForm(page)
	if resp.StatusCode != http.StatusOK || action != eng+"/invitation/accept" {
		t.Fatalf("accept form: %d %s %s", resp.StatusCode, action, page)
	}
	if resp, page = alice.do("POST", action, form); resp.StatusCode != http.StatusOK || !strings.Contains(page, "You joined Acme Engineering") {
		t.Fatalf("accept: %d %s", resp.StatusCode, page)
	}
	if resp, page = alice.do("POST", action, form); resp.StatusCode != http.StatusGone {
		t.Fatalf("second acceptance: %d %s", resp.StatusCode, page)
	}
	if code, user := tnAuth(t, public, eng, "/eng", "__Host-wicket.acme.eng="+aliceEng); code != 200 || user != "alice" {
		t.Fatalf("alice at eng's /eng after accepting: %d %q", code, user)
	}
	if code, _ := tnAuth(t, public, acme, "/eng", "__Host-wicket.acme="+aliceAcme); code != 403 {
		t.Fatalf("alice at acme's /eng after accepting: %d", code)
	}
	refused("org_required")
	// globex holds no member of acme's organization, and no organization
	// of that name.
	if code, _ := tnAdmin(t, admin, "GET", "/admin/tenants/globex/orgs/eng/members", ""); code != http.StatusNotFound {
		t.Fatalf("globex/eng members: %d", code)
	}

	// Everything is still there after a restart on the data directory.
	stop(gwCmd)
	start()
	alice.gateway = public
	if code, user := tnAuth(t, public, eng, "/eng", "__Host-wicket.acme.eng="+aliceEng); code != 200 || user != "alice" {
		t.Fatalf("alice at eng's /eng after the restart: %d %q", code, user)
	}
	if code, user := tnAuth(t, public, globex, "/", "__Host-wicket.globex="+bobGlobex); code != 200 || user != "bob" {
		t.Fatalf("bob at globex's wiki after the restart: %d %q", code, user)
	}
	code, out = tnAdmin(t, admin, "GET", engAdmin+"/members", "")
	if ms, _ := out["members"].([]any); code != 200 || len(ms) != 1 ||
		ms[0].(map[string]any)["sub"] != "alice" || ms[0].(map[string]any)["provider"] != "acme-sso" || ms[0].(map[string]any)["invitation"] != inviteID {
		t.Fatalf("members after the restart: %d %v", code, out)
	}
	code, out = tnAdmin(t, admin, "GET", "/admin/tenants/globex/providers", "")
	if ps, _ := out["providers"].([]any); code != 200 || len(ps) != 1 || ps[0].(map[string]any)["id"] != "globex-sso" {
		t.Fatalf("globex's providers after the restart: %d %v", code, out)
	}
	if resp, _ := alice.get(link); resp.StatusCode != http.StatusGone {
		t.Fatalf("the used link after the restart: %d", resp.StatusCode)
	}

	stop(gwCmd)
	for _, c := range idps {
		stop(c)
	}
}
