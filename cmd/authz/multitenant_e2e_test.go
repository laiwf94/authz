package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/laiwf94/authz/internal/authn/server"
)

// The tenants of the end-to-end multi-tenant provider: two the gateway
// allows and one it does not, until a reload adds it.
const (
	mtContoso   = "9188040d-6c67-4c5b-b112-36a304b66dad"
	mtFabrikam  = "72f988bf-86f1-41af-91ab-2d7cd011db47"
	mtNorthwind = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
)

const (
	mtPublicURL  = "https://auth.example.com"
	mtAdminToken = "mt-admin-token-0123456789abcdefghij"
)

// mtGateway is a running "authz gateway" in front of a running
// multi-tenant "authz fakeidp", as docs/PROVIDERS.md sets them up.
type mtGateway struct {
	t           *testing.T
	cmd         *exec.Cmd
	logs        <-chan map[string]any
	addr, admin string
	idp         *http.Client // trusts the provider's CA
	cfgPath     string
	idpAddr     string
	caFile      string
}

// mtGatewayConfig is the gateway's configuration with the tenants
// allowed: one provider, an app any of its users may open and a payroll
// app only contoso's users may.
func mtGatewayConfig(idpAddr, caFile string, tenants ...string) string {
	cfg := map[string]any{
		"public_url":    mtPublicURL,
		"cookie_domain": "example.com",
		"providers": []any{map[string]any{
			"id": "entra", "type": "oidc", "display_name": "Work account",
			"issuer":          "https://" + idpAddr,
			"issuer_template": "https://" + idpAddr + "/{tenantid}/v2.0",
			"tenants":         tenants,
			"client_id":       "gateway", "client_secret_env": "ENTRA_SECRET",
			"ca_file": caFile,
		}},
		"apps": []any{
			map[string]any{"id": "app", "hosts": []string{"app.example.com"}, "providers": []string{"entra"},
				"allow": map[string]any{"any_user": true}},
			map[string]any{"id": "payroll", "hosts": []string{"payroll.example.com"}, "providers": []string{"entra"},
				"allow": map[string]any{"claims": []any{map[string]any{"claim": "tid", "equals": mtContoso}}}},
		},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return string(b)
}

func (g *mtGateway) writeConfig(tenants ...string) {
	g.t.Helper()
	if err := os.WriteFile(g.cfgPath, []byte(mtGatewayConfig(g.idpAddr, g.caFile, tenants...)), 0o600); err != nil {
		g.t.Fatal(err)
	}
}

// signIn signs user in through the provider's login page and returns the
// status of the gateway's callback and the session cookie, if any.
func (g *mtGateway) signIn(user string) (int, string) {
	t := g.t
	t.Helper()
	noFollow := func(c *http.Client) *http.Client {
		cc := *c
		cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &cc
	}
	gw := noFollow(http.DefaultClient)
	req, _ := http.NewRequest("GET", "http://"+g.addr+"/login?app=app&provider=entra", nil)
	req.Header.Set("Accept", "text/html")
	resp, err := gw.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	authorize := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(authorize, "https://"+g.idpAddr+"/authorize?") {
		t.Fatalf("login: %d to %q", resp.StatusCode, authorize)
	}
	state := cookieHeader(resp.Cookies())

	idp := noFollow(g.idp)
	resp, err = idp.Get(authorize)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	action, form := runForm(string(body))
	if resp.StatusCode != http.StatusOK || action == "" {
		t.Fatalf("the provider's login page: %d %.300s", resp.StatusCode, body)
	}
	form.Set("username", user)
	form.Set("password", user+"-pass")
	resp, err = idp.PostForm(action, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cb, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || cb.Scheme+"://"+cb.Host+cb.Path != mtPublicURL+"/callback/entra" {
		t.Fatalf("the provider answered %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	req, _ = http.NewRequest("GET", "http://"+g.addr+cb.RequestURI(), nil)
	req.Header.Set("Cookie", state)
	req.Header.Set("Accept", "text/html")
	resp, err = gw.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == "__Secure-wicket" && c.Value != "" && c.MaxAge >= 0 {
			return resp.StatusCode, c.Name + "=" + c.Value
		}
	}
	return resp.StatusCode, ""
}

// auth asks forward-auth whether the session cookie lets its holder into
// host, and returns the status and the user the gateway names.
func (g *mtGateway) auth(host, cookie string) (int, string) {
	g.t.Helper()
	req, _ := http.NewRequest("GET", "http://"+g.addr+"/auth", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("X-Forwarded-Uri", "/")
	req.Header.Set("Cookie", cookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get(server.HeaderUser)
}

func (g *mtGateway) metrics() string {
	g.t.Helper()
	req, _ := http.NewRequest("GET", "http://"+g.admin+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+mtAdminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b)
}

func (g *mtGateway) reload(tenants ...string) {
	g.t.Helper()
	g.writeConfig(tenants...)
	if err := g.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		g.t.Fatal(err)
	}
	waitLog(g.t, g.logs, "event", "config_loaded")
}

// TestGatewayMultiTenantEndToEnd (#88) runs the multi-tenant provider
// setup of docs/PROVIDERS.md through the binary: "authz fakeidp" as an
// Entra-style provider whose discovery publishes the issuer template and
// whose users belong to three tenants, and "authz gateway" allowing two
// of them. "authz gateway check -online" accepts the setup; users of the
// allowed tenants sign in as "<tenant>/<user>", a claim rule on tid keeps
// the payroll app to one tenant, and the third tenant's user is refused
// with id_token_tenant_not_allowed, logged and counted, until a reload
// adds the tenant. A reload that drops a tenant refuses its next sign-in
// and signs out the sessions its users hold, with no restart, and SIGTERM
// stops both processes cleanly.
func TestGatewayMultiTenantEndToEnd(t *testing.T) {
	dir := t.TempDir()
	gencert := exec.Command(os.Args[0], "-test.run=^$")
	gencert.Env = append(os.Environ(), "AUTHZ_TEST_MAIN_ARGS=fakeidp gencert -dir "+dir+" -hosts 127.0.0.1")
	if out, err := gencert.CombinedOutput(); err != nil {
		t.Fatalf("gencert: %v %s", err, out)
	}
	g := &mtGateway{t: t, idpAddr: freeLoopbackAddr(t), caFile: filepath.Join(dir, "ca.pem"),
		cfgPath: filepath.Join(dir, "gateway.json")}
	g.idp = tlsClient(t, g.caFile)

	idpCfg := map[string]any{
		"issuer":          "https://" + g.idpAddr,
		"issuer_template": "https://" + g.idpAddr + "/{tenantid}/v2.0",
		"user_tenants":    map[string]string{"alice": mtContoso, "bob": mtFabrikam, "carol": mtNorthwind},
		"clients": []any{map[string]any{"id": "gateway", "secret_env": "ENTRA_SECRET",
			"redirect_uris": []string{mtPublicURL + "/callback/entra"}}},
	}
	b, _ := json.Marshal(idpCfg)
	idpCfgPath := filepath.Join(dir, "fakeidp.json")
	if err := os.WriteFile(idpCfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	secret := "ENTRA_SECRET=entra-client-secret"
	idpCmd, idpLogs := startChild(t, "authz", fmt.Sprintf("fakeidp -config %s -addr %s -tls-cert %s -tls-key %s",
		idpCfgPath, g.idpAddr, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls-key.pem")), true, secret)
	if l := waitLog(t, idpLogs, "msg", "fakeidp listening"); l["issuer_template"] != "https://"+g.idpAddr+"/{tenantid}/v2.0" {
		t.Fatalf("fakeidp: %v", l)
	}
	go func() { // keep its log pipe drained
		for range idpLogs {
		}
	}()

	g.writeConfig(mtContoso, mtFabrikam)
	check := exec.Command(os.Args[0], "-test.run=^$")
	check.Env = append(os.Environ(), "AUTHZ_TEST_MAIN_ARGS=gateway check -online "+g.cfgPath, secret)
	if out, err := check.CombinedOutput(); err != nil || !strings.Contains(string(out), ": ok, 1 provider and 2 apps") {
		t.Fatalf("gateway check -online: %v\n%s", err, out)
	}

	g.cmd, g.logs = startChild(t, "authz", "gateway", false, "WICKET_CONFIG="+g.cfgPath,
		"WICKET_COOKIE_KEYS="+gatewayCookieKey, "WICKET_ADDR=127.0.0.1:0", "WICKET_ADMIN_ADDR=127.0.0.1:0",
		"WICKET_SESSION_FILE="+filepath.Join(dir, "sessions.log"), "WICKET_SIGNING_KEYS=",
		"WICKET_ADMIN_TOKEN="+mtAdminToken, secret)
	waitLog(t, g.logs, "event", "config_loaded")
	l := waitLog(t, g.logs, "msg", "listening")
	g.addr, g.admin = l["addr"].(string), l["admin_addr"].(string)

	// Users of both allowed tenants sign in, each named by tenant.
	sessions := map[string]string{}
	for _, c := range []struct{ user, tenant string }{{"alice", mtContoso}, {"bob", mtFabrikam}} {
		code, cookie := g.signIn(c.user)
		if code != http.StatusFound || cookie == "" {
			t.Fatalf("%s: callback %d, cookie %q", c.user, code, cookie)
		}
		if code, user := g.auth("app.example.com", cookie); code != http.StatusOK || user != c.tenant+"/"+c.user {
			t.Fatalf("%s at app: %d as %q, want %s/%s", c.user, code, user, c.tenant, c.user)
		}
		sessions[c.user] = cookie
	}
	// The payroll app takes contoso's users only.
	if code, user := g.auth("payroll.example.com", sessions["alice"]); code != http.StatusOK || user != mtContoso+"/alice" {
		t.Fatalf("alice at payroll: %d %q", code, user)
	}
	if code, _ := g.auth("payroll.example.com", sessions["bob"]); code != http.StatusForbidden {
		t.Fatalf("bob at payroll: %d, want 403", code)
	}

	// A genuine token of a tenant not in the allow-list signs nobody in.
	code, cookie := g.signIn("carol")
	if code != http.StatusBadRequest || cookie != "" {
		t.Fatalf("carol of an unlisted tenant: %d, cookie %q", code, cookie)
	}
	refused := waitLog(t, g.logs, "reason", "id_token_tenant_not_allowed")
	if refused["provider"] != "entra" || !strings.Contains(fmt.Sprint(refused["error"]), mtNorthwind) {
		t.Fatalf("refusal log: %v", refused)
	}
	m := g.metrics()
	for _, want := range []string{
		`wicket_logins_total{result="failure",reason="id_token_tenant_not_allowed"} 1`,
		`wicket_logins_total{result="success",reason="ok"} 2`,
	} {
		if !strings.Contains(m, want) {
			t.Fatalf("metrics lack %s:\n%s", want, m)
		}
	}

	// Adding the tenant on reload lets its users in, with no restart.
	g.reload(mtContoso, mtFabrikam, mtNorthwind)
	if code, cookie = g.signIn("carol"); code != http.StatusFound || cookie == "" {
		t.Fatalf("carol after the reload: %d", code)
	}
	if code, user := g.auth("app.example.com", cookie); code != http.StatusOK || user != mtNorthwind+"/carol" {
		t.Fatalf("carol at app: %d %q", code, user)
	}

	// Dropping a tenant on reload refuses its next sign-in.
	g.reload(mtContoso, mtNorthwind)
	if code, cookie = g.signIn("bob"); code != http.StatusBadRequest || cookie != "" {
		t.Fatalf("bob after his tenant was dropped: %d, cookie %q", code, cookie)
	}
	waitLog(t, g.logs, "reason", "id_token_tenant_not_allowed")
	// The session bob already holds ends too, as signed out, and is audited.
	if code, _ := g.auth("app.example.com", sessions["bob"]); code != http.StatusUnauthorized {
		t.Fatalf("bob's session after his tenant was dropped: %d, want 401", code)
	}
	if l := waitLog(t, g.logs, "reason", "tenant_not_allowed"); l["provider"] != "entra" || l["sub"] != mtFabrikam+"/bob" {
		t.Fatalf("session end log: %v", l)
	}
	if code, user := g.auth("app.example.com", sessions["alice"]); code != http.StatusOK || user != mtContoso+"/alice" {
		t.Fatalf("alice after the reload: %d %q", code, user)
	}

	for _, c := range []*exec.Cmd{g.cmd, idpCmd} {
		if err := c.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := waitExit(t, c); err != nil {
			t.Fatalf("%v exited with %v, want a clean exit 0", c.Args, err)
		}
	}
}
