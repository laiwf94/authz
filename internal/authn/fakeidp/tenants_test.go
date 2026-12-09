package fakeidp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	tenantA = "9188040d-6c67-4c5b-b112-36a304b66dad"
	tenantB = "contoso"
)

// newTenantFixture is newFixture at a multi-tenant IdP whose template is
// <issuer>/{tenantid}/v2.0: alice in tenant A, bob in tenant B.
func newTenantFixture(t *testing.T) (*fixture, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	iss := "http://" + srv.Listener.Addr().String()
	template := iss + "/" + TenantPlaceholder + "/v2.0"
	alice, bob := DemoUsers[0], DemoUsers[1]
	alice.Tenant, bob.Tenant = tenantA, tenantB
	idp, err := New(Config{Issuer: iss, IssuerTemplate: template, Users: []User{alice, bob},
		Clients: []Client{{ID: "app", Secret: "pw", RedirectURIs: []string{"https://app/cb"}}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = idp
	srv.Start()
	t.Cleanup(srv.Close)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &fixture{idp: idp, srv: srv, c: c}, template
}

func jwtClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	var c map[string]any
	if err := json.Unmarshal([]byte(decodeSegment(t, parts[1])), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestMultiTenant: a multi-tenant IdP publishes its issuer template in
// discovery, under the address it is fetched from, and every token that
// names a user comes from the user's tenant: the ID tokens of a sign-in
// and of a refresh, the introspection answer for its access token and a
// logout token, whether it names the user or only the session.
func TestMultiTenant(t *testing.T) {
	f, template := newTenantFixture(t)
	resp, body := f.get(t, "/.well-known/openid-configuration")
	disc := decode(t, body)
	if resp.StatusCode != 200 || disc["issuer"] != template || disc["token_endpoint"] != f.srv.URL+"/token" {
		t.Fatalf("discovery: %d %v", resp.StatusCode, disc)
	}
	wantTenant := func(what string, c map[string]any, tenant string) {
		t.Helper()
		if c["tid"] != tenant || c["iss"] != f.srv.URL+"/"+tenant+"/v2.0" {
			t.Fatalf("%s: iss %v tid %v, want tenant %s", what, c["iss"], c["tid"], tenant)
		}
	}

	claims, _, _ := f.idTokenClaims(t, nil, "bob", "bob-pass", "")
	wantTenant("bob's ID token", claims, tenantB)

	out := f.codeTokens(t) // alice
	id := jwtClaims(t, out["id_token"].(string))
	wantTenant("alice's ID token", id, tenantA)
	if id["sub"] != "alice" {
		t.Fatalf("sub %v", id["sub"])
	}
	wantTenant("the introspection answer", f.introspectAs(t, out["access_token"].(string)), tenantA)

	resp, body = f.post(t, "/token", refreshForm(out["refresh_token"].(string)), "app", "pw")
	if resp.StatusCode != 200 {
		t.Fatalf("refresh: %d %s", resp.StatusCode, body)
	}
	wantTenant("the refreshed ID token", jwtClaims(t, decode(t, body)["id_token"].(string)), tenantA)

	tok, err := f.idp.LogoutToken("app", "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	wantTenant("a logout token naming alice", jwtClaims(t, tok), tenantA)
	sid, _ := id["sid"].(string)
	if tok, err = f.idp.LogoutToken("app", "", sid); err != nil {
		t.Fatal(err)
	}
	wantTenant("a logout token naming alice's session", jwtClaims(t, tok), tenantA)
	// A logout token for nobody the IdP knows comes from the issuer
	// itself, which no tenant's relying party takes.
	if tok, err = f.idp.LogoutToken("app", "", "no-such-session"); err != nil {
		t.Fatal(err)
	}
	if c := jwtClaims(t, tok); c["iss"] != f.srv.URL || c["tid"] != nil {
		t.Fatalf("logout token for an unknown session: %v", c)
	}

	// The hook still sees, and may change, the tenant's claims.
	f.idp.SetIDTokenClaims(func(u User, c map[string]any) {
		if c["tid"] != u.Tenant {
			t.Errorf("the hook saw tid %v for %s", c["tid"], u.Username)
		}
		c["tid"] = "other"
	})
	claims, _, _ = f.idTokenClaims(t, nil, "bob", "bob-pass", "")
	if claims["tid"] != "other" || claims["iss"] != f.srv.URL+"/"+tenantB+"/v2.0" {
		t.Fatalf("rewritten: %v", claims)
	}
}

// TestSingleTenantClaims: without a template, tokens carry the issuer and
// no tid, as before.
func TestSingleTenantClaims(t *testing.T) {
	f := newFixture(t)
	out := f.codeTokens(t)
	if c := jwtClaims(t, out["id_token"].(string)); c["iss"] != f.srv.URL || c["tid"] != nil {
		t.Fatalf("ID token: %v", c)
	}
	if c := f.introspectAs(t, out["access_token"].(string)); c["iss"] != f.srv.URL || c["tid"] != nil {
		t.Fatalf("introspection: %v", c)
	}
	_, body := f.get(t, "/.well-known/openid-configuration")
	if decode(t, body)["issuer"] != f.srv.URL {
		t.Fatalf("discovery: %s", body)
	}
}

func TestMultiTenantConfig(t *testing.T) {
	withTenant := func(tenant string) []User {
		u := DemoUsers[0]
		u.Tenant = tenant
		return []User{u}
	}
	for _, c := range []struct {
		name, template string
		users          []User
		want           string
	}{
		{"no placeholder", "https://idp.example/v2.0", withTenant("a"), "must contain {tenantid} once"},
		{"two placeholders", "https://idp.example/{tenantid}/{tenantid}", withTenant("a"), "must contain {tenantid} once"},
		{"a relative template", "/{tenantid}/v2.0", withTenant("a"), "must be an absolute URL"},
		{"a user without a tenant", "https://idp.example/{tenantid}/v2.0", nil, "user alice has no tenant"},
		{"a tenant without a template", "", withTenant("a"), "user alice has a tenant but there is no issuer template"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := New(Config{Issuer: "https://idp.example", IssuerTemplate: c.template, Users: c.users})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	f, _ := newTenantFixture(t)
	f.idp.SetUsers(withTenant(tenantB)) // fine
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(error).Error(), "no tenant") {
			t.Fatalf("SetUsers without a tenant: %v", r)
		}
	}()
	f.idp.SetUsers([]User{DemoUsers[1]})
}
