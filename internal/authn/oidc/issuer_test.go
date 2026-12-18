package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Multi-tenant issuers (#88): the tenants of tenantOP's issuer template.
const (
	tenantA = "9188040d-6c67-4c5b-b112-36a304b66dad"
	tenantB = "contoso.example"
	tenantC = "72f988bf-86f1-41af-91ab-2d7cd011db47" // not allowed
)

// tenantTemplate is the issuer template of op: Entra ID's shape, one
// issuer per tenant under the provider's host.
func tenantTemplate(op *testOP) string { return op.srv.URL + "/" + TenantPlaceholder + "/v2.0" }

// tenantOP is a provider that serves many tenants from one discovery
// document and one key set, publishing its issuer template as the issuer
// as Entra ID's organizations endpoint does.
func tenantOP(t testing.TB) *testOP {
	op := newOP(t)
	op.set(func(op *testOP) { op.meta["issuer"] = tenantTemplate(op) })
	return op
}

func (op *testOP) tenantProvider(t testing.TB, mutate func(*Config)) *Provider {
	t.Helper()
	return op.provider(t, func(c *Config) {
		c.IssuerTemplate = tenantTemplate(op)
		c.Tenants = []string{tenantA, tenantB}
		if mutate != nil {
			mutate(c)
		}
	})
}

// tenantClaims are an ID token's claims from tenant.
func (op *testOP) tenantClaims(tenant string) map[string]any {
	c := op.claims()
	c["iss"] = TenantIssuer(tenantTemplate(op), tenant)
	c["tid"] = tenant
	return c
}

// signIn redeems a code for an ID token with claims.
func (op *testOP) signIn(t testing.TB, p *Provider, claims map[string]any) (*Result, error) {
	op.set(func(op *testOP) {
		op.tokenHandler = func(url.Values, *http.Request) (int, any) {
			return 200, map[string]any{"access_token": "at-123", "token_type": "Bearer", "refresh_token": "rt-1",
				"id_token": token(t, "RS256", opKey, testKid, nil, claims)}
		}
	})
	return p.Exchange(context.Background(), "code-1", "verifier", "n-1")
}

func TestCheckTenants(t *testing.T) {
	tpl := "https://login.example.com/{tenantid}/v2.0"
	if err := CheckTenants("", nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := CheckTenants(tpl, []string{tenantA, "Contoso_2.example-x"}, "tenant"); err != nil {
		t.Fatal(err)
	}
	if err := CheckTenants("https://{tenantid}.login.example.com/", []string{"acme"}, ""); err != nil {
		t.Fatalf("a tenant in the host: %v", err)
	}
	many := make([]string, MaxTenants+1)
	for i := range many {
		many[i] = "t" + strings.Repeat("x", i%50) + string(rune('a'+i%26)) + strings.Repeat("0", i/26%10)
	}
	cases := []struct {
		name, template string
		tenants        []string
		claim          string
		setting, msg   string
	}{
		{"tenants without template", "", []string{tenantA}, "", "tenants", "only used with issuer_template"},
		{"claim without template", "", nil, "tid", "tenant_claim", "only used with issuer_template"},
		{"no placeholder", "https://login.example.com/common/v2.0", []string{tenantA}, "", "issuer_template", "must contain {tenantid} exactly once, not 0 times"},
		{"two placeholders", "https://{tenantid}.example.com/{tenantid}", []string{tenantA}, "", "issuer_template", "exactly once, not 2 times"},
		{"no allow-list", tpl, nil, "", "tenants", "needs an allow-list"},
		{"too many", tpl, many, "", "tenants", "more than 1000 tenants"},
		{"empty tenant", tpl, []string{""}, "", "tenants", `"" is not 1-64 letters`},
		{"slash", tpl, []string{"a/b"}, "", "tenants", `"a/b" is not 1-64`},
		{"dot dot", tpl, []string{".."}, "", "tenants", `".." is not`},
		{"query", tpl, []string{"a?b"}, "", "tenants", `"a?b" is not`},
		{"too long", tpl, []string{strings.Repeat("a", 65)}, "", "tenants", "is not 1-64"},
		{"twice", tpl, []string{tenantA, tenantB, tenantA}, "", "tenants", "is listed twice"},
		{"http", "http://login.example.com/{tenantid}/v2.0", []string{tenantA}, "", "issuer_template", "is not an https URL"},
		{"no host", "https:///{tenantid}", []string{tenantA}, "", "issuer_template", "is not an https URL"},
		{"query in template", "https://login.example.com/{tenantid}?x=1", []string{tenantA}, "", "issuer_template", "is not an https URL"},
		{"fragment", "https://login.example.com/{tenantid}#x", []string{tenantA}, "", "issuer_template", "is not an https URL"},
		{"user info", "https://u@login.example.com/{tenantid}", []string{tenantA}, "", "issuer_template", "is not an https URL"},
		{"claim with spaces", tpl, []string{tenantA}, "tenant id", "tenant_claim", "is not 1-64 printable ASCII"},
		{"claim too long", tpl, []string{tenantA}, strings.Repeat("c", 65), "tenant_claim", "is not 1-64"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckTenants(c.template, c.tenants, c.claim)
			var se *SettingError
			if !errors.As(err, &se) || se.Setting != c.setting || !strings.Contains(se.Msg, c.msg) ||
				err.Error() != se.Setting+": "+se.Msg {
				t.Fatalf("error %v, want %s: %s", err, c.setting, c.msg)
			}
		})
	}
	// New refuses the same settings.
	op := tenantOP(t)
	cfg := Config{ID: "corp", Issuer: op.srv.URL, ClientID: "client", ClientSecret: "s", RedirectURL: "https://gw.test/cb",
		IssuerTemplate: tenantTemplate(op), Tenants: []string{"a/b"}}
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), `tenants: "a/b"`) {
		t.Fatalf("New: %v", err)
	}
	cfg.IssuerTemplate, cfg.Tenants, cfg.TenantClaim = "", nil, "tid"
	if _, err := New(cfg); err == nil || err.Error() != "tenant_claim: only used with issuer_template" {
		t.Fatalf("New: %v", err)
	}
}

func TestValidTenant(t *testing.T) {
	for _, s := range []string{tenantA, tenantB, "a", "A_b-c.d", strings.Repeat("z", 64), "..."} {
		if !ValidTenant(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{"", ".", "..", "a/b", "a b", "a%2f", "ä", "a:b", "a@b", "a?b", "a#b", strings.Repeat("z", 65)} {
		if ValidTenant(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

// TestTenantAllowed (#274): a subject belongs to an allowed tenant when
// the part before its first '/' is on the allow-list. A single-tenant
// provider has no allow-list and takes every subject.
func TestTenantAllowed(t *testing.T) {
	op := tenantOP(t)
	p := op.tenantProvider(t, nil)
	for subject, want := range map[string]bool{
		tenantA + "/alice":          true,
		tenantB + "/bob/with/slash": true,
		tenantA + "/":               true,
		tenantA:                     true,
		"other/alice":               false,
		"/alice":                    false,
		"":                          false,
		tenantA + "x/alice":         false,
		"alice":                     false,
	} {
		if got := p.TenantAllowed(subject); got != want {
			t.Errorf("TenantAllowed(%q) = %v, want %v", subject, got, want)
		}
	}
	single := newOP(t).provider(t, nil)
	for _, subject := range []string{"alice", "a/b", ""} {
		if !single.TenantAllowed(subject) {
			t.Errorf("single-tenant provider refused %q", subject)
		}
	}
}

// TestTenantDiscovery: a multi-tenant provider takes a discovery document
// whose issuer is its template or its configured issuer, and nothing else;
// a single-tenant provider still takes only its issuer.
func TestTenantDiscovery(t *testing.T) {
	op := tenantOP(t)
	ctx := context.Background()
	if _, err := op.tenantProvider(t, nil).Discover(ctx); err != nil {
		t.Fatalf("template as issuer: %v", err)
	}
	op.set(func(op *testOP) { op.meta["issuer"] = op.srv.URL })
	if _, err := op.tenantProvider(t, nil).Discover(ctx); err != nil {
		t.Fatalf("configured issuer: %v", err)
	}
	op.set(func(op *testOP) { op.meta["issuer"] = TenantIssuer(tenantTemplate(op), tenantA) })
	_, err := op.tenantProvider(t, nil).Discover(ctx)
	wantReason(t, err, ReasonDiscovery, "is neither the configured issuer")
	op.set(func(op *testOP) { op.meta["issuer"] = tenantTemplate(op) })
	_, err = op.provider(t, nil).Discover(ctx)
	wantReason(t, err, ReasonDiscovery, "does not match configured issuer")
}

// TestTenantSignIn: a sign-in from an allowed tenant is the user
// "<tenant>/<sub>", with the default tid claim or a configured one, and
// Issuers lists each allowed tenant's issuer.
func TestTenantSignIn(t *testing.T) {
	op := tenantOP(t)
	p := op.tenantProvider(t, nil)
	if !p.MultiTenant() || op.provider(t, nil).MultiTenant() {
		t.Fatal("MultiTenant")
	}
	want := []string{op.srv.URL + "/" + tenantA + "/v2.0", op.srv.URL + "/" + tenantB + "/v2.0"}
	if got := p.Issuers(); !slices.Equal(got, want) {
		t.Fatalf("Issuers %v", got)
	}
	if got := op.provider(t, nil).Issuers(); !slices.Equal(got, []string{op.srv.URL}) {
		t.Fatalf("single-tenant Issuers %v", got)
	}
	for _, tenant := range []string{tenantA, tenantB} {
		res, err := op.signIn(t, p, op.tenantClaims(tenant))
		if err != nil {
			t.Fatal(err)
		}
		if res.Identity.Subject != tenant+"/alice" || res.Identity.Email != "alice@example.org" || res.Identity.Provider != "corp" {
			t.Fatalf("identity %+v", res.Identity)
		}
	}
	// Another claim names the tenant.
	pt := op.tenantProvider(t, func(c *Config) { c.TenantClaim = "org" })
	c := op.tenantClaims(tenantB)
	delete(c, "tid")
	c["org"] = tenantB
	res, err := op.signIn(t, pt, c)
	if err != nil || res.Identity.Subject != tenantB+"/alice" {
		t.Fatalf("tenant_claim org: %+v %v", res, err)
	}
	// A single-tenant provider ignores tid.
	op.set(func(op *testOP) { op.meta["issuer"] = op.srv.URL })
	sc := op.claims()
	sc["tid"] = tenantC
	res, err = op.signIn(t, op.provider(t, nil), sc)
	if err != nil || res.Identity.Subject != "alice" {
		t.Fatalf("single tenant: %+v %v", res, err)
	}
}

// TestTenantIDTokenRefusals: an ID token from an unlisted tenant, one that
// names no tenant or a malformed one, and one whose issuer is another
// tenant's (issuer confusion) are each refused with their exact reason.
func TestTenantIDTokenRefusals(t *testing.T) {
	op := tenantOP(t)
	p := op.tenantProvider(t, nil)
	mod := func(tenant string, f func(c map[string]any)) map[string]any {
		c := op.tenantClaims(tenant)
		f(c)
		return c
	}
	cases := []struct {
		name         string
		claims       map[string]any
		reason, text string
	}{
		{"unlisted tenant", op.tenantClaims(tenantC), "id_token_tenant_not_allowed", `tenant "` + tenantC + `" is not in the provider's allow-list`},
		{"no tid", mod(tenantA, func(c map[string]any) { delete(c, "tid") }), "id_token_tenant_missing", "no tid claim names the tenant"},
		{"tid a number", mod(tenantA, func(c map[string]any) { c["tid"] = 42 }), "id_token_tenant_missing", "the tid claim is not"},
		{"tid a path", mod(tenantA, func(c map[string]any) { c["tid"] = tenantA + "/../" + tenantC }), "id_token_tenant_missing", "the tid claim is not"},
		{"tid empty", mod(tenantA, func(c map[string]any) { c["tid"] = "" }), "id_token_tenant_missing", "the tid claim is not"},
		{"tid in another case", mod(tenantB, func(c map[string]any) { c["tid"] = strings.ToUpper(tenantB) }), "id_token_tenant_not_allowed", "is not in the provider's allow-list"},
		{"issuer of another tenant", mod(tenantA, func(c map[string]any) { c["iss"] = TenantIssuer(tenantTemplate(op), tenantB) }),
			"id_token_wrong_issuer", `want "` + TenantIssuer(tenantTemplate(op), tenantA) + `"`},
		{"issuer of an unlisted tenant", mod(tenantA, func(c map[string]any) { c["iss"] = TenantIssuer(tenantTemplate(op), tenantC) }), "id_token_wrong_issuer", tenantC},
		{"the template as issuer", mod(tenantA, func(c map[string]any) { c["iss"] = tenantTemplate(op) }), "id_token_wrong_issuer", TenantPlaceholder},
		{"the discovery issuer", mod(tenantA, func(c map[string]any) { c["iss"] = op.srv.URL }), "id_token_wrong_issuer", "issuer"},
		{"another provider", mod(tenantA, func(c map[string]any) { c["iss"] = "https://evil.example/" + tenantA + "/v2.0" }), "id_token_wrong_issuer", "evil.example"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := op.signIn(t, p, c.claims)
			wantReason(t, err, c.reason, c.text)
		})
	}
	// The signature is checked before the tenant: a forged token from an
	// unlisted tenant is a bad signature, not a tenant refusal.
	op.set(func(op *testOP) {
		op.tokenHandler = func(url.Values, *http.Request) (int, any) {
			return 200, map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": token(t, "RS256", otherKey, testKid, nil, op.tenantClaims(tenantC))}
		}
	})
	_, err := p.Exchange(context.Background(), "code-1", "verifier", "n-1")
	wantReason(t, err, ReasonIDToken, "signature")
}

// TestTenantRefresh: a refresh holds the new ID token to the tenant and
// subject of the sign-in, so the same sub in another tenant is another
// user and is refused.
func TestTenantRefresh(t *testing.T) {
	op := tenantOP(t)
	p := op.tenantProvider(t, nil)
	refreshWith := func(claims map[string]any) error {
		op.set(func(op *testOP) {
			op.tokenHandler = func(url.Values, *http.Request) (int, any) {
				return 200, map[string]any{"access_token": "at-2", "token_type": "Bearer", "id_token": token(t, "RS256", opKey, testKid, nil, claims)}
			}
		})
		_, err := p.Refresh(context.Background(), "rt-1", tenantA+"/alice")
		return err
	}
	if err := refreshWith(op.tenantClaims(tenantA)); err != nil {
		t.Fatal(err)
	}
	wantReason(t, refreshWith(op.tenantClaims(tenantB)), ReasonRefreshRefused, "another subject")
	err := refreshWith(op.tenantClaims(tenantC))
	var oe *Error
	if !errors.As(err, &oe) || oe.Reason != ReasonRefreshFailed || !strings.Contains(err.Error(), "allow-list") {
		t.Fatalf("unlisted tenant: %v", err)
	}
}

// TestTenantLogoutToken: a logout token names the subject as the sign-in
// did, and is refused from an unlisted tenant, without a tenant, or with
// another tenant's issuer.
func TestTenantLogoutToken(t *testing.T) {
	op := tenantOP(t)
	p := op.tenantProvider(t, nil)
	claims := func(tenant string, f func(c map[string]any)) string {
		c := op.logoutClaims()
		c["iss"], c["tid"] = TenantIssuer(tenantTemplate(op), tenant), tenant
		if f != nil {
			f(c)
		}
		return token(t, "RS256", opKey, testKid, map[string]any{"typ": "logout+jwt"}, c)
	}
	lt, err := p.VerifyLogoutToken(context.Background(), claims(tenantB, nil))
	if err != nil || lt.Subject != tenantB+"/alice" || lt.SessionID != "sid-1" {
		t.Fatalf("%+v %v", lt, err)
	}
	lt, err = p.VerifyLogoutToken(context.Background(), claims(tenantA, func(c map[string]any) { delete(c, "sub") }))
	if err != nil || lt.Subject != "" || lt.SessionID != "sid-1" {
		t.Fatalf("sid only: %+v %v", lt, err)
	}
	_, err = p.VerifyLogoutToken(context.Background(), claims(tenantC, nil))
	wantReason(t, err, "logout_token_tenant_not_allowed", tenantC)
	_, err = p.VerifyLogoutToken(context.Background(), claims(tenantA, func(c map[string]any) { delete(c, "tid") }))
	wantReason(t, err, "logout_token_tenant_missing", "no tid claim")
	_, err = p.VerifyLogoutToken(context.Background(), claims(tenantA, func(c map[string]any) { c["iss"] = TenantIssuer(tenantTemplate(op), tenantB) }))
	wantReason(t, err, "logout_token_wrong_issuer", tenantA)
}

// TestTenantAccessToken: an access token from an allowed tenant is that
// tenant's user; one from an unlisted tenant, without a tenant, with
// another tenant's issuer, or with an issuer that is not the template's
// is refused with its reason, and the signature is checked first.
func TestTenantAccessToken(t *testing.T) {
	op := tenantOP(t)
	p := op.tenantProvider(t, nil)
	ctx := context.Background()
	opts := AccessOptions{Audiences: []string{apiAudience}}
	claims := func(tenant string, f func(c map[string]any)) map[string]any {
		c := accessClaims(op)
		c["iss"], c["tid"] = TenantIssuer(tenantTemplate(op), tenant), tenant
		if f != nil {
			f(c)
		}
		return c
	}
	at, err := p.VerifyAccessToken(ctx, accessToken(t, claims(tenantA, nil)), opts)
	if err != nil || at.Identity.Subject != tenantA+"/alice" || at.Identity.ClientID != "svc" {
		t.Fatalf("%+v %v", at, err)
	}
	if !p.TemplateIssuer(TenantIssuer(tenantTemplate(op), tenantC)) || p.TemplateIssuer(op.srv.URL) ||
		p.TemplateIssuer(TenantIssuer(tenantTemplate(op), "a/b")) {
		t.Fatal("TemplateIssuer")
	}
	op.set(func(op *testOP) { op.meta["issuer"] = op.srv.URL })
	if op.provider(t, nil).TemplateIssuer(op.srv.URL) {
		t.Fatal("single-tenant TemplateIssuer")
	}
	op.set(func(op *testOP) { op.meta["issuer"] = tenantTemplate(op) })
	cases := []struct {
		name, tok, reason, text string
	}{
		{"unlisted tenant", accessToken(t, claims(tenantC, nil)), "access_token_tenant_not_allowed", tenantC},
		{"no tid", accessToken(t, claims(tenantA, func(c map[string]any) { delete(c, "tid") })), "access_token_tenant_missing", "no tid claim"},
		{"tid of another tenant", accessToken(t, claims(tenantA, func(c map[string]any) { c["tid"] = tenantB })), "access_token_wrong_issuer",
			`but tenant "` + tenantB + `" issues as`},
		{"listed tid, unlisted issuer", accessToken(t, claims(tenantC, func(c map[string]any) { c["tid"] = tenantA })), "access_token_wrong_issuer", tenantC},
		{"issuer outside the template", accessToken(t, claims(tenantA, func(c map[string]any) { c["iss"] = "https://evil.example/" + tenantA + "/v2.0" })),
			"access_token_wrong_issuer", "evil.example"},
		{"malformed tenant in the issuer", accessToken(t, claims(tenantA, func(c map[string]any) { c["iss"] = TenantIssuer(tenantTemplate(op), "a%2fb") })),
			"access_token_wrong_issuer", "a%2fb"},
		{"forged, unlisted tenant", token(t, "RS256", otherKey, testKid, map[string]any{"typ": "at+jwt"}, claims(tenantC, nil)), "access_token_bad_signature", ""},
		{"not a JWT", "opaque", "access_token_malformed_token", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := p.VerifyAccessToken(ctx, c.tok, opts)
			wantReason(t, err, c.reason, c.text)
		})
	}
}

// TestTenantIntrospection: an introspection answer is held to the tenant
// it names, with or without an iss.
func TestTenantIntrospection(t *testing.T) {
	op := tenantOP(t)
	as := newIntroAS(t, op)
	p := op.tenantProvider(t, nil)
	ctx := context.Background()
	opts := AccessOptions{Audiences: []string{apiAudience}}
	answer := func(tenant string, f func(c map[string]any)) map[string]any {
		c := accessClaims(op)
		c["active"] = true
		c["iss"], c["tid"] = TenantIssuer(tenantTemplate(op), tenant), tenant
		if f != nil {
			f(c)
		}
		return c
	}
	as.set(func(as *introAS) {
		as.answers["good"] = answer(tenantB, nil)
		as.answers["no-iss"] = answer(tenantA, func(c map[string]any) { delete(c, "iss") })
		as.answers["unlisted"] = answer(tenantC, nil)
		as.answers["unlisted-no-iss"] = answer(tenantC, func(c map[string]any) { delete(c, "iss") })
		as.answers["confused"] = answer(tenantA, func(c map[string]any) { c["tid"] = tenantB })
		as.answers["no-tid"] = answer(tenantA, func(c map[string]any) { delete(c, "tid") })
		as.answers["other-issuer"] = answer(tenantA, func(c map[string]any) { c["iss"] = "https://evil.example" })
	})
	for tok, sub := range map[string]string{"good": tenantB + "/alice", "no-iss": tenantA + "/alice"} {
		at, _, err := p.IntrospectAccessToken(ctx, tok, opts)
		if err != nil || at.Identity.Subject != sub {
			t.Fatalf("%s: %+v %v", tok, at, err)
		}
	}
	for tok, reason := range map[string]string{
		"unlisted": "access_token_tenant_not_allowed", "unlisted-no-iss": "access_token_tenant_not_allowed",
		"confused": "access_token_wrong_issuer", "no-tid": "access_token_tenant_missing", "other-issuer": "access_token_wrong_issuer",
	} {
		_, _, err := p.IntrospectAccessToken(ctx, tok, opts)
		wantReason(t, err, reason, "")
	}
}
