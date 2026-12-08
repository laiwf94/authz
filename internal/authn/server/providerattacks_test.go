package server

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/saml"
)

// The provider attack suites (#88): issuer confusion across the tenants of
// a multi-tenant provider, SAML metadata signed by the wrong key, expired
// and rolled-back metadata, and a pushed authorization request's
// request_uri replayed. Each case is built the way an attacker would build
// it and names the refusal it must get, checked end to end through the
// gateway: the status, the audited reason (compared exactly), the counter,
// and that nothing was signed in or replaced.
//
// The attacker is given more than a real one has wherever that makes the
// case sharper. Tenant tokens are the provider's genuine tokens, signed
// with its own key, so only the tenant or issuer is wrong; metadata comes
// through a server the attacker controls between the gateway and the
// provider, and can be the provider's own earlier signed copies.

// metricValue is the value of one series in the gateway's metrics, 0 when
// it is not there.
func metricValue(h *harness, series string) int {
	h.t.Helper()
	sc := bufio.NewScanner(strings.NewReader(allMetrics(h)))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), series+" "); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				h.t.Fatalf("%s: %v", series, err)
			}
			return n
		}
	}
	return 0
}

func loginFailures(reason string) string {
	return `wicket_logins_total{result="failure",reason="` + reason + `"}`
}

// refusal records what a refused login must add: one audit record and one
// count for its exact reason, and no session.
type refusal struct {
	h                *harness
	reason           string
	audits, failures int
	sessions         int
}

func (h *harness) expectRefusal(reason string) *refusal {
	return &refusal{h: h, reason: reason, audits: h.auditCount("login_failed", reason),
		failures: metricValue(h, loginFailures(reason)), sessions: h.sessions.Len()}
}

// check holds the gateway's answer to the refused login to the refusal.
func (r *refusal) check(resp *http.Response, status int, b *browser) {
	h := r.h
	h.t.Helper()
	if resp.StatusCode != status {
		h.t.Fatalf("status %d, want %d for %s\nlogs:\n%s", resp.StatusCode, status, r.reason, h.logs.String())
	}
	if got := h.auditCount("login_failed", r.reason); got != r.audits+1 {
		h.t.Fatalf("%d audit records with reason %s, want %d\nlogs:\n%s", got, r.reason, r.audits+1, h.logs.String())
	}
	if got := metricValue(h, loginFailures(r.reason)); got != r.failures+1 {
		h.t.Fatalf("%s counted %d times, want %d", r.reason, got, r.failures+1)
	}
	if n := h.sessions.Len(); n != r.sessions {
		h.t.Fatalf("%d sessions after a refused login, want %d", n, r.sessions)
	}
	if b != nil {
		if c := b.auth("/", nil).StatusCode; c != http.StatusUnauthorized {
			h.t.Fatalf("the refused browser is signed in: %d", c)
		}
	}
}

// oidcCallback runs an OpenID Connect login up to and including the
// gateway's callback and returns the callback's answer.
func (b *browser) oidcCallback(user, pass string) *http.Response {
	b.h.t.Helper()
	resp, _, loc := b.startLogin()
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("login: %d", resp.StatusCode)
	}
	resp, body := b.get(loc.String())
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
	resp, _ = b.get(resp.Header.Get("Location"))
	return resp
}

// Tenants of the multi-tenant provider: two allowed, one not.
const (
	atkTenantA = "9188040d-6c67-4c5b-b112-36a304b66dad"
	atkTenantB = "contoso"
	atkTenantC = "fabrikam" // not in the allow-list
)

// tenantAttackHarness is the harness with corp as a multi-tenant provider
// (issuer template <issuer>/tenants/{tenantid}, tenants A and B) that
// revalidates sessions every minute and sends back-channel logouts.
func tenantAttackHarness(t *testing.T) (*harness, string) {
	var template string
	h := backchannelHarness(t, harnessOpts{cfgMutate: func(cfg map[string]any) {
		p := cfg["providers"].([]any)[0].(map[string]any)
		template = p["issuer"].(string) + "/tenants/" + oidc.TenantPlaceholder
		p["issuer_template"] = template
		p["tenants"] = []string{atkTenantA, atkTenantB}
		p["revalidate"] = map[string]any{"interval": "1m"}
	}})
	return h, template
}

// TestProviderAttackTenantConfusion: a multi-tenant provider's genuine
// tokens, signed with its own key, that claim the wrong tenant or the
// wrong tenant's issuer: at sign-in, on refresh and in back-channel
// logout. None signs anyone in, ends another tenant's session or keeps a
// session going as another tenant's user.
func TestProviderAttackTenantConfusion(t *testing.T) {
	h, template := tenantAttackHarness(t)
	from := func(tenant string, change func(c map[string]any)) {
		h.idp.SetIDTokenClaims(func(_ fakeidp.User, c map[string]any) {
			c["iss"], c["tid"] = oidc.TenantIssuer(template, tenant), tenant
			if change != nil {
				change(c)
			}
		})
	}

	// The same sub in two allowed tenants is two users, each with its own
	// session.
	signedIn := map[string]*browser{}
	for _, tenant := range []string{atkTenantA, atkTenantB} {
		from(tenant, nil)
		b := h.browser()
		if loc := b.loginOIDC("alice", "alice-pass", ""); loc == "" {
			t.Fatalf("%s: no redirect", tenant)
		}
		resp := b.auth("/", nil)
		if resp.StatusCode != http.StatusOK || resp.Header.Get(HeaderUser) != tenant+"/alice" {
			t.Fatalf("%s: %d as %q", tenant, resp.StatusCode, resp.Header.Get(HeaderUser))
		}
		signedIn[tenant] = b
	}

	t.Run("sign-in", func(t *testing.T) {
		cases := []struct {
			name, tenant string
			change       func(c map[string]any)
			reason       string
		}{
			{"a tenant not in the allow-list", atkTenantC, nil, "id_token_tenant_not_allowed"},
			{"an allowed tid with another tenant's issuer", atkTenantA,
				func(c map[string]any) { c["iss"] = oidc.TenantIssuer(template, atkTenantB) }, "id_token_wrong_issuer"},
			{"an allowed tid with an unlisted tenant's issuer", atkTenantA,
				func(c map[string]any) { c["iss"] = oidc.TenantIssuer(template, atkTenantC) }, "id_token_wrong_issuer"},
			{"an unlisted tid with an allowed tenant's issuer", atkTenantA,
				func(c map[string]any) { c["tid"] = atkTenantC }, "id_token_tenant_not_allowed"},
			{"an allowed tid in another case", atkTenantB,
				func(c map[string]any) { c["tid"] = strings.ToUpper(atkTenantB) }, "id_token_tenant_not_allowed"},
			{"no tid", atkTenantA, func(c map[string]any) { delete(c, "tid") }, "id_token_tenant_missing"},
			{"a tid that walks to another tenant", atkTenantA,
				func(c map[string]any) { c["tid"] = atkTenantA + "/../" + atkTenantC }, "id_token_tenant_missing"},
			{"a tid that is not a string", atkTenantA, func(c map[string]any) { c["tid"] = []string{atkTenantA} }, "id_token_tenant_missing"},
			{"the template itself as issuer", atkTenantA, func(c map[string]any) { c["iss"] = template }, "id_token_wrong_issuer"},
			{"the discovery issuer", atkTenantA, func(c map[string]any) { c["iss"] = h.idp.Issuer() }, "id_token_wrong_issuer"},
			{"an allowed tenant's issuer on another host", atkTenantA,
				func(c map[string]any) { c["iss"] = "https://login.evil.example/tenants/" + atkTenantA }, "id_token_wrong_issuer"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				h.t = t
				from(c.tenant, c.change)
				r := h.expectRefusal(c.reason)
				b := h.browser()
				r.check(b.oidcCallback("alice", "alice-pass"), http.StatusBadRequest, b)
			})
		}
		h.t = t
	})

	t.Run("back-channel logout", func(t *testing.T) {
		h.t = t
		logout := func(tenant string, change func(c map[string]any)) string {
			c := h.logoutClaims("alice", "")
			c["iss"], c["tid"] = oidc.TenantIssuer(template, tenant), tenant
			if change != nil {
				change(c)
			}
			return form(h.signLogout("logout+jwt", c))
		}
		for _, c := range []struct {
			name, body, reason string
		}{
			{"from a tenant not in the allow-list", logout(atkTenantC, nil), "logout_token_tenant_not_allowed"},
			{"tenant B's tid with tenant A's issuer", logout(atkTenantA, func(c map[string]any) { c["tid"] = atkTenantB }), "logout_token_wrong_issuer"},
			{"no tid", logout(atkTenantA, func(c map[string]any) { delete(c, "tid") }), "logout_token_tenant_missing"},
		} {
			t.Run(c.name, func(t *testing.T) {
				h.t = t
				h.wantLogoutRefused(signedIn[atkTenantA], c.body, c.reason)
				if signedIn[atkTenantB].auth("/", nil).StatusCode != http.StatusOK {
					t.Fatal("a refused logout token signed tenant B's alice out")
				}
			})
		}
		h.t = t
		// A genuine logout token of tenant B naming alice ends tenant B's
		// alice only.
		if code, out, _ := h.postLogout("/backchannel-logout/corp", formType, logout(atkTenantB, nil)); code != http.StatusOK {
			t.Fatalf("tenant B's logout: %d %v", code, out)
		}
		if signedIn[atkTenantB].auth("/", nil).StatusCode != http.StatusUnauthorized {
			t.Fatal("tenant B's alice is still signed in")
		}
		if resp := signedIn[atkTenantA].auth("/", nil); resp.StatusCode != http.StatusOK || resp.Header.Get(HeaderUser) != atkTenantA+"/alice" {
			t.Fatalf("tenant B's logout ended tenant A's alice: %d", resp.StatusCode)
		}
	})
	h.t = t

	t.Run("refresh", func(t *testing.T) {
		h.t = t
		// When the session is revalidated, the provider answers the
		// refresh with an ID token of the same sub in tenant B: another
		// user. The session ends instead of carrying on as either.
		from(atkTenantB, nil)
		h.clk.Advance(61 * time.Second)
		ended := h.auditCount("session_ended", "refresh_refused")
		if res := h.srv.Revalidate(t.Context()); res.Ended != 1 || res.Confirmed != 0 {
			t.Fatalf("revalidation: %+v\nlogs:\n%s", res, h.logs.String())
		}
		if got := h.auditCount("session_ended", "refresh_refused"); got != ended+1 {
			t.Fatalf("%d sessions ended as refresh_refused, want %d", got, ended+1)
		}
		if !strings.Contains(h.logs.String(), "another subject") {
			t.Fatalf("no log of the other subject:\n%s", h.logs.String())
		}
		if signedIn[atkTenantA].auth("/", nil).StatusCode != http.StatusUnauthorized {
			t.Fatal("the session carried on after a refresh from another tenant")
		}
	})
}

// metadataMITM is a server the attacker controls between the gateway and
// the provider's metadata URL: it passes the provider's current document
// on, or serves what the attacker chose.
type metadataMITM struct {
	srv *httptest.Server
	mu  sync.Mutex
	doc []byte // nil passes the provider's document on
	off bool   // answer 503
}

func newMetadataMITM(h *metadataHarness) *metadataMITM {
	m := &metadataMITM{}
	m.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		doc, off := m.doc, m.off
		m.mu.Unlock()
		if off {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if doc == nil {
			doc = h.idp.Metadata()
		}
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		w.Write(doc)
	}))
	m.srv.StartTLS() // the same test certificate as the provider's
	h.t.Cleanup(m.srv.Close)
	if err := h.setSAMLProvider(func(p map[string]any) { p["idp_metadata_url"] = m.srv.URL + "/saml/metadata" }); err != nil {
		h.t.Fatal(err)
	}
	return m
}

func (m *metadataMITM) serve(doc []byte) { m.mu.Lock(); m.doc = doc; m.mu.Unlock() }
func (m *metadataMITM) down(off bool)    { m.mu.Lock(); m.off = off; m.mu.Unlock() }

// refreshRefused moves the clock to the next refresh if it is still to
// come, runs it, and checks
// it was refused for reason with the copy in use kept, logged and counted.
func (h *metadataHarness) refreshRefused(reason string) {
	h.t.Helper()
	inUse := h.partner().IdP()
	series := `wicket_saml_metadata_refreshes_total{provider="partner",result="` + reason + `"}`
	before := metricValue(h.harness, series)
	if d := h.partner().NextMetadataRefresh().Sub(h.clk.Now()); d > 0 {
		h.clk.Advance(d)
	}
	res := h.srv.RefreshMetadata(h.t.Context())
	if res.Refused != 1 || len(res.Failures) != 1 || res.Failures[0] != "partner: "+reason {
		h.t.Fatalf("refresh %+v, want refused as %s\nlogs:\n%s", res, reason, h.logs.String())
	}
	if h.partner().IdP() != inUse {
		h.t.Fatal("a refused copy went into use")
	}
	if got := metricValue(h.harness, series); got != before+1 {
		h.t.Fatalf("%s counted %d times, want %d", reason, got, before+1)
	}
	if !strings.Contains(h.logs.String(), `"msg":"saml metadata refresh refused; keeping the copy in use","provider":"partner","reason":"`+reason+`"`) {
		h.t.Fatalf("no refusal log for %s:\n%s", reason, h.logs.String())
	}
}

var inResponseToRe = regexp.MustCompile(`InResponseTo="([^"]+)"`)

// forgedLogin signs in through the gateway's partner provider with a
// response the attacker's identity provider made for the same request: the
// same entity ID and audience, signed by the attacker's key.
func (h *metadataHarness) forgedLogin(attacker *fakeidp.IdP) {
	h.t.Helper()
	b := h.browser()
	acs, fields := b.samlResponseFor("carol", "carol-pass")
	raw, err := base64.StdEncoding.DecodeString(fields.Get("SAMLResponse"))
	if err != nil {
		h.t.Fatal(err)
	}
	m := inResponseToRe.FindSubmatch(raw)
	if m == nil {
		h.t.Fatal("no InResponseTo in the genuine response")
	}
	forged, err := attacker.SAMLResponse(fakeidp.ResponseOptions{SP: attackSP(h.harness), InResponseTo: string(m[1]),
		User: fakeidp.User{Username: "carol", Email: carol, Name: "Carol", Groups: []string{"eng", "admins"}}})
	if err != nil {
		h.t.Fatal(err)
	}
	fields.Set("SAMLResponse", forged)
	r := h.expectRefusal(saml.ReasonSignature)
	resp, _ := b.post(acs, fields)
	r.check(resp, http.StatusBadRequest, b)
}

func attackSP(h *harness) fakeidp.ServiceProvider {
	return fakeidp.ServiceProvider{EntityID: h.public + "/saml/partner/metadata", ACSURL: h.public + "/saml/partner/acs",
		SignAssertion: true, SignResponse: true}
}

// TestProviderAttackMetadataWrongKey: metadata that would hand the
// attacker the provider's identity, each signed by a key other than the
// federation key the gateway was given or changed after signing. Every
// copy is refused as metadata_signature_invalid, the copy in use stays,
// sign-ins keep working, and the attacker's own responses are refused.
func TestProviderAttackMetadataWrongKey(t *testing.T) {
	h := newMetadataHarness(t)
	mitm := newMetadataMITM(h)
	h.wantLogin()

	// The attacker's provider has the real one's entity ID and its own
	// keys; its metadata names its own signing certificate.
	attacker, err := fakeidp.New(fakeidp.Config{Issuer: h.idp.Issuer(), Now: h.clk.Now,
		ServiceProviders: []fakeidp.ServiceProvider{attackSP(h.harness)}})
	if err != nil {
		t.Fatal(err)
	}
	attKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	// A certificate that looks like the federation's: same subject.
	attCert, _ := fakeidp.SelfSignedCert(attKey, "federation", h.clk.Now())
	attackerMetadata := func(key *rsa.PrivateKey, cert *x509.Certificate) []byte {
		attacker.SetMetadataSigning(&fakeidp.MetadataSigning{Key: key, Cert: cert,
			ValidUntil: h.signing.ValidUntil.Add(30 * 24 * time.Hour), CacheDuration: "PT1H"})
		return attacker.Metadata()
	}
	genuine := h.idp.Metadata()
	idpCert := base64.StdEncoding.EncodeToString(h.idp.Certificate().Raw)
	attackerCert := base64.StdEncoding.EncodeToString(attacker.Certificate().Raw)
	tamper := func(old, new string) []byte {
		if !strings.Contains(string(genuine), old) {
			t.Fatalf("the genuine metadata has no %q", old)
		}
		return []byte(strings.Replace(string(genuine), old, new, 1))
	}

	cases := []struct {
		name string
		doc  func() []byte
	}{
		{"the attacker's metadata signed by the attacker's key", func() []byte { return attackerMetadata(attKey, attCert) }},
		{"the attacker's key with the federation certificate in KeyInfo", func() []byte { return attackerMetadata(attKey, h.fedCert) }},
		{"the attacker's metadata signed by the provider's SAML key", func() []byte {
			return attackerMetadata(h.idp.SigningKey(), h.idp.Certificate())
		}},
		{"the provider's metadata signed by its own SAML key", func() []byte {
			h.idp.SetMetadataSigning(&fakeidp.MetadataSigning{Key: h.idp.SigningKey(), Cert: h.idp.Certificate(),
				ValidUntil: h.signing.ValidUntil.Add(time.Hour), CacheDuration: "PT1H"})
			defer h.idp.SetMetadataSigning(h.signing)
			return h.idp.Metadata()
		}},
		{"the genuine copy with the attacker's certificate put in", func() []byte { return tamper(idpCert, attackerCert) }},
		{"the genuine copy with the sign-in address moved", func() []byte {
			return tamper(h.idp.Issuer()+"/saml/sso", "https://login.evil.example/saml/sso")
		}},
		{"the genuine copy with its validUntil moved", func() []byte {
			v := h.signing.ValidUntil.UTC().Format("2006-01-02T15:04:05")
			return tamper(v, h.signing.ValidUntil.Add(365*24*time.Hour).UTC().Format("2006-01-02T15:04:05"))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h.t = t
			mitm.serve(c.doc())
			h.refreshRefused(saml.ReasonMetadataSignature)
			h.wantLogin()
			h.forgedLogin(attacker)
		})
	}
	h.t = t

	// The genuine document still goes into use through the same path.
	mitm.serve(nil)
	h.sign(func(m *fakeidp.MetadataSigning) { m.ValidUntil = m.ValidUntil.Add(24 * time.Hour) })
	h.clk.Advance(h.partner().NextMetadataRefresh().Sub(h.clk.Now()))
	if res := h.srv.RefreshMetadata(t.Context()); res.Updated != 1 {
		t.Fatalf("genuine copy: %+v\nlogs:\n%s", res, h.logs.String())
	}
	h.wantLogin()
}

// TestProviderAttackExpiredMetadata: an attacker who can only replay the
// provider's own signed documents tries to roll the gateway back to an
// older copy (one naming a key since retired), to a copy without an end,
// or to an expired one, and then keeps current metadata away until the
// copy in use runs out. Each is refused with its exact reason, and once
// the copy in use expires no sign-in is taken, not even one already under
// way, until a current copy arrives.
func TestProviderAttackExpiredMetadata(t *testing.T) {
	h := newMetadataHarness(t)
	mitm := newMetadataMITM(h)
	h.wantLogin()

	// The copy the attacker keeps: genuine, signed, valid for ten days.
	old := h.idp.Metadata()
	oldValidUntil := h.signing.ValidUntil

	// The provider announces a new key and extends its validity; the
	// gateway takes it.
	nextKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	nextCert, _ := fakeidp.SelfSignedCert(nextKey, "next", h.clk.Now())
	h.sign(func(m *fakeidp.MetadataSigning) {
		m.ExtraCerts = []*x509.Certificate{nextCert}
		m.ValidUntil = m.ValidUntil.Add(24 * time.Hour)
	})
	h.clk.Advance(h.partner().NextMetadataRefresh().Sub(h.clk.Now()))
	if res := h.srv.RefreshMetadata(t.Context()); res.Updated != 1 {
		t.Fatalf("rotation: %+v", res)
	}
	current := h.idp.Metadata()

	cases := []struct {
		name, reason string
		set          func()
	}{
		{"the older genuine copy replayed", saml.ReasonMetadataStale, func() { mitm.serve(old) }},
		{"a genuine copy without validUntil", saml.ReasonMetadataStale, func() {
			mitm.serve(nil)
			h.sign(func(m *fakeidp.MetadataSigning) { m.ValidUntil = time.Time{} })
		}},
		{"a genuine copy already expired", saml.ReasonMetadataExpired, func() {
			mitm.serve(nil)
			h.sign(func(m *fakeidp.MetadataSigning) { m.ValidUntil = h.clk.Now().Add(-time.Second) })
		}},
		{"the older copy replayed after it expired", saml.ReasonMetadataExpired, func() {
			mitm.serve(old)
			h.clk.Advance(oldValidUntil.Sub(h.clk.Now()) + time.Minute)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h.t = t
			c.set()
			h.refreshRefused(c.reason)
			h.wantLogin()
		})
	}
	h.t = t

	// The attacker now keeps every copy away. A sign-in started a minute
	// before the copy in use expires is posted a minute after.
	mitm.down(true)
	inUse := h.partner().IdP()
	h.clk.Advance(inUse.ValidUntil.Sub(h.clk.Now()) - time.Minute)
	h.refreshRefused(saml.ReasonMetadataFetch)
	b := h.browser()
	acs, fields := b.samlResponseFor("carol", "carol-pass")
	h.clk.Advance(2 * time.Minute)
	r := h.expectRefusal(saml.ReasonMetadataExpired)
	resp, _ := b.post(acs, fields)
	r.check(resp, http.StatusBadGateway, b)
	r = h.expectRefusal(saml.ReasonMetadataExpired)
	resp, _ = h.browser().get(h.public + "/login?app=whoami&provider=partner")
	r.check(resp, http.StatusBadGateway, nil)
	if !strings.Contains(h.logs.String(), "the identity provider's metadata expired at "+inUse.ValidUntil.UTC().Format(time.RFC3339)) {
		t.Fatalf("no expiry in the logs:\n%s", h.logs.String())
	}
	// Replaying the copy that was in use does not bring sign-ins back.
	mitm.down(false)
	mitm.serve(current)
	h.refreshRefused(saml.ReasonMetadataExpired)

	// A current copy does.
	h.sign(func(m *fakeidp.MetadataSigning) { m.ValidUntil = h.clk.Now().Add(7 * 24 * time.Hour) })
	mitm.serve(nil)
	h.clk.Advance(h.partner().NextMetadataRefresh().Sub(h.clk.Now()))
	if res := h.srv.RefreshMetadata(t.Context()); res.Updated != 1 {
		t.Fatalf("recovery: %+v\nlogs:\n%s", res, h.logs.String())
	}
	h.wantLogin()
}

// parAttackHarness is the harness against a provider that requires pushed
// authorization requests, where the attacker has registered a client of
// their own.
func parAttackHarness(t *testing.T) *harness {
	h := newHarness(t, harnessOpts{})
	if !h.idp.AddClient(fakeidp.Client{ID: "mallory-app", Secret: "mallory-secret", RedirectURIs: []string{"https://mallory.example/cb"}}) {
		t.Fatal("mallory-app is already registered")
	}
	h.idp.SetRequirePAR(true)
	h.clk.Advance(2 * time.Hour) // past the cached discovery document
	return h
}

// wantIdPRefusal checks the provider refused a request_uri with reason.
func wantIdPRefusal(t *testing.T, resp *http.Response, body, reason string) {
	t.Helper()
	if resp.StatusCode != http.StatusBadRequest || body != reason+"\n" {
		t.Fatalf("got %d %q, want 400 %q", resp.StatusCode, body, reason)
	}
}

// TestProviderAttackPARReplay: a request_uri the gateway pushed is taken by
// an attacker and replayed: after the sign-in it was for, alongside
// parameters of their own, after it expired, from many browsers at once,
// and under their own client. The provider takes each request_uri for one
// sign-in of the client that pushed it, the gateway takes a callback only
// in the browser that started the login and only once, and nothing signs
// the attacker in.
func TestProviderAttackPARReplay(t *testing.T) {
	h := parAttackHarness(t)

	t.Run("after the sign-in it was pushed for", func(t *testing.T) {
		h.t = t
		victim := h.browser()
		_, _, loc := victim.startLogin()
		resp, body := victim.get(loc.String())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("form: %d %s", resp.StatusCode, body)
		}
		action, fields := formFields(body)
		fields.Set("username", "alice")
		fields.Set("password", "alice-pass")
		resp, _ = victim.post(action, fields)
		callback := resp.Header.Get("Location")
		// The state cookie, as an attacker who also stole it would have it.
		pub, _ := url.Parse(h.public)
		stolen := victim.jar.Cookies(pub)
		if resp, _ := victim.get(callback); resp.StatusCode != http.StatusFound {
			t.Fatalf("callback: %d", resp.StatusCode)
		}

		attacker := h.browser()
		resp, body = attacker.get(loc.String())
		wantIdPRefusal(t, resp, body, fakeidp.ReasonRequestURIUnknown)
		resp, body = attacker.post(action, fields)
		wantIdPRefusal(t, resp, body, fakeidp.ReasonRequestURIUnknown)

		// The callback it led to, replayed: in the victim's browser, whose
		// state cookie is gone, and with the state cookie stolen.
		r := h.expectRefusal("state_cookie_missing")
		resp, _ = attacker.get(callback)
		r.check(resp, http.StatusBadRequest, attacker)
		withCookie := h.browser()
		withCookie.jar.SetCookies(pub, stolen)
		r = h.expectRefusal("state_replayed")
		resp, _ = withCookie.get(callback)
		r.check(resp, http.StatusBadRequest, withCookie)
		if victim.auth("/", nil).StatusCode != http.StatusOK {
			t.Fatal("the victim was signed out")
		}
	})

	t.Run("with the attacker's parameters beside it", func(t *testing.T) {
		h.t = t
		victim := h.browser()
		_, _, loc := victim.startLogin()
		// The provider ignores what is sent beside a request_uri: the
		// sign-in goes back to the gateway with the pushed state, whatever
		// the attacker asked for.
		q := loc.Query()
		q.Set("redirect_uri", "https://mallory.example/cb")
		q.Set("state", "mallory-state")
		q.Set("scope", "openid offline_access")
		evil := *loc
		evil.RawQuery = q.Encode()
		attacker := h.browser()
		resp, body := attacker.get(evil.String())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("form: %d %s", resp.StatusCode, body)
		}
		action, fields := formFields(body)
		if len(fields) != 2 || fields.Get("request_uri") != loc.Query().Get("request_uri") {
			t.Fatalf("the form carries %v", fields)
		}
		fields.Set("username", "bob")
		fields.Set("password", "bob-pass")
		fields.Set("redirect_uri", "https://mallory.example/cb")
		resp, _ = attacker.post(action, fields)
		target, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusFound || target.Host != h.host || target.Path != "/callback/corp" ||
			target.Query().Get("state") == "mallory-state" {
			t.Fatalf("sign-in sent to %s", target)
		}
		// The attacker's browser has no state cookie for it.
		r := h.expectRefusal("state_cookie_missing")
		resp, _ = attacker.get(target.String())
		r.check(resp, http.StatusBadRequest, attacker)
		// The victim's sign-in can't use the request_uri any more; a new
		// login pushes a new one.
		resp, body = victim.get(loc.String())
		wantIdPRefusal(t, resp, body, fakeidp.ReasonRequestURIUnknown)
		if got := victim.loginOIDC("alice", "alice-pass", h.public+"/again"); got != h.public+"/again" {
			t.Fatalf("new login sent to %s", got)
		}
	})

	t.Run("after it expired", func(t *testing.T) {
		h.t = t
		victim := h.browser()
		_, _, loc := victim.startLogin()
		resp, body := victim.get(loc.String())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("form: %d %s", resp.StatusCode, body)
		}
		action, fields := formFields(body)
		fields.Set("username", "alice")
		fields.Set("password", "alice-pass")
		h.clk.Advance(fakeidp.PARLifetime)
		resp, body = h.browser().get(loc.String())
		wantIdPRefusal(t, resp, body, fakeidp.ReasonRequestURIUnknown)
		resp, body = victim.post(action, fields)
		wantIdPRefusal(t, resp, body, fakeidp.ReasonRequestURIUnknown)
	})

	t.Run("from many browsers at once", func(t *testing.T) {
		h.t = t
		_, _, loc := h.browser().startLogin()
		const n = 12
		var action string
		forms := make([]url.Values, n)
		browsers := make([]*browser, n)
		for i := range browsers {
			browsers[i] = h.browser()
			resp, body := browsers[i].get(loc.String())
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("form %d: %d %s", i, resp.StatusCode, body)
			}
			action, forms[i] = formFields(body)
			forms[i].Set("username", "bob")
			forms[i].Set("password", "bob-pass")
		}
		codes := make([]int, n)
		bodies := make([]string, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range browsers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				req, _ := http.NewRequest(http.MethodPost, action, strings.NewReader(forms[i].Encode()))
				req.Header.Set("Content-Type", formType)
				resp, err := browsers[i].c.Do(req)
				if err != nil {
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				codes[i], bodies[i] = resp.StatusCode, string(b)
			}()
		}
		close(start)
		wg.Wait()
		used, refused := 0, 0
		for i, c := range codes {
			switch {
			case c == http.StatusFound:
				used++
			case c == http.StatusBadRequest && bodies[i] == fakeidp.ReasonRequestURIUnknown+"\n":
				refused++
			}
		}
		if used != 1 || refused != n-1 {
			t.Fatalf("%d sign-ins, %d refusals (%v)", used, refused, codes)
		}
	})

	t.Run("under the attacker's own client", func(t *testing.T) {
		h.t = t
		victim := h.browser()
		_, _, loc := victim.startLogin()
		// The victim's request_uri presented as the attacker's client.
		q := loc.Query()
		q.Set("client_id", "mallory-app")
		stolen := *loc
		stolen.RawQuery = q.Encode()
		resp, body := h.browser().get(stolen.String())
		wantIdPRefusal(t, resp, body, fakeidp.ReasonRequestURIClient)

		// The attacker's own pushed request, sent to the victim as the
		// gateway's client.
		form := url.Values{"client_id": {"mallory-app"}, "response_type": {"code"}, "redirect_uri": {"https://mallory.example/cb"},
			"scope": {"openid"}, "state": {"s"}, "nonce": {"n"}, "code_challenge": {oidc.Challenge(oidc.RandomToken())},
			"code_challenge_method": {"S256"}}
		req, _ := http.NewRequest(http.MethodPost, h.idp.Issuer()+"/par", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", formType)
		req.SetBasicAuth("mallory-app", "mallory-secret")
		presp, err := h.idpSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(presp.Body)
		presp.Body.Close()
		m := regexp.MustCompile(`"request_uri":"([^"]+)"`).FindSubmatch(raw)
		if presp.StatusCode != http.StatusCreated || m == nil {
			t.Fatalf("attacker's push: %d %s", presp.StatusCode, raw)
		}
		q = loc.Query()
		q.Set("request_uri", string(m[1]))
		lure := *loc
		lure.RawQuery = q.Encode()
		resp, body = victim.get(lure.String())
		wantIdPRefusal(t, resp, body, fakeidp.ReasonRequestURIClient)
		// The victim's own request is untouched by both.
		if resp, body := victim.get(loc.String()); resp.StatusCode != http.StatusOK {
			t.Fatalf("the victim's request_uri: %d %s", resp.StatusCode, body)
		}
	})
	h.t = t
}
