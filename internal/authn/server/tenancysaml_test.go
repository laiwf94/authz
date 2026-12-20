package server

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// samlResponseAt signs in with the partner SAML provider at the site
// whose public URL is base and returns the ACS URL and the form the IdP
// would auto-post, without posting it.
func (b *browser) samlResponseAt(base, user, pass string) (string, url.Values) {
	b.h.t.Helper()
	resp, _ := b.get(base + "/login?app=whoami&provider=partner")
	if resp.StatusCode != http.StatusFound {
		b.h.t.Fatalf("login at %s: status %d\n%s", base, resp.StatusCode, b.h.logs.String())
	}
	resp, body := b.get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("sso form: %d %s", resp.StatusCode, body)
	}
	action, fields := formFields(body)
	fields.Set("username", user)
	fields.Set("password", pass)
	resp, body = b.post(action, fields)
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("sso submit: %d %s", resp.StatusCode, body)
	}
	return formFields(body)
}

// samlTenantHarness is a tenant harness whose IdP does single logout with
// the partner provider at every scope's address.
func samlTenantHarness(t *testing.T) *tenantHarness {
	t.Helper()
	h := newTenantHarness(t, harnessOpts{})
	h.idp.EnableSingleLogout()
	writeFile(t, h.dir, "idp.xml", h.idp.Metadata())
	if err := h.srv.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	return h
}

// TestTenancySAML (#91): each scope is a SAML service provider of its
// own. Its metadata, AuthnRequests and logout messages name an entity ID,
// ACS and SLO at the scope's address; a login there keeps its session in
// the scope's store; and a response or logout message made for one scope
// is refused at every other.
func TestTenancySAML(t *testing.T) {
	h := samlTenantHarness(t)
	acme, globex := h.public+"/t/acme", h.public+"/t/globex"

	// Metadata at each address names that address.
	for _, base := range []string{h.public, acme, acme + "/o/eng"} {
		resp, err := h.noRedirect().Get(base + "/saml/partner/metadata")
		if err != nil {
			t.Fatal(err)
		}
		md, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		for _, want := range []string{`entityID="` + base + `/saml/partner/metadata"`, `Location="` + base + `/saml/partner/acs"`,
			`Location="` + base + `/saml/partner/slo"`} {
			if resp.StatusCode != 200 || !strings.Contains(string(md), want) {
				t.Fatalf("metadata at %s: %d, lacks %s:\n%s", base, resp.StatusCode, want, md)
			}
		}
		if base != acme+"/o/eng" && strings.Contains(string(md), base+"/t/") {
			t.Fatalf("metadata at %s names another scope:\n%s", base, md)
		}
	}

	// A login at acme: the AuthnRequest names acme, the IdP answers at
	// acme's ACS, and the session is acme's.
	b := h.browser()
	resp, _ := b.get(acme + "/login?app=whoami&provider=partner")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login: %d\n%s", resp.StatusCode, h.logs.String())
	}
	b = h.browser()
	acs, form := b.samlResponseAt(acme, "carol", "carol-pass")
	if acs != acme+"/saml/partner/acs" {
		t.Fatalf("the IdP answered at %s", acs)
	}
	if resp, _ = b.post(acs, form); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ACS at acme: %d\n%s", resp.StatusCode, h.logs.String())
	}
	if b.cookie("__Host-wicket.acme") == "" || h.sessions.Len() != 0 || h.openedStore(tenant.In("acme")).Len() != 1 {
		t.Fatal("the SAML login at acme is not acme's")
	}
	if b.authSite(acme, "/").StatusCode != http.StatusOK || b.authSite(h.public, "/").StatusCode != http.StatusUnauthorized {
		t.Fatal("forward-auth after the SAML login at acme")
	}
	if !strings.Contains(h.logs.String(), `"tenant":"acme"`) {
		t.Fatal("the login's audit record does not name the tenant")
	}

	// A response the IdP made for acme, posted to globex's ACS by the
	// same browser, is refused there and signs nobody in.
	_, form = b.samlResponseAt(acme, "carol", "carol-pass")
	if resp, _ = b.post(globex+"/saml/partner/acs", form); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("acme's response at globex: %d", resp.StatusCode)
	}
	if st := h.openedStore(tenant.In("globex")); st != nil && st.Len() != 0 {
		t.Fatal("acme's response signed in at globex")
	}
	h.expectAudit("login_failed", "")

	// carol signs in at the default tenant too, on another browser.
	d := h.browser()
	acs, form = d.samlResponseAt(h.public, "carol", "carol-pass")
	if acs != h.public+"/saml/partner/acs" {
		t.Fatalf("the default tenant's ACS: %s", acs)
	}
	if resp, _ = d.post(acs, form); resp.StatusCode != http.StatusSeeOther || h.sessions.Len() != 1 {
		t.Fatalf("ACS at the default tenant: %d", resp.StatusCode)
	}

	// The IdP's LogoutRequest for acme's service provider ends acme's
	// session only, and acme's address answers it as acme. Sent to the
	// default tenant's address instead, it is refused.
	acmeSP := acme + "/saml/partner/metadata"
	target, _, _, err := h.idp.SAMLLogoutRequest(fakeidp.SAMLLogoutOptions{SP: acmeSP, NameID: carol})
	if err != nil {
		t.Fatal(err)
	}
	moved, _ := url.Parse(target)
	if resp, _ = d.get(h.public + "/saml/partner/slo?" + moved.RawQuery); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("acme's LogoutRequest at the default tenant: %d", resp.StatusCode)
	}
	h.expectAudit("logout_rejected", "wrong_destination")
	if h.sessions.Len() != 1 || h.openedStore(tenant.In("acme")).Len() != 1 {
		t.Fatal("a refused LogoutRequest ended a session")
	}
	target, _, id, err := h.idp.SAMLLogoutRequest(fakeidp.SAMLLogoutOptions{SP: acmeSP, NameID: carol})
	if err != nil {
		t.Fatal(err)
	}
	resp, body := b.get(target)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), h.idp.Issuer()+"/saml/slo?SAMLResponse=") {
		t.Fatalf("acme's answer: %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), "\n"), "__Host-wicket.acme=;") {
		t.Errorf("acme's cookie was not cleared: %v", resp.Header.Values("Set-Cookie"))
	}
	if resp, body = b.follow(resp, body); resp.StatusCode != 200 {
		t.Fatalf("IdP: %d %s", resp.StatusCode, body)
	}
	if st, ok := h.idp.SAMLLogoutResult(id); !ok || st != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		t.Fatalf("acme's LogoutResponse: %q %v", st, ok)
	}
	if h.openedStore(tenant.In("acme")).Len() != 0 || h.sessions.Len() != 1 || d.authSite(h.public, "/").StatusCode != http.StatusOK {
		t.Fatal("the LogoutRequest for acme did not end acme's session alone")
	}
	if !strings.Contains(h.logs.String(), `"reason":"saml_logout"`) {
		t.Fatal("no session_ended record")
	}
}

// TestTenancySAMLSignOut (#91): signing out at an organization's address
// sends the IdP a LogoutRequest from the organization's service provider,
// whose answer returns to the organization's SLO and nowhere else.
func TestTenancySAMLSignOut(t *testing.T) {
	h := samlTenantHarness(t)
	eng := h.public + "/t/acme/o/eng"
	b := h.browser()
	acs, form := b.samlResponseAt(eng, "carol", "carol-pass")
	if resp, _ := b.post(acs, form); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ACS at eng: %d\n%s", resp.StatusCode, h.logs.String())
	}
	scope := tenant.InOrg("acme", "eng")
	if h.openedStore(scope).Len() != 1 || len(h.idp.SAMLSessions(carol)) != 1 {
		t.Fatal("not signed in at eng")
	}

	_, page := b.get(eng + "/logout")
	action, fields := formFields(page)
	if !strings.HasPrefix(action, eng+"/") || fields.Get("csrf") == "" {
		t.Fatalf("sign-out form at %q", action)
	}
	resp, body := b.post(action, fields)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), h.idp.Issuer()+"/saml/slo?SAMLRequest=") {
		t.Fatalf("sign-out: %d %s\n%s", resp.StatusCode, resp.Header.Get("Location"), h.logs.String())
	}
	if h.openedStore(scope).Len() != 0 {
		t.Fatal("the session did not end before the browser left")
	}
	resp, body = b.follow(resp, body) // the IdP answers
	got := h.idp.LogoutRequests()
	if len(got) != 1 || got[0].SP != eng+"/saml/partner/metadata" || got[0].NameID != carol || len(h.idp.SAMLSessions(carol)) != 0 {
		t.Fatalf("the IdP saw %+v", got)
	}
	answer, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || answer.Scheme+"://"+answer.Host+answer.Path != eng+"/saml/partner/slo" {
		t.Fatalf("the IdP answered at %d %s", resp.StatusCode, answer)
	}
	// The answer is refused at the organization's tenant, then accepted
	// at the organization.
	if r, _ := b.get(h.public + "/t/acme/saml/partner/slo?" + answer.RawQuery); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("eng's LogoutResponse at acme: %d", r.StatusCode)
	}
	resp, _ = b.follow(resp, body)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("after the LogoutResponse: %d %s\n%s", resp.StatusCode, resp.Header.Get("Location"), h.logs.String())
	}
	m := metricsText(t, h)
	for _, want := range []string{`wicket_saml_logouts_total{provider="partner",initiator="sp",result="sent"} 1`,
		`wicket_saml_logouts_total{provider="partner",initiator="sp",result="accepted"} 1`} {
		if !strings.Contains(m, want) {
			t.Errorf("no %s", want)
		}
	}
}
