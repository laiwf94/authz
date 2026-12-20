package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
)

// The addresses of the service provider a gateway serves for tenant acme.
var acmeEndpoints = Endpoints{
	EntityID: "https://gw.test/t/acme/saml/partner/metadata",
	ACSURL:   "https://gw.test/t/acme/saml/partner/acs",
	SLOURL:   "https://gw.test/t/acme/saml/partner/slo",
}

// TestAtEndpoints (#91): a view at other addresses sends requests and
// metadata naming them, accepts only responses addressed to them, and
// shares the replay cache with every other view of the provider.
func TestAtEndpoints(t *testing.T) {
	e := newEnv(t)
	if _, err := e.sp.At(Endpoints{ACSURL: acsURL}); err == nil {
		t.Fatal("a view without an entity ID")
	}
	if _, err := e.sp.At(Endpoints{EntityID: spEntity}); err == nil {
		t.Fatal("a view without an ACS URL")
	}
	if same, err := e.sp.At(e.sp.Endpoints()); err != nil || same != e.sp {
		t.Fatal("a view at the provider's own addresses is not the provider")
	}
	acme, err := e.sp.At(acmeEndpoints)
	if err != nil {
		t.Fatal(err)
	}
	if acme.Endpoints() != acmeEndpoints || e.sp.Endpoints().EntityID != spEntity || acme.ID() != "partner" {
		t.Fatalf("endpoints %+v / %+v", acme.Endpoints(), e.sp.Endpoints())
	}

	u, err := acme.AuthnRequestURL(reqID, "relay")
	if err != nil {
		t.Fatal(err)
	}
	r := requestXMLParam(t, u, "SAMLRequest")
	if find(r, "Issuer").Text() != acmeEndpoints.EntityID ||
		r.SelectAttrValue("AssertionConsumerServiceURL", "") != acmeEndpoints.ACSURL {
		t.Fatalf("request names %s at %s", find(r, "Issuer").Text(), r.SelectAttrValue("AssertionConsumerServiceURL", ""))
	}
	md, err := acme.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`entityID="` + acmeEndpoints.EntityID + `"`, `Location="` + acmeEndpoints.ACSURL + `"`} {
		if !strings.Contains(string(md), want) {
			t.Errorf("metadata lacks %s:\n%s", want, md)
		}
	}
	if strings.Contains(string(md), "gw.test/saml/") {
		t.Errorf("the view's metadata names the provider's own addresses:\n%s", md)
	}

	// A response for acme is accepted by acme only; one for the
	// provider's own addresses by the provider only.
	forAcme := respOpts{signAssertion: true, signResponse: true, acs: acmeEndpoints.ACSURL, audience: acmeEndpoints.EntityID}
	if _, err := e.sp.ParseResponse(encode(t, e.doc(forAcme)), reqID); reasonOf(err) != ReasonDestination {
		t.Fatalf("acme's response at the provider's address: %v", err)
	}
	if _, err := acme.ParseResponse(encode(t, e.doc(respOpts{signAssertion: true, signResponse: true})), reqID); reasonOf(err) != ReasonDestination {
		t.Fatalf("the provider's response at acme: %v", err)
	}
	// Addressed to acme's ACS but for the provider's audience.
	wrongAudience := respOpts{signAssertion: true, acs: acmeEndpoints.ACSURL, audience: spEntity}
	if _, err := acme.ParseResponse(encode(t, e.doc(wrongAudience)), reqID); reasonOf(err) != ReasonAudience {
		t.Fatalf("another audience at acme: %v", err)
	}
	resp := encode(t, e.doc(forAcme))
	res, err := acme.ParseResponse(resp, reqID)
	if err != nil || res.Identity.Provider != "partner" || res.Identity.Subject != "carol@partner.example" {
		t.Fatalf("acme's response at acme: %+v %v", res, err)
	}
	// Another view at the same entity and ACS shares the replay cache.
	again, err := e.sp.At(Endpoints{EntityID: acmeEndpoints.EntityID, ACSURL: acmeEndpoints.ACSURL})
	if err != nil || again == acme {
		t.Fatal(err)
	}
	if _, err := again.ParseResponse(resp, reqID); reasonOf(err) != ReasonReplay {
		t.Fatalf("a replay through another view: %v", err)
	}
}

// TestAtLogout (#91): a view's logout messages name its entity ID and its
// SingleLogoutService, and it reads only messages sent there; a view
// without an SLO URL has no single logout.
func TestAtLogout(t *testing.T) {
	clk := &clock{t: time.Now()}
	idp, err := fakeidp.New(fakeidp.Config{Issuer: "https://idp.test", Now: clk.now,
		ServiceProviders: []fakeidp.ServiceProvider{
			{EntityID: spEntity, ACSURL: acsURL, SignAssertion: true, SingleLogoutURL: sloURL, LogoutCert: spCert},
			{EntityID: acmeEndpoints.EntityID, ACSURL: acmeEndpoints.ACSURL, SignAssertion: true,
				SingleLogoutURL: acmeEndpoints.SLOURL, LogoutCert: spCert},
		}})
	if err != nil {
		t.Fatal(err)
	}
	idp.EnableSingleLogout(fakeidp.Redirect)
	md, err := ParseIdPMetadata(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	e := &sloEnv{&env{t: t, idp: idp, clk: clk, md: md}}
	e.sp = e.newSP(func(c *Config) { c.SLOURL = sloURL })
	acme, err := e.sp.At(acmeEndpoints)
	if err != nil {
		t.Fatal(err)
	}
	if !acme.LogoutEnabled() {
		t.Fatal("no single logout at acme")
	}
	if noSLO, _ := e.sp.At(Endpoints{EntityID: acmeEndpoints.EntityID, ACSURL: acmeEndpoints.ACSURL}); noSLO.LogoutEnabled() {
		t.Fatal("single logout without an SLO URL")
	}
	md2, _ := acme.Metadata()
	if !strings.Contains(string(md2), `Location="`+acmeEndpoints.SLOURL+`"`) {
		t.Fatalf("metadata lacks acme's SingleLogoutService:\n%s", md2)
	}

	// SP-initiated: the IdP sees acme's request and answers at acme's SLO.
	m, err := acme.NewLogoutRequest(reqID, "carol@partner.example", "_idx1", "relay-1")
	if err != nil {
		t.Fatal(err)
	}
	rec := e.toIdP(m)
	if got := idp.LogoutRequests(); len(got) != 1 || got[0].SP != acmeEndpoints.EntityID {
		t.Fatalf("IdP saw %+v", got)
	}
	if rec.Code != http.StatusFound {
		t.Fatalf("IdP answered %d %s", rec.Code, rec.Body.String())
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc.Scheme+"://"+loc.Host+loc.Path != acmeEndpoints.SLOURL {
		t.Fatalf("answer sent to %s", loc)
	}
	// The provider's own address refuses the answer sent to acme's.
	if _, err := e.sp.ReadLogout(http.MethodGet, loc.RawQuery, nil); reasonOf(err) != ReasonDestination {
		t.Fatalf("acme's answer at the provider: %v", err)
	}
	in, err := acme.ReadLogout(http.MethodGet, loc.RawQuery, nil)
	if err != nil || in.Response == nil || in.Response.InResponseTo != reqID || !in.Response.Success() {
		t.Fatalf("acme's answer at acme: %+v %v", in, err)
	}

	// IdP-initiated: a request for the provider's SP is refused at acme,
	// and acme's answer names acme as its issuer.
	target, _, _, err := idp.SAMLLogoutRequest(fakeidp.SAMLLogoutOptions{SP: spEntity, NameID: "carol@partner.example"})
	if err != nil {
		t.Fatal(err)
	}
	tu, _ := url.Parse(target)
	if _, err := acme.ReadLogout(http.MethodGet, tu.RawQuery, nil); reasonOf(err) != ReasonDestination {
		t.Fatalf("the provider's request at acme: %v", err)
	}
	target, _, id, err := idp.SAMLLogoutRequest(fakeidp.SAMLLogoutOptions{SP: acmeEndpoints.EntityID, NameID: "carol@partner.example"})
	if err != nil {
		t.Fatal(err)
	}
	tu, _ = url.Parse(target)
	in, err = acme.ReadLogout(http.MethodGet, tu.RawQuery, nil)
	if err != nil || in.Request == nil || in.Request.ID != id {
		t.Fatalf("acme's request at acme: %+v %v", in, err)
	}
	ans, err := acme.NewLogoutResponse(id, StatusSuccess, "", BindingRedirect)
	if err != nil {
		t.Fatal(err)
	}
	if issuer := find(requestXMLParam(t, ans.URL, "SAMLResponse"), "Issuer").Text(); issuer != acmeEndpoints.EntityID {
		t.Fatalf("answer issued by %s", issuer)
	}
}

// requestXMLParam decodes the deflated message in parameter p of an
// HTTP-Redirect URL.
func requestXMLParam(t *testing.T, u, p string) *etree.Element {
	t.Helper()
	pu, _ := url.Parse(u)
	raw, _ := base64.StdEncoding.DecodeString(pu.Query().Get(p))
	b, _ := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(b); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

// TestAtSharesMetadataRefresh (#91): a refresh through the provider puts
// the new metadata in use at every view, and a view refreshes for all.
func TestAtSharesMetadataRefresh(t *testing.T) {
	e := newRefreshEnv(t, 6*time.Hour, nil)
	acme, err := e.sp.At(acmeEndpoints)
	if err != nil {
		t.Fatal(err)
	}
	if !acme.MetadataRefreshing() || !acme.NextMetadataRefresh().Equal(e.sp.NextMetadataRefresh()) {
		t.Fatal("the view does not share the refresh schedule")
	}
	later := e.clk.now().Add(60 * 24 * time.Hour)
	e.srv.serve(e.signed(later, ""), http.StatusOK)
	if r := e.refresh(""); !r.Changed {
		t.Fatal("unchanged")
	}
	if !acme.IdP().ValidUntil.Equal(later.Truncate(time.Second)) || acme.IdP() != e.sp.IdP() {
		t.Fatalf("the view's metadata is valid until %s", acme.IdP().ValidUntil)
	}
	e.clk.add(time.Hour)
	latest := e.clk.now().Add(90 * 24 * time.Hour)
	e.srv.serve(e.signed(latest, ""), http.StatusOK)
	if _, err := acme.RefreshMetadata(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !e.sp.IdP().ValidUntil.Equal(latest.Truncate(time.Second)) || !acme.NextMetadataRefresh().Equal(e.sp.NextMetadataRefresh()) {
		t.Fatal("a refresh through the view did not reach the provider")
	}
}
