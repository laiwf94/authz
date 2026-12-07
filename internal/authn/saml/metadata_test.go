package saml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
	dsig "github.com/russellhaering/goxmldsig"
)

// fedKey signs metadata the way a federation operator does: with a key of
// its own, not the IdP's assertion key.
var fedKey, _ = rsa.GenerateKey(rand.Reader, 2048)

func certFor(t testing.TB, key *rsa.PrivateKey, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "metadata signer"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signMetadata gives xml's root an ID if it has none and signs it with
// key and method, the signature as the root's first child.
func signMetadata(t testing.TB, xml string, key *rsa.PrivateKey, cert *x509.Certificate, method string) []byte {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	root := doc.Root()
	if root.SelectAttr("ID") == nil {
		root.CreateAttr("ID", "_md1")
	}
	ctx, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(method); err != nil {
		t.Fatal(err)
	}
	sig, err := ctx.ConstructSignature(root, true)
	if err != nil {
		t.Fatal(err)
	}
	signed := root.Copy()
	signed.InsertChildAt(0, sig)
	doc.SetRoot(signed)
	b, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// withAttrs adds attributes to the EntityDescriptor start tag.
func entityAttrs(xml, attrs string) string {
	return strings.Replace(xml, "<md:EntityDescriptor ", "<md:EntityDescriptor "+attrs+" ", 1)
}

func TestVerifyIdPMetadata(t *testing.T) {
	e := newEnv(t)
	now := e.clk.now()
	fedCert := certFor(t, fedKey, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	until := now.Add(48 * time.Hour).UTC().Truncate(time.Second)
	e.idp.SetMetadataSigning(&fakeidp.MetadataSigning{Key: fedKey, Cert: fedCert, ValidUntil: until, CacheDuration: "PT6H"})
	good := e.idp.Metadata()
	md, err := VerifyIdPMetadata(good, []*x509.Certificate{fedCert}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !md.Signed || !md.ValidUntil.Equal(until) || md.CacheDuration != 6*time.Hour || md.EntityID != e.md.EntityID ||
		md.SSOURL != e.md.SSOURL || len(md.Certs) != 1 || !md.Certs[0].Equal(e.idp.Certificate()) {
		t.Fatalf("%+v", md)
	}
	// The metadata can also be verified with its own IdP key among the
	// trusted signers, and parses unverified as before.
	if md, err := ParseIdPMetadata(good); err != nil || md.Signed || !md.ValidUntil.Equal(until) {
		t.Fatalf("unverified parse: %v %+v", err, md)
	}

	plain := string(e.idp.Metadata()) // still signed: re-read below without signature
	e.idp.SetMetadataSigning(nil)
	unsigned := string(e.idp.Metadata())
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherCert := certFor(t, otherKey, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCert := certFor(t, fedKey, now.Add(-48*time.Hour), now.Add(-time.Hour))
	twoIDs := strings.Replace(string(signMetadata(t, unsigned, fedKey, fedCert, dsig.RSASHA256SignatureMethod)),
		"<md:IDPSSODescriptor ", `<md:IDPSSODescriptor ID="_md1" `, 1)
	for _, tc := range []struct {
		name, reason string
		doc          []byte
		signers      []*x509.Certificate
	}{
		{"unsigned", ReasonMetadataUnsigned, []byte(unsigned), nil},
		{"signed by another key", ReasonMetadataSignature, signMetadata(t, unsigned, otherKey, otherCert, dsig.RSASHA256SignatureMethod), nil},
		{"signer certificate expired", ReasonMetadataSignature, good, []*x509.Certificate{expiredCert}},
		{"changed after signing", ReasonMetadataSignature,
			[]byte(strings.Replace(plain, "/saml/sso", "/evil/sso", 1)), nil},
		{"certificate swapped after signing", ReasonMetadataSignature,
			[]byte(strings.Replace(plain, "<ds:X509Certificate>"+b64(e.idp.Certificate().Raw),
				"<ds:X509Certificate>"+b64(otherCert.Raw), 1)), nil},
		{"SHA-1", ReasonMetadataSignature, signMetadata(t, unsigned, fedKey, fedCert, dsig.RSASHA1SignatureMethod), nil},
		{"duplicate ID", ReasonMetadataSignature, []byte(twoIDs), nil},
		{"expired", ReasonMetadataExpired,
			signMetadata(t, entityAttrs(unsigned, `validUntil="`+now.Add(-time.Second).UTC().Format(time.RFC3339)+`"`), fedKey, fedCert, dsig.RSASHA256SignatureMethod), nil},
		{"expires now", ReasonMetadataExpired,
			signMetadata(t, entityAttrs(unsigned, `validUntil="`+now.UTC().Format(time.RFC3339Nano)+`"`), fedKey, fedCert, dsig.RSASHA256SignatureMethod), nil},
		{"bad validUntil", ReasonMetadataMalformed,
			signMetadata(t, entityAttrs(unsigned, `validUntil="tomorrow"`), fedKey, fedCert, dsig.RSASHA256SignatureMethod), nil},
		{"no SSO service", ReasonMetadataMalformed,
			signMetadata(t, strings.Replace(unsigned, BindingRedirect, BindingPOST, 1), fedKey, fedCert, dsig.RSASHA256SignatureMethod), nil},
		{"not xml", ReasonMetadataMalformed, []byte("nope"), nil},
		{"doctype", ReasonMetadataMalformed, []byte(`<!DOCTYPE x [<!ENTITY a "b">]>` + unsigned), nil},
		{"wrong root", ReasonMetadataMalformed, signMetadata(t, `<md:EntitiesDescriptor xmlns:md="`+NSMetadata+`"/>`, fedKey, fedCert, dsig.RSASHA256SignatureMethod), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signers := tc.signers
			if signers == nil {
				signers = []*x509.Certificate{fedCert}
			}
			_, err := VerifyIdPMetadata(tc.doc, signers, now)
			if got := reasonOf(err); got != tc.reason {
				t.Fatalf("reason %q, want %q: %v", got, tc.reason, err)
			}
		})
	}
	if _, err := VerifyIdPMetadata(good, nil, now); err == nil {
		t.Fatal("verified without signers")
	}
	// A wrapping attempt: a signed EntityDescriptor moved inside another
	// one whose own content is unsigned.
	wrapped := entityAttrs(unsigned, `ID="_outer"`)
	wrapped = strings.Replace(wrapped, "</md:EntityDescriptor>", string(good[strings.Index(string(good), "<md:EntityDescriptor"):])+"</md:EntityDescriptor>", 1)
	if _, err := VerifyIdPMetadata([]byte(wrapped), []*x509.Certificate{fedCert}, now); reasonOf(err) != ReasonMetadataUnsigned {
		t.Fatalf("wrapped: %v", err)
	}
}

func b64(der []byte) string { return base64.StdEncoding.EncodeToString(der) }

func TestMetadataValidityAttributes(t *testing.T) {
	e := newEnv(t)
	base := string(e.idp.Metadata())
	md, err := ParseIdPMetadata([]byte(strings.Replace(entityAttrs(base, `validUntil="2030-01-02T00:00:00Z" cacheDuration="P1D"`),
		"<md:IDPSSODescriptor ", `<md:IDPSSODescriptor validUntil="2030-01-01T00:00:00.5+02:00" cacheDuration="PT2H" `, 1)))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2029, 12, 31, 22, 0, 0, 5e8, time.UTC)
	if !md.ValidUntil.Equal(want) || md.CacheDuration != 2*time.Hour {
		t.Fatalf("earliest validUntil and shortest cacheDuration: %s %s", md.ValidUntil, md.CacheDuration)
	}
	for _, attrs := range []string{`validUntil="2030-01-01"`, `validUntil="2030-01-01T00:00:00"`, `cacheDuration="1h"`,
		`cacheDuration="-P1D"`, `cacheDuration="P20Y"`} {
		if _, err := ParseIdPMetadata([]byte(entityAttrs(base, attrs))); err == nil {
			t.Errorf("%s accepted", attrs)
		}
	}
}

func TestParseDuration(t *testing.T) {
	const day = 24 * time.Hour
	for in, want := range map[string]time.Duration{
		"PT0S": 0, "PT1H": time.Hour, "PT90M": 90 * time.Minute, "PT1.5S": 1500 * time.Millisecond,
		"P1D": day, "P1DT12H": 36 * time.Hour, "P1Y": 365 * day, "P2M": 60 * day,
		"P1Y2M3DT4H5M6S": 365*day + 60*day + 3*day + 4*time.Hour + 5*time.Minute + 6*time.Second, " PT5M ": 5 * time.Minute,
	} {
		if got, err := parseDuration(in); err != nil || got != want {
			t.Errorf("%q: %s, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "P", "PT", "P1DT", "T1H", "1H", "-PT1H", "P1H", "PT1D", "P1D1Y", "P1Y1Y",
		"PT1M1H", "P1.5D", "PT1..5S", "PTS", "P1", "P1X", "PT1H T", "P99999999999Y", "PT123456789012345678901S"} {
		if got, err := parseDuration(in); err == nil {
			t.Errorf("%q parsed as %s", in, got)
		}
	}
}

// metadataServer serves whatever doc holds, counting requests.
type metadataServer struct {
	*httptest.Server
	mu     sync.Mutex
	doc    []byte
	status int
	hits   atomic.Int32
}

func newMetadataServer(t testing.TB) *metadataServer {
	m := &metadataServer{status: http.StatusOK}
	m.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		m.hits.Add(1)
		m.mu.Lock()
		defer m.mu.Unlock()
		w.WriteHeader(m.status)
		w.Write(m.doc)
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *metadataServer) serve(doc []byte, status int) {
	m.mu.Lock()
	m.doc, m.status = doc, status
	m.mu.Unlock()
}

// refreshEnv is an SP whose metadata, signed by fedKey, refreshes from a
// server the test controls.
type refreshEnv struct {
	*env
	fedCert *x509.Certificate
	srv     *metadataServer
	base    string // the IdP's unsigned metadata
}

func newRefreshEnv(t *testing.T, every time.Duration, mutate func(*Config)) *refreshEnv {
	e := &refreshEnv{env: newEnv(t)}
	now := e.clk.now()
	e.fedCert = certFor(t, fedKey, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	e.base = string(e.idp.Metadata())
	e.srv = newMetadataServer(t)
	first := e.signed(now.Add(30*24*time.Hour), "")
	e.srv.serve(first, http.StatusOK)
	md, err := VerifyIdPMetadata(first, []*x509.Certificate{e.fedCert}, now)
	if err != nil {
		t.Fatal(err)
	}
	e.md = md
	e.sp = e.newSP(func(c *Config) {
		c.Refresh = &RefreshConfig{URL: e.srv.URL + "/md", Client: e.srv.Client(), Signers: []*x509.Certificate{e.fedCert}, Every: every}
		if mutate != nil {
			mutate(c)
		}
	})
	return e
}

// signed is the IdP's metadata with these attributes, signed by fedKey.
func (e *refreshEnv) signed(until time.Time, cache string, change ...func(string) string) []byte {
	x := e.base
	if !until.IsZero() {
		x = entityAttrs(x, `validUntil="`+until.UTC().Format(time.RFC3339)+`"`)
	}
	if cache != "" {
		x = entityAttrs(x, `cacheDuration="`+cache+`"`)
	}
	for _, c := range change {
		x = c(x)
	}
	return signMetadata(e.t, x, fedKey, e.fedCert, dsig.RSASHA256SignatureMethod)
}

func (e *refreshEnv) refresh(wantReason string) RefreshResult {
	e.t.Helper()
	r, err := e.sp.RefreshMetadata(context.Background())
	if got := reasonOf(err); got != wantReason || (wantReason == "" && err != nil) {
		e.t.Fatalf("refresh: reason %q, want %q: %v", got, wantReason, err)
	}
	return r
}

// login checks that a fresh response from the IdP is accepted.
func (e *refreshEnv) login() error {
	e.t.Helper()
	if _, err := e.sp.AuthnRequestURL(reqID, "relay"); err != nil {
		return err
	}
	_, err := e.sp.ParseResponse(encode(e.t, e.doc(respOpts{signAssertion: true})), reqID)
	return err
}

func TestRefreshMetadata(t *testing.T) {
	e := newRefreshEnv(t, 6*time.Hour, nil)
	start := e.clk.now()
	if !e.sp.MetadataRefreshing() || !e.sp.NextMetadataRefresh().Equal(start.Add(6*time.Hour)) {
		t.Fatalf("first refresh due %s", e.sp.NextMetadataRefresh())
	}
	first := e.sp.IdP()

	// The same document again is accepted and is no change.
	r := e.refresh("")
	if r.Changed || e.sp.IdP() == first || !r.Next.Equal(start.Add(6*time.Hour)) {
		t.Fatalf("same document: %+v", r)
	}

	// A new copy with a next key and a later validUntil goes into use.
	next, _ := rsa.GenerateKey(rand.Reader, 2048)
	nextCert := certFor(t, next, start.Add(-time.Hour), start.Add(365*24*time.Hour))
	addNext := func(x string) string {
		return strings.Replace(x, "<md:NameIDFormat>", `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>`+
			b64(nextCert.Raw)+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:NameIDFormat>`, 1)
	}
	e.srv.serve(e.signed(start.Add(60*24*time.Hour), "", addNext), http.StatusOK)
	if r = e.refresh(""); !r.Changed || len(e.sp.IdP().Certs) != 2 || !e.sp.IdP().ValidUntil.Equal(start.Add(60*24*time.Hour).UTC().Truncate(time.Second)) {
		t.Fatalf("new copy not in use: %+v %+v", r, e.sp.IdP())
	}
	inUse := e.sp.IdP()
	if err := e.login(); err != nil {
		t.Fatal(err)
	}

	// Every refused copy keeps the last good one in use, with its reason,
	// and the retries back off from a minute up to the period.
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherCert := certFor(t, otherKey, start.Add(-time.Hour), start.Add(time.Hour))
	evil, _ := fakeidp.New(fakeidp.Config{Issuer: "https://evil.test"})
	wantRetry := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute,
		32 * time.Minute, 64 * time.Minute, 128 * time.Minute, 256 * time.Minute, 6 * time.Hour, 6 * time.Hour}
	for i, tc := range []struct {
		name, reason string
		doc          []byte
		status       int
	}{
		{"unsigned", ReasonMetadataUnsigned, []byte(e.base), 200},
		{"wrong signer", ReasonMetadataSignature, signMetadata(t, e.base, otherKey, otherCert, dsig.RSASHA256SignatureMethod), 200},
		{"expired", ReasonMetadataExpired, e.signed(start.Add(-time.Minute), ""), 200},
		{"stale", ReasonMetadataStale, e.signed(start.Add(59*24*time.Hour), "", addNext), 200},
		{"no validUntil after one", ReasonMetadataStale, e.signed(time.Time{}, "", addNext), 200},
		{"another entity", ReasonMetadataEntity, signMetadata(t, entityAttrs(string(evil.Metadata()), `validUntil="`+start.Add(90*24*time.Hour).UTC().Format(time.RFC3339)+`"`),
			fedKey, e.fedCert, dsig.RSASHA256SignatureMethod), 200},
		{"wants signed requests", ReasonMetadataIncompatible, e.signed(start.Add(90*24*time.Hour), "", func(x string) string {
			return strings.Replace(x, "<md:IDPSSODescriptor ", `<md:IDPSSODescriptor WantAuthnRequestsSigned="true" `, 1)
		}), 200},
		{"server error", ReasonMetadataFetch, nil, 503},
		{"not found", ReasonMetadataFetch, []byte("gone"), 404},
		{"truncated", ReasonMetadataMalformed, e.signed(start.Add(90*24*time.Hour), "")[:200], 200},
		{"too large", ReasonMetadataFetch + "|" + ReasonMetadataMalformed, []byte(strings.Repeat(" ", MaxXMLBytes+10)), 200},
	} {
		e.srv.serve(tc.doc, tc.status)
		r, err := e.sp.RefreshMetadata(context.Background())
		if got := reasonOf(err); !strings.Contains("|"+tc.reason+"|", "|"+got+"|") || got == "" {
			t.Fatalf("%s: reason %q, want %q: %v", tc.name, got, tc.reason, err)
		}
		if e.sp.IdP() != inUse {
			t.Fatalf("%s: the copy in use changed", tc.name)
		}
		if want := e.clk.now().Add(wantRetry[i]); !r.Next.Equal(want) || !e.sp.NextMetadataRefresh().Equal(want) {
			t.Fatalf("%s: next %s, want %s", tc.name, r.Next, want)
		}
		if err := e.login(); err != nil {
			t.Fatalf("%s: login with the last good copy: %v", tc.name, err)
		}
	}
	// One success resets the backoff.
	e.srv.serve(e.signed(start.Add(90*24*time.Hour), ""), http.StatusOK)
	if r := e.refresh(""); !r.Next.Equal(e.clk.now().Add(6 * time.Hour)) {
		t.Fatalf("after recovery: %+v", r)
	}
}

func TestRefreshSchedule(t *testing.T) {
	e := newRefreshEnv(t, 24*time.Hour, nil)
	now := e.clk.now()
	for _, tc := range []struct {
		name  string
		until time.Time
		cache string
		want  time.Duration
	}{
		{"period", now.Add(30 * 24 * time.Hour), "", 24 * time.Hour},
		{"cacheDuration shorter", now.Add(30 * 24 * time.Hour), "PT2H", 2 * time.Hour},
		{"cacheDuration longer", now.Add(30 * 24 * time.Hour), "P3D", 24 * time.Hour},
		{"half the validity left", now.Add(31*24*time.Hour + 10*time.Hour), "", 24 * time.Hour},
		{"validity short", now.Add(32*24*time.Hour + 0), "PT30S", time.Minute},
	} {
		e.srv.serve(e.signed(tc.until, tc.cache), http.StatusOK)
		r := e.refresh("")
		if got := r.Next.Sub(e.clk.now()); got != tc.want {
			t.Errorf("%s: next in %s, want %s", tc.name, got, tc.want)
		}
	}
	// A copy close to its end is fetched again by half of what remains.
	e2 := newRefreshEnv(t, 24*time.Hour, nil)
	e2.srv.serve(e2.signed(e2.clk.now().Add(31*24*time.Hour), ""), http.StatusOK)
	e2.refresh("")
	e2.clk.add(31*24*time.Hour - 6*time.Hour)
	if r := e2.refresh(""); r.Next.Sub(e2.clk.now()) != e2.sp.IdP().ValidUntil.Sub(e2.clk.now())/2 {
		t.Fatalf("near the end: next in %s", r.Next.Sub(e2.clk.now()))
	}
	// Failing near the end retries within half of what is left.
	e2.srv.serve(nil, http.StatusBadGateway)
	e2.clk.add(4 * time.Hour)
	for range 5 {
		r, _ := e2.sp.RefreshMetadata(context.Background())
		if left := e2.sp.IdP().ValidUntil.Sub(e2.clk.now()); r.Next.Sub(e2.clk.now()) > max(left/2, MinMetadataRefresh) {
			t.Fatalf("retry at %s with %s left", r.Next.Sub(e2.clk.now()), left)
		}
	}
}

func TestExpiredMetadataStopsLogins(t *testing.T) {
	e := newRefreshEnv(t, time.Hour, nil)
	until := e.sp.IdP().ValidUntil
	e.srv.serve(nil, http.StatusServiceUnavailable)
	e.clk.add(until.Sub(e.clk.now()) - time.Second)
	if err := e.login(); err != nil {
		t.Fatalf("a second before validUntil: %v", err)
	}
	e.clk.add(time.Second)
	_, err := e.sp.AuthnRequestURL(reqID, "")
	if reasonOf(err) != ReasonMetadataExpired {
		t.Fatalf("login with expired metadata: %v", err)
	}
	if _, err := e.sp.ParseResponse(encode(t, e.doc(respOpts{signAssertion: true})), reqID); reasonOf(err) != ReasonMetadataExpired {
		t.Fatalf("response with expired metadata: %v", err)
	}
	if _, err := e.sp.ReadLogout(http.MethodGet, "SAMLRequest=x", nil); reasonOf(err) != ReasonMetadataExpired && reasonOf(err) != ReasonLogoutDisabled {
		t.Fatalf("logout with expired metadata: %v", err)
	}
	// A refresh that brings a current copy lets sign-ins through again.
	e.srv.serve(e.signed(e.clk.now().Add(24*time.Hour), ""), http.StatusOK)
	e.refresh("")
	if err := e.login(); err != nil {
		t.Fatal(err)
	}
}

func TestExpiredMetadataStopsLogout(t *testing.T) {
	e := newSLOEnv(t)
	md := *e.sp.IdP()
	md.ValidUntil = time.Now().Add(-time.Second)
	e.sp.md.Store(&md)
	method, q, form, _ := e.idpRequest(fakeidp.SAMLLogoutOptions{})
	if _, err := e.sp.ReadLogout(method, q, form); reasonOf(err) != ReasonMetadataExpired {
		t.Fatalf("logout with expired metadata: %v", err)
	}
}

func TestRefreshConfigValidation(t *testing.T) {
	e := newEnv(t)
	cert := certFor(t, fedKey, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	ok := RefreshConfig{URL: "https://idp.test/md", Client: http.DefaultClient, Signers: []*x509.Certificate{cert}, Every: time.Hour}
	for name, change := range map[string]func(*RefreshConfig){
		"no client":     func(c *RefreshConfig) { c.Client = nil },
		"no signers":    func(c *RefreshConfig) { c.Signers = nil },
		"too often":     func(c *RefreshConfig) { c.Every = 59 * time.Second },
		"too seldom":    func(c *RefreshConfig) { c.Every = MaxMetadataRefresh + time.Second },
		"http":          func(c *RefreshConfig) { c.URL = "http://idp.test/md" },
		"not a url":     func(c *RefreshConfig) { c.URL = "::" },
		"relative path": func(c *RefreshConfig) { c.URL = "/md" },
	} {
		c := ok
		change(&c)
		if _, err := New(Config{EntityID: spEntity, ACSURL: acsURL, IdP: e.md, Refresh: &c}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(Config{EntityID: spEntity, ACSURL: acsURL, IdP: e.md, Refresh: &ok}); err != nil {
		t.Fatal(err)
	}
	if e.sp.MetadataRefreshing() || !e.sp.NextMetadataRefresh().IsZero() {
		t.Fatal("an SP without Refresh refreshes")
	}
	if _, err := e.sp.RefreshMetadata(context.Background()); err == nil {
		t.Fatal("refreshed without configuration")
	}
	if _, err := FetchVerifiedIdPMetadata(context.Background(), http.DefaultClient, "http://idp.test/md", ok.Signers, time.Now()); reasonOf(err) != ReasonMetadataFetch {
		t.Fatalf("http fetch: %v", err)
	}
}

// TestRefreshWhileSigningIn swaps metadata while responses are checked,
// for the race detector.
func TestRefreshWhileSigningIn(t *testing.T) {
	e := newRefreshEnv(t, time.Hour, nil)
	resp := encode(t, e.doc(respOpts{signAssertion: true}))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := e.sp.AuthnRequestURL(NewRequestID(), ""); err != nil {
					t.Error(err)
					return
				}
				// Each response is single-use; a replay refusal is fine,
				// anything about keys or metadata is not.
				if _, err := e.sp.ParseResponse(resp, reqID); err != nil && reasonOf(err) != ReasonReplay {
					t.Error(err)
					return
				}
			}
		}()
	}
	for i := range 20 {
		e.srv.serve(e.signed(e.clk.now().Add(time.Duration(40+i)*24*time.Hour), ""), http.StatusOK)
		e.refresh("")
	}
	close(stop)
	wg.Wait()
}

func FuzzParseDuration(f *testing.F) {
	for _, s := range []string{"PT1H", "P1Y2M3DT4H5M6.5S", "P", "PT", "-P1D", "P1D1Y", "PT1..5S"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := parseDuration(s)
		if err == nil && (d < 0 || d > maxCacheDuration) {
			t.Fatalf("%q: %s out of range", s, d)
		}
	})
}

// FuzzVerifyMetadata mutates a signed metadata document: whatever the
// bytes, verification must not panic, and a document it accepts must say
// exactly what the signed original said.
func FuzzVerifyMetadata(f *testing.F) {
	e := newEnv(f)
	now := e.clk.now()
	fedCert := certFor(f, fedKey, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	e.idp.SetMetadataSigning(&fakeidp.MetadataSigning{Key: fedKey, Cert: fedCert, ValidUntil: now.Add(time.Hour), CacheDuration: "PT5M"})
	good := e.idp.Metadata()
	want, err := VerifyIdPMetadata(good, []*x509.Certificate{fedCert}, now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(strings.Replace(string(good), "/saml/sso", "/evil/sso", 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		md, err := VerifyIdPMetadata(b, []*x509.Certificate{fedCert}, now)
		if err == nil && !md.same(want) {
			t.Fatalf("accepted changed metadata: %+v", md)
		}
		if err != nil && reasonOf(err) == "" {
			t.Fatalf("refusal without a reason: %v", err)
		}
	})
}
