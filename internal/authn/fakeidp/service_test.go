package fakeidp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
)

const ordersAPI = "https://orders.example"

// newServiceFixture has a confidential client "app", a service "billing"
// registered for orders:read and orders:write, a public client "cli", and
// a clock the test moves. The IdP serves TLS asking for (and not
// verifying) client certificates, as authz fakeidp does.
func newServiceFixture(t *testing.T) (*fixture, *clock) {
	t.Helper()
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	srv := httptest.NewUnstartedServer(nil)
	iss := "https://" + srv.Listener.Addr().String()
	idp, err := New(Config{Issuer: iss, Now: clk.Now, Clients: []Client{
		{ID: "app", Secret: "pw", RedirectURIs: []string{"https://app/cb"}},
		{ID: "billing", Secret: "billing-pw", Scopes: []string{"orders:read", "orders:write"}},
		{ID: "cli", RedirectURIs: []string{"http://127.0.0.1/callback"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = idp
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &fixture{idp: idp, srv: srv, c: c}, clk
}

// serviceToken asks for a client credentials token; proof, when set, is
// sent as the DPoP header.
func (f *fixture) serviceToken(t *testing.T, form url.Values, proof ...string) (int, map[string]any) {
	t.Helper()
	form.Set("grant_type", ClientCredentialsGrant)
	req, _ := http.NewRequest("POST", f.srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("billing", "billing-pw")
	for _, p := range proof {
		req.Header.Add("DPoP", p)
	}
	resp, err := f.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == 200 && resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token answer is cacheable: %v", resp.Header)
	}
	return resp.StatusCode, decode(t, string(b))
}

// verifiedClaims checks an access token as a resource server would: typ
// at+jwt, RS256 with the IdP's key. It returns the claims.
func verifiedClaims(t *testing.T, idp *IdP, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", tok)
	}
	var h map[string]any
	json.Unmarshal([]byte(decodeSegment(t, parts[0])), &h)
	if h["typ"] != "at+jwt" || h["alg"] != "RS256" || h["kid"] != KeyID {
		t.Fatalf("header %v", h)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&idp.SigningKey().PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatal(err)
	}
	return decode(t, decodeSegment(t, parts[1]))
}

// dpopProofFor signs a DPoP proof for POST url with key at iat.
func dpopProofFor(t *testing.T, key *ecdsa.PrivateKey, method, u string, iat time.Time, jti string) string {
	t.Helper()
	jwk := jose.PublicJWK(&key.PublicKey, "")
	delete(jwk, "kid")
	hb, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk})
	pb, _ := json.Marshal(map[string]any{"jti": jti, "htm": method, "htu": u, "iat": iat.Unix()})
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// TestClientCredentials: a service gets an RFC 9068 token for the API it
// names, with the scopes it asks for out of those registered for it; one
// for two APIs names both; and a request the grant cannot answer is
// refused with its RFC 6749 or RFC 8707 error.
func TestClientCredentials(t *testing.T) {
	f, clk := newServiceFixture(t)
	st, out := f.serviceToken(t, url.Values{"resource": {ordersAPI}, "scope": {"orders:read  orders:write"}})
	if st != 200 || out["token_type"] != "Bearer" || out["expires_in"] != float64(300) || out["scope"] != "orders:read orders:write" {
		t.Fatalf("%d %v", st, out)
	}
	c := verifiedClaims(t, f.idp, out["access_token"].(string))
	now := clk.Now().Unix()
	if c["iss"] != f.idp.Issuer() || c["sub"] != "billing" || c["client_id"] != "billing" || c["aud"] != ordersAPI ||
		c["scope"] != "orders:read orders:write" || c["iat"] != float64(now) || c["exp"] != float64(now+300) ||
		c["jti"] == "" || c["cnf"] != nil {
		t.Fatalf("claims %v", c)
	}

	// Two APIs, no scope.
	st, out = f.serviceToken(t, url.Values{"resource": {ordersAPI, "https://stock.example/v1"}})
	if st != 200 || out["scope"] != nil {
		t.Fatalf("%d %v", st, out)
	}
	c = verifiedClaims(t, f.idp, out["access_token"].(string))
	if aud, _ := c["aud"].([]any); len(aud) != 2 || aud[1] != "https://stock.example/v1" || c["scope"] != nil {
		t.Fatalf("claims %v", c)
	}

	for _, tc := range []struct {
		name string
		form url.Values
		code string
	}{
		{"no resource", url.Values{"scope": {"orders:read"}}, "invalid_target"},
		{"relative resource", url.Values{"resource": {"/orders"}}, "invalid_target"},
		{"resource with a fragment", url.Values{"resource": {ordersAPI + "#x"}}, "invalid_target"},
		{"resource with an empty fragment", url.Values{"resource": {ordersAPI + "#"}}, "invalid_target"},
		{"unregistered scope", url.Values{"resource": {ordersAPI}, "scope": {"orders:read orders:delete"}}, "invalid_scope"},
	} {
		if st, out := f.serviceToken(t, tc.form); st != 400 || out["error"] != tc.code {
			t.Errorf("%s: %d %v", tc.name, st, out)
		}
	}

	// A public client has no credentials to act for itself with, and a
	// wrong secret is not the client.
	resp, body := f.post(t, "/token", url.Values{"grant_type": {ClientCredentialsGrant}, "client_id": {"cli"},
		"resource": {ordersAPI}}, "", "")
	if resp.StatusCode != 400 || decode(t, body)["error"] != "unauthorized_client" {
		t.Fatalf("public client: %d %s", resp.StatusCode, body)
	}
	resp, body = f.post(t, "/token", url.Values{"grant_type": {ClientCredentialsGrant}, "resource": {ordersAPI}}, "billing", "wrong")
	if resp.StatusCode != 401 || decode(t, body)["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %s", resp.StatusCode, body)
	}
	resp, body = f.post(t, "/token", url.Values{"grant_type": {"password"}}, "billing", "billing-pw")
	if resp.StatusCode != 400 || !strings.Contains(body, "client_credentials") {
		t.Fatalf("unsupported grant: %d %s", resp.StatusCode, body)
	}
}

// TestClientCredentialsDPoP: a DPoP proof to the token endpoint binds the
// token to its key (cnf.jkt, token_type DPoP); a proof is good once, for
// this endpoint only, and only fresh.
func TestClientCredentialsDPoP(t *testing.T) {
	f, clk := newServiceFixture(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	endpoint := f.srv.URL + "/token"
	proof := dpopProofFor(t, key, "POST", endpoint, clk.Now(), "proof-1")
	form := url.Values{"resource": {ordersAPI}, "scope": {"orders:read"}}
	st, out := f.serviceToken(t, form, proof)
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("%d %v", st, out)
	}
	c := verifiedClaims(t, f.idp, out["access_token"].(string))
	if cnf, _ := c["cnf"].(map[string]any); len(cnf) != 1 || cnf["jkt"] != jose.Thumbprint(&key.PublicKey) {
		t.Fatalf("cnf %v", c["cnf"])
	}

	refused := func(name, want string, proofs ...string) {
		t.Helper()
		st, out := f.serviceToken(t, url.Values{"resource": {ordersAPI}}, proofs...)
		if st != 400 || out["error"] != "invalid_dpop_proof" || !strings.HasSuffix(out["error_description"].(string), want) {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	refused("replayed", "dpop_replay", proof)
	refused("another endpoint", "dpop_wrong_url", dpopProofFor(t, key, "POST", f.srv.URL+"/introspect", clk.Now(), "proof-2"))
	refused("another method", "dpop_wrong_method", dpopProofFor(t, key, "GET", endpoint, clk.Now(), "proof-3"))
	refused("stale", "dpop_stale", dpopProofFor(t, key, "POST", endpoint, clk.Now().Add(-2*time.Minute), "proof-4"))
	refused("two proofs", "one DPoP proof per request",
		dpopProofFor(t, key, "POST", endpoint, clk.Now(), "proof-5"), dpopProofFor(t, key, "POST", endpoint, clk.Now(), "proof-6"))

	// Remembered jtis are forgotten once their proofs expire.
	clk.Add(2 * time.Minute)
	if st, out := f.serviceToken(t, form, dpopProofFor(t, key, "POST", endpoint, clk.Now(), "proof-7")); st != 200 {
		t.Fatalf("after expiry: %d %v", st, out)
	}
	f.idp.mu.Lock()
	n := len(f.idp.dpopJTIs)
	f.idp.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d jtis remembered, want only the last proof's", n)
	}
}

// clientCert makes a self-signed client certificate.
func clientCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestClientCredentialsCertificateBound: a client certificate on the TLS
// connection binds the token to it (cnf.x5t#S256); a DPoP proof with one
// is refused, since the token would have two owners.
func TestClientCredentialsCertificateBound(t *testing.T) {
	f, clk := newServiceFixture(t)
	cert := clientCert(t, "billing")
	tr := f.c.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	f.c = &http.Client{Transport: tr}
	st, out := f.serviceToken(t, url.Values{"resource": {ordersAPI}, "scope": {"orders:write"}})
	if st != 200 || out["token_type"] != "Bearer" {
		t.Fatalf("%d %v", st, out)
	}
	c := verifiedClaims(t, f.idp, out["access_token"].(string))
	if cnf, _ := c["cnf"].(map[string]any); len(cnf) != 1 || cnf["x5t#S256"] != jose.CertificateThumbprint(cert.Certificate[0]) {
		t.Fatalf("cnf %v", c["cnf"])
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	st, out = f.serviceToken(t, url.Values{"resource": {ordersAPI}}, dpopProofFor(t, key, "POST", f.srv.URL+"/token", clk.Now(), "p"))
	if st != 400 || out["error"] != "invalid_request" {
		t.Fatalf("DPoP and a certificate: %d %v", st, out)
	}
}

// introspectAs asks the IdP about tok as the confidential client "app".
func (f *fixture) introspectAs(t *testing.T, tok string) map[string]any {
	t.Helper()
	resp, body := f.post(t, "/introspect", url.Values{"token": {tok}}, "app", "pw")
	if resp.StatusCode != 200 {
		t.Fatalf("introspect: %d %s", resp.StatusCode, body)
	}
	return decode(t, body)
}

// TestGrantTokensIntrospect: access tokens of the device, authorization
// code and refresh grants are active at the introspection endpoint until
// they expire or are revoked, for the resources the client asked for and
// with the scope, user and sign-in of the grant.
func TestGrantTokensIntrospect(t *testing.T) {
	f, clk := newServiceFixture(t)

	// The device grant, for two APIs.
	resp, body := f.post(t, "/device_authorization", url.Values{"client_id": {"cli"}, "scope": {"openid offline_access orders:read"},
		"resource": {ordersAPI, "https://stock.example"}}, "", "")
	if resp.StatusCode != 200 {
		t.Fatalf("device authorization: %d %s", resp.StatusCode, body)
	}
	d := decode(t, body)
	if st, _ := f.deviceAnswer(t, d["user_code"].(string), "carol", "carol-pass", "allow"); st != 200 {
		t.Fatalf("device answer: %d", st)
	}
	st, out := f.devicePoll(t, "cli", d["device_code"].(string))
	if st != 200 {
		t.Fatalf("device token: %d %v", st, out)
	}
	access, refresh := out["access_token"].(string), out["refresh_token"].(string)
	now := clk.Now()
	m := f.introspectAs(t, access)
	if m["active"] != true || m["token_type"] != "Bearer" || m["iss"] != f.idp.Issuer() || m["sub"] != "carol" ||
		m["username"] != "carol" || m["client_id"] != "cli" || m["scope"] != "openid offline_access orders:read" ||
		m["email"] != "carol@partner.example" || m["acr"] != ACRPassword || m["auth_time"] != float64(now.Unix()) ||
		m["iat"] != float64(now.Unix()) || m["exp"] != float64(now.Add(tokenTTL).Unix()) || m["sid"] == nil {
		t.Fatalf("device token: %v", m)
	}
	if aud, _ := m["aud"].([]any); len(aud) != 2 || aud[0] != ordersAPI {
		t.Fatalf("aud %v", m["aud"])
	}
	if g, _ := m["groups"].([]any); len(g) != 1 || g[0] != "eng" {
		t.Fatalf("groups %v", m["groups"])
	}

	// A refreshed token keeps the grant's resources, scope and sign-in.
	clk.Add(time.Minute)
	resp, body = f.post(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {"cli"}}, "", "")
	if resp.StatusCode != 200 {
		t.Fatalf("refresh: %d %s", resp.StatusCode, body)
	}
	renewed := decode(t, body)["access_token"].(string)
	m = f.introspectAs(t, renewed)
	if aud, _ := m["aud"].([]any); m["active"] != true || len(aud) != 2 || m["scope"] != "openid offline_access orders:read" ||
		m["auth_time"] != float64(now.Unix()) || m["exp"] != float64(clk.Now().Add(tokenTTL).Unix()) {
		t.Fatalf("refreshed token: %v", m)
	}

	// Revoked, or past its exp, a token is inactive.
	if resp, _ := f.post(t, "/revoke", url.Values{"token": {renewed}, "client_id": {"cli"}}, "", ""); resp.StatusCode != 200 {
		t.Fatal("revoke")
	}
	if m := f.introspectAs(t, renewed); len(m) != 1 || m["active"] != false {
		t.Fatalf("revoked: %v", m)
	}
	clk.Add(tokenTTL)
	if m := f.introspectAs(t, access); len(m) != 1 || m["active"] != false {
		t.Fatalf("expired: %v", m)
	}

	// The authorization code grant, for one API and with none.
	q := goodAuthorize()
	q.Set("redirect_uri", "https://app/cb")
	q.Set("resource", ordersAPI)
	_, page := f.get(t, "/authorize?"+q.Encode())
	if !strings.Contains(page, `name="resource" value="`+ordersAPI+`"`) {
		t.Fatalf("the form does not carry the resource:\n%s", page)
	}
	if strings.Contains(f.authorizePage(t, goodAuthorize()), `name="resource"`) {
		t.Fatal("a form without a resource carries one")
	}
	for _, tc := range []struct {
		resource []string
		aud      string
	}{{[]string{ordersAPI}, ordersAPI}, {nil, "app"}} {
		q := goodAuthorize()
		q["resource"] = tc.resource
		q.Set("username", "alice")
		q.Set("password", "alice-pass")
		resp, body := f.post(t, "/authorize", q, "", "")
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusFound || loc == nil {
			t.Fatalf("authorize: %d %s", resp.StatusCode, body)
		}
		resp, body = f.post(t, "/token", url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
			"redirect_uri": {"https://app/cb"}, "code_verifier": {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}}, "app", "pw")
		if resp.StatusCode != 200 {
			t.Fatalf("code exchange: %d %s", resp.StatusCode, body)
		}
		m := f.introspectAs(t, decode(t, body)["access_token"].(string))
		if m["active"] != true || m["aud"] != tc.aud || m["sub"] != "alice" || m["scope"] != "openid email" {
			t.Fatalf("code token for %v: %v", tc.resource, m)
		}
	}

	// A request naming a resource the IdP cannot issue for is refused.
	for _, rs := range [][]string{{ordersAPI, "https://stock.example"}, {"orders"}} {
		q := goodAuthorize()
		q["resource"] = rs
		if resp, _ := f.get(t, "/authorize?"+q.Encode()); resp.StatusCode != 400 {
			t.Errorf("authorize with %v: %d", rs, resp.StatusCode)
		}
	}
	resp, body = f.post(t, "/device_authorization", url.Values{"client_id": {"cli"}, "scope": {"openid"},
		"resource": {"https://x.example/#frag"}}, "", "")
	if resp.StatusCode != 400 || decode(t, body)["error"] != "invalid_target" {
		t.Fatalf("device with a bad resource: %d %s", resp.StatusCode, body)
	}
}

func (f *fixture) authorizePage(t *testing.T, q url.Values) string {
	t.Helper()
	resp, page := f.get(t, "/authorize?"+q.Encode())
	if resp.StatusCode != 200 {
		t.Fatalf("authorize: %d %s", resp.StatusCode, page)
	}
	return page
}
