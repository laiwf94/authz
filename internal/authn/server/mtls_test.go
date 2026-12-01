package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/platform/jose"
)

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// mtlsClient is an API client with its own TLS client certificate.
type mtlsClient struct {
	der []byte
	x5t string
}

func newMTLSClient(t testing.TB, cn string) *mtlsClient {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return &mtlsClient{der: der, x5t: jose.CertificateThumbprint(der)}
}

// rfc9440 is the certificate as an RFC 9440 Client-Cert value.
func (c *mtlsClient) rfc9440() string { return ":" + base64.StdEncoding.EncodeToString(c.der) + ":" }

// escapedPEM is the certificate as nginx's $ssl_client_escaped_cert.
func (c *mtlsClient) escapedPEM() string {
	return url.PathEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})))
}

// base64DER is the certificate as Traefik forwards it.
func (c *mtlsClient) base64DER() string {
	return url.QueryEscape(base64.StdEncoding.EncodeToString(c.der))
}

// xfcc is the certificate as Envoy forwards it with SANITIZE_SET, with
// the hash, the certificate or both.
func (c *mtlsClient) xfcc(hash, cert bool) string {
	parts := []string{`By=spiffe://cluster.local/ns/default/sa/gateway`}
	if hash {
		sum := sha256.Sum256(c.der)
		parts = append(parts, "Hash="+hex.EncodeToString(sum[:]))
	}
	if cert {
		parts = append(parts, `Cert="`+c.escapedPEM()+`"`)
	}
	parts = append(parts, `Subject="CN=reports-cli,O=Example\, Inc"`, "URI=spiffe://cluster.local/ns/default/sa/cli")
	return strings.Join(parts, ";")
}

// certBound is sub's good token bound to the client's certificate.
func (h *harness) certBound(sub string, c *mtlsClient, change func(map[string]any)) string {
	return h.accessToken(sub, func(cl map[string]any) {
		cl["cnf"] = map[string]string{"x5t#S256": c.x5t}
		if change != nil {
			change(cl)
		}
	})
}

// mtlsRules are bearerRules with bearer.mtls set to settings.
func mtlsRules(settings map[string]any) func(map[string]any) {
	return func(cfg map[string]any) {
		bearerRules(cfg)
		app := cfg["apps"].([]any)[0].(map[string]any)
		app["bearer"].(map[string]any)["mtls"] = settings
	}
}

func mtlsHarness(t *testing.T, settings map[string]any, trusted []netip.Prefix) *harness {
	t.Helper()
	return trustProxies(newHarness(t, harnessOpts{cfgMutate: mtlsRules(settings), adminToken: strings.Repeat("t", 32)}), trusted)
}

// trustProxies makes the harness's gateway trust these proxies, before
// any request reaches it.
func trustProxies(h *harness, trusted []netip.Prefix) *harness {
	h.srv.opts.TrustedProxies = trusted
	return h
}

// certAuth calls forward-auth for GET path with an Authorization header,
// these values of header and, when proof is set, a DPoP header.
func (h *harness) certAuth(path, authz, proof, header string, certs ...string) *http.Response {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.public+"/auth", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", h.host)
	req.Header.Set("X-Forwarded-Uri", path)
	req.Header.Set("X-Forwarded-Method", "GET")
	req.Header.Set("Authorization", authz)
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	for _, c := range certs {
		req.Header.Add(header, c)
	}
	resp, err := h.noRedirect().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// TestMTLSAllowed: a certificate-bound token with its certificate in each
// format the proxies forward gets the identity headers, and the same
// token over another client's connection is refused.
func TestMTLSAllowed(t *testing.T) {
	c, thief := newMTLSClient(t, "reports-cli"), newMTLSClient(t, "thief")
	for _, tc := range []struct {
		format, header string
		good, stolen   string
	}{
		{config.MTLSFormatRFC9440, "Client-Cert", c.rfc9440(), thief.rfc9440()},
		{config.MTLSFormatRFC9440, "", c.rfc9440(), thief.rfc9440()},
		{config.MTLSFormatEscapedPEM, "X-SSL-Client-Cert", c.escapedPEM(), thief.escapedPEM()},
		{config.MTLSFormatEscapedPEM, "X-Client-Cert", c.escapedPEM(), thief.escapedPEM()},
		{config.MTLSFormatBase64DER, "X-Forwarded-Tls-Client-Cert", c.base64DER(), thief.base64DER()},
		{config.MTLSFormatXFCC, "X-Forwarded-Client-Cert", c.xfcc(true, true), thief.xfcc(true, false)},
		{config.MTLSFormatXFCC, "X-Forwarded-Client-Cert", c.xfcc(false, true), thief.xfcc(false, true)},
		{config.MTLSFormatXFCC, "X-Forwarded-Client-Cert", c.xfcc(true, false), thief.xfcc(true, true)},
	} {
		t.Run(tc.format+" "+tc.header, func(t *testing.T) {
			settings := map[string]any{"format": tc.format}
			header := tc.header
			if header != "" {
				settings["header"] = header
			} else {
				header = config.DefaultMTLSHeader(tc.format)
			}
			h := mtlsHarness(t, settings, loopback)
			tok := h.certBound("alice", c, nil)
			resp := h.certAuth("/reports", "Bearer "+tok, "", header, tc.good)
			if resp.StatusCode != 200 || resp.Header.Get(HeaderUser) != "alice" || resp.Header.Get(HeaderToken) == "" {
				t.Fatalf("%d %v\nlogs:\n%s", resp.StatusCode, resp.Header, h.logs.String())
			}
			resp = h.certAuth("/reports", "Bearer "+tok, "", header, tc.stolen)
			if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || resp.Header.Get(HeaderUser) != "" ||
				wa != `Bearer realm="wicket", error="invalid_token", error_description="the access token was refused: `+ReasonMTLSMismatch+`"` {
				t.Fatalf("stolen: %d %s", resp.StatusCode, wa)
			}
			m := allMetrics(h)
			if !strings.Contains(m, `wicket_bearer_tokens_total{result="valid"} 1`) ||
				!strings.Contains(m, `wicket_bearer_tokens_total{result="`+ReasonMTLSMismatch+`"} 1`) {
				t.Fatalf("metrics:\n%s", m)
			}
		})
	}
}

// TestMTLSAttacks: one case per attack on a certificate-bound token or on
// the forwarded certificate, each refused with its exact reason in an
// RFC 6750 invalid_token challenge, as RFC 8705 section 3 asks.
func TestMTLSAttacks(t *testing.T) {
	h := mtlsHarness(t, map[string]any{"format": "rfc9440"}, loopback)
	c, thief := newMTLSClient(t, "reports-cli"), newMTLSClient(t, "thief")
	tok := h.certBound("alice", c, nil)
	thiefsToken := h.certBound("mallory", thief, nil)
	cases := []struct {
		name, authz string
		certs       []string
		reason      string
	}{
		{"stolen token, thief's certificate", "Bearer " + tok, []string{thief.rfc9440()}, ReasonMTLSMismatch},
		{"no certificate", "Bearer " + tok, nil, ReasonMTLSMissing},
		{"empty certificate header", "Bearer " + tok, []string{""}, ReasonMTLSMissing},
		{"two certificate headers", "Bearer " + tok, []string{c.rfc9440(), thief.rfc9440()}, ReasonMTLSMalformed},
		{"the certificate twice", "Bearer " + tok, []string{c.rfc9440(), c.rfc9440()}, ReasonMTLSMalformed},
		{"not a byte sequence", "Bearer " + tok, []string{base64.StdEncoding.EncodeToString(c.der)}, ReasonMTLSMalformed},
		{"PEM in a Client-Cert header", "Bearer " + tok, []string{c.escapedPEM()}, ReasonMTLSMalformed},
		{"the thumbprint instead of the certificate", "Bearer " + tok, []string{":" + base64.StdEncoding.EncodeToString(sha256Of(c.der)) + ":"}, ReasonMTLSMalformed},
		{"a truncated certificate", "Bearer " + tok, []string{":" + base64.StdEncoding.EncodeToString(c.der[:len(c.der)-1]) + ":"}, ReasonMTLSMalformed},
		{"the certificate with bytes after it", "Bearer " + tok, []string{":" + base64.StdEncoding.EncodeToString(append(append([]byte{}, c.der...), 0)) + ":"}, ReasonMTLSMalformed},
		{"a header too long", "Bearer " + tok, []string{":" + strings.Repeat("A", maxCertHeader) + ":"}, ReasonMTLSMalformed},
		{"thief's token with the victim's certificate", "Bearer " + thiefsToken, []string{c.rfc9440()}, ReasonMTLSMismatch},
		{"DPoP-bound as well, sent as Bearer", "Bearer " + h.accessToken("alice", func(cl map[string]any) {
			cl["cnf"] = map[string]string{"x5t#S256": c.x5t, "jkt": newDPoPClient(t).jkt}
		}), []string{c.rfc9440()}, ReasonBearerBound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.certAuth("/reports", tc.authz, "", "Client-Cert", tc.certs...)
			wa := resp.Header.Get("WWW-Authenticate")
			if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(HeaderUser) != "" ||
				wa != `Bearer realm="wicket", error="invalid_token", error_description="the access token was refused: `+tc.reason+`"` {
				t.Fatalf("%d %s", resp.StatusCode, wa)
			}
			if !strings.Contains(allMetrics(h), `wicket_bearer_tokens_total{result="`+tc.reason+`"}`) {
				t.Fatalf("%s not counted", tc.reason)
			}
			if !strings.Contains(h.logs.String(), `"reason":"`+tc.reason+`"`) {
				t.Fatalf("%s not logged", tc.reason)
			}
		})
	}
	// An unbound token needs no certificate, and a stray one changes
	// nothing.
	unbound := h.accessToken("alice", nil)
	if resp := h.certAuth("/reports", "Bearer "+unbound, "", "Client-Cert"); resp.StatusCode != 200 {
		t.Fatalf("unbound: %d", resp.StatusCode)
	}
	if resp := h.certAuth("/reports", "Bearer "+unbound, "", "Client-Cert", "garbage"); resp.StatusCode != 200 {
		t.Fatalf("unbound with a stray header: %d", resp.StatusCode)
	}
	// A certificate on a public path: a good one passes the identity, a
	// wrong one is ignored.
	if resp := h.certAuth("/status", "Bearer "+tok, "", "Client-Cert", c.rfc9440()); resp.StatusCode != 200 || resp.Header.Get(HeaderUser) != "alice" {
		t.Fatalf("public: %d %v", resp.StatusCode, resp.Header)
	}
	if resp := h.certAuth("/status", "Bearer "+tok, "", "Client-Cert", thief.rfc9440()); resp.StatusCode != 200 || resp.Header.Get(HeaderUser) != "" {
		t.Fatalf("public, wrong certificate: %d %v", resp.StatusCode, resp.Header)
	}
	if strings.Contains(h.logs.String(), tok) {
		t.Fatal("a token was logged")
	}
}

func sha256Of(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// TestMTLSUntrustedProxy: a certificate header on a forward-auth request
// from outside the trusted proxies is not believed, even when it holds
// the right certificate, since the client could have written it.
func TestMTLSUntrustedProxy(t *testing.T) {
	h := mtlsHarness(t, map[string]any{"format": "rfc9440"}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	c := newMTLSClient(t, "reports-cli")
	tok := h.certBound("alice", c, nil)
	resp := h.certAuth("/reports", "Bearer "+tok, "", "Client-Cert", c.rfc9440())
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || !strings.Contains(wa, ReasonMTLSUntrusted) {
		t.Fatalf("%d %s", resp.StatusCode, wa)
	}
	// Without the header it is still missing, whoever asks.
	if wa := h.certAuth("/reports", "Bearer "+tok, "", "Client-Cert").Header.Get("WWW-Authenticate"); !strings.Contains(wa, ReasonMTLSMissing) {
		t.Fatalf("no header: %s", wa)
	}
	// Unbound tokens are unaffected.
	if resp := h.certAuth("/reports", "Bearer "+h.accessToken("alice", nil), "", "Client-Cert", c.rfc9440()); resp.StatusCode != 200 {
		t.Fatalf("unbound: %d", resp.StatusCode)
	}
}

// TestMTLSNotConfigured: on an app without bearer.mtls a certificate-bound
// token is refused as sender-constrained whatever header comes with it.
func TestMTLSNotConfigured(t *testing.T) {
	h := trustProxies(newHarness(t, harnessOpts{cfgMutate: bearerRules}), loopback)
	c := newMTLSClient(t, "reports-cli")
	resp := h.certAuth("/reports", "Bearer "+h.certBound("alice", c, nil), "", "Client-Cert", c.rfc9440())
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || !strings.Contains(wa, ReasonBearerBound) {
		t.Fatalf("%d %s", resp.StatusCode, wa)
	}
}

// TestMTLSRequired: bearer.mtls.required refuses tokens that are not
// certificate-bound, and takes those that are.
func TestMTLSRequired(t *testing.T) {
	h := mtlsHarness(t, map[string]any{"format": "xfcc", "required": true}, loopback)
	c := newMTLSClient(t, "reports-cli")
	const hdr = "X-Forwarded-Client-Cert"
	resp := h.certAuth("/reports", "Bearer "+h.accessToken("alice", nil), "", hdr, c.xfcc(true, false))
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 ||
		wa != `Bearer realm="wicket", error="invalid_token", error_description="the access token was refused: `+ReasonBearerNotCertBound+`"` {
		t.Fatalf("unbound: %d %s", resp.StatusCode, wa)
	}
	if resp := h.certAuth("/reports", "Bearer "+h.certBound("alice", c, nil), "", hdr, c.xfcc(true, false)); resp.StatusCode != 200 {
		t.Fatalf("bound: %d", resp.StatusCode)
	}
	// A DPoP-only token is not certificate-bound either.
	d := newDPoPClient(t)
	tok := h.boundToken("alice", d, nil)
	resp = h.certAuth("/reports", "DPoP "+tok, d.proof(t, h.clk.Now(), "GET", h.appURL("/reports"), tok, nil), hdr, c.xfcc(true, false))
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || !strings.Contains(wa, ReasonBearerNotCertBound) {
		t.Fatalf("DPoP only: %d %s", resp.StatusCode, wa)
	}
	// The replay cache kept nothing for it.
	if n := h.srv.dpopSeen.len(); n != 0 {
		t.Fatalf("%d proofs remembered", n)
	}
}

// TestMTLSWithDPoP: a token bound to a DPoP key and a certificate needs
// both, and a proof refused for want of the certificate takes no place
// in the replay cache.
func TestMTLSWithDPoP(t *testing.T) {
	h := mtlsHarness(t, map[string]any{"format": "rfc9440"}, loopback)
	c, thief := newMTLSClient(t, "reports-cli"), newMTLSClient(t, "thief")
	d := newDPoPClient(t)
	tok := h.boundToken("alice", d, func(cl map[string]any) {
		cl["cnf"] = map[string]string{"jkt": d.jkt, "x5t#S256": c.x5t}
	})
	proof := func() string { return d.proof(t, h.clk.Now(), "GET", h.appURL("/reports"), tok, nil) }
	resp := h.certAuth("/reports", "DPoP "+tok, proof(), "Client-Cert", thief.rfc9440())
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 ||
		!strings.HasPrefix(wa, `DPoP realm="wicket", error="invalid_token", error_description="the access token was refused: `+ReasonMTLSMismatch+`"`) {
		t.Fatalf("wrong certificate: %d %s", resp.StatusCode, wa)
	}
	if resp := h.certAuth("/reports", "DPoP "+tok, proof(), "Client-Cert"); !strings.Contains(resp.Header.Get("WWW-Authenticate"), ReasonMTLSMissing) {
		t.Fatalf("no certificate: %d", resp.StatusCode)
	}
	if n := h.srv.dpopSeen.len(); n != 0 {
		t.Fatalf("%d refused proofs remembered", n)
	}
	p := proof()
	if resp := h.certAuth("/reports", "DPoP "+tok, p, "Client-Cert", c.rfc9440()); resp.StatusCode != 200 || resp.Header.Get(HeaderUser) != "alice" {
		t.Fatalf("both: %d", resp.StatusCode)
	}
	// The proof is used up; the certificate does not make a replay good.
	if resp := h.certAuth("/reports", "DPoP "+tok, p, "Client-Cert", c.rfc9440()); !strings.Contains(resp.Header.Get("WWW-Authenticate"), ReasonDPoPReplay) {
		t.Fatalf("replay: %d", resp.StatusCode)
	}
}

// TestMTLSIntrospected: an opaque token whose introspection answer has a
// cnf x5t#S256 is bound to that certificate.
func TestMTLSIntrospected(t *testing.T) {
	h := trustProxies(newHarness(t, harnessOpts{cfgMutate: func(cfg map[string]any) {
		introspectRules(cfg)
		cfg["apps"].([]any)[0].(map[string]any)["bearer"].(map[string]any)["mtls"] = map[string]any{"format": "rfc9440"}
	}}), loopback)
	c, thief := newMTLSClient(t, "reports-cli"), newMTLSClient(t, "thief")
	claims := h.accessClaims("alice")
	claims["cnf"] = map[string]string{"x5t#S256": c.x5t}
	tok := h.idp.IssueOpaque(claims)
	if resp := h.certAuth("/reports", "Bearer "+tok, "", "Client-Cert", c.rfc9440()); resp.StatusCode != 200 {
		t.Fatalf("own certificate: %d\n%s", resp.StatusCode, h.logs.String())
	}
	if resp := h.certAuth("/reports", "Bearer "+tok, "", "Client-Cert", thief.rfc9440()); !strings.Contains(resp.Header.Get("WWW-Authenticate"), ReasonMTLSMismatch) {
		t.Fatalf("thief's certificate: %d", resp.StatusCode)
	}
}

// TestMTLSExplain: explain has no client certificate, so it says a
// certificate-bound token would be refused without one, as forward-auth
// says.
func TestMTLSExplain(t *testing.T) {
	h := mtlsHarness(t, map[string]any{"format": "rfc9440"}, loopback)
	tok := h.certBound("alice", newMTLSClient(t, "reports-cli"), nil)
	body, _ := json.Marshal(map[string]string{"url": "https://" + h.host + "/reports", "method": "GET", "access_token": tok})
	code, out, raw := h.explainCall(string(body))
	if code != 200 || out.Status != 401 || out.Reason != ReasonMTLSMissing {
		t.Fatalf("%d %s", code, raw)
	}
	resp := h.certAuth("/reports", "Bearer "+tok, "", "Client-Cert")
	if resp.StatusCode != out.Status || resp.Header.Get("WWW-Authenticate") != out.Challenge {
		t.Fatalf("forward-auth %d %q, explain %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"), out.Status, out.Challenge)
	}
}

// TestForwardedThumbprint: each format read, and refused when malformed.
func TestForwardedThumbprint(t *testing.T) {
	c := newMTLSClient(t, "reports-cli")
	want := sha256.Sum256(c.der)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der}))
	b64 := base64.StdEncoding.EncodeToString(c.der)
	other := newMTLSClient(t, "other")
	otherHash := hex.EncodeToString(sha256Of(other.der))
	good := []struct{ format, v string }{
		{config.MTLSFormatRFC9440, c.rfc9440()},
		{config.MTLSFormatRFC9440, " " + c.rfc9440() + "\t"},
		{config.MTLSFormatRFC9440, ":" + strings.TrimRight(b64, "=") + ":"},
		{config.MTLSFormatEscapedPEM, c.escapedPEM()},
		{config.MTLSFormatEscapedPEM, pemText},
		{config.MTLSFormatEscapedPEM, c.escapedPEM() + url.PathEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.der})))},
		{config.MTLSFormatBase64DER, b64},
		{config.MTLSFormatBase64DER, c.base64DER()},
		{config.MTLSFormatBase64DER, b64 + "," + base64.StdEncoding.EncodeToString(other.der)},
		{config.MTLSFormatXFCC, c.xfcc(true, true)},
		{config.MTLSFormatXFCC, c.xfcc(false, true)},
		{config.MTLSFormatXFCC, c.xfcc(true, false)},
		{config.MTLSFormatXFCC, "hash=" + strings.ToUpper(hex.EncodeToString(want[:]))},
		{config.MTLSFormatXFCC, `Hash="` + hex.EncodeToString(want[:]) + `"`},
	}
	for _, g := range good {
		got, ok := forwardedThumbprint(g.format, g.v)
		if !ok || got != want {
			t.Errorf("%s %.60q: %v %x", g.format, g.v, ok, got)
		}
	}
	bad := []struct{ format, v string }{
		{config.MTLSFormatRFC9440, ""},
		{config.MTLSFormatRFC9440, "::"},
		{config.MTLSFormatRFC9440, ":"},
		{config.MTLSFormatRFC9440, b64},
		{config.MTLSFormatRFC9440, ":" + b64},
		{config.MTLSFormatRFC9440, ":" + strings.ReplaceAll(b64, "+", "-") + ":x"},
		{config.MTLSFormatRFC9440, ":" + b64[:len(b64)-8] + "*" + b64[len(b64)-7:] + ":"},
		{config.MTLSFormatRFC9440, ":" + base64.StdEncoding.EncodeToString([]byte("not a certificate")) + ":"},
		{config.MTLSFormatRFC9440, ":" + base64.StdEncoding.EncodeToString([]byte{0x30, 0x81, 0x05, 1, 2, 3, 4, 5}) + ":"},
		{config.MTLSFormatRFC9440, ":" + base64.StdEncoding.EncodeToString([]byte{0x30, 0x80}) + ":"},
		{config.MTLSFormatRFC9440, ":" + base64.StdEncoding.EncodeToString([]byte{0x30, 0x84, 0, 0, 0, 1, 0}) + ":"},
		{config.MTLSFormatEscapedPEM, ""},
		{config.MTLSFormatEscapedPEM, "%zz"},
		{config.MTLSFormatEscapedPEM, b64},
		{config.MTLSFormatEscapedPEM, url.PathEscape(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: c.der})))},
		{config.MTLSFormatEscapedPEM, url.PathEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"a": "b"}, Bytes: c.der})))},
		{config.MTLSFormatBase64DER, ""},
		{config.MTLSFormatBase64DER, "%zz"},
		{config.MTLSFormatBase64DER, "," + b64},
		{config.MTLSFormatBase64DER, "!!!!"},
		{config.MTLSFormatXFCC, ""},
		{config.MTLSFormatXFCC, "By=x"},
		{config.MTLSFormatXFCC, c.xfcc(true, false) + "," + other.xfcc(true, false)},
		{config.MTLSFormatXFCC, "Hash=" + hex.EncodeToString(want[:]) + ";Hash=" + hex.EncodeToString(want[:])},
		{config.MTLSFormatXFCC, `Cert="` + c.escapedPEM() + `";Cert="` + c.escapedPEM() + `"`},
		{config.MTLSFormatXFCC, "Hash=" + otherHash + `;Cert="` + c.escapedPEM() + `"`},
		{config.MTLSFormatXFCC, "Hash=" + hex.EncodeToString(want[:31])},
		{config.MTLSFormatXFCC, "Hash=zz" + hex.EncodeToString(want[1:])},
		{config.MTLSFormatXFCC, `Hash="` + hex.EncodeToString(want[:])},
		{config.MTLSFormatXFCC, `Hash=` + hex.EncodeToString(want[:]) + `"`},
		{config.MTLSFormatXFCC, `Hash="a"b"`},
		{config.MTLSFormatXFCC, `Hash="ab\"`},
		{config.MTLSFormatXFCC, "Hash"},
		{config.MTLSFormatXFCC, `Cert="` + b64 + `"`},
		{"unknown", c.rfc9440()},
	}
	for _, b := range bad {
		if got, ok := forwardedThumbprint(b.format, b.v); ok {
			t.Errorf("%s %.60q accepted: %x", b.format, b.v, got)
		}
	}
	if _, ok := forwardedThumbprint(config.MTLSFormatRFC9440, c.rfc9440()+strings.Repeat(" ", maxCertHeader)); ok {
		t.Error("an oversized header was read")
	}
}

// FuzzForwardedThumbprint: no header value of any format panics, and one
// that is read gives the hash of what it holds.
func FuzzForwardedThumbprint(f *testing.F) {
	c := newMTLSClient(f, "reports-cli")
	for _, v := range []string{c.rfc9440(), c.escapedPEM(), c.base64DER(), c.xfcc(true, true), c.xfcc(false, true), `a="b\"c";d=e,f`, ":", "%"} {
		for i := range config.MTLSFormats {
			f.Add(uint8(i), v)
		}
	}
	f.Fuzz(func(t *testing.T, i uint8, v string) {
		format := config.MTLSFormats[int(i)%len(config.MTLSFormats)]
		sum, ok := forwardedThumbprint(format, v)
		if !ok && sum != [32]byte{} && format != config.MTLSFormatXFCC {
			t.Fatalf("refused with a hash")
		}
		if ok && format == config.MTLSFormatRFC9440 {
			der, _ := sfBinary(strings.Trim(v, " \t"))
			if sha256.Sum256(der) != sum {
				t.Fatal("hash is not of the certificate")
			}
		}
	})
}

// BenchmarkForwardMTLS is a certificate-bound token's check without the
// HTTP round trip: the token's verification and the certificate's hash.
func BenchmarkForwardMTLS(b *testing.B) {
	h := newHarness(b, harnessOpts{cfgMutate: mtlsRules(map[string]any{"format": "rfc9440"})})
	c := newMTLSClient(b, "reports-cli")
	tok := h.certBound("alice", c, nil)
	a := h.srv.rt.Load().apps["whoami"]
	cc := clientCert{values: []string{c.rfc9440()}, trusted: true}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res := h.srv.verifyBearer(b.Context(), a, accessCred{token: tok, cert: cc}, proofRequest{})
		if res.token == nil {
			b.Fatal(res.reason)
		}
	}
}

// BenchmarkForwardedThumbprint is reading and hashing a forwarded
// certificate alone, in each format.
func BenchmarkForwardedThumbprint(b *testing.B) {
	c := newMTLSClient(b, "reports-cli")
	for _, f := range []struct{ format, v string }{
		{config.MTLSFormatRFC9440, c.rfc9440()}, {config.MTLSFormatEscapedPEM, c.escapedPEM()},
		{config.MTLSFormatBase64DER, c.base64DER()}, {config.MTLSFormatXFCC, c.xfcc(true, true)},
	} {
		b.Run(f.format, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				if _, ok := forwardedThumbprint(f.format, f.v); !ok {
					b.Fatal("refused")
				}
			}
		})
	}
}
