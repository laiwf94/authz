package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
)

const defaultAlgs = `algs="RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 EdDSA"`

// dpopClient is an API client with its own DPoP key.
type dpopClient struct {
	key *ecdsa.PrivateKey
	jkt string
}

func newDPoPClient(t testing.TB) *dpopClient {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &dpopClient{key: k, jkt: jose.Thumbprint(&k.PublicKey)}
}

// signJWS signs claims with header (alg ES256 unless it says otherwise;
// "none" leaves the signature empty) with key.
func signJWS(t testing.TB, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	if header["alg"] == nil {
		header["alg"] = "ES256"
	}
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	input := enc(hb) + "." + enc(pb)
	if header["alg"] == "none" {
		return input + "."
	}
	d := crypto.SHA256.New()
	d.Write([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, d.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + enc(sig)
}

// proof is the client's DPoP proof for method and URL u carrying tok;
// change edits the header and claims first.
func (c *dpopClient) proof(t testing.TB, now time.Time, method, u, tok string, change func(h, c map[string]any)) string {
	t.Helper()
	jti := make([]byte, 12)
	rand.Read(jti)
	sum := sha256.Sum256([]byte(tok))
	h := map[string]any{"typ": "dpop+jwt", "jwk": jose.PublicJWK(&c.key.PublicKey, "")}
	delete(h["jwk"].(map[string]string), "kid")
	cl := map[string]any{"jti": hex.EncodeToString(jti), "htm": method, "htu": u, "iat": now.Unix(),
		"ath": base64.RawURLEncoding.EncodeToString(sum[:])}
	if change != nil {
		change(h, cl)
	}
	return signJWS(t, c.key, h, cl)
}

// boundToken is sub's good token bound to the client's key.
func (h *harness) boundToken(sub string, c *dpopClient, change func(map[string]any)) string {
	return h.accessToken(sub, func(cl map[string]any) {
		cl["cnf"] = map[string]string{"jkt": c.jkt}
		if change != nil {
			change(cl)
		}
	})
}

// appURL is the URL a client calls for path, which its proof names.
func (h *harness) appURL(path string) string {
	p, _, _ := strings.Cut(path, "?")
	return "https://" + h.host + p
}

// dpopAuth calls forward-auth for method and path with an Authorization
// header and these DPoP headers.
func (h *harness) dpopAuth(method, path, authz string, proofs ...string) *http.Response {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.public+"/auth?redirect=1", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", h.host)
	req.Header.Set("X-Forwarded-Uri", path)
	req.Header.Set("X-Forwarded-Method", method)
	req.Header.Set("Accept", "application/json")
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	for _, p := range proofs {
		req.Header.Add("DPoP", p)
	}
	resp, err := h.noRedirect().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// dpopRules are bearerRules with bearer.dpop set to settings.
func dpopRules(settings map[string]any) func(map[string]any) {
	return func(cfg map[string]any) {
		bearerRules(cfg)
		app := cfg["apps"].([]any)[0].(map[string]any)
		app["bearer"].(map[string]any)["dpop"] = settings
	}
}

// TestDPoPAllowed: a DPoP-bound token with a proof for this request gets
// the identity headers; the proof ignores the query; the same proof again
// is a replay, and a new one for the same token is fine.
func TestDPoPAllowed(t *testing.T) {
	h := bearerHarness(t)
	c := newDPoPClient(t)
	tok := h.boundToken("alice", c, nil)
	p := c.proof(t, h.clk.Now(), "GET", h.appURL("/reports"), tok, nil)
	resp := h.dpopAuth("GET", "/reports?page=2", "DPoP "+tok, p)
	if resp.StatusCode != http.StatusOK || resp.Header.Get(HeaderUser) != "alice" || resp.Header.Get(HeaderToken) == "" {
		t.Fatalf("%d %v\nlogs:\n%s", resp.StatusCode, resp.Header, h.logs.String())
	}
	resp = h.dpopAuth("GET", "/reports?page=2", "DPoP "+tok, p)
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusUnauthorized ||
		wa != `DPoP realm="wicket", error="invalid_dpop_proof", error_description="the DPoP proof was refused: dpop_replay", `+defaultAlgs {
		t.Fatalf("replay: %d %s", resp.StatusCode, wa)
	}
	h.clk.Advance(time.Second)
	if resp := h.dpopAuth("GET", "/reports", "dpop "+tok, c.proof(t, h.clk.Now(), "GET", h.appURL("/reports"), tok, nil)); resp.StatusCode != http.StatusOK {
		t.Fatalf("a new proof: %d", resp.StatusCode)
	}
	m := allMetrics(h)
	if !strings.Contains(m, `wicket_bearer_tokens_total{result="valid"} 2`) || !strings.Contains(m, `wicket_bearer_tokens_total{result="dpop_replay"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}
	if strings.Contains(h.logs.String(), p) || strings.Contains(h.logs.String(), tok) {
		t.Fatal("a proof or token was logged")
	}
	// A bound token on a public path with a good proof passes its
	// identity; with a bad one it is ignored.
	if resp := h.dpopAuth("GET", "/status", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", h.appURL("/status"), tok, nil)); resp.StatusCode != 200 || resp.Header.Get(HeaderUser) != "alice" {
		t.Fatalf("public: %d %v", resp.StatusCode, resp.Header)
	}
	if resp := h.dpopAuth("GET", "/status", "DPoP "+tok); resp.StatusCode != 200 || resp.Header.Get(HeaderUser) != "" {
		t.Fatalf("public, no proof: %d %v", resp.StatusCode, resp.Header)
	}
}

// TestDPoPAttacks: one case per attack on a DPoP-bound token or its
// proof, each refused with its exact reason and the RFC 9449 challenge.
func TestDPoPAttacks(t *testing.T) {
	h := bearerHarness(t)
	c, thief := newDPoPClient(t), newDPoPClient(t)
	tok := h.boundToken("alice", c, nil)
	now := h.clk.Now()
	u := h.appURL("/reports")
	proof := func(change func(h, c map[string]any)) string { return c.proof(t, now, "GET", u, tok, change) }
	set := func(k string, v any) func(h, c map[string]any) { return func(_, cl map[string]any) { cl[k] = v } }
	unbound := h.accessToken("alice", nil)
	certBound := h.accessToken("alice", func(cl map[string]any) {
		cl["cnf"] = map[string]string{"jkt": c.jkt, "x5t#S256": certThumbprint}
	})
	cases := []struct {
		name, authz string
		proofs      []string
		code        string
		reason      string
	}{
		{"no proof", "DPoP " + tok, nil, "invalid_dpop_proof", ReasonDPoPProofHeader},
		{"two proofs", "DPoP " + tok, []string{proof(nil), proof(nil)}, "invalid_dpop_proof", ReasonDPoPProofHeader},
		{"empty proof", "DPoP " + tok, []string{""}, "invalid_dpop_proof", ReasonDPoPProofHeader},
		{"stolen token, thief's proof", "DPoP " + tok, []string{thief.proof(t, now, "GET", u, tok, nil)}, "invalid_dpop_proof", ReasonDPoPKeyMismatch},
		{"another method", "DPoP " + tok, []string{proof(set("htm", "POST"))}, "invalid_dpop_proof", jose.ReasonDPoPMethod},
		{"another path", "DPoP " + tok, []string{proof(set("htu", h.appURL("/admin")))}, "invalid_dpop_proof", jose.ReasonDPoPURL},
		{"another host", "DPoP " + tok, []string{proof(set("htu", "https://evil.example/reports"))}, "invalid_dpop_proof", jose.ReasonDPoPURL},
		{"made long ago", "DPoP " + tok, []string{proof(set("iat", now.Add(-10*time.Minute).Unix()))}, "invalid_dpop_proof", jose.ReasonDPoPStale},
		{"made for later", "DPoP " + tok, []string{proof(set("iat", now.Add(10*time.Minute).Unix()))}, "invalid_dpop_proof", jose.ReasonDPoPStale},
		{"another token's proof", "DPoP " + tok, []string{c.proof(t, now, "GET", u, unbound, nil)}, "invalid_dpop_proof", jose.ReasonDPoPATH},
		{"alg none", "DPoP " + tok, []string{proof(func(hd, _ map[string]any) { hd["alg"] = "none" })}, "invalid_dpop_proof", jose.ReasonDPoPAlgorithm},
		{"the token as its own proof", "DPoP " + tok, []string{tok}, "invalid_dpop_proof", jose.ReasonDPoPType},
		{"no key in the proof", "DPoP " + tok, []string{proof(func(hd, _ map[string]any) { delete(hd, "jwk") })}, "invalid_dpop_proof", jose.ReasonDPoPKey},
		{"unbound token as DPoP", "DPoP " + unbound, []string{c.proof(t, now, "GET", u, unbound, nil)}, "invalid_token", ReasonBearerNotBound},
		{"bound to a certificate too", "DPoP " + certBound, []string{c.proof(t, now, "GET", u, certBound, nil)}, "invalid_token", ReasonBearerBound},
		{"forged token", "DPoP " + tok[:len(tok)-4] + "AAAA", []string{proof(nil)}, "invalid_token", "access_token_" + jose.ReasonSignature},
		{"two credentials", "DPoP " + tok + " x", []string{proof(nil)}, "invalid_request", ReasonBearerRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.dpopAuth("GET", "/reports", tc.authz, tc.proofs...)
			wa := resp.Header.Get("WWW-Authenticate")
			if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(HeaderUser) != "" || resp.Header.Get(HeaderRedirect) != "" ||
				!strings.HasPrefix(wa, `DPoP realm="wicket", error="`+tc.code+`"`) || !strings.HasSuffix(wa, defaultAlgs) {
				t.Fatalf("%d %s", resp.StatusCode, wa)
			}
			if tc.reason != ReasonBearerRequest && !strings.Contains(wa, ": "+tc.reason+`"`) {
				t.Fatalf("challenge %s does not name %s", wa, tc.reason)
			}
			if !strings.Contains(allMetrics(h), `wicket_bearer_tokens_total{result="`+tc.reason+`"}`) {
				t.Fatalf("%s not counted", tc.reason)
			}
			if !strings.Contains(h.logs.String(), `"reason":"`+tc.reason+`"`) {
				t.Fatalf("%s not logged", tc.reason)
			}
		})
	}
	// None of them used up a place in the replay cache.
	if n := h.srv.dpopSeen.len(); n != 0 {
		t.Fatalf("%d refused proofs remembered", n)
	}
	// The token sent as a plain bearer token is refused, in the Bearer
	// scheme, as before (RFC 9449 section 7.2).
	resp := h.dpopAuth("GET", "/reports", "Bearer "+tok, proof(nil))
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || !strings.HasPrefix(wa, `Bearer realm="wicket", error="invalid_token"`) ||
		!strings.Contains(wa, ReasonBearerBound) {
		t.Fatalf("as a bearer token: %d %s", resp.StatusCode, wa)
	}
	// A DPoP header beside an unbound Bearer token changes nothing.
	if resp := h.dpopAuth("GET", "/reports", "Bearer "+unbound, proof(nil)); resp.StatusCode != 200 {
		t.Fatalf("bearer with a stray proof: %d", resp.StatusCode)
	}
}

// TestDPoPDecisions: a DPoP token is decided as a bearer token is, its
// refusals challenged in the DPoP scheme.
func TestDPoPDecisions(t *testing.T) {
	h := bearerHarness(t)
	c := newDPoPClient(t)
	call := func(method, path, tok string) *http.Response {
		return h.dpopAuth(method, path, "DPoP "+tok, c.proof(t, h.clk.Now(), method, h.appURL(path), tok, nil))
	}
	resp := call("PUT", "/docs/plan", h.boundToken("alice", c, nil))
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 403 || wa != `DPoP realm="wicket", error="insufficient_scope", `+
		`error_description="the access token lacks a scope this request needs", scope="docs:write docs:read", `+defaultAlgs {
		t.Fatalf("scope: %d %s", resp.StatusCode, wa)
	}
	resp = call("GET", "/admin", h.boundToken("alice", c, func(cl map[string]any) { cl["auth_time"] = h.clk.Now().Add(-time.Hour).Unix() }))
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || !strings.HasPrefix(wa, `DPoP realm="wicket", error="insufficient_user_authentication"`) ||
		!strings.Contains(wa, `max_age="900", algs=`) {
		t.Fatalf("step-up: %d %s", resp.StatusCode, wa)
	}
	if resp := call("GET", "/reports", h.boundToken("carol", c, func(cl map[string]any) { cl["groups"] = []string{"sales"} })); resp.StatusCode != 403 ||
		resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("outside eng: %d %v", resp.StatusCode, resp.Header)
	}
	if resp := call("PUT", "/docs/plan", h.boundToken("alice", c, func(cl map[string]any) { cl["scope"] = "docs:read docs:write" })); resp.StatusCode != 200 {
		t.Fatalf("writer: %d", resp.StatusCode)
	}
}

// TestDPoPIntrospected: an opaque token whose introspection names a DPoP
// key is held to its proof as a JWT is.
func TestDPoPIntrospected(t *testing.T) {
	h := introspectHarness(t)
	c, thief := newDPoPClient(t), newDPoPClient(t)
	tok := h.opaqueToken("alice", func(cl map[string]any) { cl["cnf"] = map[string]string{"jkt": c.jkt} })
	u := h.appURL("/reports")
	if resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, nil)); resp.StatusCode != 200 {
		t.Fatalf("%d\nlogs:\n%s", resp.StatusCode, h.logs.String())
	}
	resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, thief.proof(t, h.clk.Now(), "GET", u, tok, nil))
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), ReasonDPoPKeyMismatch) {
		t.Fatalf("thief: %d %s", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

// TestDPoPNonce: on an app with bearer.dpop.nonce, a proof without the
// gateway's nonce is answered use_dpop_nonce with one in DPoP-Nonce; the
// retry with it passes; a nonce past its lifetime, a made-up one and a
// value the gateway sealed for something else are refused the same way.
func TestDPoPNonce(t *testing.T) {
	h := newHarness(t, harnessOpts{cfgMutate: dpopRules(map[string]any{"nonce": true, "nonce_lifetime": "1m", "max_age": "30s",
		"algorithms": []string{"ES256"}})})
	c := newDPoPClient(t)
	tok := h.boundToken("alice", c, nil)
	u := h.appURL("/reports")
	withNonce := func(n string) func(_, cl map[string]any) { return func(_, cl map[string]any) { cl["nonce"] = n } }
	resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, nil))
	nonce := resp.Header.Get("DPoP-Nonce")
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || nonce == "" ||
		wa != `DPoP realm="wicket", error="use_dpop_nonce", error_description="the DPoP proof must carry the nonce in the DPoP-Nonce header: dpop_nonce_missing", algs="ES256"` {
		t.Fatalf("no nonce: %d %s %q", resp.StatusCode, wa, nonce)
	}
	for _, ch := range nonce {
		if ch < 0x21 || ch > 0x7e || ch == '"' || ch == '\\' {
			t.Fatalf("nonce %q is not NQCHAR", nonce)
		}
	}
	if resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, withNonce(nonce))); resp.StatusCode != 200 {
		t.Fatalf("with the nonce: %d %s", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	h.clk.Advance(50 * time.Second)
	if resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, withNonce(nonce))); resp.StatusCode != 200 {
		t.Fatalf("nonce within its lifetime: %d", resp.StatusCode)
	}
	h.clk.Advance(11 * time.Second)
	for name, n := range map[string]string{"expired": nonce, "made up": "abc", "sealed for a session": h.srv.keys.Seal(purposeSession, []byte("12345678"))} {
		resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, withNonce(n)))
		if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || !strings.Contains(wa, `error="use_dpop_nonce"`) ||
			!strings.Contains(wa, jose.ReasonDPoPNonceStale) || resp.Header.Get("DPoP-Nonce") == "" || resp.Header.Get("DPoP-Nonce") == nonce {
			t.Fatalf("%s nonce: %d %s", name, resp.StatusCode, wa)
		}
	}
	// A proof signed with an algorithm the app does not list.
	resp = h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, func(hd, _ map[string]any) { hd["alg"] = "ES384" }))
	if !strings.Contains(resp.Header.Get("WWW-Authenticate"), jose.ReasonDPoPAlgorithm) {
		t.Fatalf("ES384: %d %s", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

// TestDPoPRequired: on an app with bearer.dpop.required a plain bearer
// token is refused in the DPoP scheme, and a client without credentials
// is offered DPoP only; explain agrees.
func TestDPoPRequired(t *testing.T) {
	h := newHarness(t, harnessOpts{cfgMutate: dpopRules(map[string]any{"required": true}), adminToken: strings.Repeat("t", 32)})
	c := newDPoPClient(t)
	plain := h.accessToken("alice", nil)
	resp := h.dpopAuth("GET", "/reports", "Bearer "+plain)
	want := `DPoP realm="wicket", error="invalid_token", error_description="the access token was refused: ` + ReasonBearerDPoPRequired + `", ` + defaultAlgs
	if wa := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || wa != want {
		t.Fatalf("plain token: %d %s", resp.StatusCode, wa)
	}
	body, _ := json.Marshal(map[string]string{"url": h.appURL("/reports"), "access_token": plain})
	if _, out, raw := h.explainCall(string(body)); out.Status != 401 || out.Challenge != want || out.Reason != ReasonBearerDPoPRequired {
		t.Fatalf("explain: %s", raw)
	}
	id := `{"url":"` + h.appURL("/docs/plan") + `","method":"PUT","identity":{"provider":"corp","sub":"alice","groups":["eng"],` +
		`"token":true,"client_id":"reports-cli","scopes":["docs:read"],"audiences":["` + apiAudience + `"]}}`
	if _, out, raw := h.explainCall(id); out.Status != 403 || !strings.HasPrefix(out.Challenge, `DPoP realm="wicket", error="insufficient_scope"`) {
		t.Fatalf("explain identity: %s", raw)
	}
	anon := h.dpopAuth("GET", "/reports", "")
	if got := anon.Header.Values("WWW-Authenticate"); len(got) != 2 || got[0] != `Cookie realm="wicket"` || got[1] != `DPoP realm="wicket", `+defaultAlgs {
		t.Fatalf("no credentials: %v", got)
	}
	tok := h.boundToken("alice", c, nil)
	if resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", h.appURL("/reports"), tok, nil)); resp.StatusCode != 200 {
		t.Fatalf("DPoP: %d", resp.StatusCode)
	}
	// The same malformed header is answered in the DPoP scheme here.
	if wa := h.dpopAuth("GET", "/reports", "Bearer a<b").Header.Get("WWW-Authenticate"); !strings.HasPrefix(wa, `DPoP realm="wicket", error="invalid_request"`) {
		t.Fatalf("malformed: %s", wa)
	}
}

// TestDPoPReplayCache: a proof is remembered until it expires; a full
// cache of live proofs refuses more rather than forget one, and is swept
// at most once a second; expired proofs are dropped every half minute
// even when it is not full.
func TestDPoPReplayCache(t *testing.T) {
	c := newDPoPReplay(3)
	now := time.Unix(1_000_000, 0)
	key := func(i byte) [32]byte { return [32]byte{i} }
	if fresh, full := c.claim(key(1), now.Add(time.Minute), now); !fresh || full {
		t.Fatal("first claim")
	}
	if fresh, full := c.claim(key(1), now.Add(time.Minute), now.Add(59*time.Second)); fresh || full {
		t.Fatal("replay accepted")
	}
	c.claim(key(2), now.Add(10*time.Second), now)
	c.claim(key(3), now.Add(2*time.Minute), now)
	if fresh, full := c.claim(key(4), now.Add(time.Minute), now.Add(time.Second)); fresh || !full {
		t.Fatal("full cache took a proof")
	}
	// A full cache is swept at most once a second, and nothing has
	// expired before key 2 does, at +10s.
	if _, full := c.claim(key(4), now.Add(time.Minute), now.Add(1500*time.Millisecond)); !full || c.sweepAt != now.Add(2*time.Second).UnixNano() {
		t.Fatal("swept twice in a second")
	}
	if _, full := c.claim(key(4), now.Add(time.Minute), now.Add(5*time.Second)); !full {
		t.Fatal("took a proof before anything expired")
	}
	if fresh, _ := c.claim(key(4), now.Add(time.Minute), now.Add(11*time.Second)); !fresh || c.len() != 3 {
		t.Fatalf("after key 2 expired: %d", c.len())
	}
	// key 1 expires at +60s; it may be claimed again after that.
	if fresh, _ := c.claim(key(1), now.Add(3*time.Minute), now.Add(61*time.Second)); !fresh {
		t.Fatal("an expired proof's key was refused")
	}
	// Routine sweeps: a cache that is not full drops expired proofs.
	r := newDPoPReplay(100)
	for i := range 10 {
		r.claim(key(byte(i)), now.Add(time.Second), now)
	}
	r.claim(key(50), now.Add(time.Hour), now.Add(29*time.Second))
	if r.len() != 11 {
		t.Fatalf("swept too early: %d", r.len())
	}
	r.claim(key(51), now.Add(time.Hour), now.Add(31*time.Second))
	if r.len() != 2 {
		t.Fatalf("routine sweep left %d", r.len())
	}
}

// TestReadAccessCredential: the DPoP scheme is read beside Bearer, with
// exactly one DPoP header.
func TestReadAccessCredential(t *testing.T) {
	for _, c := range []struct {
		authz   []string
		proofs  []string
		want    accessCred
		present bool
	}{
		{nil, []string{"p"}, accessCred{}, false},
		{[]string{"Basic YTpi"}, []string{"p"}, accessCred{}, false},
		{[]string{"Bearer abc"}, []string{"p"}, accessCred{token: "abc"}, true},
		{[]string{"DPoP abc"}, []string{"p"}, accessCred{token: "abc", dpop: true, proof: "p"}, true},
		{[]string{"dpop  abc"}, nil, accessCred{token: "abc", dpop: true, proofBad: true}, true},
		{[]string{"DPoP abc"}, []string{"p", "q"}, accessCred{token: "abc", dpop: true, proofBad: true}, true},
		{[]string{"DPoP abc"}, []string{strings.Repeat("p", jose.MaxTokenBytes+1)}, accessCred{token: "abc", dpop: true, proofBad: true}, true},
		{[]string{"DPoP a b"}, []string{"p"}, accessCred{bad: true, dpop: true, proof: "p"}, true},
		{[]string{"DPoP abc", "Basic YTpi"}, []string{"p"}, accessCred{bad: true, dpop: true, proof: "p"}, true},
		{[]string{"DPoP abc", "Bearer abc"}, []string{"p"}, accessCred{bad: true}, true},
	} {
		r, _ := http.NewRequest("GET", "/", nil)
		for _, v := range c.authz {
			r.Header.Add("Authorization", v)
		}
		for _, v := range c.proofs {
			r.Header.Add("DPoP", v)
		}
		got, present := readAccessCredential(r)
		if !reflect.DeepEqual(got, c.want) || present != c.present {
			t.Errorf("%q %d proofs: %+v %v, want %+v %v", c.authz, len(c.proofs), got, present, c.want, c.present)
		}
	}
}

// BenchmarkForwardDPoP is a DPoP request's check without the HTTP
// round trip: the token's verification, the proof's and the replay cache.
func BenchmarkForwardDPoP(b *testing.B) {
	h := newHarness(b, harnessOpts{cfgMutate: bearerRules})
	c := newDPoPClient(b)
	tok := h.boundToken("alice", c, nil)
	a := h.srv.rt.Load().apps["whoami"]
	u := h.appURL("/reports")
	proofs := make([]string, b.N)
	for i := range proofs {
		proofs[i] = c.proof(b, h.clk.Now(), "GET", u, tok, nil)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		res := h.srv.verifyBearer(b.Context(), a, accessCred{token: tok, dpop: true, proof: proofs[i]}, proofRequest{method: "GET", url: u})
		if res.token == nil {
			b.Fatal(res.reason)
		}
	}
}

// TestDPoPReplayCacheFull: when the replay cache is full of live proofs,
// a good proof is answered 503 rather than taken unremembered.
func TestDPoPReplayCacheFull(t *testing.T) {
	h := bearerHarness(t)
	h.srv.dpopSeen = newDPoPReplay(1)
	c := newDPoPClient(t)
	tok := h.boundToken("alice", c, nil)
	u := h.appURL("/reports")
	if resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, nil)); resp.StatusCode != 200 {
		t.Fatalf("first: %d", resp.StatusCode)
	}
	resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, nil))
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("full: %d %v", resp.StatusCode, resp.Header)
	}
	if !strings.Contains(h.logs.String(), "DPoP replay cache full") ||
		!strings.Contains(allMetrics(h), `wicket_bearer_tokens_total{result="`+ReasonDPoPReplayFull+`"} 1`) {
		t.Fatalf("logs:\n%s", h.logs.String())
	}
	// Once the first proof is stale (a minute and the two minutes of clock
	// skew after its iat) it is forgotten and there is room.
	h.clk.Advance(3*time.Minute + time.Second)
	if resp := h.dpopAuth("GET", "/reports", "DPoP "+tok, c.proof(t, h.clk.Now(), "GET", u, tok, nil)); resp.StatusCode != 200 {
		t.Fatalf("after expiry: %d", resp.StatusCode)
	}
}
