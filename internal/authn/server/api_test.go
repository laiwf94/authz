package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// The attack suite of the API path (#85): one case per known attack on a
// protected API, against one gateway that takes RFC 9068 JWTs, opaque
// tokens through introspection, DPoP-bound tokens and certificate-bound
// tokens at once, as a production API would. Each attack must be refused
// with its exact status, challenge and reason, counted and logged under
// that reason, never redirected to a sign-in page and never given an
// identity. The per-mechanism suites (bearer_test.go, dpop_test.go,
// mtls_test.go, introspect_test.go) cover the well-formed paths; this one
// is the list a reviewer reads to see which attacks are known to fail.

// openAudience is the API of the second app, "open": a token minted for
// it must not be accepted by whoami.
const openAudience = "https://open-api.example.com"

// apiRules make whoami an API taking every kind of token: bearerRules,
// opaque tokens introspected at the corp provider (cache_ttl 30s,
// negative_ttl 5s), certificate-bound tokens with the certificate in an
// RFC 9440 Client-Cert header, and DPoP, which every bearer app takes.
// The open app takes tokens for its own audience.
func apiRules(cfg map[string]any) {
	introspectRules(cfg)
	apps := cfg["apps"].([]any)
	apps[0].(map[string]any)["bearer"].(map[string]any)["mtls"] = map[string]any{"format": "rfc9440"}
	apps[1].(map[string]any)["bearer"] = map[string]any{"audiences": []string{openAudience}}
}

// apiAttack is one attack: the forward-auth request it ends with, and the
// answer it must get.
type apiAttack struct {
	name string
	// untrusted sends the request to a gateway that does not trust the
	// proxy it comes from.
	untrusted bool
	// prepare makes the attack's request; it may make the legitimate
	// requests the attack follows and move the clock first.
	prepare func(t *testing.T, h *harness) apiRequest
	// status is the answer's status; a 401 is checked against the exact
	// challenge of scheme ("Bearer" or "DPoP"), code and reason.
	status int
	scheme string
	code   string
	reason string
	// introspects says the attack's token must reach the provider's
	// introspection endpoint; no other attack may.
	introspects bool
}

// apiRequest is a forward-auth request for an API call.
type apiRequest struct {
	method, path string
	authz        []string
	proofs       []string
	certs        []string
}

// call sends r through forward-auth as nginx would, asking for a redirect
// a browser would get, with a JSON Accept header.
func (r apiRequest) call(t *testing.T, h *harness) (*http.Response, string) {
	t.Helper()
	method, path := r.method, r.path
	if method == "" {
		method = "GET"
	}
	if path == "" {
		path = "/reports"
	}
	req, _ := http.NewRequest(http.MethodGet, h.public+"/auth?redirect=1", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", h.host)
	req.Header.Set("X-Forwarded-Uri", path)
	req.Header.Set("X-Forwarded-Method", method)
	req.Header.Set("Accept", "application/json")
	for _, a := range r.authz {
		req.Header.Add("Authorization", a)
	}
	for _, p := range r.proofs {
		req.Header.Add("DPoP", p)
	}
	for _, c := range r.certs {
		req.Header.Add("Client-Cert", c)
	}
	resp, err := h.noRedirect().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// wantChallenge is the exact challenge of a refused token.
func wantChallenge(scheme, code, reason string) string {
	desc := "the access token was refused: " + reason
	switch code {
	case "invalid_dpop_proof":
		desc = "the DPoP proof was refused: " + reason
	case "invalid_request":
		desc = "the Authorization header must hold one Bearer token"
		if scheme == "DPoP" {
			desc = "the Authorization header must hold one DPoP token"
		}
	}
	c := scheme + ` realm="wicket", error="` + code + `", error_description="` + desc + `"`
	if scheme == "DPoP" {
		c += ", " + defaultAlgs
	}
	return c
}

// rawJWS signs header and claims (base64url JSON) with sign, which gets
// the signing input; sign nil leaves the signature empty.
func rawJWS(header, claims map[string]any, sign func(input []byte) []byte) string {
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	input := enc(hb) + "." + enc(pb)
	if sign == nil {
		return input + "."
	}
	return input + "." + enc(sign([]byte(input)))
}

// hs256 is an HMAC-SHA256 signer keyed with key.
func hs256(key []byte) func([]byte) []byte {
	return func(in []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(in)
		return m.Sum(nil)
	}
}

// bearerOf and dpopOf are the Authorization headers of a token.
func bearerOf(tok string) []string { return []string{"Bearer " + tok} }
func dpopOf(tok string) []string   { return []string{"DPoP " + tok} }

// TestAPIAttacks runs the attack suite.
func TestAPIAttacks(t *testing.T) {
	h := newHarness(t, harnessOpts{cfgMutate: apiRules, adminToken: strings.Repeat("t", 32)})
	trustProxies(h, loopback)
	hu := newHarness(t, harnessOpts{cfgMutate: apiRules, adminToken: strings.Repeat("t", 32)})
	trustProxies(hu, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})

	victim, thief := newDPoPClient(t), newDPoPClient(t)
	cert, thiefCert := newMTLSClient(t, "reports-cli"), newMTLSClient(t, "thief")
	rsaPub, err := x509.MarshalPKIXPublicKey(&h.idp.SigningKey().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaPubPEM := []byte("-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(rsaPub) + "\n-----END PUBLIC KEY-----\n")
	attackerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	es256 := func(in []byte) []byte {
		sum := sha256.Sum256(in)
		r, s, err := ecdsa.Sign(rand.Reader, attackerKey, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig
	}
	// dpopCall is a DPoP request for GET path with the victim's token
	// and a proof for url changed by change.
	dpopCall := func(t *testing.T, h *harness, c *dpopClient, tok, method, u string, change func(hd, cl map[string]any)) apiRequest {
		return apiRequest{authz: dpopOf(tok), proofs: []string{c.proof(t, h.clk.Now(), method, u, tok, change)}}
	}
	setClaim := func(k string, v any) func(hd, cl map[string]any) { return func(_, cl map[string]any) { cl[k] = v } }

	cases := []apiAttack{
		// Algorithm confusion (RFC 8725 section 2.1, 3.1).
		{name: "alg confusion: HS256 keyed with the provider's RSA public key (PEM)",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(rawJWS(map[string]any{"alg": "HS256", "typ": "at+jwt", "kid": fakeidp.KeyID},
					h.accessClaims("alice"), hs256(rsaPubPEM)))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonAlgorithm},
		{name: "alg confusion: HS256 keyed with the provider's RSA public key (DER)",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(rawJWS(map[string]any{"alg": "HS256", "typ": "at+jwt", "kid": fakeidp.KeyID},
					h.accessClaims("alice"), hs256(rsaPub)))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonAlgorithm},
		{name: "alg none",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(rawJWS(map[string]any{"alg": "none", "typ": "at+jwt"}, h.accessClaims("alice"), nil))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonAlgorithm},
		{name: "alg none, mixed case",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(rawJWS(map[string]any{"alg": "nOnE", "typ": "at+jwt"}, h.accessClaims("alice"), nil))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonAlgorithm},
		{name: "attacker's key embedded in the jwk header, provider's kid",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(rawJWS(map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": fakeidp.KeyID,
					"jwk": jose.PublicJWK(&attackerKey.PublicKey, "")}, h.accessClaims("alice"), es256))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonUnknownKey},
		{name: "attacker's JWKS named by jku, provider's kid and alg",
			prepare: func(t *testing.T, h *harness) apiRequest {
				other, err := fakeidp.New(fakeidp.Config{Issuer: h.idp.Issuer(), Now: h.clk.Now})
				if err != nil {
					t.Fatal(err)
				}
				tok, _ := other.SignJWTType("at+jwt", h.accessClaims("alice"))
				// Re-sign with a jku header pointing at the attacker.
				parts := strings.Split(tok, ".")
				hb, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": fakeidp.KeyID, "jku": "https://evil.example/jwks"})
				input := base64.RawURLEncoding.EncodeToString(hb) + "." + parts[1]
				sum := sha256.Sum256([]byte(input))
				sig, err := other.SigningKey().Sign(rand.Reader, sum[:], crypto.SHA256)
				if err != nil {
					t.Fatal(err)
				}
				return apiRequest{authz: bearerOf(input + "." + base64.RawURLEncoding.EncodeToString(sig))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonSignature},
		{name: "unknown critical header", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				hb, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": fakeidp.KeyID, "crit": []string{"exp-ignore"}, "exp-ignore": true})
				pb, _ := json.Marshal(h.accessClaims("alice"))
				input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
				sum := sha256.Sum256([]byte(input))
				sig, err := h.idp.SigningKey().Sign(rand.Reader, sum[:], crypto.SHA256)
				if err != nil {
					t.Fatal(err)
				}
				return apiRequest{authz: bearerOf(input + "." + base64.RawURLEncoding.EncodeToString(sig))}
			},
			// A JWS this gateway cannot process is not an RFC 9068 JWT to
			// it, so it is the provider's to judge, and the provider knows
			// no such token.
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonInactive},

		// Audience and token mix-ups (RFC 9068 section 4, RFC 8725 section 3.9 and 3.11).
		{name: "audience mix-up: a token for another app's API",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.accessToken("alice", func(c map[string]any) { c["aud"] = openAudience }))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonAudience},
		{name: "audience mix-up: a token for an API outside the gateway",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.accessToken("alice", func(c map[string]any) { c["aud"] = "https://payroll.example.com" }))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonAudience},
		{name: "audience mix-up: an opaque token introspected for another API", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.opaqueToken("alice", func(c map[string]any) { c["aud"] = openAudience }))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonAudience},
		{name: "audience mix-up: the second audience on a rule only the first may use",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{method: "PUT", path: "/docs/plan", authz: bearerOf(h.accessToken("alice", func(c map[string]any) {
					c["aud"], c["scope"] = otherAudience, "docs:read docs:write"
				}))}
			},
			status: 403},
		{name: "an ID token as an access token", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok, _ := h.idp.SignJWT(h.accessClaims("alice"))
				return apiRequest{authz: bearerOf(tok)}
			},
			// Not an RFC 9068 JWT, so the provider is asked, and knows no
			// such access token.
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonInactive},
		{name: "the gateway's own upstream token replayed as an access token", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				resp, _ := apiRequest{authz: bearerOf(h.accessToken("alice", nil))}.call(t, h)
				up := resp.Header.Get(HeaderToken)
				if resp.StatusCode != 200 || up == "" {
					t.Fatalf("legitimate call: %d", resp.StatusCode)
				}
				return apiRequest{authz: bearerOf(up)}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonInactive},
		{name: "a token from an issuer the app does not trust, signed by its own key",
			prepare: func(t *testing.T, h *harness) apiRequest {
				other, err := fakeidp.New(fakeidp.Config{Issuer: "https://evil.example", Now: h.clk.Now})
				if err != nil {
					t.Fatal(err)
				}
				c := h.accessClaims("alice")
				c["iss"] = "https://evil.example"
				tok, _ := other.SignJWTType("at+jwt", c)
				return apiRequest{authz: bearerOf(tok)}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonBearerIssuer},
		{name: "credential smuggling: a Bearer and a DPoP Authorization header",
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.accessToken("alice", nil)
				return apiRequest{authz: []string{"Bearer " + tok, "DPoP " + tok}}
			},
			status: 401, scheme: "Bearer", code: "invalid_request", reason: ReasonBearerRequest},

		// DPoP replay (RFC 9449 section 11.1).
		{name: "DPoP replay: the same proof twice",
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.boundToken("alice", victim, nil)
				r := dpopCall(t, h, victim, tok, "GET", h.appURL("/reports"), nil)
				if resp, _ := r.call(t, h); resp.StatusCode != 200 {
					t.Fatalf("legitimate call: %d", resp.StatusCode)
				}
				return r
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: ReasonDPoPReplay},
		{name: "DPoP replay: a used proof after the replay cache let it go",
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.boundToken("alice", victim, nil)
				r := dpopCall(t, h, victim, tok, "GET", h.appURL("/reports"), nil)
				if resp, _ := r.call(t, h); resp.StatusCode != 200 {
					t.Fatalf("legitimate call: %d", resp.StatusCode)
				}
				// Past max_age and the skew, the proof is forgotten and
				// refused as stale instead.
				h.clk.Advance(jose.DefaultDPoPMaxAge + config.DefaultSkew + time.Second)
				return r
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPStale},
		{name: "DPoP replay: a used proof sent with another token of the same key",
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.boundToken("alice", victim, nil)
				r := dpopCall(t, h, victim, tok, "GET", h.appURL("/reports"), nil)
				if resp, _ := r.call(t, h); resp.StatusCode != 200 {
					t.Fatalf("legitimate call: %d", resp.StatusCode)
				}
				r.authz = dpopOf(h.boundToken("alice", victim, nil))
				return r
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPATH},
		{name: "DPoP replay: a stolen token with the thief's proof",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, thief, h.boundToken("alice", victim, nil), "GET", h.appURL("/reports"), nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: ReasonDPoPKeyMismatch},
		{name: "DPoP replay: a bound token stripped to a Bearer one",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.boundToken("alice", victim, nil))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonBearerBound},

		// htu mismatch (RFC 9449 section 4.3, check 9).
		{name: "htu mismatch: another path",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", h.appURL("/admin"), nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPURL},
		{name: "htu mismatch: another host",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", "https://open.example.com/reports", nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPURL},
		{name: "htu mismatch: http instead of https",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", "http://"+h.host+"/reports", nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPURL},
		{name: "htu mismatch: another port",
			prepare: func(t *testing.T, h *harness) apiRequest {
				host, _, _ := strings.Cut(h.host, ":")
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", "https://"+host+":1/reports", nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPURL},
		{name: "htu mismatch: path in another case",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", h.appURL("/Reports"), nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPURL},
		{name: "htu mismatch: dot segments to reach the path",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", h.appURL("/status/../reports"), nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPURL},
		{name: "htu mismatch: user information in the URL",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", "https://alice@"+h.host+"/reports", nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPURL},
		{name: "htu mismatch: a relative URL",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", "/reports", nil)
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPURL},
		{name: "htm mismatch: a GET proof for a PUT",
			prepare: func(t *testing.T, h *harness) apiRequest {
				r := dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", h.appURL("/docs/plan"), nil)
				r.method, r.path = "PUT", "/docs/plan"
				return r
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPMethod},
		{name: "htu as an array naming the right URL",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return dpopCall(t, h, victim, h.boundToken("alice", victim, nil), "GET", "", setClaim("htu", []string{h.appURL("/reports")}))
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: jose.ReasonDPoPMalformed},

		// Stolen certificate thumbprint (RFC 8705 section 3).
		{name: "stolen certificate thumbprint: the thief's certificate",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.certBound("alice", cert, nil)), certs: []string{thiefCert.rfc9440()}}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonMTLSMismatch},
		{name: "stolen certificate thumbprint: the thumbprint sent as the certificate",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.certBound("alice", cert, nil)),
					certs: []string{":" + base64.StdEncoding.EncodeToString(sha256Of(cert.der)) + ":"}}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonMTLSMalformed},
		{name: "stolen certificate thumbprint: the victim's public certificate written by the client",
			untrusted: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.certBound("alice", cert, nil)), certs: []string{cert.rfc9440()}}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonMTLSUntrusted},
		{name: "stolen certificate thumbprint: the victim's certificate beside the thief's",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.certBound("alice", cert, nil)), certs: []string{thiefCert.rfc9440(), cert.rfc9440()}}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonMTLSMalformed},
		{name: "stolen certificate thumbprint: no certificate at all",
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.certBound("alice", cert, nil))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonMTLSMissing},
		{name: "stolen certificate thumbprint: an introspected token with the thief's certificate", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.opaqueToken("alice", func(c map[string]any) {
					c["cnf"] = map[string]string{"x5t#S256": cert.x5t}
				})), certs: []string{thiefCert.rfc9440()}}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonMTLSMismatch},
		{name: "stolen certificate thumbprint: the victim's certificate, the thief's DPoP proof",
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.boundToken("alice", victim, func(c map[string]any) {
					c["cnf"] = map[string]string{"jkt": victim.jkt, "x5t#S256": cert.x5t}
				})
				r := dpopCall(t, h, thief, tok, "GET", h.appURL("/reports"), nil)
				r.certs = []string{cert.rfc9440()}
				return r
			},
			status: 401, scheme: "DPoP", code: "invalid_dpop_proof", reason: ReasonDPoPKeyMismatch},

		// Expired introspection cache (RFC 7662 section 4).
		{name: "expired introspection cache: a revoked token after cache_ttl", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.opaqueToken("alice", nil)
				r := apiRequest{authz: bearerOf(tok)}
				if resp, _ := r.call(t, h); resp.StatusCode != 200 {
					t.Fatalf("legitimate call: %d", resp.StatusCode)
				}
				h.idp.RevokeOpaque(tok)
				h.clk.Advance(30 * time.Second)
				return r
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonInactive},
		{name: "expired introspection cache: a token past its exp inside cache_ttl", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.opaqueToken("alice", func(c map[string]any) { c["exp"] = h.clk.Now().Add(5 * time.Second).Unix() })
				r := apiRequest{authz: bearerOf(tok)}
				if resp, _ := r.call(t, h); resp.StatusCode != 200 {
					t.Fatalf("legitimate call: %d", resp.StatusCode)
				}
				h.clk.Advance(5 * time.Second)
				return r
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonInactive},
		{name: "expired introspection cache: an active answer without exp", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				return apiRequest{authz: bearerOf(h.opaqueToken("alice", func(c map[string]any) { delete(c, "exp") }))}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonMissing},
		{name: "expired introspection cache: a cached answer does not skip the certificate",
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.opaqueToken("alice", func(c map[string]any) { c["cnf"] = map[string]string{"x5t#S256": cert.x5t} })
				if resp, _ := (apiRequest{authz: bearerOf(tok), certs: []string{cert.rfc9440()}}).call(t, h); resp.StatusCode != 200 {
					t.Fatalf("legitimate call: %d", resp.StatusCode)
				}
				return apiRequest{authz: bearerOf(tok), certs: []string{thiefCert.rfc9440()}}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: ReasonMTLSMismatch},
		{name: "expired introspection cache: an inactive answer is not shared with a token one byte longer", introspects: true,
			prepare: func(t *testing.T, h *harness) apiRequest {
				tok := h.opaqueToken("alice", nil)
				if resp, _ := (apiRequest{authz: bearerOf(tok + "x")}).call(t, h); resp.StatusCode != 401 {
					t.Fatalf("unknown token: %d", resp.StatusCode)
				}
				h.idp.RevokeOpaque(tok)
				return apiRequest{authz: bearerOf(tok)}
			},
			status: 401, scheme: "Bearer", code: "invalid_token", reason: oidc.ReasonAccessTokenPrefix + jose.ReasonInactive},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := h
			if tc.untrusted {
				g = hu
			}
			saved := g.t
			g.t = t
			defer func() { g.t = saved }()
			r := tc.prepare(t, g)
			calls := g.idp.Introspections()
			logsBefore := len(g.logs.String())
			resp, body := r.call(t, g)
			wa := resp.Header.Get("WWW-Authenticate")
			logged := g.logs.String()[logsBefore:]
			if resp.StatusCode != tc.status {
				t.Fatalf("%d, want %d: %s\nWWW-Authenticate: %s\nlogs:\n%s", resp.StatusCode, tc.status, body, wa, logged)
			}
			if resp.Header.Get(HeaderUser) != "" || resp.Header.Get(HeaderToken) != "" || resp.Header.Get(HeaderRedirect) != "" {
				t.Fatalf("an attack got an identity or a sign-in redirect: %v", resp.Header)
			}
			if tc.status == 401 {
				if want := wantChallenge(tc.scheme, tc.code, tc.reason); wa != want {
					t.Fatalf("challenge\n  %s\nwant\n  %s\nlogs:\n%s", wa, want, logged)
				}
				if !strings.Contains(body, `"unauthenticated"`) {
					t.Fatalf("body %s", body)
				}
				if !strings.Contains(logged, `"reason":"`+tc.reason+`"`) {
					t.Fatalf("no log line with reason %s:\n%s", tc.reason, logged)
				}
				if !strings.Contains(allMetrics(g), `wicket_bearer_tokens_total{result="`+tc.reason+`"}`) {
					t.Fatalf("%s not counted", tc.reason)
				}
			}
			// An attack that must reach the provider did, and no other.
			if asked := g.idp.Introspections() > calls; asked != tc.introspects {
				t.Fatalf("introspected: %v, want %v", asked, tc.introspects)
			}
			for _, a := range append(append([]string{}, r.authz...), r.proofs...) {
				_, cred, _ := strings.Cut(a, " ")
				if cred == "" {
					cred = a
				}
				if len(cred) > 20 && strings.Contains(logged, cred) {
					t.Fatalf("a credential was logged:\n%s", logged)
				}
			}
		})
	}
	// Every refused proof was refused before it took a place in the
	// replay cache: only the legitimate calls' proofs are remembered.
	if n := h.srv.dpopSeen.len(); n > 3 {
		t.Fatalf("%d proofs remembered, want at most the 3 legitimate ones", n)
	}
}
