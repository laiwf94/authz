package jose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	dpopURL   = "https://api.example/docs/plan"
	dpopToken = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln"
)

func dpopATH(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return enc(sum[:])
}

func dpopClaimsOf() map[string]any {
	return map[string]any{"jti": "e1j3V_bKic8-LAEB", "htm": "GET", "htu": dpopURL, "iat": atNow.Unix() - 5,
		"ath": dpopATH(dpopToken)}
}

func dpopExpect() DPoPExpect {
	return DPoPExpect{Method: "GET", URL: dpopURL + "?page=2", AccessToken: dpopToken, Now: atNow, Skew: 5 * time.Second,
		MaxAge: time.Minute}
}

// publicJWKOf is the jwk header of a proof signed with key.
func publicJWKOf(key any) map[string]string {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		crv := map[elliptic.Curve]string{elliptic.P256(): "P-256", elliptic.P384(): "P-384", elliptic.P521(): "P-521"}[k.Curve]
		j := ecJWK(&k.PublicKey, crv, "")
		delete(j, "kid")
		return j
	case *rsa.PrivateKey:
		j := rsaJWK(&k.PublicKey, "", "")
		delete(j, "kid")
		delete(j, "alg")
		return j
	case ed25519.PrivateKey:
		return map[string]string{"kty": "OKP", "crv": "Ed25519", "x": enc(k.Public().(ed25519.PublicKey))}
	}
	panic("key type")
}

// dpopProof signs claims as a client would, with key's public JWK in the
// header; change edits the header first.
func dpopProof(t testing.TB, alg string, key any, change func(h map[string]any), claims map[string]any) string {
	h := map[string]any{"typ": "dpop+jwt", "jwk": publicJWKOf(key)}
	if change != nil {
		change(h)
	}
	return sign(t, alg, key, h, claims)
}

func TestVerifyDPoPProofValid(t *testing.T) {
	for _, c := range []struct {
		alg string
		key any
	}{{"ES256", p256Key}, {"ES384", p384Key}, {"ES512", p521Key}, {"RS256", rsaKey}, {"PS256", rsaKey}, {"EdDSA", edPriv}} {
		p, err := VerifyDPoPProof(dpopProof(t, c.alg, c.key, nil, dpopClaimsOf()), dpopExpect())
		if err != nil {
			t.Fatalf("%s: %v", c.alg, err)
		}
		jwk, _ := json.Marshal(publicJWKOf(c.key))
		if want, _ := JWKThumbprint(jwk); p.JKT != want || len(p.JKT) != 43 {
			t.Fatalf("%s: jkt %q, want %q", c.alg, p.JKT, want)
		}
		if p.JTI != "e1j3V_bKic8-LAEB" || !p.IssuedAt.Equal(atNow.Add(-5*time.Second)) ||
			!p.Expires.Equal(p.IssuedAt.Add(time.Minute+5*time.Second)) {
			t.Fatalf("%s: proof %+v", c.alg, p)
		}
	}
	// The EC thumbprint is the one Thumbprint gives the key.
	p, _ := VerifyDPoPProof(dpopProof(t, "ES256", p256Key, nil, dpopClaimsOf()), dpopExpect())
	if p.JKT != Thumbprint(&p256Key.PublicKey) {
		t.Fatalf("jkt %q, Thumbprint %q", p.JKT, Thumbprint(&p256Key.PublicKey))
	}
	// typ in any case; a nonce the server accepts; no ath expected
	// without a token; a fragment and the default port do not matter.
	c := dpopClaimsOf()
	c["nonce"] = "n-1"
	c["htu"] = "HTTPS://API.example:443/docs/plan#top"
	e := dpopExpect()
	e.Nonce = func(n string) bool { return n == "n-1" }
	if _, err := VerifyDPoPProof(dpopProof(t, "ES256", p256Key, func(h map[string]any) { h["typ"] = "DPoP+JWT" }, c), e); err != nil {
		t.Fatal(err)
	}
	c = dpopClaimsOf()
	delete(c, "ath")
	e = dpopExpect()
	e.AccessToken = ""
	if _, err := VerifyDPoPProof(dpopProof(t, "ES256", p256Key, nil, c), e); err != nil {
		t.Fatal(err)
	}
	// Max age 0 is the default, a minute; the skew counts on both sides.
	e = dpopExpect()
	e.MaxAge = 0
	c = dpopClaimsOf()
	c["iat"] = atNow.Unix() - 64
	if _, err := VerifyDPoPProof(dpopProof(t, "ES256", p256Key, nil, c), e); err != nil {
		t.Fatal(err)
	}
	c["iat"] = atNow.Unix() + 4
	if _, err := VerifyDPoPProof(dpopProof(t, "ES256", p256Key, nil, c), e); err != nil {
		t.Fatal(err)
	}
}

// TestJWKThumbprintVectors: the examples of RFC 7638 section 3.1 and
// RFC 9449 section 6.1.
func TestJWKThumbprintVectors(t *testing.T) {
	for _, c := range []struct{ jwk, want string }{
		{`{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`,
			"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"},
		{`{"kty":"EC","x":"l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs","y":"9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA","crv":"P-256"}`,
			"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"},
	} {
		if got, err := JWKThumbprint(json.RawMessage(c.jwk)); err != nil || got != c.want {
			t.Fatalf("%s: %q %v, want %q", c.jwk[:20], got, err, c.want)
		}
	}
	for _, bad := range []string{`{"kty":"oct","k":"c2VjcmV0"}`, `[]`, `{"kty":1}`} {
		if _, err := JWKThumbprint(json.RawMessage(bad)); err == nil {
			t.Fatalf("%s: thumbprint", bad)
		}
	}
}

// TestVerifyDPoPProofRefusals: one case per check of RFC 9449 section
// 4.3, each with its exact reason.
func TestVerifyDPoPProofRefusals(t *testing.T) {
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	smallRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	with := func(k string, v any) map[string]any {
		c := dpopClaimsOf()
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	es := func(change func(h map[string]any), claims map[string]any) string {
		return dpopProof(t, "ES256", p256Key, change, claims)
	}
	header := func(k string, v any) func(map[string]any) {
		return func(h map[string]any) {
			if v == nil {
				delete(h, k)
			} else {
				h[k] = v
			}
		}
	}
	withNonce := func(e *DPoPExpect) { e.Nonce = func(n string) bool { return n == "current" } }
	cases := []struct {
		name   string
		proof  string
		expect func(*DPoPExpect)
		reason string
	}{
		{"not a JWS", "abc", nil, ReasonDPoPMalformed},
		{"empty", "", nil, ReasonDPoPMalformed},
		{"critical header", es(header("crit", []string{"exp"}), dpopClaimsOf()), nil, ReasonDPoPMalformed},
		{"claims not an object", sign(t, "ES256", p256Key, map[string]any{"typ": "dpop+jwt", "jwk": publicJWKOf(p256Key)}, "x"), nil, ReasonDPoPMalformed},
		{"no jti", es(nil, with("jti", nil)), nil, ReasonDPoPMalformed},
		{"long jti", es(nil, with("jti", strings.Repeat("j", MaxDPoPJTI+1))), nil, ReasonDPoPMalformed},
		{"no htm", es(nil, with("htm", nil)), nil, ReasonDPoPMalformed},
		{"no htu", es(nil, with("htu", nil)), nil, ReasonDPoPMalformed},
		{"no iat", es(nil, with("iat", nil)), nil, ReasonDPoPMalformed},
		{"iat a string", es(nil, with("iat", "now")), nil, ReasonDPoPMalformed},
		{"htm a number", es(nil, with("htm", 1)), nil, ReasonDPoPMalformed},
		{"no typ", es(header("typ", nil), dpopClaimsOf()), nil, ReasonDPoPType},
		{"an access token", es(header("typ", "at+jwt"), dpopClaimsOf()), nil, ReasonDPoPType},
		{"a JWT", es(header("typ", "JWT"), dpopClaimsOf()), nil, ReasonDPoPType},
		{"alg none", sign(t, "none", nil, map[string]any{"typ": "dpop+jwt", "jwk": publicJWKOf(p256Key)}, dpopClaimsOf()), nil, ReasonDPoPAlgorithm},
		{"HS256 keyed with the public key", sign(t, "HS256", []byte(publicJWKOf(p256Key)["x"]),
			map[string]any{"typ": "dpop+jwt", "jwk": publicJWKOf(p256Key)}, dpopClaimsOf()), nil, ReasonDPoPAlgorithm},
		{"alg the server does not accept", dpopProof(t, "RS256", rsaKey, nil, dpopClaimsOf()),
			func(e *DPoPExpect) { e.Algorithms = []string{"ES256"} }, ReasonDPoPAlgorithm},
		{"no jwk", es(header("jwk", nil), dpopClaimsOf()), nil, ReasonDPoPKey},
		{"jwk null", es(func(h map[string]any) { h["jwk"] = nil }, dpopClaimsOf()), nil, ReasonDPoPKey},
		{"private jwk", es(func(h map[string]any) {
			j := publicJWKOf(p256Key)
			d, _ := p256Key.Bytes()
			j["d"] = enc(d)
			h["jwk"] = j
		}, dpopClaimsOf()), nil, ReasonDPoPKey},
		{"symmetric jwk", es(header("jwk", map[string]string{"kty": "oct", "k": "c2VjcmV0"}), dpopClaimsOf()), nil, ReasonDPoPKey},
		{"encryption jwk", es(func(h map[string]any) {
			j := publicJWKOf(p256Key)
			j["use"] = "enc"
			h["jwk"] = j
		}, dpopClaimsOf()), nil, ReasonDPoPKey},
		{"short RSA jwk", dpopProof(t, "RS256", smallRSA, nil, dpopClaimsOf()), nil, ReasonDPoPKey},
		{"jwk for another alg", es(func(h map[string]any) {
			j := publicJWKOf(p256Key)
			j["alg"] = "ES384"
			h["jwk"] = j
		}, dpopClaimsOf()), nil, ReasonDPoPKey},
		{"P-384 jwk for ES256", es(header("jwk", publicJWKOf(p384Key)), dpopClaimsOf()), nil, ReasonDPoPKey},
		{"jwk not on the curve", es(func(h map[string]any) {
			j := publicJWKOf(p256Key)
			j["y"] = j["x"]
			h["jwk"] = j
		}, dpopClaimsOf()), nil, ReasonDPoPKey},
		{"signed by another key", es(header("jwk", publicJWKOf(other)), dpopClaimsOf()), nil, ReasonDPoPSignature},
		{"another method", es(nil, with("htm", "POST")), nil, ReasonDPoPMethod},
		{"method in lower case", es(nil, with("htm", "get")), nil, ReasonDPoPMethod},
		{"another path", es(nil, with("htu", "https://api.example/docs/other")), nil, ReasonDPoPURL},
		{"another host", es(nil, with("htu", "https://evil.example/docs/plan")), nil, ReasonDPoPURL},
		{"plain http", es(nil, with("htu", "http://api.example/docs/plan")), nil, ReasonDPoPURL},
		{"another port", es(nil, with("htu", "https://api.example:8443/docs/plan")), nil, ReasonDPoPURL},
		{"relative htu", es(nil, with("htu", "/docs/plan")), nil, ReasonDPoPURL},
		{"htu with user information", es(nil, with("htu", "https://alice@api.example/docs/plan")), nil, ReasonDPoPURL},
		{"request URL unknown", es(nil, dpopClaimsOf()), func(e *DPoPExpect) { e.URL = "" }, ReasonDPoPURL},
		{"issued in the future", es(nil, with("iat", atNow.Unix()+6)), nil, ReasonDPoPStale},
		{"too old", es(nil, with("iat", atNow.Unix()-66)), nil, ReasonDPoPStale},
		{"no ath", es(nil, with("ath", nil)), nil, ReasonDPoPATH},
		{"another token's ath", es(nil, with("ath", dpopATH(dpopToken+"x"))), nil, ReasonDPoPATH},
		{"ath of the token, unhashed", es(nil, with("ath", dpopToken)), nil, ReasonDPoPATH},
		{"no nonce", es(nil, dpopClaimsOf()), withNonce, ReasonDPoPNonceMissing},
		{"empty nonce", es(nil, with("nonce", "")), withNonce, ReasonDPoPNonceMissing},
		{"old nonce", es(nil, with("nonce", "previous")), withNonce, ReasonDPoPNonceStale},
	}
	for _, c := range cases {
		e := dpopExpect()
		if c.expect != nil {
			c.expect(&e)
		}
		p, err := VerifyDPoPProof(c.proof, e)
		if err == nil {
			t.Errorf("%s: accepted %+v", c.name, p)
			continue
		}
		if got := DPoPReason(err); got != c.reason {
			t.Errorf("%s: %s (%v), want %s", c.name, got, err, c.reason)
		}
		if !IsDPoPReason(DPoPReason(err)) {
			t.Errorf("%s: %s is not a DPoP reason", c.name, DPoPReason(err))
		}
	}
	if DPoPReason(nil) != "" || DPoPReason(ErrMalformed) != ReasonDPoPMalformed ||
		!IsDPoPNonceReason(ReasonDPoPNonceStale) || IsDPoPNonceReason(ReasonDPoPStale) {
		t.Fatal("reason helpers")
	}
}

func TestNormalizeHTU(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"https://api.example/docs", "https://api.example/docs"},
		{"HTTPS://API.Example/docs", "https://api.example/docs"},
		{"https://api.example", "https://api.example/"},
		{"https://api.example:443/a?x=1#f", "https://api.example/a"},
		{"http://api.example:80/a", "http://api.example/a"},
		{"http://api.example:443/a", "http://api.example:443/a"},
		{"https://api.example:8443/a", "https://api.example:8443/a"},
		{"https://[::1]/a", "https://[::1]/a"},
		{"https://[::1]:8443/a", "https://[::1]:8443/a"},
		{"https://api.example/%7Ealice/%2f", "https://api.example/~alice/%2F"},
		{"https://api.example/a%2Db", "https://api.example/a-b"},
		{"https://api.example/caf%c3%a9", "https://api.example/caf%C3%A9"},
		{"https://api.example/A", "https://api.example/A"},
	} {
		if got, ok := NormalizeHTU(c.in); !ok || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.in, got, ok, c.want)
		}
	}
	for _, bad := range []string{"", "/a", "ftp://api.example/a", "https://u:p@api.example/", "mailto:a@b", "https://:443/", "https://api.example/%zz", "https:opaque"} {
		if got, ok := NormalizeHTU(bad); ok {
			t.Errorf("%s: accepted as %q", bad, got)
		}
	}
	if s, ok := normalizePercent("/a%2"); ok {
		t.Fatalf("truncated escape: %q", s)
	}
}

// FuzzVerifyDPoPProof: whatever the proof, method and URL, verification
// never panics, and an accepted proof names this request, a thumbprint
// and a jti.
func FuzzVerifyDPoPProof(f *testing.F) {
	f.Add(dpopProof(f, "ES256", p256Key, nil, dpopClaimsOf()), "GET", dpopURL)
	f.Add(dpopProof(f, "EdDSA", edPriv, nil, dpopClaimsOf()), "GET", dpopURL+"?q")
	f.Add("e30.e30.e30", "POST", "https://a/")
	f.Fuzz(func(t *testing.T, proof, method, u string) {
		e := dpopExpect()
		e.Method, e.URL = method, u
		p, err := VerifyDPoPProof(proof, e)
		if err != nil {
			if !IsDPoPReason(DPoPReason(err)) {
				t.Fatalf("reason %q", DPoPReason(err))
			}
			return
		}
		if len(p.JKT) != 43 || p.JTI == "" || len(p.JTI) > MaxDPoPJTI || method == "" {
			t.Fatalf("accepted %+v for %q %q", p, method, u)
		}
		if _, ok := NormalizeHTU(u); !ok {
			t.Fatalf("accepted for URL %q", u)
		}
	})
}

func BenchmarkVerifyDPoPProofES256(b *testing.B) {
	proof := dpopProof(b, "ES256", p256Key, nil, dpopClaimsOf())
	e := dpopExpect()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := VerifyDPoPProof(proof, e); err != nil {
			b.Fatal(err)
		}
	}
}
