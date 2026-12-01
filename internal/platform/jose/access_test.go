package jose

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var atNow = time.Unix(2_000_000_000, 0)

func atClaims() map[string]any {
	return map[string]any{
		"iss": "https://as.example", "aud": "https://api.example", "sub": "alice",
		"client_id": "cli", "jti": "j1", "iat": atNow.Unix() - 10, "exp": atNow.Unix() + 300,
		"scope": "read write",
	}
}

func atExpect() AccessExpect {
	return AccessExpect{Issuer: "https://as.example", Audiences: []string{"https://api.example"},
		Algorithms: []string{"ES256", "RS256"}, Now: atNow, Skew: 30 * time.Second, MaxLifetime: time.Hour}
}

func atKeys(t testing.TB) KeyFunc {
	ks := keySet(t, ecJWK(&p256Key.PublicKey, "P-256", "ec"), rsaJWK(&rsaKey.PublicKey, "rsa", "RS256"))
	return func(kid, alg string) (Key, error) {
		for _, k := range ks.Keys {
			if k.ID == kid && k.Fits(alg) {
				return k, nil
			}
		}
		return Key{}, errors.New("no such key")
	}
}

func atSign(t testing.TB, header map[string]any, claims map[string]any) string {
	if header == nil {
		header = map[string]any{"typ": "at+jwt", "kid": "ec"}
	}
	return sign(t, "ES256", p256Key, header, claims)
}

func TestVerifyAccessTokenValid(t *testing.T) {
	c := atClaims()
	c["aud"] = []string{"https://other.example", "https://api.example"}
	c["auth_time"] = atNow.Unix() - 100
	c["acr"] = "mfa"
	c["scope"] = "read write read"
	a, err := VerifyAccessToken(atSign(t, nil, c), atKeys(t), atExpect())
	if err != nil {
		t.Fatal(err)
	}
	if a.Subject != "alice" || a.ClientID != "cli" || a.JTI != "j1" || a.ACR != "mfa" || a.AuthTime == nil {
		t.Fatalf("claims %+v", a)
	}
	if strings.Join(a.Scopes, ",") != "read,write" || !a.HasScope("write") || a.HasScope("admin") {
		t.Fatalf("scopes %q", a.Scopes)
	}
	if a.Confirmation != nil {
		t.Fatal("bearer token has a confirmation")
	}
	// Both spellings of the media type, in any case; RS256 too.
	for _, typ := range []string{"application/at+jwt", "AT+JWT", "Application/At+Jwt"} {
		if _, err := VerifyAccessToken(atSign(t, map[string]any{"typ": typ, "kid": "ec"}, atClaims()), atKeys(t), atExpect()); err != nil {
			t.Fatalf("typ %q: %v", typ, err)
		}
	}
	rs := sign(t, "RS256", rsaKey, map[string]any{"typ": "at+jwt", "kid": "rsa"}, atClaims())
	if _, err := VerifyAccessToken(rs, atKeys(t), atExpect()); err != nil {
		t.Fatal(err)
	}
	// No scope claim is no scopes; an empty one is an empty list.
	c = atClaims()
	delete(c, "scope")
	if a, err := VerifyAccessToken(atSign(t, nil, c), atKeys(t), atExpect()); err != nil || a.Scopes != nil {
		t.Fatalf("no scope: %v %v", a, err)
	}
	c["scope"] = ""
	if a, err := VerifyAccessToken(atSign(t, nil, c), atKeys(t), atExpect()); err != nil || a.Scopes == nil || len(a.Scopes) != 0 {
		t.Fatalf("empty scope: %v %v", a, err)
	}
}

func TestVerifyAccessTokenConfirmation(t *testing.T) {
	sum := sha256.Sum256([]byte("key"))
	th := enc(sum[:])
	c := atClaims()
	c["cnf"] = map[string]string{"jkt": th}
	a, err := VerifyAccessToken(atSign(t, nil, c), atKeys(t), atExpect())
	if err != nil || a.Confirmation == nil || a.Confirmation.JKT != th {
		t.Fatalf("jkt: %+v %v", a, err)
	}
	c["cnf"] = map[string]string{"x5t#S256": th}
	a, err = VerifyAccessToken(atSign(t, nil, c), atKeys(t), atExpect())
	if err != nil || a.Confirmation == nil || a.Confirmation.X5TS256 != th {
		t.Fatalf("x5t: %+v %v", a, err)
	}
	for name, cnf := range map[string]any{
		"not an object": "abc",
		"empty":         map[string]string{},
		"short jkt":     map[string]string{"jkt": enc(sum[:16])},
		"bad base64":    map[string]string{"x5t#S256": th + "+"},
		"padded":        map[string]string{"jkt": th + "="},
	} {
		c["cnf"] = cnf
		_, err := VerifyAccessToken(atSign(t, nil, c), atKeys(t), atExpect())
		if AccessReason(err) != ReasonMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every way a token can be refused, each with its reason.
func TestVerifyAccessTokenRefusals(t *testing.T) {
	keys := atKeys(t)
	with := func(k string, v any) map[string]any { m := atClaims(); m[k] = v; return m }
	without := func(k string) map[string]any { m := atClaims(); delete(m, k); return m }
	idToken := atClaims()
	idToken["aud"] = "cli"
	idToken["nonce"] = "n"
	cases := []struct {
		name  string
		token string
		want  string
	}{
		{"ID token (typ JWT)", atSign(t, map[string]any{"typ": "JWT", "kid": "ec"}, idToken), ReasonTokenType},
		{"no typ", atSign(t, map[string]any{"kid": "ec"}, atClaims()), ReasonTokenType},
		{"other typ", atSign(t, map[string]any{"typ": "logout+jwt", "kid": "ec"}, atClaims()), ReasonTokenType},
		{"typ with suffix", atSign(t, map[string]any{"typ": "at+jwt;x", "kid": "ec"}, atClaims()), ReasonTokenType},
		{"alg none", sign(t, "none", nil, map[string]any{"typ": "at+jwt", "kid": "ec"}, atClaims()), ReasonAlgorithm},
		// alg confusion: the RSA public key used as an HMAC secret.
		{"HS256 with the public key", sign(t, "HS256", []byte(enc(rsaKey.PublicKey.N.Bytes())), map[string]any{"typ": "at+jwt", "kid": "rsa"}, atClaims()), ReasonAlgorithm},
		{"alg not configured", sign(t, "PS256", rsaKey, map[string]any{"typ": "at+jwt", "kid": "rsa"}, atClaims()), ReasonAlgorithm},
		{"key for another alg", sign(t, "ES256", p256Key, map[string]any{"typ": "at+jwt", "kid": "rsa"}, atClaims()), ReasonUnknownKey},
		{"unknown kid", atSign(t, map[string]any{"typ": "at+jwt", "kid": "nope"}, atClaims()), ReasonUnknownKey},
		{"wrong key", sign(t, "ES256", unusedKey, map[string]any{"typ": "at+jwt", "kid": "ec"}, atClaims()), ReasonSignature},
		{"crit", atSign(t, map[string]any{"typ": "at+jwt", "kid": "ec", "crit": []string{"x"}}, atClaims()), ReasonCritical},
		{"garbage", "a.b", ReasonMalformedToken},
		{"wrong issuer", atSign(t, nil, with("iss", "https://evil.example")), ReasonIssuer},
		{"audience of another API", atSign(t, nil, with("aud", "https://other.example")), ReasonAudience},
		{"audience is the client", atSign(t, nil, with("aud", "cli")), ReasonAudience},
		{"no audience", atSign(t, nil, without("aud")), ReasonAudience},
		{"expired", atSign(t, nil, with("exp", atNow.Unix()-31)), ReasonExpired},
		{"no exp", atSign(t, nil, without("exp")), ReasonMissing},
		{"not yet valid", atSign(t, nil, with("nbf", atNow.Unix()+31)), ReasonNotYet},
		{"no iat", atSign(t, nil, without("iat")), ReasonMissing},
		{"iat in the future", atSign(t, nil, with("iat", atNow.Unix()+31)), ReasonIssuedAt},
		{"auth_time in the future", atSign(t, nil, with("auth_time", atNow.Unix()+31)), ReasonIssuedAt},
		{"too long lived", atSign(t, nil, with("exp", atNow.Unix()+3600)), ReasonLifetime},
		{"no sub", atSign(t, nil, without("sub")), ReasonMissing},
		{"no client_id", atSign(t, nil, without("client_id")), ReasonMissing},
		{"no jti", atSign(t, nil, without("jti")), ReasonMissing},
		{"scope array", atSign(t, nil, with("scope", []string{"read"})), ReasonMalformed},
		{"scope double space", atSign(t, nil, with("scope", "read  write")), ReasonScope},
		{"scope tab", atSign(t, nil, with("scope", "read\twrite")), ReasonScope},
		{"scope quote", atSign(t, nil, with("scope", `re"ad`)), ReasonScope},
		{"scope non-ASCII", atSign(t, nil, with("scope", "lés")), ReasonScope},
		{"exp a string", atSign(t, nil, with("exp", "soon")), ReasonMalformed},
		{"client_id a number", atSign(t, nil, with("client_id", 7)), ReasonMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, err := VerifyAccessToken(c.token, keys, atExpect())
			if err == nil {
				t.Fatalf("accepted: %+v", a)
			}
			if got := AccessReason(err); got != c.want {
				t.Fatalf("reason %q (%v), want %q", got, err, c.want)
			}
		})
	}
	// A KeyFunc's own ClaimError keeps its reason.
	e := atExpect()
	_, err := VerifyAccessToken(atSign(t, nil, atClaims()), func(string, string) (Key, error) {
		return Key{}, claimErr("jwks_unavailable", "down")
	}, e)
	if AccessReason(err) != "jwks_unavailable" {
		t.Fatalf("key error: %v", err)
	}
	// No accepted audience accepts nothing.
	e.Audiences = nil
	if _, err := VerifyAccessToken(atSign(t, nil, atClaims()), keys, e); AccessReason(err) != ReasonAudience {
		t.Fatalf("no audiences: %v", err)
	}
	// Skew: just inside is fine.
	if _, err := VerifyAccessToken(atSign(t, nil, with("exp", atNow.Unix()-29)), keys, atExpect()); err != nil {
		t.Fatalf("within skew: %v", err)
	}
	if AccessReason(nil) != "" {
		t.Fatal("nil error has a reason")
	}
}

// No alg header value reaches the key lookup unless it is allowed.
func TestVerifyAccessTokenNoLookupForRefusedAlg(t *testing.T) {
	looked := 0
	keys := func(string, string) (Key, error) { looked++; return Key{}, errors.New("x") }
	for _, alg := range []string{"none", "HS256", "PS512", "RS256 "} {
		tok := sign(t, "ES256", p256Key, map[string]any{"typ": "at+jwt"}, atClaims())
		parts := strings.SplitN(tok, ".", 2)
		h, _ := json.Marshal(map[string]string{"alg": alg, "typ": "at+jwt"})
		tok = enc(h) + "." + parts[1]
		if _, err := VerifyAccessToken(tok, keys, atExpect()); AccessReason(err) != ReasonAlgorithm {
			t.Fatalf("%q: %v", alg, err)
		}
	}
	if looked != 0 {
		t.Fatalf("%d key lookups", looked)
	}
}

func TestParseScope(t *testing.T) {
	for in, want := range map[string]string{
		"":               "",
		"a":              "a",
		"a b a":          "a,b",
		"read:docs !#$%": "read:docs,!#$%",
		"https://x/y z":  "https://x/y,z",
	} {
		got, err := ParseScope(in)
		if err != nil || strings.Join(got, ",") != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{" a", "a ", "a  b", "a\nb", `a\b`, "\x7f", "é"} {
		if _, err := ParseScope(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	if _, err := ParseScope(strings.Repeat("s ", MaxScopes) + "s"); err == nil {
		t.Error("too many scopes accepted")
	}
	if IsScopeToken("") {
		t.Error("empty scope token")
	}
}

func FuzzVerifyAccessToken(f *testing.F) {
	f.Add(atSign(f, nil, atClaims()))
	c := atClaims()
	c["cnf"] = map[string]string{"jkt": enc(make([]byte, 32))}
	f.Add(atSign(f, nil, c))
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	keys := atKeys(f)
	f.Fuzz(func(t *testing.T, s string) {
		a, err := VerifyAccessToken(s, keys, atExpect())
		if err != nil {
			if AccessReason(err) == "" {
				t.Fatal("error without a reason")
			}
			return
		}
		// Whatever passes was signed by the test key and meets every rule.
		if a.Subject == "" || a.ClientID == "" || a.JTI == "" || !contains(a.Audience, "https://api.example") {
			t.Fatalf("accepted %+v", a)
		}
	})
}

func BenchmarkVerifyAccessTokenES256(b *testing.B) {
	tok := atSign(b, nil, atClaims())
	keys := atKeys(b)
	e := atExpect()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := VerifyAccessToken(tok, keys, e); err != nil {
			b.Fatal(err)
		}
	}
}

// TestCertificateThumbprint: the x5t#S256 of RFC 8705 section 3.1 is the
// unpadded base64url SHA-256 of the DER bytes.
func TestCertificateThumbprint(t *testing.T) {
	// SHA-256("abc"), RFC 6234's first test vector.
	if got := CertificateThumbprint([]byte("abc")); got != "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0" {
		t.Fatal(got)
	}
}
