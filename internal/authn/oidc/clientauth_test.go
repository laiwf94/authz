package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/keys"
)

// clientRing is a client key ring that rotates daily with an hour of
// overlap, started at the test provider's clock.
func clientRing(t testing.TB, alg keys.Alg, now time.Time) *keys.Ring {
	t.Helper()
	r, err := keys.NewRing(alg, keys.Policy{RotateEvery: 24 * time.Hour, Overlap: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// verifyAssertion checks a client assertion the way a provider does: the
// signature against the published JWK Set, then the claims. It returns
// the kid and the claims.
func verifyAssertion(t testing.TB, jwks []byte, raw, clientID, aud string, now time.Time) (string, assertionClaims) {
	t.Helper()
	set, err := jose.ParseKeySet(jwks)
	if err != nil {
		t.Fatalf("published JWKS %s: %v", jwks, err)
	}
	tok, err := jose.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Header.Typ != "JWT" {
		t.Fatalf("typ %q", tok.Header.Typ)
	}
	var key *jose.Key
	for i := range set.Keys {
		if set.Keys[i].ID == tok.Header.Kid {
			key = &set.Keys[i]
		}
	}
	if key == nil {
		t.Fatalf("assertion signed by %s, which the published set %s lacks", tok.Header.Kid, jwks)
	}
	if err := tok.Verify(*key, []string{tok.Header.Alg}); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}
	var c assertionClaims
	if err := json.Unmarshal(tok.Payload, &c); err != nil {
		t.Fatal(err)
	}
	if c.Iss != clientID || c.Sub != clientID || c.Aud != aud || len(c.JTI) < 32 ||
		c.Iat != now.Unix() || c.Nbf != now.Unix() || c.Exp != now.Add(AssertionLifetime).Unix() {
		t.Fatalf("assertion claims %+v, want iss and sub %q, aud %q at %d", c, clientID, aud, now.Unix())
	}
	return tok.Header.Kid, c
}

func TestPrivateKeyJWT(t *testing.T) {
	for _, alg := range ClientKeyAlgs {
		t.Run(string(alg), func(t *testing.T) {
			op := newOP(t)
			ring := clientRing(t, alg, op.clk.now())
			p := op.provider(t, func(c *Config) { c.ClientAuth, c.ClientSecret, c.ClientKeys = PrivateKeyJWT, "", ring })
			var jtis []string
			op.set(func(op *testOP) {
				op.meta["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic", PrivateKeyJWT}
				op.meta["token_endpoint_auth_signing_alg_values_supported"] = []string{"RS256", "ES256", "EdDSA"}
				op.tokenHandler = func(form url.Values, r *http.Request) (int, any) {
					if form.Get("client_assertion_type") != AssertionType || form.Get("client_id") != "client" {
						return 401, map[string]any{"error": "invalid_client"}
					}
					_, c := verifyAssertion(t, ClientJWKS(op.clk.now(), ring), form.Get("client_assertion"), "client", op.srv.URL+"/token", op.clk.now())
					jtis = append(jtis, c.JTI)
					return 200, map[string]any{"id_token": token(t, "RS256", opKey, testKid, nil, op.claims())}
				}
			})
			for range 2 {
				if _, err := p.Exchange(context.Background(), "c", "v", "n-1"); err != nil {
					t.Fatal(err)
				}
			}
			op.mu.Lock()
			defer op.mu.Unlock()
			if op.lastAuth != "" || op.lastForm.Has("client_secret") {
				t.Fatalf("a secret was sent: %v %q", op.lastForm, op.lastAuth)
			}
			if len(jtis) != 2 || jtis[0] == jtis[1] {
				t.Fatalf("jtis %v: each assertion needs its own", jtis)
			}
		})
	}
}

func TestPrivateKeyJWTIssuerAudience(t *testing.T) {
	op := newOP(t)
	ring := clientRing(t, keys.ES256, op.clk.now())
	p := op.provider(t, func(c *Config) {
		c.ClientAuth, c.ClientSecret, c.ClientKeys, c.AssertionAudience = PrivateKeyJWT, "", ring, AudienceIssuer
	})
	a, err := p.ClientAssertion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	verifyAssertion(t, ClientJWKS(op.clk.now(), ring), a, "client", op.srv.URL, op.clk.now())
	// The issuer needs no discovery.
	op.mu.Lock()
	defer op.mu.Unlock()
	if p.meta != nil {
		t.Fatal("an issuer-audience assertion fetched the metadata")
	}
}

// TestPrivateKeyJWTRotation follows a client key through a rotation: the
// next key is published before it signs, signs once the ring rotates, and
// the retired key stays published for the overlap and is gone after it.
func TestPrivateKeyJWTRotation(t *testing.T) {
	op := newOP(t)
	ring := clientRing(t, keys.ES256, op.clk.now())
	p := op.provider(t, func(c *Config) { c.ClientAuth, c.ClientSecret, c.ClientKeys = PrivateKeyJWT, "", ring })
	aud := op.srv.URL + "/token"
	published := func() string { return string(ClientJWKS(op.clk.now(), ring)) }
	sign := func() string {
		a, err := p.ClientAssertion(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		kid, _ := verifyAssertion(t, ClientJWKS(op.clk.now(), ring), a, "client", aud, op.clk.now())
		return kid
	}
	first, next := ring.Current().ID(), ring.Next().ID()
	if kid := sign(); kid != first {
		t.Fatalf("signed by %s, want the current key %s", kid, first)
	}
	if !strings.Contains(published(), `"`+next+`"`) {
		t.Fatalf("the next key %s is not published before it signs: %s", next, published())
	}

	op.clk.add(24 * time.Hour)
	if !ring.Due(op.clk.now()) {
		t.Fatal("ring not due after a day")
	}
	if err := ring.Rotate(op.clk.now()); err != nil {
		t.Fatal(err)
	}
	if kid := sign(); kid != next {
		t.Fatalf("after rotation signed by %s, want %s", kid, next)
	}
	if !strings.Contains(published(), `"`+first+`"`) {
		t.Fatalf("the retired key %s left the set inside its overlap", first)
	}
	op.clk.add(time.Hour)
	ring.Prune(op.clk.now())
	if strings.Contains(published(), `"`+first+`"`) {
		t.Fatalf("the retired key %s is still published after its overlap: %s", first, published())
	}
	if kid := sign(); kid != next {
		t.Fatalf("signed by %s, want %s", kid, next)
	}
}

func TestPrivateKeyJWTRefusedByDiscovery(t *testing.T) {
	cases := []struct {
		name   string
		meta   map[string]any
		reason string
	}{
		{"method not offered", map[string]any{"token_endpoint_auth_methods_supported": []string{"client_secret_basic"}},
			"does not accept private_key_jwt"},
		{"alg not offered", map[string]any{"token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "PS256"}},
			"does not accept ES256 client assertions"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := newOP(t)
			op.set(func(op *testOP) {
				for k, v := range tc.meta {
					op.meta[k] = v
				}
				op.tokenHandler = func(url.Values, *http.Request) (int, any) {
					t.Error("token endpoint called")
					return 500, nil
				}
			})
			p := op.provider(t, func(c *Config) {
				c.ClientAuth, c.ClientSecret, c.ClientKeys = PrivateKeyJWT, "", clientRing(t, keys.ES256, op.clk.now())
			})
			_, err := p.Exchange(context.Background(), "c", "v", "n-1")
			var oe *Error
			if !errors.As(err, &oe) || oe.Reason != ReasonDiscovery || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("got %v, want %s: %s", err, ReasonDiscovery, tc.reason)
			}
		})
	}
	// The lists don't matter to the shared-secret methods.
	op := newOP(t)
	op.set(func(op *testOP) { op.meta["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic"} })
	if _, err := op.provider(t, nil).Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateKeyJWTIntrospection(t *testing.T) {
	op := newOP(t)
	ring := clientRing(t, keys.RS256, op.clk.now())
	var got url.Values
	intro := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		got = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"active":false}`))
	})
	op.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/introspect" {
			intro(w, r)
			return
		}
		op.serve(w, r)
	})
	p := op.provider(t, func(c *Config) {
		c.ClientAuth, c.ClientSecret, c.ClientKeys = PrivateKeyJWT, "", ring
		c.Introspection.Endpoint = op.srv.URL + "/introspect"
	})
	if _, err := p.introspect(context.Background(), "opaque-token"); err != nil {
		t.Fatal(err)
	}
	if got.Get("client_assertion_type") != AssertionType || got.Has("client_secret") {
		t.Fatalf("introspection form %v", got)
	}
	verifyAssertion(t, ClientJWKS(op.clk.now(), ring), got.Get("client_assertion"), "client", op.srv.URL+"/token", op.clk.now())
}

func TestPrivateKeyJWTConfig(t *testing.T) {
	op := newOP(t)
	now := op.clk.now()
	hs, err := keys.NewRing(keys.HS256, keys.Policy{}, now)
	if err != nil {
		t.Fatal(err)
	}
	es := clientRing(t, keys.ES256, now)
	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"no ring", func(c *Config) { c.ClientAuth, c.ClientSecret = PrivateKeyJWT, "" }, "needs a client key ring"},
		{"secret ring", func(c *Config) { c.ClientAuth, c.ClientSecret, c.ClientKeys = PrivateKeyJWT, "", hs }, "holds HS256 keys"},
		{"secret set", func(c *Config) { c.ClientAuth, c.ClientKeys = PrivateKeyJWT, es }, "never sent with private_key_jwt"},
		{"bad audience", func(c *Config) {
			c.ClientAuth, c.ClientSecret, c.ClientKeys, c.AssertionAudience = PrivateKeyJWT, "", es, "everyone"
		}, `assertion audience "everyone"`},
		{"audience without assertions", func(c *Config) { c.AssertionAudience = AudienceIssuer }, "only used with private_key_jwt"},
		{"unknown method", func(c *Config) { c.ClientAuth = "tls_client_auth" }, "private_key_jwt, none"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{ID: "corp", Issuer: op.srv.URL, ClientID: "client", ClientSecret: "s3cret", RedirectURL: "https://gw.test/callback/corp"}
			tc.mut(&cfg)
			if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// A shared-secret provider can't make an assertion.
	if _, err := op.provider(t, nil).ClientAssertion(context.Background()); err == nil {
		t.Fatal("client_secret_basic made an assertion")
	}
}

func TestClientJWKS(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a, b := clientRing(t, keys.ES256, now), clientRing(t, keys.RS256, now)
	set, err := jose.ParseKeySet(ClientJWKS(now, a, nil, b, a))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 4 {
		t.Fatalf("%d keys, want current and next of two rings", len(set.Keys))
	}
	if got := string(ClientJWKS(now)); got != `{"keys":[]}` {
		t.Fatalf("no rings: %s", got)
	}
}
