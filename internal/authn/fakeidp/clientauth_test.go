package fakeidp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/keys"
)

// keyedFixture is an IdP with a private_key_jwt client "svc" whose keys
// are a ring published by a JWKS server, a secret client "app", and a
// clock the test moves.
type keyedFixture struct {
	idp     *IdP
	srv     *httptest.Server
	clk     *clock
	ring    *keys.Ring
	fetches atomic.Int32
}

func newKeyedFixture(t *testing.T) *keyedFixture {
	t.Helper()
	f := &keyedFixture{clk: &clock{t: time.Unix(1_800_000_000, 0)}}
	var err error
	if f.ring, err = keys.NewRing(keys.ES256, keys.Policy{}, f.clk.Now()); err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		w.Write(keys.JWKS(f.clk.Now(), f.ring))
	}))
	t.Cleanup(jwks.Close)
	f.srv = httptest.NewUnstartedServer(nil)
	iss := "http://" + f.srv.Listener.Addr().String()
	f.idp, err = New(Config{Issuer: iss, Now: f.clk.Now, Clients: []Client{
		{ID: "svc", JWKSURI: jwks.URL, Scopes: []string{"read"}},
		{ID: "app", Secret: "pw"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Config.Handler = f.idp
	f.srv.Start()
	t.Cleanup(f.srv.Close)
	return f
}

// assertion signs claims with k, changed by change.
func (f *keyedFixture) assertion(t *testing.T, k *keys.Key, change func(h, c map[string]any)) string {
	t.Helper()
	now := f.clk.Now().Unix()
	h := map[string]any{"alg": string(k.Alg()), "kid": k.ID(), "typ": "JWT"}
	c := map[string]any{"iss": "svc", "sub": "svc", "aud": f.idp.cfg.Issuer + "/token", "jti": randomString(),
		"iat": now, "exp": now + 60}
	if change != nil {
		change(h, c)
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sig, err := k.Sign([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestClientAssertionAccepted(t *testing.T) {
	f := newKeyedFixture(t)
	ctx := context.Background()
	for _, aud := range []any{f.idp.cfg.Issuer + "/token", f.idp.cfg.Issuer, []string{"https://elsewhere", f.idp.cfg.Issuer}} {
		a := f.assertion(t, f.ring.Current(), func(_, c map[string]any) { c["aud"] = aud })
		if id, err := f.idp.assertionClient(ctx, "svc", AssertionType, a); err != nil || id != "svc" {
			t.Fatalf("aud %v: %q %v", aud, id, err)
		}
	}
	if n := f.fetches.Load(); n != 1 {
		t.Fatalf("%d key fetches, want 1 (cached)", n)
	}
	// The next key was in the fetched set; the one after it is not, so a
	// second rotation signs with a kid the cached set lacks.
	for range 2 {
		if err := f.ring.Rotate(f.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.idp.assertionClient(ctx, "", AssertionType, f.assertion(t, f.ring.Current(), nil)); err != nil {
		t.Fatal(err)
	}
	if n, m := f.fetches.Load(), f.idp.ClientKeyFetches(); n != 2 || m != 2 {
		t.Fatalf("%d/%d key fetches, want 2", n, m)
	}
	if n := f.idp.ClientAssertions(); n != 4 {
		t.Fatalf("%d assertions, want 4", n)
	}

	// Over HTTP: the client credentials grant with an assertion.
	form := url.Values{"grant_type": {ClientCredentialsGrant}, "scope": {"read"}, "client_id": {"svc"}, "resource": {"https://api.example"},
		"client_assertion_type": {AssertionType}, "client_assertion": {f.assertion(t, f.ring.Current(), nil)}}
	resp, err := http.PostForm(f.srv.URL+"/token", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("client credentials with an assertion: %d", resp.StatusCode)
	}
}

// TestClientAssertionRefused lists the assertions a provider must refuse,
// each with its reason.
func TestClientAssertionRefused(t *testing.T) {
	f := newKeyedFixture(t)
	other, _ := keys.Generate(keys.ES256, f.clk.Now())
	now := f.clk.Now().Unix()
	used := f.assertion(t, f.ring.Current(), func(_, c map[string]any) { c["jti"] = "once" })
	if _, err := f.idp.assertionClient(context.Background(), "svc", AssertionType, used); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, clientID, typ, raw, reason string
	}{
		{"wrong type", "svc", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer", f.assertion(t, f.ring.Current(), nil), "client_assertion_type"},
		{"not a JWT", "svc", AssertionType, "abc", "malformed"},
		{"replayed", "svc", AssertionType, used, `jti "once" was already used`},
		{"another client's id", "app", AssertionType, f.assertion(t, f.ring.Current(), nil), "must name one client"},
		{"sub differs", "svc", AssertionType, f.assertion(t, f.ring.Current(), func(_, c map[string]any) { c["sub"] = "alice" }), "must name one client"},
		{"secret client", "app", AssertionType, f.assertion(t, f.ring.Current(), func(_, c map[string]any) { c["iss"], c["sub"] = "app", "app" }), "does not use private_key_jwt"},
		{"other audience", "svc", AssertionType, f.assertion(t, f.ring.Current(), func(_, c map[string]any) { c["aud"] = "https://other.example/token" }), "names neither"},
		{"expired", "svc", AssertionType, f.assertion(t, f.ring.Current(), func(_, c map[string]any) { c["exp"] = now }), "expired"},
		{"long lived", "svc", AssertionType, f.assertion(t, f.ring.Current(), func(_, c map[string]any) { c["exp"] = now + 3600 }), "more than"},
		{"from the future", "svc", AssertionType, f.assertion(t, f.ring.Current(), func(_, c map[string]any) { c["iat"] = now + 300 }), "iat is in the future"},
		{"no jti", "svc", AssertionType, f.assertion(t, f.ring.Current(), func(_, c map[string]any) { delete(c, "jti") }), "no jti"},
		{"unknown key", "svc", AssertionType, f.assertion(t, other, nil), "no key"},
		{"key swapped", "svc", AssertionType, f.assertion(t, other, func(h, _ map[string]any) { h["kid"] = f.ring.Current().ID() }), "signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.idp.assertionClient(context.Background(), tc.clientID, tc.typ, tc.raw)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("got %v, want %q", err, tc.reason)
			}
		})
	}

	// Over HTTP: a secret for a private_key_jwt client, and an assertion
	// alongside a secret, are refused.
	for _, form := range []url.Values{
		{"grant_type": {ClientCredentialsGrant}, "scope": {"read"}, "client_id": {"svc"}, "client_secret": {""}, "resource": {"https://api.example"}},
		{"grant_type": {ClientCredentialsGrant}, "scope": {"read"}, "client_id": {"svc"}, "client_secret": {""}, "resource": {"https://api.example"},
			"client_assertion_type": {AssertionType}, "client_assertion": {f.assertion(t, f.ring.Current(), nil)}},
	} {
		resp, err := http.PostForm(f.srv.URL+"/token", form)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%v: status %d, want 401", form, resp.StatusCode)
		}
	}
}
