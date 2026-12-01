package devlogin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/platform/jose"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type idpFixture struct {
	idp *fakeidp.IdP
	srv *httptest.Server
	clk *clock
}

// newIdP runs fakeidp over TLS with a public client "cli" registered for
// loopback redirects and a confidential client "conf".
func newIdP(t *testing.T) *idpFixture {
	t.Helper()
	clk := &clock{t: time.Now()}
	srv := httptest.NewUnstartedServer(nil)
	idp, err := fakeidp.New(fakeidp.Config{Issuer: "https://" + srv.Listener.Addr().String(), Now: clk.Now, Clients: []fakeidp.Client{
		{ID: "cli", RedirectURIs: []string{"http://127.0.0.1/callback"}},
		{ID: "conf", Secret: "s3cret", RedirectURIs: []string{"http://127.0.0.1/callback"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = idp
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &idpFixture{idp: idp, srv: srv, clk: clk}
}

func (f *idpFixture) config(client string) Config {
	cfg := Config{Issuer: f.idp.Issuer(), ClientID: client, HTTPClient: f.srv.Client(), Now: f.clk.Now,
		Sleep: func(context.Context, time.Duration) error { return nil }}
	if client == "conf" {
		cfg.ClientSecret = "s3cret"
	}
	return cfg
}

func (f *idpFixture) client(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// browser stands for the person in the browser: it signs in at the
// authorization URL and follows the redirect back to the loopback
// listener.
func (f *idpFixture) browser(t *testing.T, user, pass string) func(string) error {
	return func(authURL string) error {
		u, err := url.Parse(authURL)
		if err != nil {
			return err
		}
		form := u.Query()
		form.Set("username", user)
		form.Set("password", pass)
		c := f.srv.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := c.PostForm(f.idp.Issuer()+"/authorize", form)
		if err != nil {
			return err
		}
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if loc == "" {
			t.Errorf("authorize answered %d without a redirect", resp.StatusCode)
			return errors.New("no redirect")
		}
		_, status := get(t, loc)
		if status != 200 {
			t.Errorf("callback answered %d", status)
		}
		return nil
	}
}

func get(t *testing.T, u string) (string, int) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b), resp.StatusCode
}

func TestLoopbackLoginRefreshRevoke(t *testing.T) {
	for _, client := range []string{"cli", "conf"} {
		t.Run(client, func(t *testing.T) {
			f := newIdP(t)
			c := f.client(t, f.config(client))
			if !c.SupportsDevice() || !c.SupportsLoopback() || c.Metadata().RevocationEndpoint == "" {
				t.Fatal("fakeidp metadata")
			}
			var shown string
			tok, err := c.LoginLoopback(context.Background(), LoopbackOptions{Show: func(u string) { shown = u },
				Open: f.browser(t, "alice", "alice-pass")})
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(shown)
			q := u.Query()
			if !regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]+/callback$`).MatchString(q.Get("redirect_uri")) ||
				q.Get("code_challenge_method") != "S256" || q.Get("scope") != DefaultScope || q.Get("client_id") != client {
				t.Fatalf("authorization request: %s", shown)
			}
			if tok.Subject != "alice" || tok.Email != "alice@example.org" || tok.RefreshToken == "" || tok.IDToken == "" ||
				tok.Issuer != f.idp.Issuer() || tok.ClientID != client || tok.TokenType != "Bearer" ||
				!tok.Expiry.Equal(f.clk.Now().Add(5*time.Minute)) {
				t.Fatalf("token: %+v", tok.Subject)
			}
			if !tok.Valid(f.clk.Now(), time.Minute) || tok.Valid(f.clk.Now(), 5*time.Minute) {
				t.Fatal("Valid")
			}
			if !f.idp.AccessTokenActive(tok.AccessToken) {
				t.Fatal("access token not active at the provider")
			}

			tok.ClientSecretEnv, tok.CAFile = "VAR", "/ca.pem"
			f.clk.Add(4 * time.Minute)
			nt, err := c.Refresh(context.Background(), tok)
			if err != nil {
				t.Fatal(err)
			}
			if nt.AccessToken == tok.AccessToken || nt.RefreshToken == tok.RefreshToken || nt.Subject != "alice" ||
				nt.ClientSecretEnv != "VAR" || nt.CAFile != "/ca.pem" || !nt.Expiry.After(tok.Expiry) {
				t.Fatal("refresh did not rotate or lost the login's settings")
			}
			// The old refresh token was rotated away.
			if _, err := c.Refresh(context.Background(), tok); !errors.Is(err, ErrRefreshRefused) {
				t.Fatalf("reused refresh token: %v", err)
			}
			revoked, err := c.Revoke(context.Background(), nt)
			if err != nil || !revoked || f.idp.Revocations() != 2 || f.idp.AccessTokenActive(nt.AccessToken) {
				t.Fatalf("revoke: %v %v %d", revoked, err, f.idp.Revocations())
			}
			if _, err := c.Refresh(context.Background(), nt); !errors.Is(err, ErrRefreshRefused) {
				t.Fatalf("revoked refresh token: %v", err)
			}
		})
	}
}

// callbackURL reads the redirect URI out of an authorization URL.
func callbackURL(authURL string, q url.Values) string {
	u, _ := url.Parse(authURL)
	r := u.Query().Get("redirect_uri")
	if q.Get("state") == "*" {
		q.Set("state", u.Query().Get("state"))
	}
	return r + "?" + q.Encode()
}

func TestLoopbackCallbackRefusals(t *testing.T) {
	f := newIdP(t)
	c := f.client(t, f.config("cli"))
	real := f.browser(t, "bob", "bob-pass")
	tok, err := c.LoginLoopback(context.Background(), LoopbackOptions{Open: func(authURL string) error {
		// A forged redirect (another state), a response from another
		// provider, a POST and another path are refused, and the login
		// waits on for the real answer.
		for _, q := range []url.Values{
			{"state": {"forged"}, "code": {"x"}},
			{"state": {"*"}, "code": {"x"}, "iss": {"https://evil.example"}},
			{"state": {"*"}, "code": {"x"}, "iss": {f.idp.Issuer(), f.idp.Issuer()}},
		} {
			if body, status := get(t, callbackURL(authURL, q)); status != 400 || !strings.Contains(body, "not accepted") {
				t.Errorf("%v: %d", q, status)
			}
		}
		u, _ := url.Parse(callbackURL(authURL, url.Values{}))
		if resp, err := http.Post(u.String(), "text/plain", nil); err != nil || resp.StatusCode != 404 {
			t.Error("POST to the callback")
		}
		u.Path = "/other"
		if _, status := get(t, u.String()); status != 404 {
			t.Error("another path")
		}
		return real(authURL)
	}})
	if err != nil || tok.Subject != "bob" {
		t.Fatalf("login after refused callbacks: %v", err)
	}
}

func TestLoopbackErrors(t *testing.T) {
	f := newIdP(t)
	c := f.client(t, f.config("cli"))

	// The provider redirects back an error; a second answer is refused.
	_, err := c.LoginLoopback(context.Background(), LoopbackOptions{Open: func(authURL string) error {
		q := url.Values{"state": {"*"}, "error": {"access_denied"}, "error_description": {"no\nthanks"}, "iss": {f.idp.Issuer()}}
		if body, status := get(t, callbackURL(authURL, q)); status != 200 || !strings.Contains(body, "Sign-in failed") {
			t.Errorf("error page: %d", status)
		}
		q = url.Values{"state": {"*"}, "code": {"x"}}
		if _, status := get(t, callbackURL(authURL, q)); status != 409 {
			t.Errorf("second answer: %d", status)
		}
		return nil
	}})
	var oe *Error
	if !errors.As(err, &oe) || oe.Code != "access_denied" || oe.Description != "no?thanks" || !strings.Contains(err.Error(), "access_denied: no?thanks") {
		t.Fatalf("error redirect: %v", err)
	}

	// A response without a code.
	_, err = c.LoginLoopback(context.Background(), LoopbackOptions{Open: func(authURL string) error {
		get(t, callbackURL(authURL, url.Values{"state": {"*"}}))
		return nil
	}})
	if err == nil || !strings.Contains(err.Error(), "no usable code") {
		t.Fatalf("no code: %v", err)
	}

	// A code the provider doesn't know.
	_, err = c.LoginLoopback(context.Background(), LoopbackOptions{Open: func(authURL string) error {
		get(t, callbackURL(authURL, url.Values{"state": {"*"}, "code": {"bogus"}}))
		return nil
	}})
	if !errors.As(err, &oe) || oe.Code != "invalid_grant" {
		t.Fatalf("bad code: %v", err)
	}

	// Nobody answers.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.LoginLoopback(ctx, LoopbackOptions{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
	if _, err := c.LoginLoopback(context.Background(), LoopbackOptions{Port: 70000}); err == nil {
		t.Fatal("port out of range")
	}
	// A port in use.
	busy := httptest.NewServer(http.NotFoundHandler())
	defer busy.Close()
	port := busy.Listener.Addr().(interface{ String() string }).String()
	var n int
	for _, ch := range port[strings.LastIndex(port, ":")+1:] {
		n = n*10 + int(ch-'0')
	}
	if _, err := c.LoginLoopback(context.Background(), LoopbackOptions{Port: n}); err == nil || !strings.Contains(err.Error(), "listener") {
		t.Fatalf("busy port: %v", err)
	}
}

// deviceSleep approves the pending request as the person would, on the
// given poll, and moves the clock on by each wait.
func (f *idpFixture) deviceSleep(t *testing.T, approveOn int, action string, waits *[]time.Duration, step func(time.Duration) time.Duration) func(context.Context, time.Duration) error {
	n := 0
	return func(_ context.Context, d time.Duration) error {
		n++
		*waits = append(*waits, d)
		if n == approveOn {
			codes := f.idp.DevicePolls()
			if len(codes) != 1 {
				t.Errorf("open device requests: %v", codes)
				return errors.New("no request")
			}
			c := f.srv.Client()
			resp, err := c.PostForm(f.idp.Issuer()+"/device", url.Values{"user_code": {codes[0]}, "username": {"carol"},
				"password": {"carol-pass"}, "action": {action}})
			if err != nil || resp.StatusCode != 200 {
				t.Errorf("approving: %v", err)
			}
			resp.Body.Close()
		}
		f.clk.Add(step(d))
		return nil
	}
}

func TestDeviceLogin(t *testing.T) {
	f := newIdP(t)
	var waits []time.Duration
	cfg := f.config("cli")
	// The second wait is cut to a second, so the provider says
	// slow_down and every later wait is five seconds longer.
	cfg.Sleep = f.deviceSleep(t, 3, "approve", &waits, func(d time.Duration) time.Duration {
		if len(waits) == 2 {
			return time.Second
		}
		return d
	})
	c := f.client(t, cfg)
	var dc DeviceCode
	tok, err := c.LoginDevice(context.Background(), func(d DeviceCode) { dc = d })
	if err != nil {
		t.Fatal(err)
	}
	if tok.Subject != "carol" || tok.RefreshToken == "" || dc.VerificationURI != f.idp.Issuer()+"/device" ||
		!strings.HasSuffix(dc.VerificationURIComplete, dc.UserCode) || dc.ExpiresIn != 10*time.Minute {
		t.Fatalf("device login: %+v", dc)
	}
	want := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
	for k := range want {
		if waits[k] != want[k] {
			t.Fatalf("waits %v, want %v", waits, want)
		}
	}
}

func TestDeviceDeniedExpiredCancelled(t *testing.T) {
	f := newIdP(t)
	var waits []time.Duration
	cfg := f.config("cli")
	cfg.Sleep = f.deviceSleep(t, 1, "deny", &waits, func(d time.Duration) time.Duration { return d })
	if _, err := f.client(t, cfg).LoginDevice(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("denied: %v", err)
	}

	// The clock passes the code's lifetime: the client gives up itself.
	cfg.Sleep = func(context.Context, time.Duration) error { f.clk.Add(11 * time.Minute); return nil }
	if _, err := f.client(t, cfg).LoginDevice(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired: %v", err)
	}

	cfg.Sleep = sleep
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.client(t, cfg).LoginDevice(ctx, nil); err == nil {
		t.Fatal("cancelled")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := sleep(ctx, time.Hour); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err := sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
}

// provider is a scripted OpenID provider for the answers fakeidp never
// gives: each handler can be replaced by a test.
type provider struct {
	srv    *httptest.Server
	signer *jose.Signer
	other  *jose.Signer
	mu     sync.Mutex
	meta   map[string]any
	token  func(w http.ResponseWriter, r *http.Request)
	device func(w http.ResponseWriter, r *http.Request)
	revoke func(w http.ResponseWriter, r *http.Request)
	jwks   func(w http.ResponseWriter, r *http.Request)
	forms  []url.Values
}

func newSigner(t *testing.T) *jose.Signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := jose.NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newProvider(t *testing.T) *provider {
	p := &provider{signer: newSigner(t), other: newSigner(t)}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		p.forms = append(p.forms, r.PostForm)
		p.mu.Unlock()
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(p.meta)
		case "/jwks":
			if p.jwks != nil {
				p.jwks(w, r)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{jose.PublicJWK(p.signer.Public(), p.signer.KeyID())}})
		case "/token":
			p.token(w, r)
		case "/device":
			if p.device == nil {
				answer(400, map[string]any{"error": "unauthorized_client"})(w, r)
				return
			}
			p.device(w, r)
		case "/revoke":
			p.revoke(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	// The refused certificate and aborted answers are meant; keep their
	// log lines out of the test output.
	p.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	p.srv.StartTLS()
	t.Cleanup(p.srv.Close)
	iss := p.srv.URL
	p.meta = map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
		"jwks_uri": iss + "/jwks", "device_authorization_endpoint": iss + "/device", "revocation_endpoint": iss + "/revoke"}
	return p
}

// config waits on a clock of its own, so a device login that retries
// until its code expires ends at once.
func (p *provider) config() Config {
	clk := &clock{t: time.Now()}
	return Config{Issuer: p.srv.URL, ClientID: "cli", HTTPClient: p.srv.Client(), Now: clk.Now,
		Sleep: func(_ context.Context, d time.Duration) error { clk.Add(d); return nil }}
}

func (p *provider) client(t *testing.T) *Client {
	t.Helper()
	c, err := New(context.Background(), p.config())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (p *provider) idToken(t *testing.T, s *jose.Signer, claims map[string]any) string {
	t.Helper()
	now := time.Now().Unix()
	base := map[string]any{"iss": p.srv.URL, "aud": "cli", "sub": "dev", "iat": now, "exp": now + 300}
	for k, v := range claims {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	tok, err := s.Sign(base)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func answer(status int, body any) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if s, ok := body.(string); ok {
			io.WriteString(w, s)
			return
		}
		json.NewEncoder(w).Encode(body)
	}
}

func TestNewRefusals(t *testing.T) {
	p := newProvider(t)
	cases := map[string]func(*Config){
		"http issuer":    func(c *Config) { c.Issuer = "http://idp.example" },
		"no client":      func(c *Config) { c.ClientID = "" },
		"no openid":      func(c *Config) { c.Scopes = []string{"email"} },
		"bad scope":      func(c *Config) { c.Scopes = []string{"openid", "a\"b"} },
		"control scope":  func(c *Config) { c.Scopes = []string{"openid", "a\tb"} },
		"bad resource":   func(c *Config) { c.Resources = []string{"/relative"} },
		"fragment":       func(c *Config) { c.Resources = []string{"https://api.example/#x"} },
		"other issuer":   func(c *Config) { c.Issuer = p.srv.URL + "/tenant" },
		"unreachable":    func(c *Config) { c.Issuer = "https://127.0.0.1:1" },
		"untrusted cert": func(c *Config) { c.HTTPClient = nil },
	}
	for name, mutate := range cases {
		cfg := p.config()
		mutate(&cfg)
		if _, err := New(context.Background(), cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for name, meta := range map[string]map[string]any{
		"http token endpoint":  {"token_endpoint": "http://x/token"},
		"http device endpoint": {"device_authorization_endpoint": "http://x/device"},
		"no endpoints":         {"authorization_endpoint": "", "device_authorization_endpoint": ""},
	} {
		saved := map[string]any{}
		for k, v := range p.meta {
			saved[k] = v
		}
		for k, v := range meta {
			p.meta[k] = v
		}
		if _, err := New(context.Background(), p.config()); err == nil {
			t.Errorf("%s: no error", name)
		}
		p.meta = saved
	}
	p.srv.Config.Handler = http.HandlerFunc(answer(404, "nope"))
	if _, err := New(context.Background(), p.config()); err == nil || !strings.Contains(err.Error(), "status 404") {
		t.Errorf("discovery 404: %v", err)
	}
	p.srv.Config.Handler = http.HandlerFunc(answer(200, "{"))
	if _, err := New(context.Background(), p.config()); err == nil {
		t.Error("undecodable discovery")
	}
	p.srv.Config.Handler = http.HandlerFunc(answer(200, strings.Repeat(" ", maxResponseBytes+1)))
	if _, err := New(context.Background(), p.config()); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("oversized discovery: %v", err)
	}
}

func TestIDTokenChecks(t *testing.T) {
	p := newProvider(t)
	access := "at-123"
	resp := func(id string) map[string]any {
		return map[string]any{"access_token": access, "token_type": "bearer", "expires_in": 60, "id_token": id, "scope": "openid"}
	}
	good := p.idToken(t, p.signer, map[string]any{"at_hash": oidc.AccessTokenHash("ES256", access), "email": "dev@example.org"})
	p.token = answer(200, resp(good))
	c := p.client(t)
	if _, err := c.LoginDevice(context.Background(), nil); err == nil {
		t.Fatal("device login against a provider whose device endpoint isn't set up")
	}
	p.device = answer(200, map[string]any{"device_code": "dc", "user_code": "ABCD-EFGH", "verification_uri": p.srv.URL + "/activate", "expires_in": 60})
	if tok, err := c.LoginDevice(context.Background(), nil); err != nil || tok.Subject != "dev" || tok.Email != "dev@example.org" || tok.Scope != "openid" {
		t.Fatalf("good ID token refused: %v", err)
	}

	bad := map[string]string{
		"other key":     p.idToken(t, p.other, nil),
		"aud":           p.idToken(t, p.signer, map[string]any{"aud": "someone-else"}),
		"iss":           p.idToken(t, p.signer, map[string]any{"iss": "https://evil.example"}),
		"expired":       p.idToken(t, p.signer, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"no sub":        p.idToken(t, p.signer, map[string]any{"sub": nil}),
		"at_hash":       p.idToken(t, p.signer, map[string]any{"at_hash": "AAAAAAAAAAAAAAAAAAAAAA"}),
		"malformed":     "not.a.jwt",
		"bad claims":    jwtWithPayload(t, p.signer, "[]"),
		"none alg":      "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.",
		"missing token": "",
	}
	for name, id := range bad {
		p.token = answer(200, resp(id))
		if _, err := c.LoginDevice(context.Background(), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// An unknown kid fetches the key set once more: a rotated key works.
	rotated := newSigner(t)
	p.jwks = func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{jose.PublicJWK(rotated.Public(), rotated.KeyID())}})
	}
	p.token = answer(200, resp(p.idToken(t, rotated, nil)))
	if _, err := c.LoginDevice(context.Background(), nil); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
	for name, h := range map[string]func(http.ResponseWriter, *http.Request){
		"jwks down":   answer(503, "{}"),
		"jwks broken": answer(200, `{"keys":[{"kty":"EC","crv":"P-256","x":"!","y":"!"}]}`),
	} {
		c := p.client(t)
		p.jwks = h
		if _, err := c.LoginDevice(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "jwks") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// jwtWithPayload signs an arbitrary payload, for claims that don't decode.
func jwtWithPayload(t *testing.T, s *jose.Signer, payload string) string {
	t.Helper()
	tok, err := s.Sign(json.RawMessage(payload))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestTokenEndpointAnswers(t *testing.T) {
	p := newProvider(t)
	p.device = answer(200, map[string]any{"device_code": "dc", "user_code": "ABCD", "verification_uri": p.srv.URL + "/a", "expires_in": 60})
	for name, h := range map[string]func(http.ResponseWriter, *http.Request){
		"status without error": answer(500, "{}"),
		"undecodable":          answer(200, "<html>"),
		"no access token":      answer(200, map[string]any{"token_type": "Bearer"}),
		"not bearer":           answer(200, map[string]any{"access_token": "a", "token_type": "MAC"}),
		"negative expiry":      answer(200, map[string]any{"access_token": "a", "token_type": "Bearer", "expires_in": -1}),
		"bad refresh":          answer(200, map[string]any{"access_token": "a", "token_type": "Bearer", "refresh_token": "a\nb"}),
		"no id_token":          answer(200, map[string]any{"access_token": "a", "token_type": "Bearer"}),
		"unknown error":        answer(400, map[string]any{"error": "invalid_client"}),
	} {
		p.token = h
		if _, err := p.client(t).LoginDevice(context.Background(), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A transient failure (no OAuth answer) is retried with back-off.
	var waits []time.Duration
	n := 0
	p.token = func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			answer(502, "bad gateway")(w, r)
			return
		}
		answer(200, map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": p.idToken(t, p.signer, nil)})(w, r)
	}
	cfg := p.config()
	cfg.Now = time.Now
	cfg.Sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	c, _ := New(context.Background(), cfg)
	if _, err := c.LoginDevice(context.Background(), nil); err != nil || len(waits) != 2 || waits[1] != 10*time.Second {
		t.Fatalf("back-off: %v %v", err, waits)
	}
	// Resources go on the device and token requests; a public client
	// names itself in the body.
	cfg.Resources = []string{"https://api.example/"}
	c, _ = New(context.Background(), cfg)
	p.forms = nil
	if _, err := c.LoginDevice(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range p.forms {
		if f.Get("grant_type") != "" || f.Get("scope") != "" {
			if f.Get("resource") != "https://api.example/" || f.Get("client_id") != "cli" {
				t.Fatalf("request form %v", f)
			}
		}
	}
}

func TestDeviceAuthorizationAnswers(t *testing.T) {
	p := newProvider(t)
	ok := map[string]any{"device_code": "dc", "user_code": "ABCD", "verification_uri": p.srv.URL + "/a", "expires_in": 60}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range ok {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for name, h := range map[string]func(http.ResponseWriter, *http.Request){
		"error":              answer(400, map[string]any{"error": "unauthorized_client"}),
		"status":             answer(500, "{}"),
		"undecodable":        answer(200, "x"),
		"no device code":     answer(200, with("device_code", nil)),
		"long user code":     answer(200, with("user_code", strings.Repeat("A", 65))),
		"http verification":  answer(200, with("verification_uri", "http://phish.example/")),
		"http complete":      answer(200, with("verification_uri_complete", "http://phish.example/?c=1")),
		"no expiry":          answer(200, with("expires_in", nil)),
		"no verification":    answer(200, with("verification_uri", nil)),
		"user code controls": answer(200, with("user_code", "AB\x1bCD")),
	} {
		p.device = h
		if _, err := p.client(t).LoginDevice(context.Background(), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The older verification_url name and a long interval are taken (the
	// interval capped at a minute).
	p.device = answer(200, with("verification_uri", nil))
	m := with("verification_uri", nil)
	m["verification_url"] = p.srv.URL + "/a"
	m["interval"] = 3600
	p.device = answer(200, m)
	p.token = answer(400, map[string]any{"error": "expired_token"})
	var waits []time.Duration
	cfg := p.config()
	cfg.Sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	c, _ := New(context.Background(), cfg)
	var dc DeviceCode
	if _, err := c.LoginDevice(context.Background(), func(d DeviceCode) { dc = d }); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired_token: %v", err)
	}
	if dc.VerificationURI != p.srv.URL+"/a" || waits[0] != time.Minute {
		t.Fatalf("verification_url %q, wait %v", dc.VerificationURI, waits)
	}
	// No device endpoint at all.
	delete(p.meta, "device_authorization_endpoint")
	if _, err := p.client(t).LoginDevice(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("no device endpoint: %v", err)
	}
	p.meta["authorization_endpoint"] = ""
	p.meta["device_authorization_endpoint"] = p.srv.URL + "/device"
	if _, err := p.client(t).LoginLoopback(context.Background(), LoopbackOptions{}); err == nil || !strings.Contains(err.Error(), "device flow") {
		t.Fatalf("no authorization endpoint: %v", err)
	}
	p.meta["authorization_endpoint"] = p.srv.URL + "/authorize"
	p.meta["code_challenge_methods_supported"] = []string{"plain"}
	if _, err := p.client(t).LoginLoopback(context.Background(), LoopbackOptions{}); err == nil || !strings.Contains(err.Error(), "S256") {
		t.Fatalf("no S256: %v", err)
	}
}

func TestIssParameterRequired(t *testing.T) {
	p := newProvider(t)
	p.meta["authorization_response_iss_parameter_supported"] = true
	p.token = answer(200, map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": "x"})
	c := p.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := c.LoginLoopback(ctx, LoopbackOptions{Open: func(authURL string) error {
		// Without iss, from a provider that always sends it: refused.
		if _, status := get(t, callbackURL(authURL, url.Values{"state": {"*"}, "code": {"c"}})); status != 400 {
			t.Errorf("missing iss: %d", status)
		}
		get(t, callbackURL(authURL, url.Values{"state": {"*"}, "code": {"c"}, "iss": {p.srv.URL}}))
		return nil
	}})
	// The code was taken; the ID token "x" is then refused.
	if err == nil || !strings.Contains(err.Error(), "id_token") {
		t.Fatalf("login: %v", err)
	}
}

func TestRefreshAndRevokeAnswers(t *testing.T) {
	p := newProvider(t)
	c := p.client(t)
	old := &Token{Issuer: p.srv.URL, ClientID: "cli", AccessToken: "a0", RefreshToken: "r0", IDToken: "id0", Subject: "dev",
		Email: "dev@example.org", Scope: "openid"}
	if _, err := c.Refresh(context.Background(), &Token{}); err == nil {
		t.Fatal("refresh without a refresh token")
	}
	// No new refresh token or ID token: the old ones stay.
	p.token = answer(200, map[string]any{"access_token": "a1", "token_type": "Bearer"})
	nt, err := c.Refresh(context.Background(), old)
	if err != nil || nt.RefreshToken != "r0" || nt.IDToken != "id0" || nt.Subject != "dev" || nt.Scope != "openid" || !nt.Expiry.IsZero() {
		t.Fatalf("refresh: %v %+v", err, nt)
	}
	if !nt.Valid(time.Now(), time.Hour) {
		t.Fatal("a token without expiry is valid")
	}
	p.token = answer(200, map[string]any{"access_token": "a1", "token_type": "Bearer", "id_token": p.idToken(t, p.signer, map[string]any{"sub": "other"})})
	if _, err := c.Refresh(context.Background(), old); err == nil || !strings.Contains(err.Error(), "another subject") {
		t.Fatalf("subject change: %v", err)
	}
	p.token = answer(200, map[string]any{"access_token": "a1", "token_type": "Bearer", "id_token": "bad"})
	if _, err := c.Refresh(context.Background(), old); err == nil {
		t.Fatal("bad refreshed ID token")
	}
	p.token = answer(503, map[string]any{"error": "temporarily_unavailable"})
	if _, err := c.Refresh(context.Background(), old); err == nil || errors.Is(err, ErrRefreshRefused) {
		t.Fatalf("outage: %v", err)
	}

	p.revoke = answer(400, map[string]any{"error": "unsupported_token_type"})
	if ok, err := c.Revoke(context.Background(), old); ok || err == nil || !strings.Contains(err.Error(), "unsupported_token_type") {
		t.Fatalf("revocation refused: %v", err)
	}
	p.revoke = answer(200, "")
	p.forms = nil
	if ok, err := c.Revoke(context.Background(), &Token{AccessToken: "a0"}); !ok || err != nil || len(p.forms) != 1 || p.forms[0].Get("token_type_hint") != "access_token" {
		t.Fatalf("access-only revocation: %v %v", err, p.forms)
	}
	p.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	})
	if _, err := c.Revoke(context.Background(), old); err == nil {
		t.Fatal("revocation with no answer")
	}
	if _, err := c.Refresh(context.Background(), old); err == nil {
		t.Fatal("refresh with no answer")
	}
	delete(p.meta, "revocation_endpoint")
	p.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(p.meta) })
	if ok, err := p.client(t).Revoke(context.Background(), old); ok || err != nil {
		t.Fatalf("no revocation endpoint: %v %v", ok, err)
	}
}

func TestClip(t *testing.T) {
	if got := clip("a\x00b\xffc", 4); got != "a?b?" {
		t.Fatalf("clip: %q", got)
	}
}
