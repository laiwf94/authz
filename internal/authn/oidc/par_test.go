package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/platform/keys"
)

// parEndpoint is a provider's pushed authorization request endpoint. It
// shares the test provider's TLS certificate (every httptest server has
// the same one), so the provider's client reaches it.
type parEndpoint struct {
	srv *httptest.Server

	mu       sync.Mutex
	handler  func(form url.Values, r *http.Request) (int, string)
	forms    []url.Values
	auths    []string
	requests int
}

func newPAREndpoint(t testing.TB, op *testOP, require bool) *parEndpoint {
	pe := &parEndpoint{handler: func(url.Values, *http.Request) (int, string) {
		return http.StatusCreated, `{"request_uri":"urn:ietf:params:oauth:request_uri:r-1","expires_in":60}`
	}}
	pe.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		pe.mu.Lock()
		pe.requests++
		pe.forms = append(pe.forms, r.PostForm)
		pe.auths = append(pe.auths, r.Header.Get("Authorization"))
		h := pe.handler
		pe.mu.Unlock()
		status, body := h(r.PostForm, r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(pe.srv.Close)
	op.set(func(op *testOP) {
		op.meta["pushed_authorization_request_endpoint"] = pe.srv.URL + "/par"
		if require {
			op.meta["require_pushed_authorization_requests"] = true
		}
	})
	return pe
}

func (pe *parEndpoint) answer(status int, body string) {
	pe.mu.Lock()
	pe.handler = func(url.Values, *http.Request) (int, string) { return status, body }
	pe.mu.Unlock()
}

func (pe *parEndpoint) count() int {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	return pe.requests
}

func (pe *parEndpoint) last() (url.Values, string) {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	return pe.forms[len(pe.forms)-1], pe.auths[len(pe.auths)-1]
}

func wantReason(t testing.TB, err error, reason, text string) {
	t.Helper()
	var oe *Error
	if !errors.As(err, &oe) || oe.Reason != reason || !strings.Contains(err.Error(), text) {
		t.Fatalf("error %v, want reason %s with %q", err, reason, text)
	}
}

// TestPARRequired pushes every request to a provider whose discovery
// document requires it: the whole request goes to the endpoint with the
// client's authentication, and the browser gets only client_id and the
// request_uri.
func TestPARRequired(t *testing.T) {
	op := newOP(t)
	pe := newPAREndpoint(t, op, true)
	p := op.provider(t, nil)
	r, err := p.AuthorizationRequest(context.Background(), "st-1", "n-1", "verifier-1", AuthOptions{MaxAge: 300, ACRValues: []string{"mfa", "pwd"}})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Pushed || r.Fallback != nil {
		t.Fatalf("pushed %v, fallback %v", r.Pushed, r.Fallback)
	}
	u, _ := url.Parse(r.URL)
	if u.Scheme+"://"+u.Host+u.Path != op.srv.URL+"/authorize" {
		t.Fatalf("sent to %s", r.URL)
	}
	if q := u.Query(); len(q) != 2 || q.Get("client_id") != "client" || q.Get("request_uri") != "urn:ietf:params:oauth:request_uri:r-1" {
		t.Fatalf("the browser's request %v: want only client_id and request_uri", q)
	}
	form, auth := pe.last()
	want := url.Values{"response_type": {"code"}, "client_id": {"client"}, "redirect_uri": {"https://gw.test/callback/corp"},
		"scope": {"openid email profile"}, "state": {"st-1"}, "nonce": {"n-1"}, "code_challenge": {Challenge("verifier-1")},
		"code_challenge_method": {"S256"}, "max_age": {"300"}, "acr_values": {"mfa pwd"}}
	if form.Encode() != want.Encode() {
		t.Fatalf("pushed %v\nwant   %v", form, want)
	}
	if auth == "" || form.Has("client_secret") || form.Has("request_uri") {
		t.Fatalf("client authentication: %q, form %v", auth, form)
	}

	// AuthURL is the same request.
	got, err := p.AuthURL(context.Background(), "st-2", "n-2", "verifier-2")
	if err != nil || !strings.Contains(got, "request_uri=") || strings.Contains(got, "nonce") {
		t.Fatalf("AuthURL %s, %v", got, err)
	}
	if form, _ := pe.last(); form.Has("max_age") || form.Get("state") != "st-2" {
		t.Fatalf("second push %v", form)
	}
}

// TestPARClientAuth pushes with each client authentication method.
func TestPARClientAuth(t *testing.T) {
	op := newOP(t)
	pe := newPAREndpoint(t, op, true)
	ctx := context.Background()

	if _, err := op.provider(t, func(c *Config) { c.ClientAuth = ClientSecretPost }).AuthURL(ctx, "s", "n", "v"); err != nil {
		t.Fatal(err)
	}
	if form, auth := pe.last(); auth != "" || form.Get("client_secret") != "s3cret" || form.Get("client_id") != "client" {
		t.Fatalf("client_secret_post: %v %q", form, auth)
	}
	if _, err := op.provider(t, func(c *Config) { c.ClientAuth, c.ClientSecret = ClientAuthNone, "" }).AuthURL(ctx, "s", "n", "v"); err != nil {
		t.Fatal(err)
	}
	if form, auth := pe.last(); auth != "" || form.Has("client_secret") || form.Get("client_id") != "client" {
		t.Fatalf("none: %v %q", form, auth)
	}
	ring := clientRing(t, keys.ES256, op.clk.now())
	p := op.provider(t, func(c *Config) { c.ClientAuth, c.ClientSecret, c.ClientKeys = PrivateKeyJWT, "", ring })
	if _, err := p.AuthURL(ctx, "s", "n", "v"); err != nil {
		t.Fatal(err)
	}
	form, auth := pe.last()
	if auth != "" || form.Get("client_assertion_type") != AssertionType || form.Get("client_id") != "client" {
		t.Fatalf("private_key_jwt: %v %q", form, auth)
	}
	// RFC 9126 section 2: the token endpoint is an audience the
	// provider accepts at the PAR endpoint too.
	verifyAssertion(t, ClientJWKS(op.clk.now(), ring), form.Get("client_assertion"), "client", op.srv.URL+"/token", op.clk.now())
}

// TestPARModes: auto pushes only when the provider requires it, always
// pushes whenever the provider has the endpoint, never refuses a provider
// that requires it.
func TestPARModes(t *testing.T) {
	ctx := context.Background()
	t.Run("auto", func(t *testing.T) {
		op := newOP(t)
		pe := newPAREndpoint(t, op, false)
		r, err := op.provider(t, nil).AuthorizationRequest(ctx, "s", "n", "v", AuthOptions{MaxAge: -1})
		if err != nil || r.Pushed || pe.count() != 0 || !strings.Contains(r.URL, "code_challenge=") {
			t.Fatalf("%+v %v, %d pushes", r, err, pe.count())
		}
	})
	t.Run("always", func(t *testing.T) {
		op := newOP(t)
		pe := newPAREndpoint(t, op, false)
		r, err := op.provider(t, func(c *Config) { c.PAR = PARAlways }).AuthorizationRequest(ctx, "s", "n", "v", AuthOptions{MaxAge: -1})
		if err != nil || !r.Pushed || pe.count() != 1 {
			t.Fatalf("%+v %v, %d pushes", r, err, pe.count())
		}
	})
	t.Run("always without an endpoint", func(t *testing.T) {
		op := newOP(t)
		_, err := op.provider(t, func(c *Config) { c.PAR = PARAlways }).AuthURL(ctx, "s", "n", "v")
		wantReason(t, err, ReasonDiscovery, `par is "always" but the provider publishes no pushed_authorization_request_endpoint`)
	})
	t.Run("never", func(t *testing.T) {
		op := newOP(t)
		pe := newPAREndpoint(t, op, false)
		p := op.provider(t, func(c *Config) { c.PAR = PARNever })
		if r, err := p.AuthorizationRequest(ctx, "s", "n", "v", AuthOptions{MaxAge: -1}); err != nil || r.Pushed {
			t.Fatalf("%+v %v", r, err)
		}
		newPAREndpoint(t, op, true)
		_, err := op.provider(t, func(c *Config) { c.PAR = PARNever }).AuthURL(ctx, "s", "n", "v")
		wantReason(t, err, ReasonDiscovery, `provider requires pushed authorization requests (require_pushed_authorization_requests) and par is "never"`)
		if pe.count() != 0 {
			t.Fatal("pushed with par never")
		}
	})
}

// TestPARDiscoveryRefused: metadata that can't serve a pushed request.
func TestPARDiscoveryRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		meta map[string]any
		want string
	}{
		"required without endpoint": {map[string]any{"require_pushed_authorization_requests": true},
			"provider requires pushed authorization requests but publishes no pushed_authorization_request_endpoint"},
		"plain http endpoint": {map[string]any{"pushed_authorization_request_endpoint": "http://op.test/par"},
			`pushed_authorization_request_endpoint "http://op.test/par" must be an absolute https URL`},
	} {
		t.Run(name, func(t *testing.T) {
			op := newOP(t)
			op.set(func(op *testOP) {
				for k, v := range tc.meta {
					op.meta[k] = v
				}
			})
			_, err := op.provider(t, nil).AuthURL(context.Background(), "s", "n", "v")
			wantReason(t, err, ReasonDiscovery, tc.want)
		})
	}
}

// TestPARFallback: a push that gets no answer fails the login, unless
// par_fallback is redirect and the provider does not require PAR. A
// refusal never falls back.
func TestPARFallback(t *testing.T) {
	ctx := context.Background()
	o := AuthOptions{MaxAge: -1}
	redirect := func(c *Config) { c.PAR, c.PARFallback = PARAlways, PARFallbackRedirect }

	op := newOP(t)
	pe := newPAREndpoint(t, op, false)
	pe.answer(http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`)
	_, err := op.provider(t, func(c *Config) { c.PAR = PARAlways }).AuthorizationRequest(ctx, "s", "n", "v", o)
	wantReason(t, err, ReasonPAR, `status 503, error "temporarily_unavailable"`)

	r, err := op.provider(t, redirect).AuthorizationRequest(ctx, "s", "n", "v", o)
	if err != nil || r.Pushed || !strings.Contains(r.URL, "state=s") {
		t.Fatalf("%+v %v", r, err)
	}
	wantReason(t, r.Fallback, ReasonPAR, "status 503")

	for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway} {
		pe.answer(status, "")
		if r, err := op.provider(t, redirect).AuthorizationRequest(ctx, "s", "n", "v", o); err != nil || r.Pushed || r.Fallback == nil {
			t.Fatalf("status %d: %+v %v", status, r, err)
		}
	}

	// A refusal is not an outage.
	pe.answer(http.StatusBadRequest, `{"error":"invalid_request","error_description":"bad scope"}`)
	_, err = op.provider(t, redirect).AuthorizationRequest(ctx, "s", "n", "v", o)
	wantReason(t, err, ReasonPAR, `status 400, error "invalid_request"`)
	pe.answer(http.StatusUnauthorized, `{"error":"invalid_client"}`)
	_, err = op.provider(t, redirect).AuthorizationRequest(ctx, "s", "n", "v", o)
	wantReason(t, err, ReasonPAR, `status 401, error "invalid_client"`)

	// An unreachable endpoint is an outage.
	pe.srv.Close()
	r, err = op.provider(t, redirect).AuthorizationRequest(ctx, "s", "n", "v", o)
	if err != nil || r.Pushed || r.Fallback == nil {
		t.Fatalf("unreachable: %+v %v", r, err)
	}
	_, err = op.provider(t, func(c *Config) { c.PAR = PARAlways }).AuthorizationRequest(ctx, "s", "n", "v", o)
	wantReason(t, err, ReasonPAR, "POST "+pe.srv.URL+"/par")

	// A provider that requires PAR never gets the request in the browser.
	op2 := newOP(t)
	pe2 := newPAREndpoint(t, op2, true)
	pe2.answer(http.StatusServiceUnavailable, "")
	_, err = op2.provider(t, func(c *Config) { c.PARFallback = PARFallbackRedirect }).AuthorizationRequest(ctx, "s", "n", "v", o)
	wantReason(t, err, ReasonPAR, "status 503")
}

// TestPARBadResponse: an answer without a usable request_uri and
// expires_in fails the login, whatever the fallback.
func TestPARBadResponse(t *testing.T) {
	op := newOP(t)
	pe := newPAREndpoint(t, op, true)
	p := op.provider(t, nil)
	for body, want := range map[string]string{
		`{"expires_in":60}`: "request_uri must be 1-1024 printable ASCII characters",
		`{"request_uri":"` + strings.Repeat("u", MaxRequestURIBytes+1) + `","expires_in":60}`: "request_uri must be 1-1024",
		`{"request_uri":"urn:x\u0001","expires_in":60}`:                                       "request_uri must be 1-1024",
		`{"request_uri":"urn:x"}`:                                                             "expires_in must be a positive integer",
		`{"request_uri":"urn:x","expires_in":0}`:                                              "expires_in must be a positive integer",
		`{"request_uri":"urn:x","expires_in":"60"}`:                                           "expires_in must be a positive integer",
		`{"request_uri":"urn:x","expires_in":1.5}`:                                            "expires_in must be a positive integer",
		`<html>`: "status 201, undecodable body",
	} {
		pe.answer(http.StatusCreated, body)
		_, err := p.AuthURL(context.Background(), "s", "n", "v")
		wantReason(t, err, ReasonPAR, want)
	}
	pe.answer(http.StatusOK, `{"request_uri":"urn:ok","expires_in":90}`)
	if got, err := p.AuthURL(context.Background(), "s", "n", "v"); err != nil || !strings.Contains(got, "request_uri=urn%3Aok") {
		t.Fatalf("200 answer: %s %v", got, err)
	}
	pe.answer(http.StatusFound, "")
	_, err := p.AuthURL(context.Background(), "s", "n", "v")
	wantReason(t, err, ReasonPAR, "status 302")
}

// TestPARAssertionFailure: a client assertion that can't be made is not
// an outage, so it never falls back.
func TestPARAssertionFailure(t *testing.T) {
	op := newOP(t)
	newPAREndpoint(t, op, false)
	ring := clientRing(t, keys.ES256, op.clk.now())
	p := op.provider(t, func(c *Config) {
		c.ClientAuth, c.ClientSecret, c.ClientKeys = PrivateKeyJWT, "", ring
		c.PAR, c.PARFallback = PARAlways, PARFallbackRedirect
	})
	// Discovery is cached; the token endpoint the assertion is addressed
	// to then fails to come back.
	if _, err := p.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.mu.Lock()
	p.meta = nil
	p.mu.Unlock()
	if _, err := p.pushAuthorization(ctx, &Metadata{PAREndpoint: op.srv.URL + "/par"}, url.Values{}); err == nil {
		t.Fatal("pushed without discovery")
	} else if pe := (*parError)(nil); errors.As(err, &pe) {
		t.Fatalf("assertion failure %v counted as an outage", err)
	}
}

func TestPARConfig(t *testing.T) {
	op := newOP(t)
	for _, tc := range []struct {
		par, fallback, want string
	}{
		{"sometimes", "", `par "sometimes" is not one of auto, always, never`},
		{"", "retry", `par_fallback "retry" is not one of refuse, redirect`},
		{PARNever, PARFallbackRedirect, `par_fallback is only used when requests are pushed, not with par "never"`},
	} {
		cfg := Config{Issuer: op.srv.URL, ClientID: "client", ClientSecret: "s", RedirectURL: "https://gw.test/cb", PAR: tc.par, PARFallback: tc.fallback}
		if _, err := New(cfg); err == nil || err.Error() != tc.want {
			t.Fatalf("par %q fallback %q: %v, want %q", tc.par, tc.fallback, err, tc.want)
		}
	}
	p := op.provider(t, nil)
	if p.cfg.PAR != PARAuto || p.cfg.PARFallback != PARFallbackRefuse {
		t.Fatalf("defaults %q %q", p.cfg.PAR, p.cfg.PARFallback)
	}
	for _, mode := range []string{PARAuto, PARAlways, PARNever} {
		if _, err := New(Config{Issuer: op.srv.URL, ClientID: "client", ClientSecret: "s", RedirectURL: "https://gw.test/cb", PAR: mode}); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
}
