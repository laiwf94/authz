package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
)

// introAS is an introspection endpoint beside a testOP: it answers each
// token with what answers holds for it ({"active":false} for any other),
// or with status when that is set.
type introAS struct {
	srv   *httptest.Server
	calls atomic.Int64

	mu       sync.Mutex
	answers  map[string]map[string]any
	status   int
	raw      string // a body sent as is
	lastForm url.Values
	lastAuth string
	gate     chan struct{} // when set, each request waits for it
}

func newIntroAS(t testing.TB, op *testOP) *introAS {
	as := &introAS{answers: map[string]map[string]any{}}
	as.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		as.calls.Add(1)
		r.ParseForm()
		as.mu.Lock()
		gate := as.gate
		as.lastForm, as.lastAuth = r.PostForm, r.Header.Get("Authorization")
		status, raw, answer := as.status, as.raw, as.answers[r.PostForm.Get("token")]
		as.mu.Unlock()
		if gate != nil {
			<-gate
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case status != 0:
			w.WriteHeader(status)
			w.Write([]byte(`{"error":"invalid_client"}`))
		case raw != "":
			w.Write([]byte(raw))
		case answer == nil:
			w.Write([]byte(`{"active":false}`))
		default:
			json.NewEncoder(w).Encode(answer)
		}
	}))
	t.Cleanup(as.srv.Close)
	op.set(func(op *testOP) { op.meta["introspection_endpoint"] = as.srv.URL + "/introspect" })
	return as
}

func (as *introAS) set(f func(as *introAS)) {
	as.mu.Lock()
	defer as.mu.Unlock()
	f(as)
}

// issue makes tok active with the claims of a good token from op.
func (as *introAS) issue(op *testOP, tok string, change func(map[string]any)) {
	c := accessClaims(op)
	c["active"], c["token_type"] = true, "Bearer"
	delete(c, "jti")
	if change != nil {
		change(c)
	}
	as.set(func(as *introAS) { as.answers[tok] = c })
}

var apiOnly = AccessOptions{Audiences: []string{apiAudience}}

func introspect(t testing.TB, p *Provider, tok string) (*AccessToken, bool, string) {
	t.Helper()
	at, cached, err := p.IntrospectAccessToken(context.Background(), tok, apiOnly)
	if err == nil {
		return at, cached, ""
	}
	var oe *Error
	if !errors.As(err, &oe) {
		t.Fatalf("error without a reason: %v", err)
	}
	return nil, cached, oe.Reason
}

func TestIntrospectAccessToken(t *testing.T) {
	op := newOP(t)
	as := newIntroAS(t, op)
	p := op.provider(t, func(c *Config) { c.Claims = []string{"dept"} })
	as.issue(op, "opaque-1", func(c map[string]any) {
		c["auth_time"] = op.clk.now().Unix() - 60
		c["acr"] = "mfa"
	})
	at, cached, reason := introspect(t, p, "opaque-1")
	if reason != "" || cached {
		t.Fatalf("%s cached=%v", reason, cached)
	}
	id := at.Identity
	if !id.Token || id.Provider != "corp" || id.Subject != "alice" || id.ClientID != "svc" || id.Email != "alice@example.com" ||
		strings.Join(id.Groups, ",") != "eng" || strings.Join(id.Scopes, " ") != "docs:read docs:write" ||
		strings.Join(id.Audiences, ",") != apiAudience || strings.Join(id.Claims["dept"], ",") != "rd" ||
		at.Auth.ACR != "mfa" || at.Expiry.Unix() != op.clk.now().Unix()+300 {
		t.Fatalf("token %+v", at)
	}
	// RFC 7662 section 2.1: the token and a hint, with the client's
	// credentials (client_secret_basic here).
	as.mu.Lock()
	form, auth := as.lastForm, as.lastAuth
	as.mu.Unlock()
	if form.Get("token") != "opaque-1" || form.Get("token_type_hint") != "access_token" || form.Has("client_secret") ||
		!strings.HasPrefix(auth, "Basic ") {
		t.Fatalf("request %v %q", form, auth)
	}
	// Presented again it is answered from the cache.
	if _, cached, reason := introspect(t, p, "opaque-1"); reason != "" || !cached || as.calls.Load() != 1 || p.Introspections() != 1 {
		t.Fatalf("again: %s cached=%v calls=%d", reason, cached, as.calls.Load())
	}
	// client_secret_post sends the secret in the form instead.
	pp := op.provider(t, func(c *Config) { c.ClientAuth = ClientSecretPost })
	if _, _, reason := introspect(t, pp, "opaque-1"); reason != "" {
		t.Fatal(reason)
	}
	as.mu.Lock()
	form, auth = as.lastForm, as.lastAuth
	as.mu.Unlock()
	if form.Get("client_id") != "client" || form.Get("client_secret") != "s3cret" || auth != "" {
		t.Fatalf("post: %v %q", form, auth)
	}
}

// An answer is reused for at most CacheTTL, so a token revoked at the
// provider is refused once that has passed, and never past the token's
// exp, even when that comes first.
func TestIntrospectionCacheBounds(t *testing.T) {
	op := newOP(t)
	as := newIntroAS(t, op)
	p := op.provider(t, func(c *Config) { c.Introspection.CacheTTL = 2 * time.Minute })
	as.issue(op, "revoked", nil) // exp in 5 minutes
	if _, _, reason := introspect(t, p, "revoked"); reason != "" {
		t.Fatal(reason)
	}
	as.set(func(as *introAS) { delete(as.answers, "revoked") })
	op.clk.add(2*time.Minute - time.Second)
	if _, cached, reason := introspect(t, p, "revoked"); reason != "" || !cached {
		t.Fatalf("inside the TTL: %s %v", reason, cached)
	}
	op.clk.add(time.Second)
	if _, cached, reason := introspect(t, p, "revoked"); reason != ReasonAccessTokenPrefix+jose.ReasonInactive || cached {
		t.Fatalf("after the TTL: %s %v", reason, cached)
	}

	// A token expiring in 30 seconds is cached for 30 seconds, not two
	// minutes: at its exp the provider is asked again, and its answer
	// (inactive, as a provider says of an expired token) is what counts,
	// though a JWT would still be taken within the clock skew.
	as.issue(op, "short", func(c map[string]any) { c["exp"] = op.clk.now().Unix() + 30 })
	if _, _, reason := introspect(t, p, "short"); reason != "" {
		t.Fatal(reason)
	}
	as.set(func(as *introAS) { delete(as.answers, "short") })
	op.clk.add(29 * time.Second)
	if _, cached, reason := introspect(t, p, "short"); reason != "" || !cached {
		t.Fatalf("before exp: %s %v", reason, cached)
	}
	op.clk.add(time.Second)
	calls := as.calls.Load()
	if _, cached, reason := introspect(t, p, "short"); reason != ReasonAccessTokenPrefix+jose.ReasonInactive || cached || as.calls.Load() != calls+1 {
		t.Fatalf("at exp: %s %v", reason, cached)
	}
}

// An inactive answer is reused for NegativeTTL; a failure to get one is
// never cached.
func TestIntrospectionNegativeCache(t *testing.T) {
	op := newOP(t)
	as := newIntroAS(t, op)
	p := op.provider(t, func(c *Config) { c.Introspection.NegativeTTL = 5 * time.Second })
	for i := range 3 {
		_, cached, reason := introspect(t, p, "dead")
		if reason != ReasonAccessTokenPrefix+jose.ReasonInactive || cached != (i > 0) {
			t.Fatalf("try %d: %s %v", i, reason, cached)
		}
	}
	if as.calls.Load() != 1 {
		t.Fatalf("%d calls", as.calls.Load())
	}
	// Issued since: still refused until the negative entry lapses.
	as.issue(op, "dead", nil)
	op.clk.add(4 * time.Second)
	if _, _, reason := introspect(t, p, "dead"); reason != ReasonAccessTokenPrefix+jose.ReasonInactive {
		t.Fatal(reason)
	}
	op.clk.add(time.Second)
	if _, cached, reason := introspect(t, p, "dead"); reason != "" || cached {
		t.Fatalf("after the negative TTL: %s %v", reason, cached)
	}

	as.set(func(as *introAS) { as.status = http.StatusServiceUnavailable })
	for range 2 {
		if _, cached, reason := introspect(t, p, "down"); reason != ReasonIntrospection || cached {
			t.Fatalf("down: %s %v", reason, cached)
		}
	}
	calls := as.calls.Load()
	as.set(func(as *introAS) { as.status = 0 })
	as.issue(op, "down", nil)
	if _, cached, reason := introspect(t, p, "down"); reason != "" || cached || as.calls.Load() != calls+1 {
		t.Fatalf("back: %s %v", reason, cached)
	}
}

// Concurrent requests about one token make one call, and a caller that
// gives up does not fail the others.
func TestIntrospectionSharedCall(t *testing.T) {
	op := newOP(t)
	as := newIntroAS(t, op)
	p := op.provider(t, nil)
	as.issue(op, "busy", nil)
	gate := make(chan struct{})
	as.set(func(as *introAS) { as.gate = gate })
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, _, err := p.IntrospectAccessToken(ctx, "busy", apiOnly)
		first <- err
	}()
	for as.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			at, cached, err := p.IntrospectAccessToken(context.Background(), "busy", apiOnly)
			if err == nil && (!cached || at.Identity.Subject != "alice") {
				err = fmt.Errorf("cached=%v %+v", cached, at)
			}
			errs <- err
		}()
	}
	// A waiter that gives up gets its own context's error at once.
	gone, stop := context.WithCancel(context.Background())
	stop()
	if _, _, err := p.IntrospectAccessToken(gone, "busy", apiOnly); !errors.Is(err, context.Canceled) {
		t.Fatalf("gone: %v", err)
	}
	cancel() // the caller that started the call goes away
	time.Sleep(10 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := <-first; err != nil {
		t.Fatalf("first: %v", err)
	}
	if as.calls.Load() != 1 {
		t.Fatalf("%d calls", as.calls.Load())
	}
}

func TestIntrospectionRefusals(t *testing.T) {
	op := newOP(t)
	as := newIntroAS(t, op)
	p := op.provider(t, nil)
	now := op.clk.now().Unix()
	cases := []struct {
		name   string
		change func(map[string]any)
		reason string
	}{
		{"other API", func(c map[string]any) { c["aud"] = "https://other.example" }, jose.ReasonAudience},
		{"other issuer", func(c map[string]any) { c["iss"] = "https://evil.example" }, jose.ReasonIssuer},
		{"refresh token", func(c map[string]any) { c["token_type"] = "refresh_token" }, jose.ReasonTokenType},
		{"no exp", func(c map[string]any) { delete(c, "exp") }, jose.ReasonMissing},
		{"expired", func(c map[string]any) { c["exp"] = now - 120 }, jose.ReasonExpired},
		{"lives two days", func(c map[string]any) { c["exp"] = now + 48*3600 }, jose.ReasonLifetime},
		{"no client_id", func(c map[string]any) { delete(c, "client_id") }, jose.ReasonMissing},
		{"sub with a newline", func(c map[string]any) { c["sub"] = "a\nb" }, jose.ReasonMalformed},
		{"bad groups", func(c map[string]any) { c["groups"] = 5 }, jose.ReasonMalformed},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tok := fmt.Sprintf("bad-%d", i)
			as.issue(op, tok, c.change)
			if at, _, reason := introspect(t, p, tok); reason != ReasonAccessTokenPrefix+c.reason {
				t.Fatalf("got %+v %s, want %s", at, reason, c.reason)
			}
		})
	}
	// An answer with no exp is never cached: there is nothing to bound it.
	calls := as.calls.Load()
	introspect(t, p, "bad-3")
	if as.calls.Load() != calls+1 {
		t.Fatal("an answer without exp was cached")
	}
	if _, _, reason := introspect(t, p, ""); reason != ReasonAccessTokenPrefix+jose.ReasonMalformedToken {
		t.Fatal(reason)
	}
	if _, _, reason := introspect(t, p, strings.Repeat("a", jose.MaxTokenBytes+1)); reason != ReasonAccessTokenPrefix+jose.ReasonMalformedToken {
		t.Fatal(reason)
	}
}

// Every way of not getting an answer is ReasonIntrospection (or
// ReasonDiscovery), an outage rather than a bad token.
func TestIntrospectionFailures(t *testing.T) {
	op := newOP(t)
	as := newIntroAS(t, op)
	p := op.provider(t, nil)
	for name, f := range map[string]func(as *introAS){
		"client refused": func(as *introAS) { as.status = http.StatusUnauthorized },
		"server error":   func(as *introAS) { as.status = http.StatusInternalServerError },
		"not JSON":       func(as *introAS) { as.raw = "<html>" },
		"no active":      func(as *introAS) { as.raw = `{"sub":"alice"}` },
	} {
		t.Run(name, func(t *testing.T) {
			as.set(func(as *introAS) { as.status, as.raw = 0, "" })
			as.set(f)
			if _, _, reason := introspect(t, p, "t-"+name); reason != ReasonIntrospection {
				t.Fatalf("got %s", reason)
			}
		})
	}
	as.set(func(as *introAS) { as.status, as.raw = 0, "" })

	// No endpoint in discovery and none configured.
	op2 := newOP(t)
	if _, _, reason := introspect(t, op2.provider(t, nil), "x"); reason != ReasonIntrospection {
		t.Fatalf("no endpoint: %s", reason)
	}
	// A configured endpoint is used without discovery.
	as.issue(op, "configured", nil)
	op2.set(func(op *testOP) { op.meta["issuer"] = "https://wrong.example" })
	p2 := op2.provider(t, func(c *Config) {
		c.Issuer = op.srv.URL
		c.Introspection.Endpoint = as.srv.URL + "/introspect"
	})
	if _, _, reason := introspect(t, p2, "configured"); reason != "" {
		t.Fatalf("configured endpoint: %s", reason)
	}
	// Discovery down.
	op3 := newOP(t)
	op3.srv.Close()
	if _, _, reason := introspect(t, op3.provider(t, nil), "x"); reason != ReasonDiscovery {
		t.Fatalf("discovery down: %s", reason)
	}
	// A public client cannot introspect: RFC 7662 asks for credentials.
	pub := op.provider(t, func(c *Config) { c.ClientAuth, c.ClientSecret = ClientAuthNone, "" })
	if _, _, reason := introspect(t, pub, "configured"); reason != ReasonIntrospection {
		t.Fatalf("public client: %s", reason)
	}
	// A discovered endpoint must be https.
	op4 := newOP(t)
	op4.set(func(op *testOP) { op.meta["introspection_endpoint"] = "http://plain.example/introspect" })
	if _, _, reason := introspect(t, op4.provider(t, nil), "x"); reason != ReasonDiscovery {
		t.Fatalf("http endpoint: %s", reason)
	}
}

func TestIntrospectionConfig(t *testing.T) {
	op := newOP(t)
	for name, in := range map[string]Introspection{
		"http endpoint":    {Endpoint: "http://idp.example/introspect"},
		"negative TTL":     {CacheTTL: -time.Second},
		"negative entries": {MaxEntries: -1},
	} {
		cfg := Config{ID: "corp", Issuer: op.srv.URL, ClientID: "client", ClientSecret: "s",
			RedirectURL: "https://gw.test/callback/corp", Introspection: in}
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p := op.provider(t, nil)
	if c := p.cfg.Introspection; c.CacheTTL != DefaultIntrospectionCacheTTL || c.NegativeTTL != DefaultIntrospectionNegativeTTL ||
		c.MaxEntries != DefaultIntrospectionEntries {
		t.Fatalf("defaults %+v", c)
	}
}

// A full cache makes room: expired entries first, then a tenth of the
// rest, so it never holds more than MaxEntries and stays usable under a
// flood of distinct tokens. Inactive answers have their own bound, so a
// flood of dead tokens does not push out live ones.
func TestIntrospectionCacheEviction(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := newIntrospectCache(Introspection{CacheTTL: time.Minute, NegativeTTL: time.Second, MaxEntries: 100}, func() time.Time { return now })
	active := func(exp int64) *jose.Introspection {
		in, err := jose.ParseIntrospection(fmt.Appendf(nil, `{"active":true,"exp":%d}`, exp))
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	dead, _ := jose.ParseIntrospection([]byte(`{"active":false}`))
	key := func(i int) [32]byte { var k [32]byte; k[0], k[1] = byte(i), byte(i>>8); return k }
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range 100 {
		c.store(key(i), active(now.Unix()+600), now)
	}
	for i := range 1000 {
		c.store(key(1000+i), dead, now)
	}
	if len(c.active) != 100 || len(c.inactive) > 100 {
		t.Fatalf("active %d inactive %d", len(c.active), len(c.inactive))
	}
	c.store(key(5000), active(now.Unix()+600), now)
	if len(c.active) > 100 || len(c.active) < 89 || c.lookup(key(5000), now) == nil {
		t.Fatalf("after eviction: %d", len(c.active))
	}
	// Expired entries go first.
	later := now.Add(2 * time.Minute)
	for i := range 200 {
		c.store(key(6000+i), active(later.Unix()+600), later)
	}
	if len(c.active) > 100 || c.lookup(key(5000), later) != nil {
		t.Fatalf("expired kept: %d", len(c.active))
	}
	// An answer already past its exp, or with none, is not stored.
	c.store(key(9000), active(later.Unix()), later)
	noExp, err := jose.ParseIntrospection([]byte(`{"active":true}`))
	if err != nil {
		t.Fatal(err)
	}
	c.store(key(9001), noExp, later)
	if c.lookup(key(9000), later) != nil || c.lookup(key(9001), later) != nil {
		t.Fatal("stored an answer that cannot be reused")
	}
}

func BenchmarkIntrospectCached(b *testing.B) {
	op := newOP(b)
	as := newIntroAS(b, op)
	p := op.provider(b, nil)
	as.issue(op, "bench", nil)
	ctx := context.Background()
	if _, _, err := p.IntrospectAccessToken(ctx, "bench", apiOnly); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := p.IntrospectAccessToken(ctx, "bench", apiOnly); err != nil {
			b.Fatal(err)
		}
	}
}
