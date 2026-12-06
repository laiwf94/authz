package oidc

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
)

// Token introspection (RFC 7662). An opaque access token, or a JWT that
// is not an RFC 9068 one, cannot be verified with the provider's keys: the
// provider is asked about it at its introspection endpoint, with the
// client's credentials. Answers are cached so a busy API does not ask
// about the same token on every request: an active token for at most
// Introspection.CacheTTL and never past its exp, an inactive one for
// Introspection.NegativeTTL. A failure to get an answer is never cached.

// ReasonIntrospection is a token the provider could not be asked about:
// no introspection endpoint, the endpoint down or refusing the client,
// or an answer that cannot be read. It is an outage, not a bad token.
const ReasonIntrospection = "introspection_failed"

// Introspection defaults.
const (
	DefaultIntrospectionCacheTTL    = time.Minute
	DefaultIntrospectionNegativeTTL = 10 * time.Second
	DefaultIntrospectionEntries     = 10000
)

// Introspection configures how a provider is asked about tokens.
type Introspection struct {
	// Endpoint is the introspection endpoint; empty uses the discovery
	// document's introspection_endpoint.
	Endpoint string
	// CacheTTL bounds how long an active answer is reused, so a token
	// revoked at the provider is refused at most this long after;
	// 0 is DefaultIntrospectionCacheTTL. An answer is never reused past
	// the token's exp.
	CacheTTL time.Duration
	// NegativeTTL is how long an inactive answer is reused, so a client
	// retrying a dead token does not reach the provider each time;
	// 0 is DefaultIntrospectionNegativeTTL.
	NegativeTTL time.Duration
	// MaxEntries bounds each of the active and inactive caches; 0 is
	// DefaultIntrospectionEntries.
	MaxEntries int
}

func (c *Introspection) normalize() error {
	if c.Endpoint != "" {
		if err := requireHTTPS("introspection endpoint", c.Endpoint); err != nil {
			return err
		}
	}
	if c.CacheTTL < 0 || c.NegativeTTL < 0 || c.MaxEntries < 0 {
		return errors.New("introspection cache settings must not be negative")
	}
	if c.CacheTTL == 0 {
		c.CacheTTL = DefaultIntrospectionCacheTTL
	}
	if c.NegativeTTL == 0 {
		c.NegativeTTL = DefaultIntrospectionNegativeTTL
	}
	if c.MaxEntries == 0 {
		c.MaxEntries = DefaultIntrospectionEntries
	}
	return nil
}

// introspectCache holds the provider's answers by the token's SHA-256,
// never the token itself, and makes concurrent requests about one token
// share one call to the provider.
type introspectCache struct {
	cfg Introspection
	now func() time.Time

	mu       sync.Mutex
	active   map[[sha256.Size]byte]introEntry
	inactive map[[sha256.Size]byte]introEntry
	calls    map[[sha256.Size]byte]*introCall

	requests atomic.Int64
}

type introEntry struct {
	in    *jose.Introspection
	until time.Time
}

type introCall struct {
	done chan struct{}
	in   *jose.Introspection
	err  error
}

func newIntrospectCache(cfg Introspection, now func() time.Time) *introspectCache {
	return &introspectCache{cfg: cfg, now: now, active: map[[sha256.Size]byte]introEntry{},
		inactive: map[[sha256.Size]byte]introEntry{}, calls: map[[sha256.Size]byte]*introCall{}}
}

// lookup returns the cached answer for key, or nil. The caller holds mu.
func (c *introspectCache) lookup(key [sha256.Size]byte, now time.Time) *jose.Introspection {
	for _, m := range [...]map[[sha256.Size]byte]introEntry{c.active, c.inactive} {
		if e, ok := m[key]; ok {
			if now.Before(e.until) {
				return e.in
			}
			delete(m, key)
		}
	}
	return nil
}

// store caches an answer: an inactive one for NegativeTTL, an active one
// for CacheTTL but never past its exp, and one with no exp not at all
// (Verify refuses it). The caller holds mu.
func (c *introspectCache) store(key [sha256.Size]byte, in *jose.Introspection, now time.Time) {
	m, until := c.inactive, now.Add(c.cfg.NegativeTTL)
	if in.Active {
		exp, ok := in.Expiry()
		if !ok {
			return
		}
		m, until = c.active, now.Add(c.cfg.CacheTTL)
		if e := exp.Time(); e.Before(until) {
			until = e
		}
	}
	if !now.Before(until) {
		return
	}
	if len(m) >= c.cfg.MaxEntries {
		evict(m, now, c.cfg.MaxEntries)
	}
	m[key] = introEntry{in: in, until: until}
}

// evict makes room in a full cache: it drops every expired entry, and if
// that frees less than a tenth of max, arbitrary ones until it has, so a
// flood of distinct tokens costs an amortised constant per insert.
func evict(m map[[sha256.Size]byte]introEntry, now time.Time, max int) {
	for k, e := range m {
		if !now.Before(e.until) {
			delete(m, k)
		}
	}
	target := max - max/10 - 1
	for k := range m {
		if len(m) <= target {
			break
		}
		delete(m, k)
	}
}

// get returns the provider's answer about raw: cached, or from one call
// to ask shared by every concurrent request about the same token.
// cached reports whether no call was made for this request.
func (c *introspectCache) get(ctx context.Context, raw string, ask func(context.Context) (*jose.Introspection, error)) (in *jose.Introspection, cached bool, err error) {
	key := sha256.Sum256([]byte(raw))
	c.mu.Lock()
	if in := c.lookup(key, c.now()); in != nil {
		c.mu.Unlock()
		return in, true, nil
	}
	if call, ok := c.calls[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.in, true, call.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	call := &introCall{done: make(chan struct{})}
	c.calls[key] = call
	c.mu.Unlock()

	// The call is shared, so one caller going away must not fail the
	// others: it runs to its own timeout.
	c.requests.Add(1)
	call.in, call.err = ask(context.WithoutCancel(ctx))

	c.mu.Lock()
	delete(c.calls, key)
	if call.err == nil {
		c.store(key, call.in, c.now())
	}
	c.mu.Unlock()
	close(call.done)
	return call.in, false, call.err
}

// IntrospectAccessToken checks an access token by asking the provider
// about it (RFC 7662), through the cache, then checks the answer as
// VerifyAccessToken checks a JWT's claims for o: active, the issuer when
// the answer names one, an audience in o.Audiences, exp, nbf and iat with
// the provider's clock skew, the lifetime, sub and client_id, the scope,
// and a token_type of an access token. The identity is read with the
// provider's claim mapping from the answer's members. A refused token's
// reason starts with ReasonAccessTokenPrefix ("access_token_inactive" for
// one the provider says is not active); an answer that could not be had
// is ReasonIntrospection, or ReasonDiscovery when the endpoint comes from
// a discovery document that could not be fetched. cached reports whether
// the answer came from the cache or a call another request made.
func (p *Provider) IntrospectAccessToken(ctx context.Context, raw string, o AccessOptions) (at *AccessToken, cached bool, err error) {
	if raw == "" || len(raw) > jose.MaxTokenBytes {
		return nil, false, fail(ReasonAccessTokenPrefix+jose.ReasonMalformedToken, "token must be 1 to %d bytes", jose.MaxTokenBytes)
	}
	if p.cfg.ClientAuth == ClientAuthNone {
		return nil, false, fail(ReasonIntrospection, "introspection needs client authentication; the client has none")
	}
	in, cached, err := p.intro.get(ctx, raw, func(ctx context.Context) (*jose.Introspection, error) {
		return p.introspect(ctx, raw)
	})
	if err != nil {
		var oe *Error
		if errors.As(err, &oe) {
			return nil, cached, oe
		}
		return nil, cached, &Error{Reason: ReasonIntrospection, Err: err}
	}
	life := o.MaxLifetime
	if life <= 0 {
		life = DefaultAccessTokenLifetime
	}
	a, err := in.Verify(jose.AccessExpect{Issuer: p.introspectedIssuer(in), Audiences: o.Audiences,
		Now: p.cfg.Now(), Skew: p.cfg.Skew, MaxLifetime: life})
	if err != nil {
		return nil, cached, &Error{Reason: ReasonAccessTokenPrefix + jose.AccessReason(err), Err: err}
	}
	at, err = p.accessToken(a, true)
	return at, cached, err
}

// introspectedIssuer is the issuer an introspection answer is verified
// against: the configured one, or for a multi-tenant provider the answer's
// own when it has the template's shape; accessToken then holds the
// answer's tenant to it.
func (p *Provider) introspectedIssuer(in *jose.Introspection) string {
	if iss := in.Issuer(); iss != "" {
		return p.expectIssuer(iss)
	}
	return p.cfg.Issuer
}

// introspect makes one introspection request.
func (p *Provider) introspect(ctx context.Context, raw string) (*jose.Introspection, error) {
	endpoint := p.cfg.Introspection.Endpoint
	if endpoint == "" {
		m, err := p.Discover(ctx)
		if err != nil {
			return nil, err
		}
		if endpoint = m.IntrospectionEndpoint; endpoint == "" {
			return nil, fail(ReasonIntrospection, "the provider publishes no introspection_endpoint; configure one")
		}
	}
	body, status, err := p.clientPost(ctx, endpoint, url.Values{"token": {raw}, "token_type_hint": {"access_token"}})
	if err != nil {
		return nil, fail(ReasonIntrospection, "%v", err)
	}
	if status != http.StatusOK {
		// 401 is the provider refusing this client's credentials
		// (RFC 7662 section 2.3): a configuration error, not a bad token.
		return nil, fail(ReasonIntrospection, "POST %s: status %d", redact(endpoint), status)
	}
	in, err := jose.ParseIntrospection(body)
	if err != nil {
		return nil, &Error{Reason: ReasonIntrospection, Err: fmt.Errorf("POST %s: %w", redact(endpoint), err)}
	}
	return in, nil
}

// Introspections is the number of introspection requests made.
func (p *Provider) Introspections() int { return int(p.intro.requests.Load()) }
