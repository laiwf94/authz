// Package server is the gateway's HTTP surface: the forward-auth endpoint
// that reverse proxies call, the browser login and logout flows, the upstream
// token key set, and the admin API.
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/saml"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/keys"
	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/ratelimit"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Request limits.
const (
	MaxJSONBody       = 64 << 10
	MaxFormBody       = 512 << 10
	loginTTL          = 10 * time.Minute
	requestIDHeader   = "X-Request-Id"
	DefaultLoginRate  = 30
	maxTokenCache     = 100_000
	adminListLimit    = 1000
	minAdminTokenSize = 16
)

// Options configures a Server.
type Options struct {
	// Load returns the current configuration; it is called at start and on
	// every reload.
	Load     func() (*config.Config, error)
	Sessions *session.Store
	Keys     *seal.Keyring
	Signers  []*jose.Signer // [0] signs upstream tokens; all are published
	// Upstream, in place of Signers, is an ES256 key ring: its current key
	// signs upstream tokens and the JWKS publishes the keys it verifies
	// with (current, next and the retired keys inside their overlap). Call
	// RefreshKeys after the ring rotates or prunes.
	Upstream *keys.Ring
	// ClientKeys returns the key ring that signs the client assertions of
	// providers with client_auth private_key_jwt, one per algorithm; their
	// public keys are published at /jwks/client for providers to fetch.
	// It is called on every load that has such a provider, and may create
	// the ring. Nil refuses those providers.
	ClientKeys func(alg keys.Alg) (*keys.Ring, error)
	Logger     *slog.Logger
	Metrics    *metrics.Registry
	AdminToken string // empty: the admin API must only be reachable on loopback
	// TrustedProxies are the networks whose X-Forwarded-For is believed
	// when finding the client address for rate limiting.
	TrustedProxies []netip.Prefix
	// LoginRate is login, callback and logout requests per minute per
	// client address (0 means DefaultLoginRate).
	LoginRate int
	// Audit, when set, receives every audit event as a typed record in the
	// platform's hash chain, besides the "audit" log line. It should be
	// opened with audit.Default() schemas. The server does not close it.
	Audit *audit.Log

	// Engine returns the authorization engine that path rules with a
	// check ask, in process (part.Host.Engine under authz run). It is
	// called per request; nil, or an error, refuses such requests with 503
	// check_unavailable.
	Engine func(ctx context.Context) (engine.Engine, error)

	// Tenancy, when set, serves each public request in the tenant its
	// host, path or login hint names, with that tenant's public URL,
	// cookie, seal purposes and session store (tenancy.go). Sessions is
	// then the default tenant's store.
	Tenancy *Tenancy

	// Directory, when set, signs in the users of each tenant's directory
	// for apps that list a provider of type "password" (password.go).
	// Without it a configuration with such a provider does not load.
	Directory *DirectoryLogin

	// For tests.
	HTTPClient func(p *config.Provider) (*http.Client, error)
	Now        func() time.Time
}

// Server holds the gateway state. It is safe for concurrent use.
type Server struct {
	rt       atomic.Pointer[runtime]
	auditLog atomic.Pointer[audit.Log] // Options.Audit; nil: log lines only
	opts     Options
	sessions *session.Store
	tenants  *tenantStores // nil without Options.Tenancy
	// runtimes are the tenants' runtimes; nil without
	// Options.Tenancy.Config.
	runtimes *tenantRuntimes
	keys     *seal.Keyring
	upstream atomic.Pointer[upstreamKeys]
	log      *slog.Logger
	m        *metrics.Registry
	stages   authnStages
	now      func() time.Time
	replay   *saml.ReplayCache // assertion IDs, shared across reloads
	used     *saml.ReplayCache // consumed login states
	jtis     *saml.ReplayCache // back-channel logout token IDs, per provider
	dpopSeen *dpopReplay       // DPoP proofs accepted, across apps and reloads
	limiter  *rateLimiter
	// recovery limits account recovery requests per site, provider and
	// client address (recovery.go); mailWG counts the requests still
	// making and mailing their link, which Close waits for.
	recovery *ratelimit.Limiter
	mailWG   sync.WaitGroup
	admin    [sha256.Size]byte
	reloadMu sync.Mutex
	revalMu  sync.Mutex // one revalidation pass at a time

	tokenMu sync.Mutex
	tokens  map[string]cachedToken

	public, adminMux *http.ServeMux
	envoy            http.Handler // /auth/envoy/, served before the mux
}

type cachedToken struct {
	value   string
	refresh time.Time
	signer  *jose.Signer // a token from a key that no longer signs is not reused
}

// New builds the server and loads the configuration once.
func New(opts Options) (*Server, error) {
	if opts.Load == nil || opts.Sessions == nil || opts.Keys == nil || (len(opts.Signers) == 0 && opts.Upstream == nil) {
		return nil, errors.New("server: Load, Sessions, Keys and Signers are required")
	}
	if len(opts.Signers) > 0 && opts.Upstream != nil {
		return nil, errors.New("server: set Signers or Upstream, not both")
	}
	if opts.Upstream != nil && opts.Upstream.Alg() != keys.ES256 {
		return nil, fmt.Errorf("server: the upstream key ring holds %s keys, want ES256", opts.Upstream.Alg())
	}
	if opts.AdminToken != "" && len(opts.AdminToken) < minAdminTokenSize {
		return nil, fmt.Errorf("server: the admin token must be at least %d characters", minAdminTokenSize)
	}
	if opts.Directory != nil && !opts.Directory.valid() {
		return nil, errors.New("server: Directory needs Users, Passwords and Lockout")
	}
	if t := opts.Tenancy; t != nil {
		if t.Resolver == nil || t.Sessions == nil {
			return nil, errors.New("server: Tenancy needs a Resolver and Sessions")
		}
		if t.Resolver.CookieName() != TenantCookieBase {
			return nil, fmt.Errorf("server: the tenancy resolver's cookie name must be %q", TenantCookieBase)
		}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.New()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.LoginRate <= 0 {
		opts.LoginRate = DefaultLoginRate
	}
	s := &Server{opts: opts, sessions: opts.Sessions, keys: opts.Keys, log: opts.Logger,
		m: opts.Metrics, now: opts.Now, replay: saml.NewReplayCache(0, opts.Now), used: saml.NewReplayCache(0, opts.Now),
		jtis: saml.NewReplayCache(0, opts.Now), dpopSeen: newDPoPReplay(DefaultDPoPReplayEntries),
		limiter: newRateLimiter(opts.LoginRate, opts.Now), tokens: map[string]cachedToken{},
		recovery: ratelimit.New(ratelimit.Options{Now: opts.Now, MaxKeys: maxBuckets})}
	s.stages = authnStages{forwardAuth: s.m.Stage("authn.forward_auth"), session: s.m.Stage("authn.session"),
		decide: s.m.Stage("authn.decide")}
	s.auditLog.Store(opts.Audit)
	if opts.Tenancy != nil {
		s.tenants = newTenantStores(opts.Tenancy, opts.Sessions)
		if opts.Tenancy.Config != nil {
			s.runtimes = &tenantRuntimes{config: opts.Tenancy.Config, m: map[string]*tenantRuntime{}}
		}
	}
	if opts.AdminToken != "" {
		s.admin = sha256.Sum256([]byte(opts.AdminToken))
	}
	if opts.Upstream != nil {
		if err := s.RefreshKeys(); err != nil {
			return nil, err
		}
	} else {
		pub := make([]map[string]string, len(opts.Signers))
		for i, sg := range opts.Signers {
			pub[i] = jose.PublicJWK(sg.Public(), sg.KeyID())
		}
		jwks, _ := json.Marshal(map[string]any{"keys": pub})
		s.upstream.Store(&upstreamKeys{signer: opts.Signers[0], jwks: jwks})
	}

	if err := s.Reload(context.Background()); err != nil {
		return nil, err
	}
	s.m.Gauge("wicket_sessions", "Sessions held in memory.", func() float64 { return float64(s.sessionCount()) })
	s.routes()
	return s, nil
}

// Reload loads the configuration again and swaps it in atomically. On any
// error the running configuration stays in place.
func (s *Server) Reload(ctx context.Context) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	cfg, err := s.opts.Load()
	if err == nil {
		var rt *runtime
		if rt, err = buildRuntime(ctx, cfg, buildOptions{httpClient: s.opts.HTTPClient, now: s.now, replay: s.replay,
			clientKeys: s.opts.ClientKeys, directory: s.opts.Directory != nil}); err == nil {
			s.sessions.SetTimeouts(time.Duration(cfg.Session.IdleTimeout), time.Duration(cfg.Session.AbsoluteTimeout))
			if s.tenants != nil {
				s.tenants.setTimeouts(time.Duration(cfg.Session.IdleTimeout), time.Duration(cfg.Session.AbsoluteTimeout))
			}
			rt.def = s.defaultSite(rt)
			s.rt.Store(rt)
			if s.runtimes != nil {
				s.runtimes.reset(rt)
			}
			s.audit(ctx, audit.Envelope{Action: "config.load"},
				audit.ConfigLoaded{Providers: len(rt.providers), Apps: len(rt.apps)},
				slog.Int("providers", len(rt.providers)), slog.Int("apps", len(rt.apps)))
			return nil
		}
	}
	s.audit(ctx, audit.Envelope{Action: "config.load", Decision: audit.Deny}, audit.ConfigLoadFailed{Error: err.Error()},
		slog.String("error", err.Error()))
	return err
}

func (s *Server) routes() {
	s.public = http.NewServeMux()
	s.route(s.public, "GET /auth", s.handleAuth)
	// Not on the mux: it would answer a "." or ".." segment or a doubled
	// slash in the original path with a redirect to the cleaned path, which
	// Envoy passes to the client, instead of a decision. The route rules
	// resolve those segments themselves.
	s.envoy = s.wrap("/auth/envoy/", s.handleEnvoyAuth)
	s.route(s.public, "GET /login", s.limited(s.handleLogin))
	s.route(s.public, "POST /login/password/{provider}", s.limited(s.handlePasswordLogin))
	s.route(s.public, "GET /register/{provider}", s.limited(s.handleRegisterPage))
	s.route(s.public, "POST /register/{provider}", s.limited(s.handleRegister))
	s.route(s.public, "GET /verify-email", s.limited(s.handleVerifyEmailPage))
	s.route(s.public, "POST /verify-email", s.limited(s.handleVerifyEmail))
	s.route(s.public, "GET /reset/{provider}", s.limited(s.handleRecoverPage(emailtoken.Reset)))
	s.route(s.public, "POST /reset/{provider}", s.limited(s.handleRecover(emailtoken.Reset)))
	s.route(s.public, "GET /magic/{provider}", s.limited(s.handleRecoverPage(emailtoken.Magic)))
	s.route(s.public, "POST /magic/{provider}", s.limited(s.handleRecover(emailtoken.Magic)))
	s.route(s.public, "GET /reset-password", s.limited(s.handleResetPage))
	s.route(s.public, "POST /reset-password", s.limited(s.handleReset))
	s.route(s.public, "GET /magic-link", s.limited(s.handleMagicPage))
	s.route(s.public, "POST /magic-link", s.limited(s.handleMagic))
	s.route(s.public, "GET /account/email", s.handleAccountEmailPage)
	s.route(s.public, "POST /account/email", s.limited(s.handleAccountEmail))
	s.route(s.public, "GET /callback/{provider}", s.limited(s.handleCallback))
	s.route(s.public, "POST /saml/{provider}/acs", s.limited(s.handleACS))
	s.route(s.public, "GET /saml/{provider}/metadata", s.handleSAMLMetadata)
	s.route(s.public, "GET /saml/{provider}/slo", s.limited(s.handleSAMLLogout))
	s.route(s.public, "POST /saml/{provider}/slo", s.limited(s.handleSAMLLogout))
	s.route(s.public, "POST /backchannel-logout/{provider}", s.handleBackchannelLogout)
	s.route(s.public, "GET /logout", s.handleLogoutPage)
	s.route(s.public, "POST /logout", s.limited(s.handleLogout))
	s.route(s.public, "GET /logged-out", s.handleLoggedOut)
	s.route(s.public, "GET /sessions", s.handleSessionsPage)
	s.route(s.public, "POST /sessions/end", s.limited(s.handleEndSession))
	s.route(s.public, "GET /.well-known/jwks.json", s.handleJWKS)
	s.route(s.public, "GET /jwks/client", s.handleClientJWKS)
	s.route(s.public, "GET /healthz", s.handleHealth)
	s.route(s.public, "/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, "not_found", "no such endpoint")
	})

	s.adminMux = http.NewServeMux()
	s.route(s.adminMux, "GET /admin/sessions", s.adminOnly(s.handleListSessions))
	s.route(s.adminMux, "DELETE /admin/sessions/{id}", s.adminOnly(s.handleRevokeSession))
	s.route(s.adminMux, "POST /admin/sessions/revoke", s.adminOnly(s.handleRevokeSubject))
	s.route(s.adminMux, "POST /admin/reload", s.adminOnly(s.handleReload))
	s.route(s.adminMux, "POST /admin/explain", s.adminOnly(s.handleExplain))
	s.tenantObjectRoutes()
	s.orgRoutes()
	s.directoryRoutes()
	s.route(s.adminMux, "GET /metrics", s.adminOnly(s.handleMetrics))
	s.route(s.adminMux, "GET /healthz", s.handleHealth)
	s.route(s.adminMux, "/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, "not_found", "no such endpoint")
	})
}

// Handler serves the public endpoints (forward-auth, login, logout, JWKS).
// With Options.Tenancy each request is first resolved to its tenant.
func (s *Server) Handler() http.Handler {
	h := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.EscapedPath(), "/auth/envoy/") {
			s.envoy.ServeHTTP(w, r)
			return
		}
		s.public.ServeHTTP(w, r)
	}))
	if s.tenants != nil {
		h = s.tenantHandler(h)
	}
	return h
}

// sessionCount is the sessions held in every open store.
func (s *Server) sessionCount() int {
	n := s.sessions.Len()
	if s.tenants != nil {
		s.tenants.each(func(_ tenant.Scope, e *scopeStore) {
			if e.opened {
				n += e.sessions.Len()
			}
		})
	}
	return n
}

// AdminHandler serves the admin API and metrics.
func (s *Server) AdminHandler() http.Handler { return s.adminMux }

// Sweep drops expired sessions; call it periodically.
func (s *Server) Sweep() {
	if err := s.sessions.Sweep(); err != nil {
		s.log.Error("session sweep failed", "error", err.Error())
	}
	if s.tenants != nil {
		s.tenants.each(func(sc tenant.Scope, e *scopeStore) {
			if e.opened {
				if err := e.sessions.Sweep(); err != nil {
					s.log.Error("session sweep failed", "tenant", sc.String(), "error", err.Error())
				}
			}
		})
	}
	s.tokenMu.Lock()
	now := s.now()
	for k, t := range s.tokens {
		if !now.Before(t.refresh) {
			delete(s.tokens, k)
		}
	}
	s.tokenMu.Unlock()
	s.limiter.sweep()
	s.recovery.Sweep()
}

type ctxKey int

const requestIDKey ctxKey = 0

var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func newRequestID(r *http.Request) string {
	if id := r.Header.Get(requestIDHeader); requestIDRe.MatchString(id) {
		return id
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func requestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey).(string)
	return id
}

// statusWriter remembers the response code for logs and metrics.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// route wraps a handler with request IDs, security headers, panic recovery,
// logging and metrics.
func (s *Server) route(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	mux.Handle(pattern, s.wrap(pattern[strings.IndexByte(pattern, ' ')+1:], h))
}

// wrap is route's wrapping of h, with path as the route's name in logs
// and metrics.
func (s *Server) wrap(path string, h http.HandlerFunc) http.Handler {
	latency := s.m.Histogram("wicket_http_request_duration_seconds", `route="`+path+`"`, "HTTP request latency.")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := newRequestID(r)
		sw := &statusWriter{ResponseWriter: w}
		hd := sw.Header()
		hd.Set(requestIDHeader, id)
		hd.Set("Cache-Control", "no-store")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		hd.Set("Content-Security-Policy", contentSecurityPolicy)
		// The correlation ID (the traceparent's trace ID, or a new one) goes
		// into every log line written with ctx and every audit record.
		r, _ = logging.Correlate(r)
		ctx := context.WithValue(r.Context(), requestIDKey, id)
		r = r.WithContext(ctx)
		defer func() {
			if p := recover(); p != nil {
				s.log.ErrorContext(ctx, "panic", "request_id", id, "route", path, "panic", fmt.Sprint(p))
				if sw.code == 0 {
					writeError(sw, r, http.StatusInternalServerError, "internal", "internal error")
				}
			}
			code := sw.code
			if code == 0 {
				code = http.StatusOK
			}
			latency.Observe(time.Since(start))
			s.m.Counter("wicket_http_requests_total", fmt.Sprintf(`route=%q,code="%d"`, path, code), "HTTP requests.").Inc()
			lvl := slog.LevelInfo
			if code >= 500 {
				lvl = slog.LevelError
			} else if path == "/auth" || path == "/auth/envoy/" || path == "/healthz" {
				lvl = slog.LevelDebug // every proxied request hits these
			}
			s.log.Log(ctx, lvl, "request", "request_id", id, "method", r.Method, "route", path,
				"status", code, "duration_ms", float64(time.Since(start).Microseconds())/1000)
		}()
		h(sw, r)
	})
}

// adminOnly requires the admin bearer token when one is configured.
func (s *Server) adminOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opts.AdminToken != "" {
			tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			sum := sha256.Sum256([]byte(tok))
			if !ok || subtle.ConstantTimeCompare(sum[:], s.admin[:]) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="wicket-admin"`)
				writeError(w, r, http.StatusUnauthorized, "unauthenticated", "missing or invalid admin token")
				return
			}
		}
		h(w, r)
	}
}

// limited applies the per-client rate limit used for login endpoints.
func (s *Server) limited(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if wait, ok := s.limiter.allow(clientIP(r, s.opts.TrustedProxies)); !ok {
			w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
			s.m.Counter("wicket_rate_limited_total", "", "Requests refused by the login rate limit.").Inc()
			writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests; retry later")
			return
		}
		h(w, r)
	}
}

// audit records one event: an "audit" log line with attrs, as wicket wrote
// it, and, with Options.Audit, a typed record in the hash chain carrying the
// request's correlation ID (see logging.Correlate). A record that can't be
// written is counted and logged; the request it describes has already
// happened.
func (s *Server) audit(ctx context.Context, env audit.Envelope, p audit.Payload, attrs ...slog.Attr) {
	event := strings.TrimPrefix(p.AuditEvent(), "authn.")
	rid := requestIDFrom(ctx)
	attrs = append([]slog.Attr{slog.Bool("audit", true), slog.String("event", event),
		slog.String("request_id", rid)}, attrs...)
	if env.Tenant == "" {
		env.Tenant = auditTenant(ctx)
	}
	if env.Tenant != "" {
		attrs = append(attrs, slog.String("tenant", env.Tenant))
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, "audit", attrs...)
	al := s.auditLog.Load()
	if al == nil {
		return
	}
	env.Actor = audit.Clean(env.Actor, audit.MaxEnvelopeBytes)
	env.Subject = audit.Clean(env.Subject, audit.MaxEnvelopeBytes)
	env.CorrelationID = logging.CorrelationID(ctx)

	if err := al.Write(env, p); err != nil {
		s.m.Counter("wicket_audit_failures_total", "", "Audit records that could not be written.").Inc()
		s.log.ErrorContext(ctx, "audit write failed", "event", event, "request_id", rid, "error", err.Error())
		return
	}
	s.m.Counter("wicket_audit_records_total", `event="`+event+`"`, "Audit records written.").Inc()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg,
		"request_id": requestIDFrom(r.Context())}})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if al := s.auditLog.Load(); al != nil && !al.Healthy() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "audit log unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Write(s.upstreamKeys().jwks)
}

// handleClientJWKS publishes the keys providers verify this gateway's
// client assertions with (private_key_jwt): every client ring's current
// and next keys and its retired keys inside their overlap. With no
// provider using private_key_jwt the set is empty.
func (s *Server) handleClientJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Write(oidc.ClientJWKS(s.now(), s.runtimeOf(r).clientRings...))
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", metrics.ContentType)
	_ = s.m.Write(w)
}

// upstreamKeys is the key that signs upstream tokens and the JWK Set
// published at /.well-known/jwks.json, swapped together.
type upstreamKeys struct {
	key    *keys.Key // the ring's current key it was built from; nil with Signers
	signer *jose.Signer
	jwks   []byte
}

// RefreshKeys rebuilds the upstream signer and the published JWKS from the
// Upstream ring, for a ring that rotated or pruned. Without a ring it does
// nothing. Tokens already issued keep verifying for as long as the ring
// keeps their key.
func (s *Server) RefreshKeys() error {
	r := s.opts.Upstream
	if r == nil {
		return nil
	}
	cur := r.Current()
	priv, ok := cur.Signer().(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("server: upstream key %s is not an ECDSA key", cur.ID())
	}
	sg, err := jose.NewSigner(priv)
	if err != nil {
		return fmt.Errorf("server: upstream key %s: %w", cur.ID(), err)
	}
	s.upstream.Store(&upstreamKeys{key: cur, signer: sg, jwks: keys.JWKS(s.now(), r)})
	return nil
}

// upstreamKeys returns the keys in use, rebuilding them first when the
// ring's current key changed and RefreshKeys has not run yet, so a token is
// never signed by a key the published set lacks.
func (s *Server) upstreamKeys() *upstreamKeys {
	u := s.upstream.Load()
	if r := s.opts.Upstream; r != nil && r.Current() != u.key {
		if err := s.RefreshKeys(); err != nil {
			s.log.Error("upstream signing key unusable; signing with the previous one", "error", err.Error())
			return u
		}
		u = s.upstream.Load()
	}
	return u
}
