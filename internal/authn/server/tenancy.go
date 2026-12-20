package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/authn/saml"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// TenantCookieBase is the cookie name a Tenancy resolver must be built
// with. The server puts the __Host- or __Secure- prefix in front of the
// name each scope resolves to: "__Host-wicket" for the default tenant,
// "__Host-wicket.acme" for tenant acme, "__Host-wicket.acme.eng" for its
// organization eng.
const TenantCookieBase = "wicket"

// Tenancy serves each public request in the tenant (or organization) its
// host, path or login hint names. Each scope gets its own public URL (for
// login links, redirects, OpenID Connect callbacks and the issuer of
// upstream tokens), its own session cookie, its own seal purposes, so a
// cookie, login state or form token made for one scope never opens in
// another, and its own session store, so one scope's users can neither
// see nor end another's sessions.
type Tenancy struct {
	// Resolver names each request's scope. Its CookieName must be
	// TenantCookieBase and its public URL the configuration's public_url.
	// The admin API is not resolved from its requests: a call that names
	// a tenant works in that scope (Resolver.Address), any other on
	// Options.Sessions.
	Resolver *tenant.Resolver
	// Sessions opens the session store of a scope other than the
	// resolver's default tenant, whose store is Options.Sessions. It is
	// called the first time a request resolves to the scope; the server
	// keeps the store and closes it in Close. An error refuses the
	// request with 503 tenant_unavailable, and the next request tries
	// again.
	Sessions func(tenant.Scope) (*session.Store, error)
}

// scopeStore is the session store of one scope, opened once.
type scopeStore struct {
	ready    chan struct{} // closed once sessions or err is set
	sessions *session.Store
	err      error
	tag      string // seal purpose suffix; "" for the default tenant
	opened   bool   // opened by Tenancy.Sessions, so Close closes it
}

// tenantStores holds the session store of every scope served so far.
type tenantStores struct {
	open func(tenant.Scope) (*session.Store, error)
	mu   sync.Mutex
	m    map[tenant.Scope]*scopeStore
	// timeouts are the configuration's session timeouts, applied to each
	// store as it opens and to all of them on a reload.
	idle, absolute time.Duration
}

func newTenantStores(t *Tenancy, def *session.Store) *tenantStores {
	ts := &tenantStores{open: t.Sessions, m: map[tenant.Scope]*scopeStore{}}
	if sc, ok := t.Resolver.Default(); ok {
		e := &scopeStore{ready: make(chan struct{}), sessions: def}
		close(e.ready)
		ts.m[sc] = e
	}
	return ts
}

// get returns the store of sc, opening it the first time. Concurrent
// first requests share one open; a failed open is forgotten, so the next
// request tries again.
func (ts *tenantStores) get(sc tenant.Scope) (*scopeStore, error) {
	ts.mu.Lock()
	e := ts.m[sc]
	if e != nil {
		ts.mu.Unlock()
		<-e.ready
		if e.err != nil {
			return nil, e.err
		}
		return e, nil
	}
	e = &scopeStore{ready: make(chan struct{}), tag: scopeTag(sc), opened: true}
	ts.m[sc] = e
	idle, absolute := ts.idle, ts.absolute
	ts.mu.Unlock()
	st, err := ts.open(sc)
	if err == nil && st == nil {
		err = errors.New("no session store")
	}
	if err != nil {
		e.err = fmt.Errorf("%w: sessions of %s: %w", errTenantSessions, sc, err)
		close(e.ready)
		ts.mu.Lock()
		delete(ts.m, sc)
		ts.mu.Unlock()
		return nil, e.err
	}
	st.SetTimeouts(idle, absolute)
	e.sessions = st
	close(e.ready)
	return e, nil
}

var errTenantSessions = errors.New("tenant sessions unavailable")

// scopeTag is the seal purpose suffix of a scope other than the default
// tenant: a digest of the scope, so every purpose stays within the
// keyring's 64 bytes whatever the IDs' lengths.
func scopeTag(sc tenant.Scope) string {
	sum := sha256.Sum256([]byte("wicket scope\x00" + sc.String()))
	return "@" + base64.RawURLEncoding.EncodeToString(sum[:16])
}

// each calls fn with every open store, the default tenant's included.
func (ts *tenantStores) each(fn func(sc tenant.Scope, e *scopeStore)) {
	ts.mu.Lock()
	list := make([]struct {
		sc tenant.Scope
		e  *scopeStore
	}, 0, len(ts.m))
	for sc, e := range ts.m {
		list = append(list, struct {
			sc tenant.Scope
			e  *scopeStore
		}{sc, e})
	}
	ts.mu.Unlock()
	for _, x := range list {
		select {
		case <-x.e.ready:
			if x.e.err == nil {
				fn(x.sc, x.e)
			}
		default: // still opening: nothing in it yet
		}
	}
}

// setTimeouts applies a reload's session timeouts to every store.
func (ts *tenantStores) setTimeouts(idle, absolute time.Duration) {
	ts.mu.Lock()
	ts.idle, ts.absolute = idle, absolute
	ts.mu.Unlock()
	ts.each(func(_ tenant.Scope, e *scopeStore) { e.sessions.SetTimeouts(idle, absolute) })
}

// close closes the stores Tenancy.Sessions opened.
func (ts *tenantStores) close() error {
	var errs []error
	ts.each(func(sc tenant.Scope, e *scopeStore) {
		if e.opened {
			if err := e.sessions.Close(); err != nil {
				errs = append(errs, fmt.Errorf("sessions of %s: %w", sc, err))
			}
		}
	})
	return errors.Join(errs...)
}

// Close closes the session stores Tenancy.Sessions opened. It does not
// close Options.Sessions.
func (s *Server) Close() error {
	if s.tenants == nil {
		return nil
	}
	return s.tenants.close()
}

// site is where a public request is served: the scope's public URL and
// origin, its session cookie, its seal purposes and its session store.
// Without tenancy there is one site, the configuration's.
type site struct {
	scope  tenant.Scope // zero without tenancy
	public string       // base URL, without a trailing slash
	origin string       // scheme://host of public
	cookie string       // session cookie name
	domain string       // session cookie domain; "" for a host-only cookie
	// tag is appended to every seal purpose; "" for the default tenant
	// and without tenancy, so their cookies and tokens keep opening.
	tag      string
	sessions *session.Store
}

// purpose is p sealed for this site.
func (st *site) purpose(p string) string { return p + st.tag }

// tenanted says the site is a scope other than the configuration's own
// public URL.
func (st *site) tenanted(rt *runtime) bool { return st.public != rt.cfg.PublicURL }

// samlSP is SAML provider p's service provider at this site. At the
// configuration's public URL it is the provider's own, whose entity ID
// may be configured; at any other scope's address its entity ID is that
// address's metadata URL, <public>/saml/<id>/metadata, and its ACS and
// SLO are <public>/saml/<id>/acs and /slo, so the identity provider knows
// each scope as a service provider of its own and a response or logout
// message for one scope is refused at every other. All of them share the
// provider's IdP metadata, key and replay cache.
func (st *site) samlSP(rt *runtime, p *provider) (*saml.SP, error) {
	if !st.tenanted(rt) {
		return p.saml, nil
	}
	base := st.public + "/saml/" + p.id
	ep := saml.Endpoints{EntityID: base + "/metadata", ACSURL: base + "/acs"}
	if p.saml.Endpoints().SLOURL != "" {
		ep.SLOURL = base + "/slo"
	}
	return p.saml.At(ep)
}

// callbackURL is the OpenID Connect redirect_uri of provider pid at this
// site, or "" for the one the provider was configured with.
func (st *site) callbackURL(rt *runtime, pid string) string {
	if !st.tenanted(rt) {
		return ""
	}
	return st.public + "/callback/" + pid
}

type (
	siteKey    struct{}
	refusalKey struct{}
)

func withSite(r *http.Request, ss *scopeSite) context.Context {
	return context.WithValue(r.Context(), siteKey{}, ss)
}

func contextWithError(r *http.Request, err error) context.Context {
	return context.WithValue(r.Context(), refusalKey{}, err)
}

// scopeSite is what the tenancy middleware learned about a request.
type scopeSite struct {
	res   tenant.Resolution
	store *scopeStore
}

// site returns where r is served. rt gives the cookie domain and, without
// tenancy, the public URL.
func (s *Server) site(r *http.Request, rt *runtime) *site {
	ss, _ := r.Context().Value(siteKey{}).(*scopeSite)
	if ss == nil {
		return s.defaultSite(rt)
	}
	st := &site{scope: ss.res.Scope, public: ss.res.PublicURL, tag: ss.store.tag, sessions: ss.store.sessions}
	st.origin = originOf(st.public)
	host := strings.TrimPrefix(st.origin, "https://")
	if d := rt.cfg.CookieDomain; d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
		st.domain = d
	}
	if st.domain == "" {
		st.cookie = "__Host-" + ss.res.Cookie
	} else {
		st.cookie = "__Secure-" + ss.res.Cookie
	}
	return st
}

// defaultSite is the site of the configuration's public URL with
// Options.Sessions: every public request without tenancy, and the admin
// API with it. Reload builds it once per runtime, so a request without
// tenancy allocates nothing for it.
func (s *Server) defaultSite(rt *runtime) *site {
	if rt.def != nil {
		return rt.def
	}
	return &site{public: rt.cfg.PublicURL, origin: rt.public.Scheme + "://" + rt.public.Host,
		cookie: sessionCookieName(rt), domain: rt.cfg.CookieDomain, sessions: s.sessions}
}

// originOf is the scheme and host of an absolute URL.
func originOf(u string) string {
	i := strings.Index(u, "://")
	if i < 0 {
		return u
	}
	if j := strings.IndexByte(u[i+3:], '/'); j >= 0 {
		return u[:i+3+j]
	}
	return u
}

// tenantHandler resolves each request's scope and opens its session store
// before next serves it. /healthz is answered whatever the host or path.
func (s *Server) tenantHandler(next http.Handler) http.Handler {
	refuse := s.wrap("tenant", func(w http.ResponseWriter, r *http.Request) {
		err, _ := r.Context().Value(refusalKey{}).(error)
		status, reason := tenant.RefusalOf(err)
		if errors.Is(err, errTenantSessions) {
			status, reason = http.StatusServiceUnavailable, "tenant_unavailable"
		}
		if status >= http.StatusInternalServerError {
			s.log.ErrorContext(r.Context(), "tenant unavailable", "request_id", requestIDFrom(r.Context()), "error", err.Error())
		}
		s.m.Counter("wicket_tenant_refusals_total", `reason="`+reason+`"`, "Public requests refused because their tenant did not resolve.").Inc()
		writeError(w, r, status, reason, tenantRefusalText(reason))
	})
	fail := func(w http.ResponseWriter, r *http.Request, err error) {
		refuse.ServeHTTP(w, r.WithContext(contextWithError(r, err)))
	}
	resolved := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := tenant.ResolutionFrom(r.Context())
		e, err := s.tenants.get(res.Scope)
		if err != nil {
			fail(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(withSite(r, &scopeSite{res: res, store: e})))
	})
	h := s.opts.Tenancy.Resolver.Handler(resolved, fail)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func tenantRefusalText(reason string) string {
	switch reason {
	case "tenant_disabled":
		return "this tenant is disabled"
	case "tenant_conflict":
		return "the host and the path name different tenants"
	case "tenant_required":
		return "name a tenant in the host or the path"
	case "tenant_unavailable":
		return "this tenant cannot be served right now; try again"
	}
	return "no such tenant"
}

// auditTenant is the scope of the request ctx belongs to for its audit
// records: "tenant" or "tenant/org", or "" for the default tenant and
// without tenancy.
func auditTenant(ctx context.Context) string {
	if ss, _ := ctx.Value(siteKey{}).(*scopeSite); ss != nil && ss.store.tag != "" {
		return ss.res.Scope.String()
	}
	return ""
}

// adminScope is the request and site an admin call works in: the scope
// its tenant parameter names ("tenant" or "tenant/org"), or, when name is
// empty, the configuration's public URL with Options.Sessions, as without
// tenancy. The request carries the scope, so the call's audit records and
// log lines name the tenant. A scope that cannot be served is refused the
// way a public request to it is: 404 tenant_not_found, 403
// tenant_disabled, or 503 tenant_unavailable; a tenant on a gateway
// without tenancy, or one that is not a scope, is 400 invalid_argument.
// ok is false once the refusal is written.
func (s *Server) adminScope(w http.ResponseWriter, r *http.Request, rt *runtime, name string) (_ *http.Request, _ *site, ok bool) {
	if name == "" {
		return r, s.defaultSite(rt), true
	}
	if s.tenants == nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "this gateway serves no tenants; leave tenant out")
		return nil, nil, false
	}
	if len(name) > 2*tenant.MaxIDLen+1 {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", "tenant is too long")
		return nil, nil, false
	}
	sc, err := tenant.ParseScope(name)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_argument", `tenant must be "tenant" or "tenant/organization" in lowercase letters, digits and inner hyphens`)
		return nil, nil, false
	}
	res, err := s.opts.Tenancy.Resolver.Address(sc)
	var e *scopeStore
	if err == nil {
		e, err = s.tenants.get(sc)
	}
	if err != nil {
		status, reason := tenant.RefusalOf(err)
		if errors.Is(err, errTenantSessions) {
			status, reason = http.StatusServiceUnavailable, "tenant_unavailable"
		}
		if status >= http.StatusInternalServerError {
			s.log.ErrorContext(r.Context(), "tenant unavailable", "request_id", requestIDFrom(r.Context()), "tenant", sc.String(), "error", err.Error())
		}
		writeError(w, r, status, reason, tenantRefusalText(reason))
		return nil, nil, false
	}
	r = r.WithContext(tenant.WithResolution(r.Context(), res))
	r = r.WithContext(withSite(r, &scopeSite{res: res, store: e}))
	return r, s.site(r, rt), true
}
