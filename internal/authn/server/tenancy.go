package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/authn/saml"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/authn/tenantconfig"
	"github.com/laiwf94/authz/internal/platform/audit"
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
	// Config, when set, returns the configuration a tenant is served
	// with, given the file's (tenantconfig.Store.Config fits): the file's
	// itself, the same pointer, for a tenant served as the file says, or
	// the file's composed with the tenant's own providers and apps. The
	// scope it is called with is a tenant, never an organization: an
	// organization is served with its tenant's configuration. It is
	// called on a tenant's first request, again after a reload and after
	// TenantChanged; the server builds the tenant's providers, apps,
	// SAML service providers, revalidation and back-channel logout from
	// what it returns. An error refuses the tenant's requests with 503
	// tenant_unavailable for tenantRetry, then the next request tries
	// again. Nil serves every tenant with the file's configuration.
	Config func(base *config.Config, sc tenant.Scope) (*config.Config, error)
	// Objects, when set, are the tenants' own configuration objects the
	// admin API lists, stores and removes under /admin/tenants/{tenant}/
	// (providers, apps), each write checked against the running file
	// configuration. The store's OnChange should call TenantChanged and
	// Config should read from it. Nil answers those calls with 404.
	Objects *tenantconfig.Store
	// Orgs, when set, keeps organizations' members and invitations: the
	// admin API lists, stores and removes them under
	// /admin/tenants/{tenant}/orgs/{org}/ (members, invitations), and
	// GET /invitation at an organization's address lets a user sign in
	// with one of the tenant's providers and accept an invitation (orgs.go).
	// Nil answers those with 404.
	Orgs *orgs.Store
}

// tenantRetry is how long a tenant whose configuration could not be
// built is refused before the next request builds it again, so a tenant
// whose identity provider is down is not asked for its metadata on every
// request.
const tenantRetry = 5 * time.Second

// tenantBuildTimeout bounds building one tenant's runtime: fetching its
// SAML providers' metadata, mostly.
const tenantBuildTimeout = 30 * time.Second

// tenantRuntime is the runtime of one tenant, built once over a base
// runtime.
type tenantRuntime struct {
	ready  chan struct{} // closed once rt or err is set
	rt     *runtime
	err    error
	failed time.Time // when err was set
}

// tenantRuntimes holds the runtime of every tenant served since the last
// reload, by tenant ID. A tenant served with the file's configuration
// holds the base runtime itself, so an idle tenant costs one map entry.
type tenantRuntimes struct {
	config func(*config.Config, tenant.Scope) (*config.Config, error)
	mu     sync.RWMutex
	base   *runtime // the runtime every entry was built over
	m      map[string]*tenantRuntime
	// gen goes up after every change to m that drops an entry (a reload,
	// TenantChanged), so a runtime cached in a scope's slot
	// (scopeRuntime) is used only while its tenant's entry stands.
	gen atomic.Uint64
	// shared is the handle of the runtime most tenants are served with,
	// the base, at the current generation: one object every scope's slot
	// points to, so finding a tenant's runtime reads no memory of the
	// tenant's own.
	shared atomic.Pointer[runtimeHandle]
}

// runtimeHandle is a tenant's runtime as of generation gen of
// tenantRuntimes.gen. It never changes once made.
type runtimeHandle struct {
	rt  *runtime
	gen uint64
}

// handle returns the handle of rt at generation g: the shared one when
// rt is the base runtime.
func (tr *tenantRuntimes) handle(rt *runtime, g uint64) *runtimeHandle {
	if h := tr.shared.Load(); h != nil && h.rt == rt && h.gen == g {
		return h
	}
	h := &runtimeHandle{rt: rt, gen: g}
	tr.mu.RLock()
	base := tr.base
	tr.mu.RUnlock()
	if rt == base {
		tr.shared.Store(h)
	}
	return h
}

// scopeRuntime is runtimeFor tenant id, for a request in a scope of it
// whose registry slot is sl (nil without one): the runtime the slot
// keeps, while no reload or TenantChanged has dropped it since, so a
// request at a node with many tenants neither looks its tenant up in a
// second map nor reads memory of the tenant's own. The slot points to a
// runtimeHandle, which for every tenant served with the base runtime is
// one shared object.
func (s *Server) scopeRuntime(ctx context.Context, sl *tenant.Slot, id string) (*runtime, error) {
	tr := s.runtimes
	if tr == nil {
		return s.rt.Load(), nil
	}
	g := tr.gen.Load()
	if sl != nil {
		if h, _ := sl.Aux.Load().(*runtimeHandle); h != nil && h.gen == g {
			return h.rt, nil
		}
	}
	rt, err := s.runtimeFor(ctx, id)
	if err == nil && sl != nil {
		// g was read before the lookup, so the handle never names a
		// generation newer than the runtime; one stored by a request that
		// started at an older generation only makes the next request look
		// the runtime up again.
		sl.Aux.Store(tr.handle(rt, g))
	}
	return rt, err
}

// runtimeFor returns the runtime tenant id is served with, building it
// over the running configuration the first time, after a reload and
// after TenantChanged. Concurrent first requests share one build.
func (s *Server) runtimeFor(ctx context.Context, id string) (*runtime, error) {
	tr := s.runtimes
	if tr == nil {
		return s.rt.Load(), nil
	}
	tr.mu.RLock()
	e := tr.m[id]
	tr.mu.RUnlock()
	if e != nil {
		select {
		case <-e.ready:
			if e.err == nil {
				return e.rt, nil
			}
		default:
		}
	}
	for {
		tr.mu.Lock()
		e = tr.m[id]
		if e == nil {
			e = &tenantRuntime{ready: make(chan struct{})}
			// id comes from the request; the map keeps a copy.
			tr.m[strings.Clone(id)] = e
			base := tr.base
			tr.mu.Unlock()
			s.buildTenant(ctx, tr, base, id, e)
			return e.rt, e.err
		}
		tr.mu.Unlock()
		<-e.ready
		if e.err == nil {
			return e.rt, nil
		}
		if s.now().Sub(e.failed) < tenantRetry {
			return nil, e.err
		}
		// The failure is old: forget it and build again, unless another
		// request already did.
		tr.mu.Lock()
		if tr.m[id] == e {
			delete(tr.m, id)
			tr.gen.Add(1)
		}
		tr.mu.Unlock()
	}
}

// reset starts the cache again over base, the runtime a reload built:
// every tenant is built again over it at its next request. Builds in
// progress finish for the requests waiting on them.
func (tr *tenantRuntimes) reset(base *runtime) {
	tr.mu.Lock()
	tr.base, tr.m = base, map[string]*tenantRuntime{}
	tr.gen.Add(1)
	tr.mu.Unlock()
}

// buildTenant builds tenant id's runtime over base into e.
func (s *Server) buildTenant(ctx context.Context, tr *tenantRuntimes, base *runtime, id string, e *tenantRuntime) {
	defer close(e.ready)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tenantBuildTimeout)
	defer cancel()
	cfg, err := tr.config(base.cfg, tenant.In(id))
	switch {
	case err != nil:
	case cfg == base.cfg:
		e.rt = base
		return
	case cfg == nil:
		err = errors.New("no configuration")
	default:
		var rt *runtime
		if rt, err = buildRuntime(ctx, cfg, buildOptions{httpClient: s.opts.HTTPClient, now: s.now, replay: s.replay,
			clientKeys: s.opts.ClientKeys, reuse: base, directory: s.opts.Directory != nil}); err == nil {
			rt.def = &site{public: rt.cfg.PublicURL, origin: rt.public.Scheme + "://" + rt.public.Host,
				cookie: sessionCookieName(rt), domain: rt.cfg.CookieDomain, sessions: s.sessions}
			e.rt = rt
			s.audit(ctx, audit.Envelope{Action: "config.load", Tenant: id},
				audit.ConfigLoaded{Providers: len(rt.providers), Apps: len(rt.apps)},
				slog.Int("providers", len(rt.providers)), slog.Int("apps", len(rt.apps)))
			return
		}
	}
	e.err, e.failed = fmt.Errorf("%w: configuration of %s: %w", errTenantConfig, id, err), s.now()
	s.audit(ctx, audit.Envelope{Action: "config.load", Decision: audit.Deny, Tenant: id}, audit.ConfigLoadFailed{Error: err.Error()},
		slog.String("error", err.Error()))
}

var errTenantConfig = errors.New("tenant configuration unavailable")

// TenantChanged drops the runtime tenant id is served with, so its next
// request builds it again from Tenancy.Config. Call it after a change to
// the tenant's own configuration objects; tenantconfig.Store.OnChange
// fits. A request already being served keeps the runtime it started
// with.
func (s *Server) TenantChanged(id string) {
	if tr := s.runtimes; tr != nil {
		tr.mu.Lock()
		delete(tr.m, id)
		tr.gen.Add(1)
		tr.mu.Unlock()
	}
}

// cachedRuntimes calls fn with every tenant runtime built over base
// other than base itself.
func (s *Server) cachedRuntimes(base *runtime, fn func(id string, rt *runtime)) {
	tr := s.runtimes
	if tr == nil {
		return
	}
	type entry struct {
		id string
		rt *runtime
	}
	var list []entry
	tr.mu.RLock()
	if tr.base == base {
		for id, e := range tr.m {
			select {
			case <-e.ready:
				if e.err == nil && e.rt != base {
					list = append(list, entry{id, e.rt})
				}
			default:
			}
		}
	}
	tr.mu.RUnlock()
	for _, x := range list {
		fn(x.id, x.rt)
	}
}

type runtimeKey struct{}

// runtimeOf is the runtime r is served with: its tenant's, which the
// tenancy middleware or adminScope put in its context, or the running
// configuration's.
func (s *Server) runtimeOf(r *http.Request) *runtime {
	if rt, _ := r.Context().Value(runtimeKey{}).(*runtime); rt != nil {
		return rt
	}
	return s.rt.Load()
}

func withRuntime(r *http.Request, rt *runtime) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), runtimeKey{}, rt))
}

// scopeStore is the session store of one scope, opened once.
type scopeStore struct {
	ready    chan struct{} // closed once sessions or err is set
	sessions *session.Store
	err      error
	tag      string // seal purpose suffix; "" for the default tenant
	opened   bool   // opened by Tenancy.Sessions, so Close closes it
	// isOpen is set once sessions is, so a request finds an open store
	// without reading ready.
	isOpen atomic.Bool
}

// tenantStores holds the session store of every scope served so far.
type tenantStores struct {
	open func(tenant.Scope) (*session.Store, error)
	mu   sync.RWMutex
	m    map[tenant.Scope]*scopeStore
	// timeouts are the configuration's session timeouts, applied to each
	// store as it opens and to all of them on a reload.
	idle, absolute time.Duration
}

func newTenantStores(t *Tenancy, def *session.Store) *tenantStores {
	ts := &tenantStores{open: t.Sessions, m: map[tenant.Scope]*scopeStore{}}
	if sc, ok := t.Resolver.Default(); ok {
		e := &scopeStore{ready: make(chan struct{}), sessions: def}
		e.isOpen.Store(true)
		close(e.ready)
		ts.m[sc] = e
	}
	return ts
}

// get returns the store of sc, opening it the first time. Concurrent
// first requests share one open; a failed open is forgotten, so the next
// request tries again.
func (ts *tenantStores) get(sc tenant.Scope) (*scopeStore, error) {
	// Every public request looks its store up: under the read lock, so
	// requests to open stores do not queue behind each other.
	ts.mu.RLock()
	e := ts.m[sc]
	ts.mu.RUnlock()
	if e != nil && e.isOpen.Load() {
		return e, nil
	}
	if e != nil {
		<-e.ready
		if e.err != nil {
			return nil, e.err
		}
		return e, nil
	}
	ts.mu.Lock()
	e = ts.m[sc]
	if e != nil {
		ts.mu.Unlock()
		<-e.ready
		if e.err != nil {
			return nil, e.err
		}
		return e, nil
	}
	e = &scopeStore{ready: make(chan struct{}), tag: scopeTag(sc), opened: true}
	// sc's IDs come from the request; the map keeps copies, not the
	// request's path or host.
	sc = tenant.Scope{Tenant: strings.Clone(sc.Tenant), Org: strings.Clone(sc.Org)}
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
	e.isOpen.Store(true)
	close(e.ready)
	return e, nil
}

// scope is get for a resolved request: the store the scope's Slot holds
// when the resolver's Check gave one (one lookup per request finds the
// registry's answer and the store), else get's, which the Slot then
// keeps.
func (ts *tenantStores) scope(res tenant.Resolution) (*scopeStore, error) {
	if res.Slot != nil {
		if e, _ := res.Slot.Value.Load().(*scopeStore); e != nil {
			return e, nil
		}
	}
	e, err := ts.get(res.Scope)
	if err == nil && res.Slot != nil {
		res.Slot.Value.Store(e)
	}
	return e, err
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

// Close waits for the recovery links still being mailed, then closes the
// session stores Tenancy.Sessions opened. It does not close
// Options.Sessions.
func (s *Server) Close() error {
	s.mailWG.Wait()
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
	res   *tenant.Resolution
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
		if errors.Is(err, errTenantSessions) || errors.Is(err, errTenantConfig) {
			status, reason = http.StatusServiceUnavailable, "tenant_unavailable"
		}
		if errors.Is(err, errTenantConfig) {
			w.Header().Set("Retry-After", fmt.Sprint(int(tenantRetry/time.Second)))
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
	rv := s.opts.Tenancy.Resolver
	// What Resolver.Handler does, with the server's site and runtime put
	// in the same request: every public request pays for one request
	// copy and two context allocations, not one of each per value.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		res, path, err := rv.Resolve(r)
		if err != nil {
			fail(w, r, err)
			return
		}
		sc := &siteContext{ResolvedContext: tenant.ResolvedContext{Context: r.Context(), Resolution: res}}
		e, err := s.tenants.scope(res)
		var rt *runtime
		if err == nil {
			rt, err = s.scopeRuntime(sc, res.Slot, res.Scope.Tenant)
		}
		if err != nil {
			fail(w, tenant.Routed(r, &sc.ResolvedContext, path), err)
			return
		}
		sc.site = scopeSite{res: &sc.Resolution, store: e}
		if rt != s.rt.Load() {
			sc.rt = rt
		}
		next.ServeHTTP(w, tenant.RoutedTo(r, sc, path, &sc.url))
	})
}

// siteContext is a resolved public request's context: its resolution,
// its scopeSite and, when it is not the running configuration's, the
// runtime its tenant is served with, and the request's URL without the
// tenant prefix, in one allocation.
type siteContext struct {
	tenant.ResolvedContext
	site scopeSite
	rt   *runtime // nil: the running configuration's
	url  url.URL
}

func (c *siteContext) Value(key any) any {
	switch key.(type) {
	case siteKey:
		if c.site.store != nil {
			return &c.site
		}
	case runtimeKey:
		if c.rt != nil {
			return c.rt
		}
	}
	return c.ResolvedContext.Value(key)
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
// log lines name the tenant, and the runtime the scope is served with
// (runtimeOf): the named tenant's, or, with name empty, the default
// tenant's. A scope that cannot be served is refused the way a public
// request to it is: 404 tenant_not_found, 403 tenant_disabled, or 503
// tenant_unavailable; a tenant on a gateway without tenancy, or one that
// is not a scope, is 400 invalid_argument. ok is false once the refusal
// is written.
func (s *Server) adminScope(w http.ResponseWriter, r *http.Request, name string) (_ *http.Request, _ *site, ok bool) {
	rt := s.rt.Load()
	if name == "" {
		if s.tenants != nil {
			if sc, ok := s.opts.Tenancy.Resolver.Default(); ok {
				trt, err := s.runtimeFor(r.Context(), sc.Tenant)
				if err != nil {
					s.adminRefuse(w, r, sc, err)
					return nil, nil, false
				}
				r = withRuntime(r, trt)
			}
		}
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
	var (
		e   *scopeStore
		trt *runtime
	)
	if err == nil {
		e, err = s.tenants.get(sc)
	}
	if err == nil {
		trt, err = s.runtimeFor(r.Context(), sc.Tenant)
	}
	if err != nil {
		s.adminRefuse(w, r, sc, err)
		return nil, nil, false
	}
	r = r.WithContext(tenant.WithResolution(r.Context(), res))
	r = withRuntime(r, trt)
	r = r.WithContext(withSite(r, &scopeSite{res: &res, store: e}))
	return r, s.site(r, rt), true
}

// adminRefuse writes the refusal of an admin call in scope sc that
// cannot be served.
func (s *Server) adminRefuse(w http.ResponseWriter, r *http.Request, sc tenant.Scope, err error) {
	status, reason := tenant.RefusalOf(err)
	if errors.Is(err, errTenantSessions) || errors.Is(err, errTenantConfig) {
		status, reason = http.StatusServiceUnavailable, "tenant_unavailable"
	}
	if errors.Is(err, errTenantConfig) {
		w.Header().Set("Retry-After", fmt.Sprint(int(tenantRetry/time.Second)))
	}
	if status >= http.StatusInternalServerError {
		s.log.ErrorContext(r.Context(), "tenant unavailable", "request_id", requestIDFrom(r.Context()), "tenant", sc.String(), "error", err.Error())
	}
	writeError(w, r, status, reason, tenantRefusalText(reason))
}
