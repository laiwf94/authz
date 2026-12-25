package tenant

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Errors a Resolver returns besides ErrInvalid, ErrNotFound and
// ErrDisabled.
var (
	// ErrUnresolved is a request that names no tenant when the resolver
	// has no default.
	ErrUnresolved = errors.New("tenant: the request names no tenant")
	// ErrConflict is a request whose host and path name different scopes.
	ErrConflict = errors.New("tenant: the host and the path name different tenants")
)

// Source says how a request's tenant was resolved.
type Source uint8

// Sources, from the strongest. A stronger source is never overridden by a
// weaker one: a login hint cannot move a request away from the tenant its
// host or path names.
const (
	SourceDefault Source = iota
	SourceLoginHint
	SourcePath
	SourceHost
)

func (s Source) String() string {
	switch s {
	case SourceHost:
		return "host"
	case SourcePath:
		return "path"
	case SourceLoginHint:
		return "login_hint"
	}
	return "default"
}

// LoginHintParam is the query parameter a Resolver reads a login hint
// from (OpenID Connect Core section 3.1.2.1).
const LoginHintParam = "login_hint"

// orgSegment introduces the organization in a tenant path:
// <prefix>/<tenant>/o/<org>/...
const orgSegment = "/o/"

// ResolverOptions configures a Resolver. Hosts and Domains map to a scope
// written as "tenant" or "tenant/org".
type ResolverOptions struct {
	// PublicURL is the platform's absolute https URL, without query or
	// fragment. A tenant resolved by path, login hint or default is served
	// under it; one resolved by host under that host with PublicURL's
	// path.
	PublicURL string
	// HostSuffix, when set, makes a request for host "<id>.<HostSuffix>"
	// one of tenant id, such as "acme.login.example.com" for suffix
	// "login.example.com". The suffix itself names no tenant.
	HostSuffix string
	// Hosts are host names that each name a scope, such as a tenant's
	// own domain. They win over HostSuffix.
	Hosts map[string]string
	// PathPrefix, when set, makes a request for path
	// "<PathPrefix>/<tenant>[/o/<org>]/<rest>" one of that tenant (and
	// organization); the handler sees "/<rest>". It is one or more
	// segments, such as "/t".
	PathPrefix string
	// LoginHintPaths are the paths, as the handler sees them, where a
	// login_hint names the scope of a request whose host and path do not:
	// the domain of "user@domain" is looked up in Domains.
	LoginHintPaths []string
	// Domains map the email domain of a login hint to a scope.
	Domains map[string]string
	// Default is the tenant of a request nothing else names. Empty
	// refuses such a request with ErrUnresolved.
	Default string
	// CookieName is the default tenant's cookie name. Each other scope's
	// cookie is "<CookieName>.<tenant>[.<org>]", so a browser holds one
	// cookie per scope even where scopes share a host.
	CookieName string
	// Usable checks a resolved scope; Store.Usable fits. Nil takes every
	// valid scope.
	Usable func(Scope) error
	// Check, when set, checks a request's scope in place of Usable and
	// returns the scope's Slot, which Resolve hands back in the
	// Resolution; Store.Check fits. Address still checks with Usable.
	Check func(Scope) (*Slot, error)
}

// Resolution is the scope of a request and where that scope is served.
type Resolution struct {
	Scope  Scope
	Source Source
	// PublicURL is the scope's base URL, for links, redirects, callback
	// addresses and issuers, without a trailing slash.
	PublicURL string
	// Cookie is the scope's cookie name.
	Cookie string
	// Slot is the scope's Slot when the resolver has a Check, else nil.
	Slot *Slot
}

// Resolver finds the tenant of a request from its host, a path prefix or
// a login hint, once per request. It is safe for concurrent use.
type Resolver struct {
	base       string // PublicURL
	basePath   string // its path
	suffix     string // "." + HostSuffix
	hosts      map[string]Scope
	prefix     string // PathPrefix + "/"
	hintPaths  map[string]bool
	domains    map[string]Scope
	def        Scope
	hasDefault bool
	cookie     string
	usable     func(Scope) error
	check      func(Scope) (*Slot, error)
}

// NewResolver checks o and returns a Resolver.
func NewResolver(o ResolverOptions) (*Resolver, error) {
	u, err := url.Parse(o.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: public URL %q is not an absolute https URL", ErrInvalid, o.PublicURL)
	}
	rv := &Resolver{base: strings.TrimSuffix(o.PublicURL, "/"), basePath: strings.TrimSuffix(u.EscapedPath(), "/"),
		hosts: map[string]Scope{}, hintPaths: map[string]bool{}, domains: map[string]Scope{},
		cookie: o.CookieName, usable: o.Usable, check: o.Check}
	if rv.cookie == "" || strings.ContainsAny(rv.cookie, "()<>@,;:\\\"/[]?={} \t") {
		return nil, fmt.Errorf("%w: cookie name %q", ErrInvalid, o.CookieName)
	}
	if o.HostSuffix != "" {
		h := strings.ToLower(strings.TrimSuffix(o.HostSuffix, "."))
		if !validHost(h) || !strings.Contains(h, ".") {
			return nil, fmt.Errorf("%w: host suffix %q is not a domain name", ErrInvalid, o.HostSuffix)
		}
		rv.suffix = "." + h
	}
	for h, sc := range o.Hosts {
		scope, err := ParseScope(sc)
		if err != nil {
			return nil, fmt.Errorf("host %q: %w", h, err)
		}
		lh := strings.ToLower(strings.TrimSuffix(h, "."))
		if !validHost(lh) {
			return nil, fmt.Errorf("%w: host %q is not a host name", ErrInvalid, h)
		}
		if _, dup := rv.hosts[lh]; dup {
			return nil, fmt.Errorf("%w: host %q is listed twice", ErrInvalid, h)
		}
		rv.hosts[lh] = scope
	}
	if o.PathPrefix != "" {
		p := o.PathPrefix
		if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") ||
			strings.ContainsAny(p, "?#%") || strings.Contains(p+"/", "/./") || strings.Contains(p+"/", "/../") {
			return nil, fmt.Errorf("%w: path prefix %q: use segments such as \"/t\"", ErrInvalid, o.PathPrefix)
		}
		rv.prefix = p + "/"
	}
	for _, p := range o.LoginHintPaths {
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("%w: login hint path %q does not start with /", ErrInvalid, p)
		}
		rv.hintPaths[p] = true
	}
	for d, sc := range o.Domains {
		scope, err := ParseScope(sc)
		if err != nil {
			return nil, fmt.Errorf("domain %q: %w", d, err)
		}
		ld := strings.ToLower(d)
		if !validHost(ld) || !strings.Contains(ld, ".") {
			return nil, fmt.Errorf("%w: login hint domain %q is not a domain name", ErrInvalid, d)
		}
		if _, dup := rv.domains[ld]; dup {
			return nil, fmt.Errorf("%w: login hint domain %q is listed twice", ErrInvalid, d)
		}
		rv.domains[ld] = scope
	}
	if len(rv.domains) > 0 && len(rv.hintPaths) == 0 {
		return nil, fmt.Errorf("%w: login hint domains without a path to read login_hint on", ErrInvalid)
	}
	if o.Default != "" {
		if err := ValidID(o.Default); err != nil {
			return nil, fmt.Errorf("default tenant: %w", err)
		}
		rv.def, rv.hasDefault = In(o.Default), true
	}
	return rv, nil
}

// Default returns the tenant of a request nothing else names, and false
// when the resolver has none.
func (rv *Resolver) Default() (Scope, bool) { return rv.def, rv.hasDefault }

// CookieName returns the default tenant's cookie name, ResolverOptions'
// CookieName.
func (rv *Resolver) CookieName() string { return rv.cookie }

// ParseScope reads "tenant" or "tenant/org".
func ParseScope(s string) (Scope, error) {
	t, o, _ := strings.Cut(s, "/")
	sc := Scope{Tenant: t, Org: o}
	if strings.HasSuffix(s, "/") {
		return Scope{}, fmt.Errorf("%w: scope %q", ErrInvalid, s)
	}
	if err := sc.Validate(); err != nil {
		return Scope{}, err
	}
	return sc, nil
}

// validHost is a lowercase DNS name: labels of letters, digits and inner
// hyphens, joined by dots.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if ValidID(l) != nil {
			return false
		}
	}
	return true
}

// Resolve finds r's scope and the path its handler sees (r's escaped path
// without the tenant prefix), and checks the scope with Usable. Errors
// wrap ErrNotFound for a host or path that names no valid scope,
// ErrConflict, ErrUnresolved, or Usable's error.
func (rv *Resolver) Resolve(r *http.Request) (Resolution, string, error) {
	var (
		res    Resolution
		found  bool
		host   string // r.Host as a name, read only when hosts name scopes
		hostOf string // the host part of the public URL
	)
	if len(rv.hosts) > 0 || rv.suffix != "" {
		host = requestHost(r.Host)
		if sc, ok := rv.hosts[host]; ok {
			res, found, hostOf = Resolution{Scope: sc, Source: SourceHost}, true, r.Host
		} else if rv.suffix != "" && strings.HasSuffix(host, rv.suffix) {
			label := host[:len(host)-len(rv.suffix)]
			if ValidID(label) != nil {
				return Resolution{}, "", fmt.Errorf("%w: host %q names no tenant", ErrNotFound, host)
			}
			res, found, hostOf = Resolution{Scope: In(label), Source: SourceHost}, true, r.Host
		}
	}
	path := r.URL.EscapedPath()
	var tail string // the public URL's path below the base path
	if rv.prefix != "" && strings.HasPrefix(path, rv.prefix) {
		sc, rest, err := splitScope(path[len(rv.prefix):])
		if err != nil {
			return Resolution{}, "", err
		}
		tail = path[:len(path)-len(rest)]
		if rest == "" {
			rest = "/"
		}
		path = rest
		if found && sc != res.Scope {
			return Resolution{}, "", fmt.Errorf("%w: host %q is %s, the path names %s", ErrConflict, host, res.Scope, sc)
		}
		if !found {
			res, found = Resolution{Scope: sc, Source: SourcePath}, true
		}
	}
	if !found && rv.hintPaths[path] && len(rv.domains) > 0 {
		if hint := r.URL.Query().Get(LoginHintParam); hint != "" {
			if at := strings.LastIndexByte(hint, '@'); at >= 0 {
				if sc, ok := rv.domains[strings.ToLower(hint[at+1:])]; ok {
					res, found = Resolution{Scope: sc, Source: SourceLoginHint}, true
				}
			}
		}
	}
	if !found {
		if !rv.hasDefault {
			return Resolution{}, "", ErrUnresolved
		}
		res = Resolution{Scope: rv.def, Source: SourceDefault}
	}
	switch {
	case rv.check != nil:
		sl, err := rv.check(res.Scope)
		if err != nil {
			return Resolution{}, "", err
		}
		res.Slot = sl
	case rv.usable != nil:
		if err := rv.usable(res.Scope); err != nil {
			return Resolution{}, "", err
		}
	}
	rv.address(&res, hostOf, tail)
	return res, path, nil
}

// address sets res's PublicURL and Cookie for a request at host hostOf
// ("" when the host names no scope) whose path names the scope with tail
// ("" when it does not). With a Slot it keeps them in the slot and
// reuses them while the request's host and tail are the last ones, so a
// request to a known scope builds no strings.
func (rv *Resolver) address(res *Resolution, hostOf, tail string) {
	var a *address
	if res.Slot != nil {
		a = res.Slot.addr.Load()
		if a != nil && a.rv == rv && a.host == hostOf && a.tail == tail {
			res.PublicURL, res.Cookie = a.public, a.cookie
			return
		}
	}
	switch {
	case hostOf != "":
		res.PublicURL = "https://" + strings.ToLower(hostOf) + rv.basePath + tail
	case tail != "":
		res.PublicURL = rv.base + tail
	default:
		res.PublicURL = rv.base
	}
	if a != nil && a.rv == rv {
		res.Cookie = a.cookie
	} else {
		res.Cookie = rv.cookieName(res.Scope)
	}
	if res.Slot != nil {
		// Copies: hostOf and tail are the request's.
		res.Slot.addr.Store(&address{rv: rv, host: strings.Clone(hostOf), tail: strings.Clone(tail),
			public: res.PublicURL, cookie: res.Cookie})
	}
}

// address is a scope's public URL and cookie name as Resolver rv gave
// them to the last request at host and tail.
type address struct {
	rv             *Resolver
	host, tail     string
	public, cookie string
}

// Address is where scope sc is served when no request names it, such as
// for an admin call that takes a tenant: the default tenant at PublicURL;
// another scope at the first (in byte order) of Hosts that names it, else
// at "<tenant>.<HostSuffix>" for a whole tenant, else under PathPrefix,
// else, as a scope only a login hint reaches, at PublicURL. Its Source is
// how a request at that address would resolve. Like Resolve it checks the
// scope with Usable, so an error wraps ErrInvalid, ErrNotFound,
// ErrDisabled or Usable's own.
func (rv *Resolver) Address(sc Scope) (Resolution, error) {
	if err := sc.Validate(); err != nil {
		return Resolution{}, err
	}
	if rv.usable != nil {
		if err := rv.usable(sc); err != nil {
			return Resolution{}, err
		}
	}
	res := Resolution{Scope: sc, Source: SourceDefault, PublicURL: rv.base, Cookie: rv.cookieName(sc)}
	if rv.hasDefault && sc == rv.def {
		return res, nil
	}
	host := ""
	for h, hs := range rv.hosts {
		if hs == sc && (host == "" || h < host) {
			host = h
		}
	}
	switch {
	case host != "":
		res.Source, res.PublicURL = SourceHost, "https://"+host+rv.basePath
	case rv.suffix != "" && !sc.IsOrg():
		res.Source, res.PublicURL = SourceHost, "https://"+sc.Tenant+rv.suffix+rv.basePath
	case rv.prefix != "":
		res.Source, res.PublicURL = SourcePath, rv.base+rv.prefix+sc.Tenant
		if sc.IsOrg() {
			res.PublicURL += orgSegment + sc.Org
		}
	default:
		res.Source = SourceLoginHint
	}
	return res, nil
}

// cookieName is the cookie name of scope sc.
func (rv *Resolver) cookieName(sc Scope) string {
	switch {
	case sc.Org != "":
		return rv.cookie + "." + sc.Tenant + "." + sc.Org
	case rv.hasDefault && sc == rv.def:
		return rv.cookie
	}
	return rv.cookie + "." + sc.Tenant
}

// splitScope reads "<tenant>[/o/<org>][/<rest>]" after the path prefix and
// returns the scope and "/<rest>" ("" when the path ends at the scope).
func splitScope(p string) (Scope, string, error) {
	end := strings.IndexByte(p, '/')
	if end < 0 {
		end = len(p)
	}
	sc := Scope{Tenant: p[:end]}
	rest := p[end:]
	if strings.HasPrefix(rest, orgSegment) {
		o := rest[len(orgSegment):]
		oe := strings.IndexByte(o, '/')
		if oe < 0 {
			oe = len(o)
		}
		sc.Org, rest = o[:oe], o[oe:]
		if sc.Org == "" {
			return Scope{}, "", fmt.Errorf("%w: the path names no organization", ErrNotFound)
		}
	} else if rest == orgSegment[:2] {
		return Scope{}, "", fmt.Errorf("%w: the path names no organization", ErrNotFound)
	}
	if err := sc.Validate(); err != nil {
		return Scope{}, "", fmt.Errorf("%w: the path names no tenant: %w", ErrNotFound, err)
	}
	return sc, rest, nil
}

// requestHost is r.Host lowercased, without its port or a trailing dot.
func requestHost(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return strings.ToLower(h[:i+1])
		}
		return strings.ToLower(h)
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

type resolutionKey struct{}

// ResolvedContext is a context carrying a resolution, and its scope for
// FromContext, in one allocation: a Resolver resolves every request it
// serves. Its Value answers ResolutionFrom and FromContext with a pointer
// to Resolution, which boxes without allocating, and asks Context for any
// other key. A handler that adds values of its own to a resolved request
// can embed it in a context type of its own, to add them in the same
// allocation.
type ResolvedContext struct {
	context.Context
	Resolution Resolution
}

// Value implements context.Context.
func (c *ResolvedContext) Value(key any) any {
	switch key.(type) {
	case scopeKey, resolutionKey:
		return &c.Resolution
	}
	return c.Context.Value(key)
}

// WithResolution returns ctx carrying res, and res.Scope for FromContext.
func WithResolution(ctx context.Context, res Resolution) context.Context {
	return &ResolvedContext{Context: ctx, Resolution: res}
}

// ResolutionFrom returns the resolution WithResolution put in ctx.
func ResolutionFrom(ctx context.Context) (Resolution, bool) {
	if res, ok := ctx.Value(resolutionKey{}).(*Resolution); ok {
		return *res, true
	}
	return Resolution{}, false
}

// Routed is r as the handler behind a Resolver sees it: with context ctx,
// which should carry the resolution (WithResolution), and the escaped
// path Resolve returned for r, with the tenant prefix taken off as
// http.StripPrefix does. It copies r once, and r.URL only when the path
// changed.
func Routed(r *http.Request, ctx context.Context, path string) *http.Request {
	return RoutedTo(r, ctx, path, nil)
}

// RoutedTo is Routed that writes the URL's copy, when the path changed,
// to u rather than a new URL, such as a field of ctx, so the request is
// handed on with one allocation fewer. u must not be used for anything
// else; nil allocates.
func RoutedTo(r *http.Request, ctx context.Context, path string, u *url.URL) *http.Request {
	r2 := r.WithContext(ctx)
	esc := r.URL.EscapedPath()
	if path == esc {
		return r2
	}
	if u == nil {
		u = new(url.URL)
	}
	*u = *r.URL
	if u.RawPath == "" && esc == u.Path {
		// The path needed no escaping, so neither does its tail: the
		// common case, without unescaping and escaping it again.
		u.Path = path
	} else {
		// path is a tail of an escaped path, so it unescapes.
		p, _ := url.PathUnescape(path)
		u.Path, u.RawPath = p, ""
		if u.EscapedPath() != path {
			u.RawPath = path
		}
	}
	r2.URL = u
	return r2
}

// Handler resolves each request's scope and serves it with next, with the
// resolution in its context and the tenant prefix taken off its path, as
// http.StripPrefix does. A request whose scope does not resolve goes to
// fail with the error; RefusalOf turns it into a status and a reason.
func (rv *Resolver) Handler(next http.Handler, fail func(http.ResponseWriter, *http.Request, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, path, err := rv.Resolve(r)
		if err != nil {
			fail(w, r, err)
			return
		}
		next.ServeHTTP(w, Routed(r, WithResolution(r.Context(), res), path))
	})
}

// RefusalOf is the HTTP status and reason for a Resolve error: 404
// tenant_not_found, 403 tenant_disabled, 400 tenant_conflict, 404
// tenant_required, or 503 tenant_unavailable for a failure to read the
// registry.
func RefusalOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrDisabled):
		return http.StatusForbidden, "tenant_disabled"
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrInvalid):
		return http.StatusNotFound, "tenant_not_found"
	case errors.Is(err, ErrConflict):
		return http.StatusBadRequest, "tenant_conflict"
	case errors.Is(err, ErrUnresolved):
		return http.StatusNotFound, "tenant_required"
	}
	return http.StatusServiceUnavailable, "tenant_unavailable"
}
