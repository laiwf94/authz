package tenant_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/tenant"
)

// resolverStore is a registry with tenants default, acme (organizations
// eng and ops, ops disabled), globex and initech (disabled).
func resolverStore(t testing.TB) *tenant.Store {
	t.Helper()
	s := newStore(t, nil)
	mustTenant(t, s, tenant.Default, "acme", "globex", "initech")
	mustOrg(t, s, "acme", "eng", "ops")
	if _, err := s.UpdateOrg("acme", "ops", func(o *tenant.Organization) error { o.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateTenant("initech", func(tn *tenant.Tenant) error { tn.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	return s
}

func resolverOptions(s *tenant.Store) tenant.ResolverOptions {
	return tenant.ResolverOptions{
		PublicURL:      "https://login.example.com/sso",
		HostSuffix:     "login.example.com",
		Hosts:          map[string]string{"auth.globex.test": "globex", "eng.acme.test": "acme/eng"},
		PathPrefix:     "/t",
		LoginHintPaths: []string{"/login"},
		Domains:        map[string]string{"acme.com": "acme", "Eng.Acme.com": "acme/eng"},
		Default:        tenant.Default,
		CookieName:     "__Host-wicket",
		Usable:         s.Usable,
	}
}

// TestResolve (#91): each source names the scope it should, a stronger
// source is never overridden by a weaker one, every scope gets its own
// public URL and cookie, and a host or path that names no usable scope is
// refused with the right status rather than falling back to the default.
func TestResolve(t *testing.T) {
	rv, err := tenant.NewResolver(resolverOptions(resolverStore(t)))
	if err != nil {
		t.Fatal(err)
	}
	if sc, ok := rv.Default(); !ok || sc != tenant.In(tenant.Default) {
		t.Fatalf("Default() = %v, %v", sc, ok)
	}
	cases := []struct {
		host, target string
		scope        tenant.Scope
		source       tenant.Source
		public, path string
		cookie       string
		status       int
		reason       string
	}{
		{host: "login.example.com", target: "/login", scope: tenant.In("default"), source: tenant.SourceDefault,
			public: "https://login.example.com/sso", path: "/login", cookie: "__Host-wicket"},
		{host: "acme.login.example.com", target: "/login", scope: tenant.In("acme"), source: tenant.SourceHost,
			public: "https://acme.login.example.com/sso", path: "/login", cookie: "__Host-wicket.acme"},
		{host: "ACME.Login.Example.com.:8443", target: "/auth", scope: tenant.In("acme"), source: tenant.SourceHost,
			public: "https://acme.login.example.com.:8443/sso", path: "/auth", cookie: "__Host-wicket.acme"},
		{host: "auth.globex.test", target: "/x", scope: tenant.In("globex"), source: tenant.SourceHost,
			public: "https://auth.globex.test/sso", path: "/x", cookie: "__Host-wicket.globex"},
		{host: "eng.acme.test", target: "/x", scope: tenant.InOrg("acme", "eng"), source: tenant.SourceHost,
			public: "https://eng.acme.test/sso", path: "/x", cookie: "__Host-wicket.acme.eng"},
		{host: "login.example.com", target: "/t/acme/login?app=a", scope: tenant.In("acme"), source: tenant.SourcePath,
			public: "https://login.example.com/sso/t/acme", path: "/login", cookie: "__Host-wicket.acme"},
		{host: "login.example.com", target: "/t/acme", scope: tenant.In("acme"), source: tenant.SourcePath,
			public: "https://login.example.com/sso/t/acme", path: "/", cookie: "__Host-wicket.acme"},
		{host: "login.example.com", target: "/t/acme/o/eng/callback/corp", scope: tenant.InOrg("acme", "eng"), source: tenant.SourcePath,
			public: "https://login.example.com/sso/t/acme/o/eng", path: "/callback/corp", cookie: "__Host-wicket.acme.eng"},
		{host: "login.example.com", target: "/t/default/login", scope: tenant.In("default"), source: tenant.SourcePath,
			public: "https://login.example.com/sso/t/default", path: "/login", cookie: "__Host-wicket"},
		{host: "login.example.com", target: "/t/acme/a%2Fb", scope: tenant.In("acme"), source: tenant.SourcePath,
			public: "https://login.example.com/sso/t/acme", path: "/a%2Fb", cookie: "__Host-wicket.acme"},
		// The host and the path agree.
		{host: "acme.login.example.com", target: "/t/acme/login", scope: tenant.In("acme"), source: tenant.SourceHost,
			public: "https://acme.login.example.com/sso/t/acme", path: "/login", cookie: "__Host-wicket.acme"},
		// A login hint, only on /login and only when nothing stronger names a tenant.
		{host: "login.example.com", target: "/login?login_hint=alice%40ACME.com", scope: tenant.In("acme"), source: tenant.SourceLoginHint,
			public: "https://login.example.com/sso", path: "/login", cookie: "__Host-wicket.acme"},
		{host: "login.example.com", target: "/login?login_hint=bob@eng.acme.com", scope: tenant.InOrg("acme", "eng"), source: tenant.SourceLoginHint,
			public: "https://login.example.com/sso", path: "/login", cookie: "__Host-wicket.acme.eng"},
		{host: "login.example.com", target: "/t/globex/login?login_hint=alice@acme.com", scope: tenant.In("globex"), source: tenant.SourcePath,
			public: "https://login.example.com/sso/t/globex", path: "/login", cookie: "__Host-wicket.globex"},
		{host: "globex.login.example.com", target: "/login?login_hint=alice@acme.com", scope: tenant.In("globex"), source: tenant.SourceHost,
			public: "https://globex.login.example.com/sso", path: "/login", cookie: "__Host-wicket.globex"},
		{host: "login.example.com", target: "/auth?login_hint=alice@acme.com", scope: tenant.In("default"), source: tenant.SourceDefault,
			public: "https://login.example.com/sso", path: "/auth", cookie: "__Host-wicket"},
		{host: "login.example.com", target: "/login?login_hint=alice@unknown.com", scope: tenant.In("default"), source: tenant.SourceDefault,
			public: "https://login.example.com/sso", path: "/login", cookie: "__Host-wicket"},
		{host: "login.example.com", target: "/login?login_hint=alice", scope: tenant.In("default"), source: tenant.SourceDefault,
			public: "https://login.example.com/sso", path: "/login", cookie: "__Host-wicket"},
		// Not under the prefix: "/t" alone and "/tx/".
		{host: "login.example.com", target: "/tx/acme", scope: tenant.In("default"), source: tenant.SourceDefault,
			public: "https://login.example.com/sso", path: "/tx/acme", cookie: "__Host-wicket"},
		{host: "login.example.com", target: "/t", scope: tenant.In("default"), source: tenant.SourceDefault,
			public: "https://login.example.com/sso", path: "/t", cookie: "__Host-wicket"},

		// Refusals: never the default tenant in place of a named one.
		{host: "nope.login.example.com", target: "/login", status: 404, reason: "tenant_not_found"},
		{host: "a.b.login.example.com", target: "/login", status: 404, reason: "tenant_not_found"},
		{host: "initech.login.example.com", target: "/login", status: 403, reason: "tenant_disabled"},
		{host: "login.example.com", target: "/t/nope/login", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t/Acme/login", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t/%61cme/login", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t/../login", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t//login", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t/acme/o/nope/login", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t/acme/o/", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t/acme/o", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t/acme/o//x", status: 404, reason: "tenant_not_found"},
		{host: "login.example.com", target: "/t/acme/o/ops/login", status: 403, reason: "tenant_disabled"},
		{host: "login.example.com", target: "/t/initech/login", status: 403, reason: "tenant_disabled"},
		{host: "acme.login.example.com", target: "/t/globex/login", status: 400, reason: "tenant_conflict"},
		{host: "eng.acme.test", target: "/t/acme/login", status: 400, reason: "tenant_conflict"},
	}
	for _, c := range cases {
		t.Run(c.host+c.target, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://x"+c.target, nil)
			r.Host = c.host
			res, path, err := rv.Resolve(r)
			if c.status != 0 {
				status, reason := tenant.RefusalOf(err)
				if err == nil || status != c.status || reason != c.reason {
					t.Fatalf("got %+v %q %v (%d %s), want %d %s", res, path, err, status, reason, c.status, c.reason)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := tenant.Resolution{Scope: c.scope, Source: c.source, PublicURL: c.public, Cookie: c.cookie}
			if res != want || path != c.path {
				t.Fatalf("got %+v %q\nwant %+v %q", res, path, want, c.path)
			}
		})
	}
}

// TestResolveWithoutDefault (#91): with no default tenant a request that
// names none is refused, and a resolver with nothing but a path prefix and
// no registry check takes any valid tenant ID.
func TestResolveWithoutDefault(t *testing.T) {
	rv, err := tenant.NewResolver(tenant.ResolverOptions{PublicURL: "https://id.example.com", PathPrefix: "/tenants/x", CookieName: "sid"})
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]string{
		"/tenants/x/a1/p": "a1 /p https://id.example.com/tenants/x/a1 sid.a1",
		"/login":          "tenant_required",
		"/tenants/a1/p":   "tenant_required",
		"/tenants/x/-a/p": "tenant_not_found",
	} {
		r := httptest.NewRequest("GET", "https://id.example.com"+target, nil)
		res, path, err := rv.Resolve(r)
		got := res.Scope.String() + " " + path + " " + res.PublicURL + " " + res.Cookie
		if err != nil {
			_, got = tenant.RefusalOf(err)
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", target, got, want)
		}
	}
	r := httptest.NewRequest("GET", "https://id.example.com/tenants/x/b2/", nil)
	r.Host = "[::1]:8443"
	if res, path, err := rv.Resolve(r); err != nil || res.PublicURL != "https://id.example.com/tenants/x/b2" || path != "/" {
		t.Fatalf("IPv6 host: %+v %q %v", res, path, err)
	}
	if sc, ok := rv.Default(); ok || sc != (tenant.Scope{}) || rv.CookieName() != "sid" {
		t.Fatalf("Default() = %v, %v; CookieName() = %q", sc, ok, rv.CookieName())
	}
	var names []string
	for _, src := range []tenant.Source{tenant.SourceDefault, tenant.SourceLoginHint, tenant.SourcePath, tenant.SourceHost} {
		names = append(names, src.String())
	}
	if strings.Join(names, ",") != "default,login_hint,path,host" {
		t.Fatalf("sources %v", names)
	}
	if s, r := tenant.RefusalOf(errors.New("disk on fire")); s != http.StatusServiceUnavailable || r != "tenant_unavailable" {
		t.Fatalf("%d %s", s, r)
	}
}

// TestNewResolverErrors (#91): each malformed option is refused.
func TestNewResolverErrors(t *testing.T) {
	good := tenant.ResolverOptions{PublicURL: "https://login.example.com", CookieName: "c"}
	cases := map[string]func(*tenant.ResolverOptions){
		"http public URL":       func(o *tenant.ResolverOptions) { o.PublicURL = "http://login.example.com" },
		"public URL with query": func(o *tenant.ResolverOptions) { o.PublicURL = "https://login.example.com/?a=b" },
		"no cookie name":        func(o *tenant.ResolverOptions) { o.CookieName = "" },
		"cookie name with ;":    func(o *tenant.ResolverOptions) { o.CookieName = "a;b" },
		"one-label host suffix": func(o *tenant.ResolverOptions) { o.HostSuffix = "localhost" },
		"bad host suffix":       func(o *tenant.ResolverOptions) { o.HostSuffix = "a_b.example.com" },
		"bad host":              func(o *tenant.ResolverOptions) { o.Hosts = map[string]string{"a b": "acme"} },
		"host twice":            func(o *tenant.ResolverOptions) { o.Hosts = map[string]string{"a.example": "acme", "A.example": "acme"} },
		"host with bad scope":   func(o *tenant.ResolverOptions) { o.Hosts = map[string]string{"a.example": "Acme"} },
		"host with trailing /":  func(o *tenant.ResolverOptions) { o.Hosts = map[string]string{"a.example": "acme/"} },
		"prefix without /":      func(o *tenant.ResolverOptions) { o.PathPrefix = "t" },
		"prefix ending in /":    func(o *tenant.ResolverOptions) { o.PathPrefix = "/t/" },
		"prefix with ..":        func(o *tenant.ResolverOptions) { o.PathPrefix = "/a/../t" },
		"prefix with %":         func(o *tenant.ResolverOptions) { o.PathPrefix = "/%74" },
		"hint path without /":   func(o *tenant.ResolverOptions) { o.LoginHintPaths = []string{"login"} },
		"domain without a path": func(o *tenant.ResolverOptions) { o.Domains = map[string]string{"acme.com": "acme"} },
		"one-label domain": func(o *tenant.ResolverOptions) {
			o.LoginHintPaths, o.Domains = []string{"/l"}, map[string]string{"acme": "acme"}
		},
		"domain twice": func(o *tenant.ResolverOptions) {
			o.LoginHintPaths, o.Domains = []string{"/l"}, map[string]string{"a.com": "acme", "A.com": "x"}
		},
		"domain with bad scope": func(o *tenant.ResolverOptions) {
			o.LoginHintPaths, o.Domains = []string{"/l"}, map[string]string{"a.com": "acme/-"}
		},
		"default not a valid ID": func(o *tenant.ResolverOptions) { o.Default = "Default" },
	}
	for name, mutate := range cases {
		o := good
		mutate(&o)
		if _, err := tenant.NewResolver(o); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := tenant.NewResolver(good); err != nil {
		t.Fatal(err)
	}
}

// TestResolverHandler (#91): the handler serves the resolved scope in the
// request context with the tenant prefix taken off the path, escaped
// segments kept, and sends refusals to fail without calling next.
func TestResolverHandler(t *testing.T) {
	rv, err := tenant.NewResolver(resolverOptions(resolverStore(t)))
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, ok := tenant.ResolutionFrom(r.Context())
		sc, ok2 := tenant.FromContext(r.Context())
		if !ok || !ok2 || sc != res.Scope {
			t.Errorf("context: %+v %v %+v %v", res, ok, sc, ok2)
		}
		seen = append(seen, res.Scope.String()+" "+r.URL.Path+" "+r.URL.EscapedPath()+" "+r.URL.RawQuery)
	})
	var failed []string
	h := rv.Handler(next, func(w http.ResponseWriter, r *http.Request, err error) {
		status, reason := tenant.RefusalOf(err)
		failed = append(failed, reason)
		http.Error(w, reason, status)
	})
	for _, target := range []string{"/t/acme/o/eng/a%2Fb/c?x=1", "/t/globex", "/plain/path?y", "/t/nope/x", "/t/initech/x"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "https://login.example.com"+target, nil))
	}
	want := []string{"acme/eng /a/b/c /a%2Fb/c x=1", "globex / / ", "default /plain/path /plain/path y"}
	if strings.Join(seen, "|") != strings.Join(want, "|") {
		t.Fatalf("served:\n%s\nwant:\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}
	if strings.Join(failed, ",") != "tenant_not_found,tenant_disabled" {
		t.Fatalf("failed: %v", failed)
	}
}

// TestUsable (#91): Usable follows the registry as it changes.
func TestUsable(t *testing.T) {
	s := resolverStore(t)
	for sc, want := range map[tenant.Scope]error{
		tenant.In("acme"): nil, tenant.InOrg("acme", "eng"): nil, tenant.InOrg("acme", "ops"): tenant.ErrDisabled,
		tenant.In("initech"): tenant.ErrDisabled, tenant.In("nope"): tenant.ErrNotFound, tenant.In("A"): tenant.ErrInvalid,
		tenant.InOrg("nope", "eng"): tenant.ErrNotFound,
	} {
		if err := s.Usable(sc); !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", sc, err, want)
		}
	}
	if _, err := s.UpdateTenant("acme", func(tn *tenant.Tenant) error { tn.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Usable(tenant.InOrg("acme", "eng")); !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("organization of a disabled tenant: %v", err)
	}
}

// FuzzResolve (#91): whatever the host, path and login hint, a resolved
// scope is one the host or the path names when either names one, the
// handler's path is the request's without the scope's segment, and the
// cookie and public URL are the scope's.
func FuzzResolve(f *testing.F) {
	for _, s := range [][2]string{
		{"acme.login.example.com", "/login?login_hint=a@globex.com"}, {"login.example.com", "/t/acme/o/eng/x"},
		{"eng.acme.test", "/t/acme/o/eng/"}, {"login.example.com", "/login?login_hint=x@acme.com"}, {"[::1]:80", "/t/"},
	} {
		f.Add(s[0], s[1])
	}
	rv, err := tenant.NewResolver(tenant.ResolverOptions{
		PublicURL: "https://login.example.com", HostSuffix: "login.example.com", PathPrefix: "/t",
		Hosts: map[string]string{"eng.acme.test": "acme/eng"}, LoginHintPaths: []string{"/login"},
		Domains: map[string]string{"globex.com": "globex", "acme.com": "acme"}, Default: "default", CookieName: "c",
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, host, target string) {
		r, err := http.NewRequest("GET", "https://login.example.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = host
		if r.URL, err = r.URL.Parse(target); err != nil {
			return
		}
		res, path, err := rv.Resolve(r)
		if err != nil {
			return
		}
		lh := strings.ToLower(host)
		if i := strings.LastIndexByte(lh, ':'); i >= 0 && !strings.HasPrefix(lh, "[") {
			lh = lh[:i]
		}
		lh = strings.TrimSuffix(lh, ".")
		esc := r.URL.EscapedPath()
		switch {
		case lh == "eng.acme.test":
			if res.Scope != tenant.InOrg("acme", "eng") || res.Source != tenant.SourceHost {
				t.Fatalf("host %q resolved %+v", host, res)
			}
		case strings.HasSuffix(lh, ".login.example.com"):
			if res.Scope != tenant.In(strings.TrimSuffix(lh, ".login.example.com")) || res.Source != tenant.SourceHost {
				t.Fatalf("host %q resolved %+v", host, res)
			}
		case strings.HasPrefix(esc, "/t/"):
			if res.Source != tenant.SourcePath || !strings.HasPrefix(esc, "/t/"+res.Scope.Tenant) {
				t.Fatalf("path %q resolved %+v", esc, res)
			}
		}
		if strings.HasPrefix(esc, "/t/") {
			seg := "/t/" + res.Scope.Tenant
			if res.Scope.Org != "" {
				seg += "/o/" + res.Scope.Org
			}
			if want := strings.TrimPrefix(esc, seg); (want != path && !(want == "" && path == "/")) || !strings.HasSuffix(res.PublicURL, seg) {
				t.Fatalf("path %q: handler path %q, public URL %q", esc, path, res.PublicURL)
			}
		} else if path != esc {
			t.Fatalf("path %q changed to %q", esc, path)
		}
		if want := map[bool]string{true: "c", false: "c." + strings.ReplaceAll(res.Scope.String(), "/", ".")}[res.Scope == tenant.In("default")]; res.Cookie != want {
			t.Fatalf("%+v: cookie %q, want %q", res, res.Cookie, want)
		}
	})
}

// BenchmarkResolve is the cost tenant routing adds to a request: host and
// path resolution with the registry check on a memstore.
func BenchmarkResolve(b *testing.B) {
	s := resolverStore(b)
	rv, err := tenant.NewResolver(resolverOptions(s))
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct{ name, host, target string }{
		{"host", "acme.login.example.com", "/auth"},
		{"path", "login.example.com", "/t/acme/o/eng/auth"},
		{"default", "login.example.com", "/auth"},
	} {
		b.Run(c.name, func(b *testing.B) {
			r := httptest.NewRequest("GET", "https://x"+c.target, nil)
			r.Host = c.host
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := rv.Resolve(r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestAddress (#91): a scope named without a request is served at the
// address its own requests use: a request to that address resolves to the
// same scope, public URL and cookie. Each kind of resolver configuration
// gives its own address, and a scope that is not usable is refused as
// Resolve refuses it.
func TestAddress(t *testing.T) {
	s := resolverStore(t)
	full := resolverOptions(s)
	pathOnly := full
	pathOnly.HostSuffix, pathOnly.Hosts = "", nil
	hintOnly := pathOnly
	hintOnly.PathPrefix = ""
	cases := []struct {
		name   string
		o      tenant.ResolverOptions
		scope  tenant.Scope
		source tenant.Source
		public string
	}{
		{"default", full, tenant.In(tenant.Default), tenant.SourceDefault, "https://login.example.com/sso"},
		{"listed host", full, tenant.In("globex"), tenant.SourceHost, "https://auth.globex.test/sso"},
		{"host suffix", full, tenant.In("acme"), tenant.SourceHost, "https://acme.login.example.com/sso"},
		{"organization host", full, tenant.InOrg("acme", "eng"), tenant.SourceHost, "https://eng.acme.test/sso"},
		{"path", pathOnly, tenant.In("acme"), tenant.SourcePath, "https://login.example.com/sso/t/acme"},
		{"organization path", pathOnly, tenant.InOrg("acme", "eng"), tenant.SourcePath, "https://login.example.com/sso/t/acme/o/eng"},
		{"default with a path prefix", pathOnly, tenant.In(tenant.Default), tenant.SourceDefault, "https://login.example.com/sso"},
		{"login hint only", hintOnly, tenant.InOrg("acme", "eng"), tenant.SourceLoginHint, "https://login.example.com/sso"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rv, err := tenant.NewResolver(c.o)
			if err != nil {
				t.Fatal(err)
			}
			res, err := rv.Address(c.scope)
			if err != nil {
				t.Fatal(err)
			}
			if res.Scope != c.scope || res.Source != c.source || res.PublicURL != c.public {
				t.Fatalf("Address(%s) = %+v", c.scope, res)
			}
			if c.source == tenant.SourceLoginHint {
				return // only a login hint at /login reaches it
			}
			// The handler sees paths below the public URL's /sso, which
			// the proxy in front of it takes off.
			u, _ := url.Parse(res.PublicURL)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host, req.URL.Path = u.Host, strings.TrimPrefix(u.Path, "/sso")+"/login"
			got, path, err := rv.Resolve(req)
			if err != nil || path != "/login" {
				t.Fatalf("a request to %s: %v, path %q", res.PublicURL, err, path)
			}
			if got != res {
				t.Fatalf("a request to %s resolves to %+v, Address gave %+v", res.PublicURL, got, res)
			}
		})
	}

	rv, err := tenant.NewResolver(full)
	if err != nil {
		t.Fatal(err)
	}
	// The first listed host in byte order wins, whatever the map's order.
	two := full
	two.Hosts = map[string]string{"z.globex.test": "globex", "a.globex.test": "globex", "m.globex.test": "globex"}
	rv2, err := tenant.NewResolver(two)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if res, _ := rv2.Address(tenant.In("globex")); res.PublicURL != "https://a.globex.test/sso" {
			t.Fatalf("several hosts: %s", res.PublicURL)
		}
	}
	for sc, want := range map[tenant.Scope]error{
		tenant.In("nope"):            tenant.ErrNotFound,
		tenant.In("initech"):         tenant.ErrDisabled,
		tenant.InOrg("acme", "ops"):  tenant.ErrDisabled,
		tenant.InOrg("acme", "nope"): tenant.ErrNotFound,
		tenant.In("Acme"):            tenant.ErrInvalid,
		{Tenant: "acme", Org: "-x"}:  tenant.ErrInvalid,
	} {
		if _, err := rv.Address(sc); !errors.Is(err, want) {
			t.Errorf("Address(%s): %v, want %v", sc, err, want)
		}
	}
}
