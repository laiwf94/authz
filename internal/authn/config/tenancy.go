package config

import (
	"errors"
	"slices"
	"strings"

	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Tenancy serves the gateway per tenant (docs/TENANCY.md). Each request
// is resolved to a tenant, or an organization in one, by its host, a path
// prefix or the login hint of a login, and is served at that scope's
// public URL with its own cookie and its own sessions. The section is
// read when the gateway starts; a reload that changes it keeps the
// running one and says the change applies on restart.
//
//	"tenancy": {"host_suffix": "login.example.com", "path_prefix": "/t",
//	            "hosts": {"login.acme.com": "acme"},
//	            "login_hint_domains": {"acme.com": "acme"},
//	            "tenants": [{"id": "acme", "organizations": [{"id": "eng"}]}]}
type Tenancy struct {
	// HostSuffix makes a request for host "<tenant>.<HostSuffix>" one of
	// that tenant.
	HostSuffix string `json:"host_suffix"`
	// Hosts map host names, such as a tenant's own domain, to the scope
	// they serve: "tenant" or "tenant/org".
	Hosts map[string]string `json:"hosts"`
	// PathPrefix makes a request for "<PathPrefix>/<tenant>[/o/<org>]/..."
	// one of that tenant (and organization), such as "/t".
	PathPrefix string `json:"path_prefix"`
	// LoginHintDomains map the email domain of a login's login_hint to a
	// scope, for a login whose host and path name none.
	LoginHintDomains map[string]string `json:"login_hint_domains"`
	// DefaultTenant serves requests that name no tenant: "default" when
	// empty. Its sessions are the ones the admin API lists and ends.
	DefaultTenant string `json:"default_tenant"`
	// RequireTenant refuses a request that names no tenant (404
	// tenant_required) instead of serving it in the default tenant.
	RequireTenant bool `json:"require_tenant"`
	// Tenants are registered when the gateway starts: each one missing
	// from the registry is created, and the display name and disabled
	// flag of each listed one are set to the file's. Tenants the
	// registry holds that are not listed are left as they are.
	Tenants []TenantSeed `json:"tenants"`
}

// TenantSeed is a tenant the gateway registers when it starts.
type TenantSeed struct {
	ID            string    `json:"id"`
	DisplayName   string    `json:"display_name"`
	Disabled      bool      `json:"disabled"`
	Organizations []OrgSeed `json:"organizations"`
	// Providers and Apps seed the tenant's own configuration objects
	// (internal/authn/tenantconfig): each one listed is stored when the
	// gateway starts, replacing the stored object with its ID, and stored
	// objects the file does not list are kept. A tenant with providers of
	// its own is served with them in place of the file's providers, and
	// one with apps of its own with them in place of the file's apps.
	Providers []Provider `json:"providers"`
	Apps      []App      `json:"apps"`
}

// OrgSeed is an organization of a TenantSeed.
type OrgSeed struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Disabled    bool   `json:"disabled"`
}

// Enabled reports whether the section is set at all.
func (t *Tenancy) Enabled() bool {
	return t.HostSuffix != "" || len(t.Hosts) > 0 || t.PathPrefix != "" || len(t.LoginHintDomains) > 0 ||
		t.DefaultTenant != "" || t.RequireTenant || len(t.Tenants) > 0
}

// Default is the tenant whose sessions are the gateway's own: the admin
// API's, and those of requests that name no tenant unless RequireTenant.
func (t *Tenancy) Default() string {
	if t.DefaultTenant == "" {
		return tenant.Default
	}
	return t.DefaultTenant
}

// LoginHintPaths are the gateway paths a login hint is read on.
var LoginHintPaths = []string{"/login"}

// ResolverOptions are the options of the resolver the section describes,
// for a gateway at publicURL whose session cookies are named cookie.
// Usable is left for the caller.
func (t *Tenancy) ResolverOptions(publicURL, cookie string) tenant.ResolverOptions {
	o := tenant.ResolverOptions{PublicURL: publicURL, HostSuffix: t.HostSuffix, Hosts: t.Hosts, PathPrefix: t.PathPrefix,
		Domains: t.LoginHintDomains, CookieName: cookie}
	if len(t.LoginHintDomains) > 0 {
		o.LoginHintPaths = LoginHintPaths
	}
	if !t.RequireTenant {
		o.Default = t.Default()
	}
	return o
}

// gatewaySegments are the first path segments of the gateway's own
// routes, which a path prefix must not hide.
var gatewaySegments = []string{"auth", "login", "callback", "saml", "backchannel-logout", "logout", "logged-out",
	"sessions", ".well-known", "jwks", "healthz"}

// validateTenancy checks the tenancy section with the rules the resolver
// applies, each problem at the setting it concerns.
func (c *Config) validateTenancy(pc *Result) {
	t := &c.Tenancy
	if !t.Enabled() {
		return
	}
	const base = "$.tenancy"
	if t.HostSuffix == "" && len(t.Hosts) == 0 && t.PathPrefix == "" && len(t.LoginHintDomains) == 0 {
		pc.Errorf(base, "names no way to resolve a tenant: set host_suffix, hosts, path_prefix or login_hint_domains")
	}
	public := "https://tenancy.invalid"
	if c.Public != nil {
		public = c.PublicURL
	}
	// Each setting is checked by a resolver built from it alone, so the
	// rules are the resolver's and each problem lands on its setting.
	try := func(path string, o tenant.ResolverOptions) {
		o.PublicURL, o.CookieName = public, "wicket"
		if _, err := tenant.NewResolver(o); err != nil {
			pc.Errorf(path, "%s", tenancyError(err))
		}
	}
	if t.HostSuffix != "" {
		try(base+".host_suffix", tenant.ResolverOptions{HostSuffix: t.HostSuffix})
	}
	publicHost := ""
	if c.Public != nil {
		publicHost = strings.ToLower(c.Public.Hostname())
	}
	seen := map[string]bool{}
	for _, h := range sortedKeys(t.Hosts) {
		p := keyPath(base+".hosts", h)
		lh := strings.ToLower(strings.TrimSuffix(h, "."))
		switch {
		case seen[lh]:
			pc.Errorf(p, "host %q is listed twice", h)
		case lh == publicHost:
			pc.Errorf(p, "is public_url's host, which serves the default tenant; use default_tenant to name it")
		default:
			try(p, tenant.ResolverOptions{Hosts: map[string]string{h: t.Hosts[h]}})
		}
		seen[lh] = true
	}
	if t.PathPrefix != "" {
		try(base+".path_prefix", tenant.ResolverOptions{PathPrefix: t.PathPrefix})
		first, _, _ := strings.Cut(strings.TrimPrefix(t.PathPrefix, "/"), "/")
		if slices.Contains(gatewaySegments, first) {
			pc.Errorf(base+".path_prefix", "%q would hide the gateway's /%s", t.PathPrefix, first)
		}
	}
	seen = map[string]bool{}
	for _, d := range sortedKeys(t.LoginHintDomains) {
		p := keyPath(base+".login_hint_domains", d)
		if ld := strings.ToLower(d); seen[ld] {
			pc.Errorf(p, "domain %q is listed twice", d)
		} else {
			seen[ld] = true
			try(p, tenant.ResolverOptions{Domains: map[string]string{d: t.LoginHintDomains[d]}, LoginHintPaths: LoginHintPaths})
		}
	}
	if t.DefaultTenant != "" {
		if err := tenant.ValidID(t.DefaultTenant); err != nil {
			pc.Errorf(base+".default_tenant", "%s", tenancyError(err))
		}
	}
	if t.RequireTenant && t.DefaultTenant != "" {
		pc.Warnf(base+".default_tenant", "with require_tenant only the admin API serves the default tenant's sessions")
	}

	known := c.validateTenantSeeds(pc)
	// A scope the file routes to but does not register is refused until
	// the registry holds it.
	ref := func(path, s string) {
		sc, err := tenant.ParseScope(s)
		if err != nil {
			return // reported above
		}
		if sc.Org == "" && !known[sc.Tenant] {
			pc.Warnf(path, "tenant %q is not in tenancy.tenants; its requests are refused unless the registry holds it", sc.Tenant)
		} else if sc.Org != "" && !known[sc.String()] {
			pc.Warnf(path, "organization %q is not in tenancy.tenants; its requests are refused unless the registry holds it", sc.String())
		}
	}
	for _, h := range sortedKeys(t.Hosts) {
		ref(keyPath(base+".hosts", h), t.Hosts[h])
	}
	for _, d := range sortedKeys(t.LoginHintDomains) {
		ref(keyPath(base+".login_hint_domains", d), t.LoginHintDomains[d])
	}
	// Each scope is a SAML service provider at its own address; a
	// configured entity ID is public_url's alone.
	for i, p := range c.Providers {
		if p.Type == ProviderSAML && p.EntityID != "" {
			pc.Warnf(indexPath("$.providers", i)+".entity_id",
				"names the default tenant's service provider at public_url only; at another tenant's address the entity ID is <address>/saml/%s/metadata", p.ID)
		}
	}
}

// validateTenantSeeds checks tenancy.tenants and returns the scopes it
// registers, with the default tenant, which is always registered.
func (c *Config) validateTenantSeeds(pc *Result) map[string]bool {
	t := &c.Tenancy
	known := map[string]bool{t.Default(): true}
	if len(t.Tenants) > maxListEntries {
		pc.Errorf("$.tenancy.tenants", "more than %d entries", maxListEntries)
	}
	ids := map[string]bool{}
	for i, ts := range t.Tenants {
		p := indexPath("$.tenancy.tenants", i)
		if err := tenant.ValidID(ts.ID); err != nil {
			pc.Errorf(p+".id", "%s", tenancyError(err))
		} else if ids[ts.ID] {
			pc.Errorf(p+".id", "tenant %q is listed twice", ts.ID)
		}
		ids[ts.ID] = true
		known[ts.ID] = true
		if len(ts.DisplayName) > maxDisplayNameLen {
			pc.Errorf(p+".display_name", "must be at most %d characters", maxDisplayNameLen)
		}
		if ts.Disabled && ts.ID == t.Default() {
			pc.Errorf(p+".disabled", "the default tenant %q cannot be disabled", ts.ID)
		}
		orgs := map[string]bool{}
		for j, o := range ts.Organizations {
			op := indexPath(p+".organizations", j)
			if err := tenant.ValidID(o.ID); err != nil {
				pc.Errorf(op+".id", "%s", tenancyError(err))
			} else if orgs[o.ID] {
				pc.Errorf(op+".id", "organization %q is listed twice", o.ID)
			}
			orgs[o.ID] = true
			known[ts.ID+"/"+o.ID] = true
			if len(o.DisplayName) > maxDisplayNameLen {
				pc.Errorf(op+".display_name", "must be at most %d characters", maxDisplayNameLen)
			}
		}
	}
	return known
}

// tenancyError is the message of a tenant package error without its
// "tenant: invalid argument: " prefix.
func tenancyError(err error) string {
	msg := err.Error()
	if errors.Is(err, tenant.ErrInvalid) {
		msg = strings.Replace(msg, tenant.ErrInvalid.Error()+": ", "", 1)
	}
	return msg
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
