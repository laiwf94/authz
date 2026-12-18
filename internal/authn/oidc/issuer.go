package oidc

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/laiwf94/authz/internal/platform/jose"
)

// Multi-tenant issuers. Some providers serve many tenants from one
// discovery document and one key set, and each tenant's tokens carry their
// own issuer: Entra ID's organizations and common endpoints publish the
// issuer https://login.microsoftonline.com/{tenantid}/v2.0, and a token
// says which tenant issued it in its tid claim. A relying party that took
// any issuer of that shape would sign in users of every tenant in the
// world, and one that took the tid claim without comparing it with the
// issuer could be told one tenant's token came from another.
//
// Config.IssuerTemplate turns that on. It is the issuer with the literal
// placeholder {tenantid} where the tenant goes, and Config.Tenants is the
// allow-list of tenants accepted. Every token (ID, logout and access token,
// and an introspection answer) is then checked in this order, after its
// signature:
//
//  1. the tenant claim (Config.TenantClaim, tid by default) must be a
//     string of 1-64 letters, digits, '.', '_' or '-'; otherwise the
//     reason is ReasonTenantMissing;
//  2. the tenant must be in the allow-list, compared exactly; otherwise
//     ReasonTenantNotAllowed, with the tenant in the message;
//  3. iss must be exactly the template with that tenant put in; otherwise
//     the issuer reason of the token ("id_token_wrong_issuer"), naming the
//     issuer the tenant has and the one the token claimed.
//
// Each reason starts with the token's prefix: "id_token_tenant_not_allowed",
// "logout_token_tenant_missing", "access_token_tenant_not_allowed".
//
// Discovery accepts a document whose issuer is the configured Issuer (the
// address the document was fetched from) or the template itself, which is
// what Entra ID's multi-tenant endpoints publish.
//
// A subject is unique only within its issuer (Core section 2), so the
// identity of a multi-tenant provider is "<tenant>/<sub>": two tenants
// that hand out the same sub are two users. Back-channel logout tokens
// and refreshes name subjects the same way.

// TenantPlaceholder marks where the tenant goes in Config.IssuerTemplate.
const TenantPlaceholder = "{tenantid}"

// DefaultTenantClaim is the claim that names a token's tenant.
const DefaultTenantClaim = "tid"

// MaxTenants bounds the allow-list of a provider. Each tenant is an issuer
// the gateway routes bearer tokens by.
const MaxTenants = 1000

// maxTenantLength bounds a tenant id: a GUID is 36 characters.
const maxTenantLength = 64

// Tenant reasons. They follow the token's prefix (ReasonIDTokenPrefix,
// "logout_token_", ReasonAccessTokenPrefix).
const (
	ReasonTenantMissing    = "tenant_missing"
	ReasonTenantNotAllowed = "tenant_not_allowed"
)

// ReasonIDTokenPrefix starts the reason of every ID token the claim checks
// refuse ("id_token_wrong_issuer", "id_token_tenant_not_allowed").
const ReasonIDTokenPrefix = "id_token_"

// ValidTenant says t can name a tenant: 1-64 ASCII letters, digits, '.',
// '_' or '-'. Nothing else can go into an issuer URL through it.
func ValidTenant(t string) bool {
	if t == "" || len(t) > maxTenantLength || t == "." || t == ".." {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// TenantIssuer is template with tenant in place of TenantPlaceholder.
func TenantIssuer(template, tenant string) string {
	return strings.Replace(template, TenantPlaceholder, tenant, 1)
}

// SettingError is a multi-tenant setting that is not valid, named by its
// configuration key (issuer_template, tenants or tenant_claim).
type SettingError struct {
	Setting string
	Msg     string
}

func (e *SettingError) Error() string { return e.Setting + ": " + e.Msg }

func settingErr(setting, format string, a ...any) error {
	return &SettingError{Setting: setting, Msg: fmt.Sprintf(format, a...)}
}

// CheckTenants validates a multi-tenant setting: a template with exactly
// one placeholder that gives an https URL without a query or fragment for
// every tenant, an allow-list of 1-MaxTenants distinct valid tenants, and
// a tenant claim name of 1-64 printable ASCII characters (or "" for tid).
// Tenants and a tenant claim without a template are refused. The error is
// a *SettingError.
func CheckTenants(template string, tenants []string, claim string) error {
	if template == "" {
		if len(tenants) > 0 {
			return settingErr("tenants", "only used with issuer_template")
		}
		if claim != "" {
			return settingErr("tenant_claim", "only used with issuer_template")
		}
		return nil
	}
	if n := strings.Count(template, TenantPlaceholder); n != 1 {
		return settingErr("issuer_template", "must contain %s exactly once, not %d times", TenantPlaceholder, n)
	}
	if claim != "" && (len(claim) > 64 || !isPrintableASCII(claim)) {
		return settingErr("tenant_claim", "%q is not 1-64 printable ASCII characters", printable(claim, 80))
	}
	if len(tenants) == 0 {
		return settingErr("tenants", "a multi-tenant provider needs an allow-list of tenants")
	}
	if len(tenants) > MaxTenants {
		return settingErr("tenants", "more than %d tenants", MaxTenants)
	}
	seen := make(map[string]bool, len(tenants))
	for _, t := range tenants {
		if !ValidTenant(t) {
			return settingErr("tenants", "%q is not 1-%d letters, digits, '.', '_' or '-'", printable(t, 80), maxTenantLength)
		}
		if seen[t] {
			return settingErr("tenants", "%q is listed twice", t)
		}
		seen[t] = true
		iss := TenantIssuer(template, t)
		if u, err := url.Parse(iss); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return settingErr("issuer_template", "%q is not an https URL without user info, query or fragment for tenant %q", printable(iss, 200), t)
		}
	}
	return nil
}

// checkTenants validates the multi-tenant settings of cfg.
func checkTenants(cfg *Config) error {
	if err := CheckTenants(cfg.IssuerTemplate, cfg.Tenants, cfg.TenantClaim); err != nil || cfg.IssuerTemplate == "" {
		return err
	}
	if cfg.TenantClaim == "" {
		cfg.TenantClaim = DefaultTenantClaim
	}
	cfg.tenants = make(map[string]bool, len(cfg.Tenants))
	for _, t := range cfg.Tenants {
		cfg.tenants[t] = true
	}
	return nil
}

// MultiTenant says the provider has an issuer template.
func (p *Provider) MultiTenant() bool { return p.cfg.IssuerTemplate != "" }

// TenantAllowed says a session's subject belongs to a tenant the provider
// still accepts. The subject of a multi-tenant provider's user is
// "<tenant>/<sub>", and a tenant never contains '/'. A single-tenant
// provider has no allow-list, so every subject is allowed.
func (p *Provider) TenantAllowed(subject string) bool {
	if !p.MultiTenant() {
		return true
	}
	tenant, _, _ := strings.Cut(subject, "/")
	return p.cfg.tenants[tenant]
}

// Issuers are every issuer whose tokens the provider accepts: the
// configured issuer, or for a multi-tenant provider the issuer of each
// allowed tenant, in the order of the allow-list.
func (p *Provider) Issuers() []string {
	if !p.MultiTenant() {
		return []string{p.cfg.Issuer}
	}
	out := make([]string, len(p.cfg.Tenants))
	for i, t := range p.cfg.Tenants {
		out[i] = TenantIssuer(p.cfg.IssuerTemplate, t)
	}
	return out
}

// metadataIssuer says the discovery document's issuer is this provider's:
// exactly the configured issuer, or exactly the template of a
// multi-tenant provider.
func (p *Provider) metadataIssuer(iss string) bool {
	return iss == p.cfg.Issuer || (p.MultiTenant() && iss == p.cfg.IssuerTemplate)
}

// tenantIssuer reads the tenant of verified claims and returns it with the
// issuer it must have come from. For a single-tenant provider it is "" and
// the configured issuer. prefix starts the reason of a refusal.
func (p *Provider) tenantIssuer(c *jose.Claims, prefix string) (tenant, issuer string, err error) {
	if !p.MultiTenant() {
		return "", p.cfg.Issuer, nil
	}
	raw, has := c.Raw[p.cfg.TenantClaim]
	if !has {
		return "", "", fail(prefix+ReasonTenantMissing, "no %s claim names the tenant", p.cfg.TenantClaim)
	}
	if json.Unmarshal(raw, &tenant) != nil || !ValidTenant(tenant) {
		return "", "", fail(prefix+ReasonTenantMissing, "the %s claim is not 1-%d letters, digits, '.', '_' or '-'", p.cfg.TenantClaim, maxTenantLength)
	}
	if !p.cfg.tenants[tenant] {
		return "", "", fail(prefix+ReasonTenantNotAllowed, "tenant %q is not in the provider's allow-list", tenant)
	}
	return tenant, TenantIssuer(p.cfg.IssuerTemplate, tenant), nil
}

// checkTenantIssuer is tenantIssuer for claims whose iss was not compared
// yet with the tenant's: an access token, verified against the issuer it
// named, and an introspection answer, which may name none (noIssuerOK).
func (p *Provider) checkTenantIssuer(c *jose.Claims, prefix string, noIssuerOK bool) (string, error) {
	tenant, iss, err := p.tenantIssuer(c, prefix)
	if err != nil {
		return "", err
	}
	if c.Issuer != iss && !(noIssuerOK && c.Issuer == "") {
		return "", &Error{Reason: prefix + jose.ReasonIssuer,
			Err: fmt.Errorf("issuer %q, but tenant %q issues as %q", printable(c.Issuer, 200), tenant, iss)}
	}
	return tenant, nil
}

// expectIssuer is the issuer a token is verified against before its
// tenant is known: its own iss when that has the template's shape, so the
// signature and time checks run, and the configured issuer otherwise, so
// the token fails as from the wrong issuer. checkTenantIssuer must then
// hold the tenant claim to the allow-list and to that issuer: an issuer
// of the template's shape is not yet an accepted one.
func (p *Provider) expectIssuer(iss string) string {
	if p.TemplateIssuer(iss) {
		return iss
	}
	return p.cfg.Issuer
}

// TemplateIssuer says iss has the shape of the provider's issuer template
// with a well-formed tenant in it. It does not say the tenant is allowed:
// the gateway uses it to route a bearer token from an unlisted tenant to
// the provider whose check refuses it with ReasonTenantNotAllowed.
func (p *Provider) TemplateIssuer(iss string) bool {
	if !p.MultiTenant() {
		return false
	}
	before, after, _ := strings.Cut(p.cfg.IssuerTemplate, TenantPlaceholder)
	t, ok := strings.CutPrefix(iss, before)
	if ok {
		t, ok = strings.CutSuffix(t, after)
	}
	return ok && ValidTenant(t)
}

// tenantOf is the tenant of claims tenantIssuer accepted, or "" for a
// single-tenant provider.
func (p *Provider) tenantOf(c *jose.Claims) string {
	if !p.MultiTenant() {
		return ""
	}
	var t string
	_ = json.Unmarshal(c.Raw[p.cfg.TenantClaim], &t)
	return t
}

// qualify is the subject of an identity: sub, or "<tenant>/<sub>" for a
// multi-tenant provider.
func qualify(tenant, sub string) string {
	if tenant == "" {
		return sub
	}
	return tenant + "/" + sub
}
