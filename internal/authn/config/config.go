// Package config loads and validates the gateway's JSON configuration file:
// identity providers, apps and their access policies. Secrets are never
// written in the file; it names environment variables or files that hold
// them.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authn/redirect"
	"github.com/laiwf94/authz/internal/authn/saml"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// Limits and defaults.
const (
	MaxFileBytes      = 1 << 20
	maxProviders      = 64
	maxApps           = 1024
	maxListEntries    = 10_000
	maxPathRules      = 10_000
	DefaultSkew       = 2 * time.Minute
	MaxSkew           = 10 * time.Minute
	DefaultTokenTTL   = 2 * time.Minute
	MaxTokenTTL       = 15 * time.Minute
	DefaultIdle       = 8 * time.Hour
	DefaultAbsolute   = 24 * time.Hour
	MaxAbsolute       = 30 * 24 * time.Hour
	ProviderOIDC      = "oidc"
	ProviderSAML      = "saml"
	maxDisplayNameLen = 64
	// Revalidation bounds: often enough to matter, rarely enough not to
	// hammer the provider, and a grace that can't outlive a working day.
	MinRevalidateInterval = 30 * time.Second
	MaxRevalidateInterval = 24 * time.Hour
	MaxRevalidateGrace    = 24 * time.Hour
	RevalidateEnd         = "end"
	RevalidateGrace       = "grace"
)

// ProviderPassword signs in the users of the tenant's own directory with
// a username and password on a hosted page (docs/DIRECTORY.md).
const ProviderPassword = "password"

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Duration is a time.Duration written as a Go duration string ("8h"). It
// is the platform configuration's duration, so the members of this file
// that hold one (provider revalidation and introspection settings among
// them) read the same in the gateway section of the one configuration
// file, whose schema knows that type and no other.
type Duration = pcfg.Duration

// Config is the whole file.
type Config struct {
	PublicURL        string     `json:"public_url"`
	CookieDomain     string     `json:"cookie_domain"`
	Session          Session    `json:"session"`
	ClockSkew        Duration   `json:"clock_skew"`
	RedirectHosts    []string   `json:"redirect_hosts"`
	UpstreamTokenTTL Duration   `json:"upstream_token_ttl"`
	Providers        []Provider `json:"providers"`
	Apps             []App      `json:"apps"`
	// Tenancy serves the gateway per tenant; see Tenancy.
	Tenancy Tenancy `json:"tenancy"`
	// Passwords configures directory users' passwords; see Passwords.
	Passwords Passwords `json:"passwords"`

	// Filled in by Load.
	Public *url.URL `json:"-"`
}

// Session timeouts.
type Session struct {
	IdleTimeout     Duration `json:"idle_timeout"`
	AbsoluteTimeout Duration `json:"absolute_timeout"`
}

// Provider is one identity provider.
type Provider struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	DisplayName string `json:"display_name"`

	// OpenID Connect.
	Issuer string `json:"issuer"`
	// IssuerTemplate makes the provider multi-tenant: the issuer of each
	// tenant's tokens with {tenantid} where the tenant goes, such as
	// "https://login.microsoftonline.com/{tenantid}/v2.0". Tenants is the
	// allow-list of tenants accepted and TenantClaim the claim that names
	// a token's tenant ("tid" by default).
	IssuerTemplate   string   `json:"issuer_template"`
	Tenants          []string `json:"tenants"`
	TenantClaim      string   `json:"tenant_claim"`
	ClientID         string   `json:"client_id"`
	ClientSecretEnv  string   `json:"client_secret_env"`
	ClientSecretFile string   `json:"client_secret_file"`
	ClientAuth       string   `json:"client_auth"`
	// ClientKeyAlg is the algorithm of the client key ring that signs the
	// assertions of client_auth "private_key_jwt": ES256 (the default),
	// RS256 or EdDSA. Providers sharing an algorithm share a ring.
	ClientKeyAlg string `json:"client_key_alg"`
	// ClientAssertionAudience is the aud of those assertions:
	// "token_endpoint" (the default) or "issuer".
	ClientAssertionAudience string `json:"client_assertion_audience"`
	// PAR says when a login's authorization request is pushed to the
	// provider (RFC 9126): "auto" (the default) when its discovery
	// document requires it, "always", or "never". PARFallback says what
	// a login does when a push gets no answer: "refuse" (the default) or
	// "redirect", which sends the request through the browser unless the
	// provider requires PAR.
	PAR                   string     `json:"par"`
	PARFallback           string     `json:"par_fallback"`
	Scopes                []string   `json:"scopes"`
	Algorithms            []string   `json:"algorithms"`
	EmailClaim            string     `json:"email_claim"`
	NameClaim             string     `json:"name_claim"`
	GroupsClaim           string     `json:"groups_claim"`
	Userinfo              bool       `json:"userinfo"`
	TrustedAudiences      []string   `json:"trusted_audiences"`
	CAFile                string     `json:"ca_file"`
	PostLogoutRedirectURL string     `json:"post_logout_redirect_url"`
	Revalidate            Revalidate `json:"revalidate"`
	// Introspection says how the provider is asked about opaque access
	// tokens, for apps whose bearer.introspect names it.
	Introspection Introspection `json:"introspection"`

	// SAML 2.0.
	IdPMetadataFile string `json:"idp_metadata_file"`
	IdPMetadataURL  string `json:"idp_metadata_url"`
	EntityID        string `json:"entity_id"`
	SPKeyFile       string `json:"sp_key_file"`
	SPCertFile      string `json:"sp_cert_file"`
	SignRequests    bool   `json:"sign_requests"`
	NameIDFormat    string `json:"name_id_format"`
	EmailAttribute  string `json:"email_attribute"`
	NameAttribute   string `json:"name_attribute"`
	GroupsAttribute string `json:"groups_attribute"`

	// IdPMetadataSigningCertFile is a PEM file of the certificates the
	// metadata must be signed by; when set, unsigned metadata is refused.
	IdPMetadataSigningCertFile string `json:"idp_metadata_signing_cert_file"`
	// IdPMetadataRefresh is how often metadata from idp_metadata_url is
	// fetched again; zero fetches it only at load. It needs
	// idp_metadata_signing_cert_file.
	IdPMetadataRefresh Duration `json:"idp_metadata_refresh"`

	// Registration, on a password provider, lets people make their own
	// account from its sign-in form.
	Registration *Registration `json:"registration"`
	// Recovery, on a password provider, offers password reset and, if
	// asked, magic-link sign-in by email from its sign-in form.
	Recovery *Recovery `json:"recovery"`

	// Filled in by Load.
	ClientSecret string `json:"-"`
}

// Revalidate asks an OpenID provider, with the session's refresh token,
// whether each session still stands. A refusal (invalid_grant) always ends
// the session; OnFailure says what happens when the provider can't be asked.
type Revalidate struct {
	// Interval between confirmations of one session; 0 turns revalidation
	// off.
	Interval Duration `json:"interval"`
	// OnFailure is "end" (the default: a session the provider can't vouch
	// for ends at once) or "grace" (it lives on for Grace past its due
	// time, then ends unless the provider confirms it).
	OnFailure string   `json:"on_failure"`
	Grace     Duration `json:"grace"`
}

// Introspection configures token introspection (RFC 7662) at an OpenID
// provider. Endpoint overrides the discovery document's
// introspection_endpoint. CacheTTL bounds how long an active answer is
// reused (default 1m, and never past the token's exp), so a revoked token
// is refused at most that long after; NegativeTTL how long an inactive
// one is (default 10s); CacheEntries bounds each cache (default 10000).
type Introspection struct {
	Endpoint     string   `json:"endpoint"`
	CacheTTL     Duration `json:"cache_ttl"`
	NegativeTTL  Duration `json:"negative_ttl"`
	CacheEntries int      `json:"cache_entries"`
}

// Limits on introspection settings.
const (
	MaxIntrospectionCacheTTL    = time.Hour
	MaxIntrospectionNegativeTTL = 5 * time.Minute
	MaxIntrospectionEntries     = 1_000_000
)

func (in Introspection) validate(path string, pc *Result) {
	if in.Endpoint != "" {
		if u, err := url.Parse(in.Endpoint); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			pc.Errorf(path+".endpoint", "must be an absolute https URL without user info or fragment")
		}
	}
	if time.Duration(in.CacheTTL) > MaxIntrospectionCacheTTL {
		pc.Errorf(path+".cache_ttl", "at most %s: a revoked token is accepted for as long", MaxIntrospectionCacheTTL)
	}
	if time.Duration(in.NegativeTTL) > MaxIntrospectionNegativeTTL {
		pc.Errorf(path+".negative_ttl", "at most %s", MaxIntrospectionNegativeTTL)
	}
	if in.CacheEntries < 0 || in.CacheEntries > MaxIntrospectionEntries {
		pc.Errorf(path+".cache_entries", "must be between 0 (the default, 10000) and %d", MaxIntrospectionEntries)
	}
}

// Enabled says revalidation is on.
func (r Revalidate) Enabled() bool { return r.Interval > 0 }

// App is one protected application.
type App struct {
	ID         string   `json:"id"`
	Hosts      []string `json:"hosts"`
	Providers  []string `json:"providers"`
	Allow      Allow    `json:"allow"`
	DefaultURL string   `json:"default_url"`
	// Public lists path prefixes anyone may open, signed in or not.
	Public []string `json:"public"`
	// Paths are per-path, per-method rules; where none matches, Allow
	// decides. internal/authn/policy documents the matching order.
	Paths []PathRule `json:"paths"`
	// Bearer lets API clients in with OAuth access tokens as well as
	// browsers with sessions.
	Bearer Bearer `json:"bearer"`
}

// Bearer says which OAuth access tokens an app accepts (RFC 9068 JWTs
// issued by one of its OpenID Connect providers). Audiences are the
// resource indicators the app answers to: a token's aud must name one.
// An app with no audiences accepts no tokens. MaxLifetime refuses a token
// valid for longer (exp - iat; default 24h). Introspect names one of the
// app's OpenID Connect providers that is asked (RFC 7662) about every
// token that is not an RFC 9068 JWT: opaque tokens, and JWTs of another
// type. DPoP tunes how DPoP-bound tokens (RFC 9449) are checked.
type Bearer struct {
	Audiences   []string `json:"audiences"`
	MaxLifetime Duration `json:"max_lifetime"`
	Introspect  string   `json:"introspect"`
	DPoP        DPoP     `json:"dpop"`
	MTLS        MTLS     `json:"mtls"`
}

// MTLS says how an app checks certificate-bound tokens (RFC 8705). The
// client's TLS connection ends at the proxy, which must put the client
// certificate it verified in Header, in Format, on every forward-auth
// request, replacing any the client sent; the header is believed only
// from the gateway's trusted proxies. Without Format, certificate-bound
// tokens are refused. Required refuses tokens that are not
// certificate-bound.
type MTLS struct {
	Format   string `json:"format"`
	Header   string `json:"header"`
	Required bool   `json:"required"`
}

// Formats of a forwarded client certificate.
const (
	// MTLSFormatRFC9440 is the Client-Cert header of RFC 9440: the DER
	// certificate as a structured-field byte sequence, :base64:.
	MTLSFormatRFC9440 = "rfc9440"
	// MTLSFormatEscapedPEM is a URL-escaped PEM certificate, as nginx's
	// $ssl_client_escaped_cert.
	MTLSFormatEscapedPEM = "escaped-pem"
	// MTLSFormatBase64DER is base64 DER, URL-escaped or not, the leaf
	// first when a comma-separated chain follows, as Traefik's
	// passTLSClientCert with pem set and HAProxy's ssl_c_der,base64.
	MTLSFormatBase64DER = "base64-der"
	// MTLSFormatXFCC is Envoy's x-forwarded-client-cert with one element
	// (forward_client_cert_details SANITIZE_SET), read for its Hash or
	// its Cert.
	MTLSFormatXFCC = "xfcc"
)

// MTLSFormats are the formats a forwarded certificate may come in.
var MTLSFormats = []string{MTLSFormatRFC9440, MTLSFormatEscapedPEM, MTLSFormatBase64DER, MTLSFormatXFCC}

// DefaultMTLSHeader is the header a format comes in when mtls.header is
// not set.
func DefaultMTLSHeader(format string) string {
	switch format {
	case MTLSFormatEscapedPEM:
		return "X-SSL-Client-Cert"
	case MTLSFormatBase64DER:
		return "X-Forwarded-Tls-Client-Cert"
	case MTLSFormatXFCC:
		return "X-Forwarded-Client-Cert"
	}
	return "Client-Cert"
}

// set says whether any mTLS setting is given.
func (m MTLS) set() bool { return m.Format != "" || m.Header != "" || m.Required }

// reservedMTLSHeaders are request headers forward-auth reads for
// something else, so a certificate cannot come in them.
var reservedMTLSHeaders = []string{"Authorization", "Cookie", "Dpop", "Host", "X-Forwarded-For",
	"X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Uri", "X-Forwarded-Method", "X-Original-Url", "X-Original-Method"}

func (m MTLS) validate(path string, pc *Result) {
	if m.Format == "" {
		if m.Header != "" || m.Required {
			pc.Errorf(path+".format", "is required: name the format the proxy forwards the client certificate in (%s)", strings.Join(MTLSFormats, ", "))
		}
		return
	}
	if !slices.Contains(MTLSFormats, m.Format) {
		pc.Errorf(path+".format", "%q is not a certificate format (use one of %s)", m.Format, strings.Join(MTLSFormats, ", "))
	}
	if m.Header == "" {
		return
	}
	if !isHeaderName(m.Header) {
		pc.Errorf(path+".header", "%q is not an HTTP header name", m.Header)
	} else if slices.Contains(reservedMTLSHeaders, http.CanonicalHeaderKey(m.Header)) {
		pc.Errorf(path+".header", "%s carries something else to forward-auth; name the header the proxy puts the client certificate in", m.Header)
	}
}

// isHeaderName reports whether s is an RFC 9110 field name (a token).
func isHeaderName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// DPoP says how an app checks DPoP proofs (RFC 9449). Every app that
// takes tokens takes DPoP-bound ones, sent as Authorization: DPoP with a
// DPoP proof header; these settings only tune that. Required refuses
// tokens that are not DPoP-bound. Nonce makes every proof carry a nonce
// the gateway gave out (section 9), valid for NonceLifetime (default 5m),
// so a proof made in advance is refused. MaxAge is how long after its iat
// a proof is accepted (default 1m). Algorithms are the proof algorithms
// accepted (default every asymmetric one jose supports).
type DPoP struct {
	Required      bool     `json:"required"`
	Nonce         bool     `json:"nonce"`
	NonceLifetime Duration `json:"nonce_lifetime"`
	MaxAge        Duration `json:"max_age"`
	Algorithms    []string `json:"algorithms"`
}

// Limits on DPoP settings.
const (
	MinDPoPMaxAge        = time.Second
	MaxDPoPMaxAge        = 10 * time.Minute
	MinDPoPNonceLifetime = 10 * time.Second
	MaxDPoPNonceLifetime = time.Hour
)

// set says whether any DPoP setting is given.
func (d DPoP) set() bool {
	return d.Required || d.Nonce || d.NonceLifetime != 0 || d.MaxAge != 0 || d.Algorithms != nil
}

func (d DPoP) validate(path string, pc *Result) {
	if v := time.Duration(d.MaxAge); v != 0 && (v < MinDPoPMaxAge || v > MaxDPoPMaxAge) {
		pc.Errorf(path+".max_age", "must be between %s and %s: a proof is a one-request credential", MinDPoPMaxAge, MaxDPoPMaxAge)
	}
	if v := time.Duration(d.NonceLifetime); v != 0 && (v < MinDPoPNonceLifetime || v > MaxDPoPNonceLifetime) {
		pc.Errorf(path+".nonce_lifetime", "must be between %s and %s", MinDPoPNonceLifetime, MaxDPoPNonceLifetime)
	} else if v != 0 && !d.Nonce {
		pc.Warnf(path+".nonce_lifetime", "has no effect without nonce")
	}
	if d.Algorithms != nil && len(d.Algorithms) == 0 {
		pc.Errorf(path+".algorithms", "lists no algorithm, so no proof could be accepted; leave it out for the default")
	}
	for j, a := range d.Algorithms {
		switch {
		case !jose.IsSupported(a):
			pc.Errorf(indexPath(path+".algorithms", j), "algorithm %q is not allowed (use one of %s)", a, strings.Join(jose.SupportedAlgorithms, ", "))
		case slices.Index(d.Algorithms, a) < j:
			pc.Warnf(indexPath(path+".algorithms", j), "algorithm %q is listed twice", a)
		}
	}
}

// Enabled says the app accepts access tokens.
func (b Bearer) Enabled() bool { return len(b.Audiences) > 0 }

// PathRule decides the requests under one path pattern of an app: anyone
// (public), nobody (deny), those its allow names, or, with check, those
// the authorization engine allows (of those its allow names, when it
// names any).
type PathRule struct {
	Path    string     `json:"path"`
	Exact   bool       `json:"exact"`
	Methods []string   `json:"methods"`
	Public  bool       `json:"public"`
	Deny    bool       `json:"deny"`
	Allow   Allow      `json:"allow"`
	Check   PathCheck  `json:"check"`
	StepUp  PathStepUp `json:"step_up"`
}

// PathStepUp asks a path rule's users for a recent or stronger sign-in
// (policy.StepUp): "max_age": "15m", the longest ago they may have
// authenticated at their provider, and "acr_values", the authentication
// context classes that will do. A rule whose step_up sets neither has none.
type PathStepUp struct {
	MaxAge    Duration `json:"max_age"`
	ACRValues []string `json:"acr_values"`
}

// Set reports whether the rule asks for a step-up.
func (s PathStepUp) Set() bool { return s.MaxAge != 0 || s.ACRValues != nil }

func (s PathStepUp) rule() *policy.StepUp {
	if !s.Set() {
		return nil
	}
	return &policy.StepUp{MaxAge: time.Duration(s.MaxAge), ACRValues: s.ACRValues}
}

// PathCheck is a path rule's relationship check (policy.CheckRule):
// "resource": "doc:{path.id}", "permission": "edit", and optionally
// "subject", which defaults to "user:{claims.sub}". A rule whose check
// sets none of them has no check.
type PathCheck struct {
	Resource   string `json:"resource"`
	Permission string `json:"permission"`
	Subject    string `json:"subject"`
}

// Allow is an app's access rule. Nothing is allowed by default. Claims
// are conditions every user it lets through must meet, together with
// the lists; with no lists they let through every user of the app's
// providers who meets them.
type Allow struct {
	AnyUser      bool             `json:"any_user"`
	Emails       []string         `json:"emails"`
	EmailDomains []string         `json:"email_domains"`
	Groups       []string         `json:"groups"`
	Claims       []ClaimCondition `json:"claims"`
	// Scopes and Audiences are conditions on access tokens only: a token
	// must carry every scope listed and be for one of the audiences
	// listed, which must be among the app's bearer audiences. Browser
	// sessions are not held to them; a rule with them and no lists lets
	// in no session.
	Scopes    []string `json:"scopes"`
	Audiences []string `json:"audiences"`
	// Org requires membership of the request's organization: "org": {}
	// for any member, with "roles" every one of which the member must
	// hold and "any_roles" of which they must hold one. It is a condition
	// like claims: with no lists it lets in every member who meets it.
	// Only requests at an organization's address (tenancy) can meet it.
	Org *OrgCondition `json:"org"`
}

// OrgCondition is an allow rule's organization condition
// (policy.OrgCondition).
type OrgCondition struct {
	Roles    []string `json:"roles"`
	AnyRoles []string `json:"any_roles"`
}

func (o *OrgCondition) rule() *policy.OrgCondition {
	if o == nil {
		return nil
	}
	return &policy.OrgCondition{Roles: o.Roles, AnyRoles: o.AnyRoles}
}

func (al Allow) tokenConds() bool { return len(al.Scopes)+len(al.Audiences) > 0 }

// ClaimCondition is a condition on one OpenID Connect claim or SAML
// attribute of the sign-in (policy.ClaimCondition), with exactly one of
// equals, in (membership) and matches (a glob: '*', '?' and '\'
// escaping the next byte). The gateway keeps the claims an app's
// conditions name in each session of its providers.
type ClaimCondition struct {
	Claim   string   `json:"claim"`
	Equals  string   `json:"equals"`
	In      []string `json:"in"`
	Matches string   `json:"matches"`
}

func (al Allow) claims() []policy.ClaimCondition {
	if len(al.Claims) == 0 {
		return nil
	}
	out := make([]policy.ClaimCondition, len(al.Claims))
	for i, c := range al.Claims {
		out[i] = policy.ClaimCondition{Claim: c.Claim, Equals: c.Equals, In: c.In, Matches: c.Matches}
	}
	return out
}

// ReadFile reads a configuration file, refusing anything larger than
// MaxFileBytes.
func ReadFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFileBytes {
		return nil, fmt.Errorf("%s: file larger than %d bytes", path, MaxFileBytes)
	}
	return b, nil
}

// Load reads and validates the file at path. getenv resolves
// client_secret_env.
func Load(path string, getenv func(string) string) (*Config, error) {
	b, err := ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return Parse(b, getenv)
}

// Parse validates a configuration document. The error, if any, is a
// Problems listing every error in the document; warnings are dropped (use
// Check to see them).
func Parse(b []byte, getenv func(string) string) (*Config, error) {
	r := Check(b, getenv)
	if err := r.Problems.Err(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return r.Config, nil
}

func (c *Config) validate(getenv func(string) string, pc *Result) {
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		pc.Errorf("$.public_url", "must be an absolute https URL without query or fragment (cookies are Secure)")
	} else {
		u.Path = strings.TrimSuffix(u.Path, "/")
		c.Public = u
		c.PublicURL = u.String()
	}
	if c.CookieDomain != "" && c.Public != nil {
		d := strings.TrimPrefix(strings.ToLower(c.CookieDomain), ".")
		host := strings.ToLower(c.Public.Hostname())
		if net.ParseIP(d) != nil || !strings.Contains(d, ".") || (host != d && !strings.HasSuffix(host, "."+d)) {
			pc.Errorf("$.cookie_domain", "%q must be a parent domain of the public_url host %q", c.CookieDomain, host)
		}
		c.CookieDomain = d
	}
	if c.Session.IdleTimeout == 0 {
		c.Session.IdleTimeout = Duration(DefaultIdle)
	}
	if c.Session.AbsoluteTimeout == 0 {
		c.Session.AbsoluteTimeout = Duration(DefaultAbsolute)
	}
	if c.Session.AbsoluteTimeout > Duration(MaxAbsolute) {
		pc.Errorf("$.session.absolute_timeout", "must be at most %s", MaxAbsolute)
	}
	if c.Session.IdleTimeout < Duration(time.Minute) {
		pc.Errorf("$.session.idle_timeout", "must be at least 1m")
	} else if c.Session.IdleTimeout > c.Session.AbsoluteTimeout {
		pc.Errorf("$.session.idle_timeout", "must not be longer than absolute_timeout (%s)", time.Duration(c.Session.AbsoluteTimeout))
	}
	if c.ClockSkew == 0 {
		c.ClockSkew = Duration(DefaultSkew)
	}
	if c.ClockSkew > Duration(MaxSkew) {
		pc.Errorf("$.clock_skew", "must be at most %s", MaxSkew)
	}
	if c.UpstreamTokenTTL == 0 {
		c.UpstreamTokenTTL = Duration(DefaultTokenTTL)
	}
	if c.UpstreamTokenTTL < Duration(10*time.Second) || c.UpstreamTokenTTL > Duration(MaxTokenTTL) {
		pc.Errorf("$.upstream_token_ttl", "must be between 10s and %s", MaxTokenTTL)
	}
	if len(c.RedirectHosts) > maxListEntries {
		pc.Errorf("$.redirect_hosts", "more than %d entries", maxListEntries)
	}
	hostsOK := true
	for i, h := range c.RedirectHosts {
		if err := redirect.CheckHost(h, true); err != nil {
			pc.Errorf(indexPath("$.redirect_hosts", i), "%v", err)
			hostsOK = false
		}
	}

	c.validateTenancy(pc)
	c.validatePasswords(pc)
	providers := c.validateProviders(getenv, pc)
	used, appHostsOK := c.validateApps(providers, pc)
	for i, p := range c.Providers {
		if providers[p.ID] == i && !used[p.ID] {
			pc.Warnf(indexPath("$.providers", i), "provider %s is not used by any app", p.ID)
		}
	}

	// Every app's default_url must pass the same return-URL check as a
	// login's rd parameter, or the login would end on an error page.
	if c.Public == nil || !hostsOK || !appHostsOK {
		return
	}
	var all []string
	for _, a := range c.Apps {
		all = append(all, a.Hosts...)
	}
	v, err := redirect.New(append(all, c.RedirectHosts...), c.Public)
	if err != nil {
		pc.Errorf("$.redirect_hosts", "%v", err)
		return
	}
	for i, a := range c.Apps {
		if a.DefaultURL == "" {
			continue
		}
		if _, err := v.Validate(a.DefaultURL); err != nil {
			pc.Errorf(indexPath("$.apps", i)+".default_url", "%q is not on an app host or a redirect_hosts entry", a.DefaultURL)
		}
	}
}

// validateProviders returns the index of the first provider with each id.
func (c *Config) validateProviders(getenv func(string) string, pc *Result) map[string]int {
	if len(c.Providers) == 0 || len(c.Providers) > maxProviders {
		pc.Errorf("$.providers", "need 1 to %d providers", maxProviders)
	}
	providers := map[string]int{}
	for i := range c.Providers {
		p := &c.Providers[i]
		path := indexPath("$.providers", i)
		if !idRe.MatchString(p.ID) {
			pc.Errorf(path+".id", "provider id %q must be 1-32 lower-case letters, digits or '-'", p.ID)
		} else if j, dup := providers[p.ID]; dup {
			pc.Errorf(path+".id", "duplicate provider id %q (also $.providers[%d])", p.ID, j)
		} else {
			providers[p.ID] = i
		}
		if p.DisplayName == "" {
			p.DisplayName = p.ID
		}
		if len(p.DisplayName) > maxDisplayNameLen {
			pc.Errorf(path+".display_name", "longer than %d characters", maxDisplayNameLen)
		}
		if p.Registration != nil && p.Type != ProviderPassword {
			pc.Errorf(path+".registration", "only a password provider registers users")
		}
		if p.Recovery != nil && p.Type != ProviderPassword {
			pc.Errorf(path+".recovery", "only a password provider recovers accounts")
		}
		switch p.Type {
		case ProviderOIDC:
			p.validateOIDC(path, getenv, pc)
			p.Revalidate.validate(path+".revalidate", time.Duration(c.Session.AbsoluteTimeout), pc)
			p.Introspection.validate(path+".introspection", pc)
		case ProviderSAML:
			p.validateSAML(path, pc)
		case ProviderPassword:
			p.validatePassword(path, pc)
			if p.Registration != nil {
				p.Registration.validate(path+".registration", getenv, pc)
			}
			if p.Recovery != nil {
				p.Recovery.validate(path+".recovery", pc)
			}
		default:
			pc.Errorf(path+".type", "must be %q or %q, or %q for the directory's users", ProviderOIDC, ProviderSAML, ProviderPassword)
		}
	}
	return providers
}

// validateApps returns the providers some app uses, and whether every app
// host is well-formed.
func (c *Config) validateApps(providers map[string]int, pc *Result) (map[string]bool, bool) {
	if len(c.Apps) == 0 || len(c.Apps) > maxApps {
		pc.Errorf("$.apps", "need 1 to %d apps", maxApps)
	}
	used := map[string]bool{}
	hostsOK := true
	apps := map[string]int{}
	hosts := map[string]string{} // canonical host:port -> path of its first use
	for i := range c.Apps {
		a := &c.Apps[i]
		path := indexPath("$.apps", i)
		if !idRe.MatchString(a.ID) {
			pc.Errorf(path+".id", "app id %q must be 1-32 lower-case letters, digits or '-'", a.ID)
		} else if j, dup := apps[a.ID]; dup {
			pc.Errorf(path+".id", "duplicate app id %q (also $.apps[%d])", a.ID, j)
		} else {
			apps[a.ID] = i
		}
		if len(a.Hosts) == 0 {
			pc.Errorf(path+".hosts", "at least one host is required")
			hostsOK = false
		}
		for j, h := range a.Hosts {
			h = strings.ToLower(h)
			a.Hosts[j] = h
			hp := indexPath(path+".hosts", j)
			if err := redirect.CheckHost(h, false); err != nil {
				pc.Errorf(hp, "%v", err)
				hostsOK = false
				continue
			}
			// "host" and "host:443" are the same https origin, and
			// forward-auth treats them as one.
			canon := redirect.Canonical(h)
			if other, dup := hosts[canon]; dup {
				if strings.HasPrefix(other, path+".") {
					pc.Warnf(hp, "host %q is listed twice in this app (also %s)", h, other)
				} else {
					pc.Errorf(hp, "host %q overlaps %s: each host belongs to one app", h, other)
				}
				continue
			}
			hosts[canon] = hp
		}
		if len(a.Providers) == 0 {
			pc.Errorf(path+".providers", "list the identity providers this app accepts")
		}
		seen := map[string]bool{}
		for j, pid := range a.Providers {
			pp := indexPath(path+".providers", j)
			if _, ok := providers[pid]; !ok {
				pc.Errorf(pp, "unknown provider %q", pid)
			} else if seen[pid] {
				pc.Warnf(pp, "provider %q is listed twice", pid)
			}
			seen[pid] = true
			used[pid] = true
		}
		validateAllow(pc, path+".allow", a.Allow, true)
		validatePaths(pc, path, a)
		if !c.Tenancy.Enabled() {
			// Without tenancy no request is in an organization.
			if a.Allow.Org != nil {
				pc.Warnf(path+".allow.org", "nobody is allowed: only requests at an organization's address meet an org condition; configure tenancy")
			}
			for i, r := range a.Paths {
				if r.Allow.Org != nil {
					pc.Warnf(indexPath(path+".paths", i)+".allow.org", "nobody is allowed: only requests at an organization's address meet an org condition; configure tenancy")
				}
			}
		}
		validateBearer(pc, path, a, providers, c.Providers)
		if a.DefaultURL == "" && len(a.Hosts) > 0 {
			a.DefaultURL = "https://" + a.Hosts[0] + "/"
		} else if du, err := url.Parse(a.DefaultURL); a.DefaultURL != "" && (err != nil || du.Scheme != "https" || du.Host == "") {
			pc.Errorf(path+".default_url", "must be an absolute https URL")
			a.DefaultURL = ""
		}
	}
	return used, hostsOK
}

// validateAllow checks an allow rule. warnEmpty warns when it allows
// nobody, which a path rule that is public or deny expects.
func validateAllow(pc *Result, path string, al Allow, warnEmpty bool) {
	if n := len(al.Emails) + len(al.EmailDomains) + len(al.Groups); n > maxListEntries {
		pc.Errorf(path, "allow lists have more than %d entries", maxListEntries)
	} else if n == 0 && !al.AnyUser && len(al.Claims) == 0 && !al.tokenConds() && al.Org == nil && warnEmpty {
		pc.Warnf(path, "nobody is allowed: set any_user or list emails, email_domains or groups")
	} else if n > 0 && al.AnyUser {
		pc.Warnf(path, "any_user allows everyone from the app's providers; the other lists have no effect")
	}
	for j, d := range al.EmailDomains {
		if d == "" || strings.ContainsAny(d, "@ ") || strings.HasPrefix(d, ".") {
			pc.Errorf(indexPath(path+".email_domains", j), "email domain %q should look like example.com", d)
		}
	}
	for j, e := range al.Emails {
		if strings.Count(e, "@") != 1 {
			pc.Errorf(indexPath(path+".emails", j), "%q is not an email address", e)
		}
	}
}

// validateBearer checks an app's bearer settings, and that the token
// conditions of its rules can ever hold.
func validateBearer(pc *Result, path string, a *App, providers map[string]int, all []Provider) {
	b := a.Bearer
	bp := path + ".bearer"
	for j, aud := range b.Audiences {
		if aud == "" || len(aud) > 512 {
			pc.Errorf(indexPath(bp+".audiences", j), "an audience is 1 to 512 bytes, usually the API's https URL")
		} else if slices.Index(b.Audiences, aud) < j {
			pc.Warnf(indexPath(bp+".audiences", j), "audience %q is listed twice", aud)
		}
	}
	if b.Enabled() {
		oidcProvider := false
		for _, pid := range a.Providers {
			if i, ok := providers[pid]; ok && all[i].Type == ProviderOIDC {
				oidcProvider = true
			}
		}
		if !oidcProvider {
			pc.Errorf(bp+".audiences", "access tokens come from OpenID Connect providers: list one in providers")
		}
		if b.Introspect != "" {
			i, ok := providers[b.Introspect]
			switch {
			case !ok || !slices.Contains(a.Providers, b.Introspect):
				pc.Errorf(bp+".introspect", "%q is not one of the app's providers", b.Introspect)
			case all[i].Type != ProviderOIDC:
				pc.Errorf(bp+".introspect", "provider %q is not an OpenID Connect provider", b.Introspect)
			case all[i].ClientAuth == "none":
				pc.Errorf(bp+".introspect", "provider %q has client_auth none; introspection needs the client's credentials", b.Introspect)
			}
		}
		b.DPoP.validate(bp+".dpop", pc)
		b.MTLS.validate(bp+".mtls", pc)
	} else {
		if b.MaxLifetime != 0 {
			pc.Warnf(bp+".max_lifetime", "has no effect without bearer.audiences")
		}
		if b.DPoP.set() {
			pc.Warnf(bp+".dpop", "has no effect without bearer.audiences")
		}
		if b.MTLS.set() {
			pc.Warnf(bp+".mtls", "has no effect without bearer.audiences")
		}
		if b.Introspect != "" {
			pc.Warnf(bp+".introspect", "has no effect without bearer.audiences")
		}
	}
	check := func(at string, al Allow) {
		if !al.tokenConds() {
			return
		}
		if !b.Enabled() {
			pc.Errorf(at, "scopes and audiences are conditions on access tokens: set bearer.audiences to accept them")
			return
		}
		for j, aud := range al.Audiences {
			if aud != "" && !slices.Contains(b.Audiences, aud) {
				pc.Errorf(indexPath(at+".audiences", j), "audience %q is not one of bearer.audiences, so no token could meet it", aud)
			}
		}
	}
	check(path+".allow", a.Allow)
	for i, r := range a.Paths {
		check(indexPath(path+".paths", i)+".allow", r.Allow)
	}
}

// validatePaths checks an app's public paths and path rules by compiling
// them as the gateway will, reporting each problem at its rule.
func validatePaths(pc *Result, path string, a *App) {
	if n := len(a.Public) + len(a.Paths); n > maxPathRules {
		pc.Errorf(path+".paths", "public and paths have more than %d entries", maxPathRules)
		return
	}
	for i, r := range a.Paths {
		if !r.Public && !r.Deny {
			// A check rule that names nobody asks the engine for everyone.
			validateAllow(pc, indexPath(path+".paths", i)+".allow", r.Allow, !r.Check.Set())
		}
	}
	_, err := a.Policy()
	var multi interface{ Unwrap() []error }
	if err == nil {
		return
	}
	errs := []error{err}
	if errors.As(err, &multi) {
		errs = multi.Unwrap()
	}
	for _, e := range errs {
		var re *policy.RuleError
		if !errors.As(e, &re) {
			pc.Errorf(path, "%v", e)
			continue
		}
		at := path + "." + re.Rule
		if re.Field != "" {
			// Claim conditions sit in a rule's allow.
			if re.Rule != "allow" {
				at += ".allow"
			}
			at += "." + re.Field
		}
		pc.Errorf(at, "%s", re.Msg)
	}
}

// Policy compiles the app's access policy.
func (a *App) Policy() (*policy.Policy, error) {
	pa := policy.App{Rule: policy.Rule{Providers: a.Providers, AnyUser: a.Allow.AnyUser, Emails: a.Allow.Emails,
		EmailDomains: a.Allow.EmailDomains, Groups: a.Allow.Groups, Claims: a.Allow.claims(),
		Scopes: a.Allow.Scopes, Audiences: a.Allow.Audiences, Org: a.Allow.Org.rule()}, Public: a.Public}
	for _, r := range a.Paths {
		pa.Paths = append(pa.Paths, policy.PathRule{Path: r.Path, Exact: r.Exact, Methods: r.Methods,
			Public: r.Public, Deny: r.Deny, AnyUser: r.Allow.AnyUser, Emails: r.Allow.Emails,
			EmailDomains: r.Allow.EmailDomains, Groups: r.Allow.Groups, Claims: r.Allow.claims(), Check: r.Check.rule(),
			Scopes: r.Allow.Scopes, Audiences: r.Allow.Audiences, Org: r.Allow.Org.rule(),
			StepUp: r.StepUp.rule()})
	}
	return policy.CompileApp(pa)
}

// Set reports whether the rule has a check.
func (c PathCheck) Set() bool { return c != PathCheck{} }

func (c PathCheck) rule() *policy.CheckRule {
	if !c.Set() {
		return nil
	}
	return &policy.CheckRule{Resource: c.Resource, Permission: c.Permission, Subject: c.Subject}
}

func requireHTTPS(pc *Result, path, u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.Fragment != "" {
		pc.Errorf(path, "%q must be an absolute https URL without user info or fragment", u)
		return false
	}
	return true
}

func (p *Provider) validateOIDC(path string, getenv func(string) string, pc *Result) {
	for name, set := range map[string]bool{"idp_metadata_file": p.IdPMetadataFile != "", "idp_metadata_url": p.IdPMetadataURL != "",
		"idp_metadata_signing_cert_file": p.IdPMetadataSigningCertFile != "", "idp_metadata_refresh": p.IdPMetadataRefresh != 0,
		"sp_key_file": p.SPKeyFile != "", "sp_cert_file": p.SPCertFile != "", "entity_id": p.EntityID != "",
		"sign_requests": p.SignRequests, "name_id_format": p.NameIDFormat != "", "email_attribute": p.EmailAttribute != "",
		"name_attribute": p.NameAttribute != "", "groups_attribute": p.GroupsAttribute != ""} {
		if set {
			pc.Errorf(path+"."+name, "SAML setting on an oidc provider")
		}
	}
	if p.Issuer == "" {
		pc.Errorf(path, "issuer is required")
	} else {
		requireHTTPS(pc, path+".issuer", p.Issuer)
	}
	if err := oidc.CheckTenants(p.IssuerTemplate, p.Tenants, p.TenantClaim); err != nil {
		var se *oidc.SettingError
		if errors.As(err, &se) {
			pc.Errorf(path+"."+se.Setting, "%s", se.Msg)
		} else {
			pc.Errorf(path, "%v", err)
		}
	}
	if p.ClientID == "" {
		pc.Errorf(path, "client_id is required")
	}
	switch {
	case p.ClientSecretEnv != "" && p.ClientSecretFile != "":
		pc.Errorf(path+".client_secret_file", "set client_secret_env or client_secret_file, not both")
	case p.ClientSecretEnv != "":
		p.ClientSecret = getenv(p.ClientSecretEnv)
		if p.ClientSecret == "" {
			pc.Errorf(path+".client_secret_env", "environment variable %s is empty", p.ClientSecretEnv)
		}
	case p.ClientSecretFile != "":
		b, err := os.ReadFile(p.ClientSecretFile)
		if err != nil {
			pc.Errorf(path+".client_secret_file", "%v", err)
		} else if p.ClientSecret = strings.TrimSpace(string(b)); p.ClientSecret == "" {
			pc.Errorf(path+".client_secret_file", "%s is empty", p.ClientSecretFile)
		}
	}
	secretSet := p.ClientSecretEnv != "" || p.ClientSecretFile != ""
	if p.ClientAuth != "private_key_jwt" {
		if p.ClientKeyAlg != "" {
			pc.Errorf(path+".client_key_alg", "only used with client_auth \"private_key_jwt\"")
		}
		if p.ClientAssertionAudience != "" {
			pc.Errorf(path+".client_assertion_audience", "only used with client_auth \"private_key_jwt\"")
		}
	}
	switch p.ClientAuth {
	case "", "client_secret_basic", "client_secret_post":
		if !secretSet {
			pc.Errorf(path, "a client secret is required (set client_secret_env or client_secret_file, or client_auth \"none\" for a public client)")
		}
	case "none":
		if secretSet {
			pc.Warnf(path+".client_auth", "the client secret is never sent with client_auth \"none\"")
		}
	case "private_key_jwt":
		if secretSet {
			pc.Errorf(path+".client_auth", "a client secret is never sent with client_auth \"private_key_jwt\"; remove client_secret_env and client_secret_file")
		}
		switch p.ClientKeyAlg {
		case "", "ES256", "RS256", "EdDSA":
		default:
			pc.Errorf(path+".client_key_alg", "%q is not one of ES256, RS256, EdDSA", p.ClientKeyAlg)
		}
		switch p.ClientAssertionAudience {
		case "", "token_endpoint", "issuer":
		default:
			pc.Errorf(path+".client_assertion_audience", "%q is not one of token_endpoint, issuer", p.ClientAssertionAudience)
		}
	default:
		pc.Errorf(path+".client_auth", "%q is not one of client_secret_basic, client_secret_post, private_key_jwt, none", p.ClientAuth)
	}
	switch p.PAR {
	case "", "auto", "always", "never":
	default:
		pc.Errorf(path+".par", "%q is not one of auto, always, never", p.PAR)
	}
	switch p.PARFallback {
	case "", "refuse":
	case "redirect":
		if p.PAR == "never" {
			pc.Errorf(path+".par_fallback", "only used when requests are pushed, not with par \"never\"")
		}
	default:
		pc.Errorf(path+".par_fallback", "%q is not one of refuse, redirect", p.PARFallback)
	}
	if len(p.Scopes) > 0 {
		hasOpenID := false
		for j, s := range p.Scopes {
			hasOpenID = hasOpenID || s == "openid"
			if s == "" || strings.ContainsAny(s, " \"\\") {
				pc.Errorf(indexPath(path+".scopes", j), "invalid scope %q", s)
			}
		}
		if !hasOpenID {
			pc.Errorf(path+".scopes", `must include "openid"`)
		}
	}
	for j, a := range p.Algorithms {
		if !jose.IsSupported(a) {
			pc.Errorf(indexPath(path+".algorithms", j), "algorithm %q is not allowed (use one of %s)", a, strings.Join(jose.SupportedAlgorithms, ", "))
		}
	}
	if p.PostLogoutRedirectURL != "" {
		if u, err := url.Parse(p.PostLogoutRedirectURL); err != nil || u.Scheme != "https" || u.Host == "" {
			pc.Errorf(path+".post_logout_redirect_url", "must be an absolute https URL")
		}
	}
}

func (p *Provider) validateSAML(path string, pc *Result) {
	for name, set := range map[string]bool{"issuer": p.Issuer != "", "issuer_template": p.IssuerTemplate != "",
		"tenants": len(p.Tenants) > 0, "tenant_claim": p.TenantClaim != "", "client_id": p.ClientID != "",
		"client_secret_env": p.ClientSecretEnv != "", "client_secret_file": p.ClientSecretFile != "",
		"client_auth": p.ClientAuth != "", "client_key_alg": p.ClientKeyAlg != "", "client_assertion_audience": p.ClientAssertionAudience != "",
		"par": p.PAR != "", "par_fallback": p.PARFallback != "", "scopes": len(p.Scopes) > 0, "algorithms": len(p.Algorithms) > 0,
		"email_claim": p.EmailClaim != "", "name_claim": p.NameClaim != "", "groups_claim": p.GroupsClaim != "",
		"userinfo": p.Userinfo, "trusted_audiences": len(p.TrustedAudiences) > 0,
		"post_logout_redirect_url": p.PostLogoutRedirectURL != "", "revalidate": p.Revalidate != (Revalidate{}),
		"introspection": p.Introspection != (Introspection{})} {
		if set {
			pc.Errorf(path+"."+name, "OpenID Connect setting on a saml provider")
		}
	}
	switch {
	case p.IdPMetadataFile != "" && p.IdPMetadataURL != "":
		pc.Errorf(path+".idp_metadata_url", "set exactly one of idp_metadata_file and idp_metadata_url")
	case p.IdPMetadataFile == "" && p.IdPMetadataURL == "":
		pc.Errorf(path, "set idp_metadata_file or idp_metadata_url")
	case p.IdPMetadataURL != "":
		if u, err := url.Parse(p.IdPMetadataURL); err != nil || u.Scheme != "https" || u.Host == "" {
			pc.Errorf(path+".idp_metadata_url", "must be an absolute https URL")
		}
	}
	if r := time.Duration(p.IdPMetadataRefresh); r != 0 {
		switch {
		case p.IdPMetadataURL == "":
			pc.Errorf(path+".idp_metadata_refresh", "refreshing needs idp_metadata_url")
		case p.IdPMetadataSigningCertFile == "":
			// Whoever answers the URL could otherwise replace the keys
			// every login is checked against.
			pc.Errorf(path+".idp_metadata_refresh", "refreshing needs idp_metadata_signing_cert_file: only signed metadata is taken on a schedule")
		case r < saml.MinMetadataRefresh || r > saml.MaxMetadataRefresh:
			pc.Errorf(path+".idp_metadata_refresh", "must be between %s and %s", saml.MinMetadataRefresh, saml.MaxMetadataRefresh)
		}
	}
	switch {
	case p.SPKeyFile != "" && p.SPCertFile == "":
		pc.Errorf(path+".sp_key_file", "sp_key_file and sp_cert_file go together")
	case p.SPKeyFile == "" && p.SPCertFile != "":
		pc.Errorf(path+".sp_cert_file", "sp_key_file and sp_cert_file go together")
	case p.SignRequests && p.SPKeyFile == "":
		pc.Errorf(path+".sign_requests", "sign_requests needs sp_key_file and sp_cert_file")
	}
}

func (r *Revalidate) validate(path string, absolute time.Duration, pc *Result) {
	if !r.Enabled() {
		if r.OnFailure != "" || r.Grace != 0 {
			pc.Errorf(path+".interval", "set an interval to turn revalidation on")
		}
		return
	}
	iv := time.Duration(r.Interval)
	if iv < MinRevalidateInterval || iv > MaxRevalidateInterval {
		pc.Errorf(path+".interval", "must be between %s and %s", MinRevalidateInterval, MaxRevalidateInterval)
	} else if absolute > 0 && iv >= absolute {
		pc.Warnf(path+".interval", "sessions end (absolute_timeout %s) before they are first revalidated", absolute)
	}
	switch r.OnFailure {
	case "":
		r.OnFailure = RevalidateEnd
		fallthrough
	case RevalidateEnd:
		if r.Grace != 0 {
			pc.Errorf(path+".grace", "grace needs on_failure %q", RevalidateGrace)
		}
	case RevalidateGrace:
		if time.Duration(r.Grace) < time.Second || time.Duration(r.Grace) > MaxRevalidateGrace {
			pc.Errorf(path+".grace", "on_failure %q needs a grace between 1s and %s", RevalidateGrace, MaxRevalidateGrace)
		}
	default:
		pc.Errorf(path+".on_failure", "%q is not %q or %q", r.OnFailure, RevalidateEnd, RevalidateGrace)
	}
}

// ClientKeyAlgorithm is the algorithm of the client key ring a
// private_key_jwt provider signs its assertions with: client_key_alg, or
// ES256.
func (p *Provider) ClientKeyAlgorithm() string {
	if p.ClientKeyAlg == "" {
		return "ES256"
	}
	return p.ClientKeyAlg
}
