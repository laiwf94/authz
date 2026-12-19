// Package oidc is an OpenID Connect relying party for the authorization code
// flow with PKCE (OpenID Connect Core 1.0, Discovery 1.0, RFC 6749, RFC 7636),
// following the OAuth 2.0 Security Best Current Practice (RFC 9700).
package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/keys"
)

// Defaults.
const (
	DefaultSkew       = 2 * time.Minute
	discoveryTTL      = time.Hour
	discoveryRetry    = 30 * time.Second
	idTokenMaxAge     = 10 * time.Minute
	maxSubjectLength  = 255
	maxClaimLength    = 512
	MaxGroups         = 256
	maxGroupLength    = 256
	ClientSecretBasic = "client_secret_basic"
	ClientSecretPost  = "client_secret_post"
	ClientAuthNone    = "none"
)

// DefaultAlgorithms are accepted for ID tokens unless configured otherwise.
var DefaultAlgorithms = []string{"RS256", "PS256", "ES256"}

// Config describes one OpenID provider.
type Config struct {
	ID string
	// Issuer is the provider's issuer identifier: discovery is fetched
	// from it, and every token must name it as iss unless IssuerTemplate
	// is set.
	Issuer string
	// IssuerTemplate makes the provider multi-tenant (issuer.go): the
	// issuer of each tenant's tokens, with TenantPlaceholder where the
	// tenant goes. Tenants is the allow-list of tenants accepted, and
	// TenantClaim the claim that names a token's tenant (tid by default).
	IssuerTemplate string
	Tenants        []string
	TenantClaim    string
	tenants        map[string]bool
	ClientID       string
	ClientSecret   string
	ClientAuth     string // client_secret_basic (default), client_secret_post, private_key_jwt or none
	// ClientKeys signs the client assertions of private_key_jwt: its
	// current key signs, and the gateway publishes its keys at
	// /jwks/client. It must hold ES256, RS256 or EdDSA keys.
	ClientKeys *keys.Ring
	// AssertionAudience is the aud of a client assertion: token_endpoint
	// (the default) or issuer.
	AssertionAudience string
	// PAR says when an authorization request is pushed (RFC 9126, par.go):
	// auto (the default), always or never. PARFallback says what a login
	// does when a push gets no answer: refuse (the default) or redirect.
	PAR              string
	PARFallback      string
	RedirectURL      string
	Scopes           []string
	Algorithms       []string
	EmailClaim       string
	NameClaim        string
	GroupsClaim      string
	UseUserinfo      bool
	TrustedAudiences []string
	// Claims names the claims a login keeps in Identity.Claims, for the
	// claim conditions of the apps that accept this provider
	// (policy.Policy.ClaimNames). Others are not kept.
	Claims     []string
	Skew       time.Duration
	HTTPClient *http.Client
	Now        func() time.Time
	// Introspection configures IntrospectAccessToken.
	Introspection Introspection
}

// Metadata is the subset of the discovery document this relying party uses.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	// IntrospectionEndpoint is RFC 8414's introspection_endpoint, which
	// many OpenID providers also publish in their discovery document.
	IntrospectionEndpoint string   `json:"introspection_endpoint"`
	ResponseTypes         []string `json:"response_types_supported"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	// TokenEndpointAuthMethods and TokenEndpointAuthSigningAlgs say which
	// client authentication methods, and which assertion algorithms, the
	// token endpoint accepts (RFC 8414 section 2).
	TokenEndpointAuthMethods     []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgs []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	// PAREndpoint and RequirePAR are RFC 9126 section 5's
	// pushed_authorization_request_endpoint and
	// require_pushed_authorization_requests.
	PAREndpoint string `json:"pushed_authorization_request_endpoint"`
	RequirePAR  bool   `json:"require_pushed_authorization_requests"`
}

// Provider talks to one OpenID provider. It is safe for concurrent use.
type Provider struct {
	cfg   Config
	keys  *keyCache
	intro *introspectCache

	mu          sync.Mutex
	meta        *Metadata
	metaExpires time.Time
	metaErrAt   time.Time
	metaErr     error
}

// New validates cfg. It does no network I/O: discovery happens on first use,
// so the gateway starts even while a provider is down.
func New(cfg Config) (*Provider, error) {
	if err := requireHTTPS("issuer", cfg.Issuer); err != nil {
		return nil, err
	}
	if cfg.ClientID == "" {
		return nil, errors.New("client_id is required")
	}
	switch cfg.ClientAuth {
	case "":
		cfg.ClientAuth = ClientSecretBasic
	case ClientSecretBasic, ClientSecretPost, ClientAuthNone:
	case PrivateKeyJWT:
		if err := checkClientKeys(&cfg); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("client_auth %q is not one of client_secret_basic, client_secret_post, private_key_jwt, none", cfg.ClientAuth)
	}
	if cfg.ClientAuth != PrivateKeyJWT && cfg.AssertionAudience != "" {
		return nil, fmt.Errorf("an assertion audience is only used with private_key_jwt, not %s", cfg.ClientAuth)
	}
	if err := checkPAR(&cfg); err != nil {
		return nil, err
	}
	if err := checkTenants(&cfg); err != nil {
		return nil, err
	}
	if (cfg.ClientAuth == ClientSecretBasic || cfg.ClientAuth == ClientSecretPost) && cfg.ClientSecret == "" {
		return nil, fmt.Errorf("a client secret is required for %s", cfg.ClientAuth)
	}
	if err := requireHTTPS("redirect URL", cfg.RedirectURL); err != nil {
		return nil, err
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "email", "profile"}
	}
	hasOpenID := false
	for _, s := range cfg.Scopes {
		if s == "openid" {
			hasOpenID = true
		}
		if s == "" || strings.ContainsAny(s, " \"\\") {
			return nil, fmt.Errorf("invalid scope %q", s)
		}
	}
	if !hasOpenID {
		return nil, errors.New(`scopes must include "openid"`)
	}
	if len(cfg.Algorithms) == 0 {
		cfg.Algorithms = DefaultAlgorithms
	}
	for _, a := range cfg.Algorithms {
		if !jose.IsSupported(a) {
			return nil, fmt.Errorf("algorithm %q is not allowed (use one of %v)", a, jose.SupportedAlgorithms)
		}
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = "email"
	}
	if cfg.NameClaim == "" {
		cfg.NameClaim = "name"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.Skew <= 0 {
		cfg.Skew = DefaultSkew
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = NewHTTPClient(nil)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := cfg.Introspection.normalize(); err != nil {
		return nil, err
	}
	p := &Provider{cfg: cfg}
	p.intro = newIntrospectCache(cfg.Introspection, cfg.Now)
	p.keys = &keyCache{now: cfg.Now, fetch: func(ctx context.Context) ([]byte, time.Duration, error) {
		m, err := p.Discover(ctx)
		if err != nil {
			return nil, -1, err
		}
		return get(ctx, p.cfg.HTTPClient, m.JWKSURI, "")
	}}
	return p, nil
}

// ID returns the provider id from the configuration.
func (p *Provider) ID() string { return p.cfg.ID }

// Discover returns the provider metadata, fetched from
// {issuer}/.well-known/openid-configuration and cached for an hour. A failed
// fetch is remembered for 30 seconds so an outage is not amplified.
func (p *Provider) Discover(ctx context.Context) (*Metadata, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.cfg.Now()
	if p.meta != nil && now.Before(p.metaExpires) {
		return p.meta, nil
	}
	if p.metaErr != nil && now.Sub(p.metaErrAt) < discoveryRetry {
		if p.meta != nil {
			return p.meta, nil
		}
		return nil, p.metaErr
	}
	m, err := p.fetchMetadata(ctx)
	if err != nil {
		p.metaErr, p.metaErrAt = err, now
		if p.meta != nil {
			return p.meta, nil
		}
		return nil, err
	}
	p.meta, p.metaExpires, p.metaErr = m, now.Add(discoveryTTL), nil
	return m, nil
}

func (p *Provider) fetchMetadata(ctx context.Context) (*Metadata, error) {
	u := strings.TrimSuffix(p.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	body, _, err := get(ctx, p.cfg.HTTPClient, u, "")
	if err != nil {
		return nil, fail(ReasonDiscovery, "%v", err)
	}
	var m Metadata
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fail(ReasonDiscovery, "decoding metadata: %v", err)
	}
	// Discovery section 4.3: the issuer in the document must be exactly the
	// one we asked, or a provider could claim another's identity. A
	// multi-tenant provider may publish its issuer template instead.
	if !p.metadataIssuer(m.Issuer) {
		if p.MultiTenant() {
			return nil, fail(ReasonDiscovery, "metadata issuer %q is neither the configured issuer %q nor the issuer template %q",
				printable(m.Issuer, 200), p.cfg.Issuer, p.cfg.IssuerTemplate)
		}
		return nil, fail(ReasonDiscovery, "metadata issuer %q does not match configured issuer %q", m.Issuer, p.cfg.Issuer)
	}
	for field, v := range map[string]string{"authorization_endpoint": m.AuthorizationEndpoint,
		"token_endpoint": m.TokenEndpoint, "jwks_uri": m.JWKSURI} {
		if err := requireHTTPS(field, v); err != nil {
			return nil, fail(ReasonDiscovery, "%v", err)
		}
	}
	for field, v := range map[string]string{"userinfo_endpoint": m.UserinfoEndpoint, "end_session_endpoint": m.EndSessionEndpoint,
		"introspection_endpoint": m.IntrospectionEndpoint} {
		if v != "" {
			if err := requireHTTPS(field, v); err != nil {
				return nil, fail(ReasonDiscovery, "%v", err)
			}
		}
	}
	if len(m.ResponseTypes) > 0 && !contains(m.ResponseTypes, "code") {
		return nil, fail(ReasonDiscovery, "provider does not support the code flow")
	}
	if len(m.CodeChallengeMethods) > 0 && !contains(m.CodeChallengeMethods, "S256") {
		return nil, fail(ReasonDiscovery, "provider does not support PKCE with S256")
	}
	if err := checkClientAuthMetadata(&p.cfg, &m); err != nil {
		return nil, fail(ReasonDiscovery, "%v", err)
	}
	if err := checkPARMetadata(&p.cfg, &m); err != nil {
		return nil, fail(ReasonDiscovery, "%v", err)
	}
	if p.cfg.UseUserinfo && m.UserinfoEndpoint == "" {
		return nil, fail(ReasonDiscovery, "userinfo is enabled but the provider has no userinfo_endpoint")
	}
	return &m, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// RandomToken returns 32 random bytes, base64url encoded (43 characters).
// Used for state, nonce and the PKCE code verifier (RFC 7636 section 4.1).
func RandomToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Challenge is the S256 PKCE challenge for a verifier.
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthURL returns the authorization request URL.
func (p *Provider) AuthURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	return p.AuthURLWith(ctx, state, nonce, verifier, AuthOptions{MaxAge: -1})
}

// AuthOptions asks the provider for a recent or stronger authentication
// (Core section 3.1.2.1).
type AuthOptions struct {
	// MaxAge is max_age in seconds: the provider authenticates the user
	// again when they last did longer ago. Negative leaves it out.
	MaxAge int64
	// ACRValues is acr_values, the classes asked for in order of
	// preference; empty leaves it out.
	ACRValues []string
	// RedirectURL replaces Config.RedirectURL as redirect_uri, for a
	// relying party served at several addresses (one per tenant); the
	// code is then redeemed with ExchangeAt and the same URL. It must be
	// an absolute https URL; empty uses Config.RedirectURL.
	RedirectURL string
}

// AuthURLWith is AuthURL with max_age and acr_values. It is
// AuthorizationRequest's URL: a pushed request when the provider requires
// one or Config.PAR says so.
func (p *Provider) AuthURLWith(ctx context.Context, state, nonce, verifier string, o AuthOptions) (string, error) {
	r, err := p.AuthorizationRequest(ctx, state, nonce, verifier, o)
	if err != nil {
		return "", err
	}
	return r.URL, nil
}

// MaxRefreshTokenBytes bounds a refresh token this relying party keeps. Real
// ones run from a few dozen bytes (opaque handles) to two kilobytes (signed
// tokens); the bound keeps one, sealed with a binding to its session, inside
// the 4096 bytes a sealed value may take.
const MaxRefreshTokenBytes = 3000

// usableRefreshToken says a refresh token can be kept and sent back.
func usableRefreshToken(t string) bool {
	return t != "" && len(t) <= MaxRefreshTokenBytes && isPrintableASCII(t)
}

// Result is a completed login.
type Result struct {
	Identity policy.Identity
	// RefreshToken is the provider's refresh token, or "" when it issued
	// none. It is a credential: callers seal it before storing it and never
	// log it.
	RefreshToken string
	// SessionID is the provider's sid claim (OpenID Connect Front- and
	// Back-Channel Logout), or "" when the ID token has none. A back-channel
	// logout token names the session by it.
	SessionID string
	// AuthTime is the ID token's auth_time, when the user authenticated,
	// or zero when it has none; ACR is its acr, or "".
	AuthTime time.Time
	ACR      string
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// tokenRequest posts form to the token endpoint with the client's
// authentication and decodes the answer. reason labels every failure.
func (p *Provider) tokenRequest(ctx context.Context, m *Metadata, form url.Values, reason string) (*tokenResponse, int, error) {
	body, status, err := p.clientPost(ctx, m.TokenEndpoint, form)
	if err != nil {
		return nil, 0, fail(reason, "%v", err)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, status, fail(reason, "status %d, undecodable body", status)
	}
	if status != http.StatusOK {
		return &tr, status, fail(reason, "status %d, error %q", status, printable(tr.Error, 64))
	}
	if tr.AccessToken != "" && !strings.EqualFold(tr.TokenType, "Bearer") {
		return nil, status, fail(reason, "token_type %q is not Bearer", printable(tr.TokenType, 32))
	}
	return &tr, status, nil
}

// clientPost posts form to one of the provider's endpoints with the
// client's authentication (RFC 6749 section 2.3.1) and returns the body
// and status of its answer.
func (p *Provider) clientPost(ctx context.Context, endpoint string, form url.Values) ([]byte, int, error) {
	switch p.cfg.ClientAuth {
	case ClientSecretPost:
		form.Set("client_id", p.cfg.ClientID)
		form.Set("client_secret", p.cfg.ClientSecret)
	case ClientAuthNone:
		form.Set("client_id", p.cfg.ClientID)
	case PrivateKeyJWT:
		if err := p.addAssertion(ctx, form); err != nil {
			return nil, 0, err
		}
	}
	tctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if p.cfg.ClientAuth == ClientSecretBasic {
		// Form-encode both parts before Basic.
		req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	body, status, _, err := do(p.cfg.HTTPClient, req)
	return body, status, err
}

// Exchange redeems an authorization code, validates the ID token against
// the nonce from the login request, and maps the claims to an identity.
func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (*Result, error) {
	return p.ExchangeAt(ctx, code, verifier, nonce, "")
}

// ExchangeAt is Exchange for a login whose authorization request named
// redirectURL as redirect_uri (AuthOptions.RedirectURL); empty uses
// Config.RedirectURL. A redirectURL that is not an absolute https URL is
// refused before any request.
func (p *Provider) ExchangeAt(ctx context.Context, code, verifier, nonce, redirectURL string) (*Result, error) {
	if redirectURL == "" {
		redirectURL = p.cfg.RedirectURL
	} else if err := requireHTTPS("redirect URL", redirectURL); err != nil {
		return nil, err
	}
	if code == "" || len(code) > 4096 {
		return nil, fail(ReasonTokenExchange, "missing or oversized code")
	}
	m, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURL},
		"code_verifier": {verifier},
	}
	tr, _, err := p.tokenRequest(ctx, m, form, ReasonTokenExchange)
	if err != nil {
		return nil, err
	}
	if tr.IDToken == "" {
		return nil, fail(ReasonTokenExchange, "no id_token in the token response")
	}
	claims, err := p.VerifyIDToken(ctx, tr.IDToken, nonce, tr.AccessToken)
	if err != nil {
		return nil, err
	}
	if p.cfg.UseUserinfo && tr.AccessToken != "" {
		if err := p.mergeUserinfo(ctx, m, tr.AccessToken, claims); err != nil {
			return nil, err
		}
	}
	id, err := p.identity(claims)
	if err != nil {
		return nil, err
	}
	id.Subject = qualify(p.tenantOf(claims), id.Subject)
	sid, err := sessionID(claims)
	if err != nil {
		return nil, err
	}
	authTime, acr, err := authContext(claims)
	if err != nil {
		return nil, err
	}
	res := &Result{Identity: id, SessionID: sid, AuthTime: authTime, ACR: acr}
	// A refresh token this relying party can't keep doesn't spoil a good
	// login: the session just has none (and revalidation treats it so).
	if usableRefreshToken(tr.RefreshToken) {
		res.RefreshToken = tr.RefreshToken
	}
	return res, nil
}

// authContext reads auth_time and acr (Core section 2). Either may be
// absent; one that is present must be well formed, since a step-up
// decision rests on it.
func authContext(c *jose.Claims) (time.Time, string, error) {
	var t time.Time
	if raw, ok := c.Raw["auth_time"]; ok {
		var n jose.NumericDate
		if err := json.Unmarshal(raw, &n); err != nil || n.Time().Unix() <= 0 {
			return t, "", fail(ReasonClaims, "auth_time is not a positive NumericDate")
		}
		t = n.Time()
	}
	acr := ""
	if raw, ok := c.Raw["acr"]; ok {
		if err := json.Unmarshal(raw, &acr); err != nil || !policy.ValidACR(acr) {
			return t, "", fail(ReasonClaims, "acr must be a string of 1-%d visible ASCII characters", policy.MaxACRBytes)
		}
	}
	return t, acr, nil
}

// Refreshed is a refresh the provider accepted.
type Refreshed struct {
	// RefreshToken is the token to use next time: a new one when the
	// provider rotates refresh tokens, otherwise the one that was sent.
	RefreshToken string
	// Rotated says the provider issued a new refresh token.
	Rotated bool
}

// Refresh redeems a refresh token (RFC 6749 section 6) to ask the provider
// whether the user's sign-in still stands. A nil error means it does. An
// error with Reason ReasonRefreshRefused means the provider answered no
// (invalid_grant: the token, its session or its user is gone); any other
// error means the answer could not be had (the provider is down, slow, or
// misconfigured) and says nothing about the user.
//
// When the provider sends a new ID token it is checked as OpenID Connect
// Core section 12.2 asks: same issuer, signed, for this client, current,
// and for the same subject. A different subject is a refusal.
func (p *Provider) Refresh(ctx context.Context, refreshToken, subject string) (*Refreshed, error) {
	if refreshToken == "" || len(refreshToken) > MaxRefreshTokenBytes {
		return nil, fail(ReasonRefreshFailed, "missing or oversized refresh token")
	}
	m, err := p.Discover(ctx)
	if err != nil {
		return nil, fail(ReasonRefreshFailed, "%v", err)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	tr, status, err := p.tokenRequest(ctx, m, form, ReasonRefreshFailed)
	if err != nil {
		// RFC 6749 section 5.2: invalid_grant is the provider saying the
		// grant is invalid, expired or revoked. Every other error code is
		// about the request or the client, not the user.
		if tr != nil && (status == http.StatusBadRequest || status == http.StatusUnauthorized) && tr.Error == "invalid_grant" {
			return nil, fail(ReasonRefreshRefused, "status %d, error %q", status, tr.Error)
		}
		return nil, err
	}
	if tr.AccessToken == "" {
		return nil, fail(ReasonRefreshFailed, "no access_token in the token response")
	}
	if tr.IDToken != "" {
		claims, err := p.verifyIDToken(ctx, tr.IDToken, "", false, tr.AccessToken)
		if err != nil {
			return nil, &Error{Reason: ReasonRefreshFailed, Err: err}
		}
		if subtle.ConstantTimeCompare([]byte(qualify(p.tenantOf(claims), claims.Subject)), []byte(subject)) != 1 {
			return nil, fail(ReasonRefreshRefused, "the refreshed ID token is for another subject")
		}
	}
	if tr.RefreshToken != "" && !usableRefreshToken(tr.RefreshToken) {
		return nil, fail(ReasonRefreshFailed, "the new refresh_token is longer than %d bytes or not printable ASCII", MaxRefreshTokenBytes)
	}
	out := &Refreshed{RefreshToken: refreshToken}
	if tr.RefreshToken != "" && tr.RefreshToken != refreshToken {
		out.RefreshToken, out.Rotated = tr.RefreshToken, true
	}
	return out, nil
}

// VerifyIDToken applies OpenID Connect Core section 3.1.3.7.
func (p *Provider) VerifyIDToken(ctx context.Context, raw, nonce, accessToken string) (*jose.Claims, error) {
	return p.verifyIDToken(ctx, raw, nonce, true, accessToken)
}

// verifyIDToken checks an ID token; checkNonce is false only for a token
// from a refresh, which answers no login request (Core section 12.2).
func (p *Provider) verifyIDToken(ctx context.Context, raw, nonce string, checkNonce bool, accessToken string) (*jose.Claims, error) {
	tok, err := jose.Parse(raw)
	if err != nil {
		return nil, fail(ReasonIDToken, "%v", err)
	}
	// An access token in JWT form ("at+jwt") must not pass as an ID token
	// (RFC 8725 section 3.11).
	if t := strings.ToLower(tok.Header.Typ); t != "" && t != "jwt" {
		return nil, fail(ReasonIDToken, "unexpected typ %q", printable(tok.Header.Typ, 32))
	}
	if !contains(p.cfg.Algorithms, tok.Header.Alg) {
		return nil, fail(ReasonIDToken, "algorithm %q not allowed", printable(tok.Header.Alg, 16))
	}
	key, err := p.keys.key(ctx, tok.Header.Kid, tok.Header.Alg)
	if err != nil {
		return nil, err
	}
	if err := tok.Verify(key, p.cfg.Algorithms); err != nil {
		return nil, fail(ReasonIDToken, "%v", err)
	}
	claims, err := jose.ParseClaims(tok.Payload)
	if err != nil {
		return nil, fail(ReasonClaims, "%v", err)
	}
	_, iss, err := p.tenantIssuer(claims, ReasonIDTokenPrefix)
	if err != nil {
		return nil, err
	}
	err = claims.Validate(jose.Expect{Issuer: iss, Audience: p.cfg.ClientID, Now: p.cfg.Now(),
		Skew: p.cfg.Skew, MaxAge: idTokenMaxAge, TrustedAudiences: p.cfg.TrustedAudiences})
	if err != nil {
		var ce *jose.ClaimError
		if errors.As(err, &ce) {
			return nil, &Error{Reason: ReasonIDTokenPrefix + ce.Reason, Err: err}
		}
		return nil, fail(ReasonClaims, "%v", err)
	}
	if checkNonce && (claims.Nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1) {
		return nil, fail(ReasonNonce, "nonce does not match the login request")
	}
	if claims.Subject == "" || len(claims.Subject) > maxSubjectLength || !isPrintableASCII(claims.Subject) {
		return nil, fail(ReasonClaims, "sub must be 1-%d printable ASCII characters", maxSubjectLength)
	}
	if claims.AccessTokenHash != "" && accessToken != "" {
		if want := AccessTokenHash(tok.Header.Alg, accessToken); subtle.ConstantTimeCompare([]byte(want), []byte(claims.AccessTokenHash)) != 1 {
			return nil, fail(ReasonIDToken, "at_hash does not match the access token")
		}
	}
	return claims, nil
}

// AccessTokenHash computes at_hash (Core section 3.1.3.6): the left half of
// the hash of the access token, with the hash of the ID token's algorithm.
func AccessTokenHash(alg, accessToken string) string {
	h := crypto.SHA256
	switch {
	case alg == "EdDSA":
		h = crypto.SHA512
	case strings.HasSuffix(alg, "384"):
		h = crypto.SHA384
	case strings.HasSuffix(alg, "512"):
		h = crypto.SHA512
	}
	d := h.New()
	d.Write([]byte(accessToken))
	sum := d.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

func (p *Provider) mergeUserinfo(ctx context.Context, m *Metadata, accessToken string, claims *jose.Claims) error {
	body, _, err := get(ctx, p.cfg.HTTPClient, m.UserinfoEndpoint, accessToken)
	if err != nil {
		return fail(ReasonUserinfo, "%v", err)
	}
	var info map[string]json.RawMessage
	if err := json.Unmarshal(body, &info); err != nil {
		return fail(ReasonUserinfo, "userinfo is not a JSON object (signed userinfo is not supported)")
	}
	var sub string
	_ = json.Unmarshal(info["sub"], &sub)
	// Core section 5.3.2: the userinfo sub must match the ID token's, or the
	// response may belong to someone else.
	if sub != claims.Subject {
		return fail(ReasonUserinfo, "userinfo sub does not match the ID token")
	}
	for _, name := range append([]string{p.cfg.EmailClaim, "email_verified", p.cfg.NameClaim, p.cfg.GroupsClaim}, p.cfg.Claims...) {
		if _, have := claims.Raw[name]; !have {
			if v, ok := info[name]; ok {
				claims.Raw[name] = v
			}
		}
	}
	return nil
}

func (p *Provider) identity(c *jose.Claims) (policy.Identity, error) {
	id := policy.Identity{Provider: p.cfg.ID, Subject: c.Subject}
	// An address the provider says is unverified is not used for policy.
	if verified, ok := c.Bool("email_verified"); !ok || verified {
		id.Email = NormalizeEmail(c.String(p.cfg.EmailClaim))
	}
	id.Name = printable(c.String(p.cfg.NameClaim), maxClaimLength)
	groups, err := c.Strings(p.cfg.GroupsClaim)
	if err != nil {
		return id, fail(ReasonClaims, "%v", err)
	}
	if id.Groups, err = CleanGroups(groups); err != nil {
		return id, fail(ReasonClaims, "%v", err)
	}
	if len(p.cfg.Claims) > 0 {
		kept := make(map[string][]string, len(p.cfg.Claims))
		for _, name := range p.cfg.Claims {
			if raw, ok := c.Raw[name]; ok {
				kept[name] = claimValues(raw)
			}
		}
		if id.Claims, err = policy.CleanClaims(kept); err != nil {
			return id, fail(ReasonClaims, "%v", err)
		}
	}
	return id, nil
}

// claimValues reads a claim for claim conditions: a string is its value,
// a number or boolean its JSON text ("42", "true"), and an array the
// values of its strings, numbers and booleans. Anything else (null, an
// object, a nested array) has no value a condition could compare with.
func claimValues(raw json.RawMessage) []string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	if raw[0] == '[' {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil {
			return nil
		}
		var out []string
		for _, e := range list {
			if v, ok := scalarClaim(e); ok {
				out = append(out, v)
			}
		}
		return out
	}
	if v, ok := scalarClaim(raw); ok {
		return []string{v}
	}
	return nil
}

func scalarClaim(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", false
	}
	switch c := raw[0]; {
	case c == '"':
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return "", false
		}
		return s, true
	case c == 't' || c == 'f':
		var b bool
		if json.Unmarshal(raw, &b) != nil {
			return "", false
		}
		return strconv.FormatBool(b), true
	case c == '-' || (c >= '0' && c <= '9'):
		var n json.Number
		if json.Unmarshal(raw, &n) != nil {
			return "", false
		}
		return n.String(), true
	}
	return "", false
}

// NormalizeEmail returns a lower-cased address, or "" if it doesn't look
// like exactly one local part and one domain.
func NormalizeEmail(s string) string {
	if len(s) > 254 || !isPrintableASCII(s) || strings.Count(s, "@") != 1 {
		return ""
	}
	at := strings.IndexByte(s, '@')
	if at == 0 || at == len(s)-1 || strings.ContainsAny(s, " ,;<>\"") {
		return ""
	}
	return strings.ToLower(s)
}

// CleanGroups validates group names: at most MaxGroups, each 1-256
// printable characters. Duplicates are removed.
func CleanGroups(groups []string) ([]string, error) {
	if len(groups) > MaxGroups {
		return nil, fmt.Errorf("more than %d groups", MaxGroups)
	}
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		if g == "" || len(g) > maxGroupLength || printable(g, maxGroupLength) != g {
			return nil, fmt.Errorf("invalid group name %q", printable(g, 64))
		}
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out, nil
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// printable truncates s to n bytes and drops control characters, for values
// that end up in headers or logs.
func printable(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '�' {
			continue
		}
		if b.Len()+len(string(r)) > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// EndSessionURL returns the RP-initiated logout URL (OpenID Connect
// RP-Initiated Logout 1.0), or "" if the provider has none.
func (p *Provider) EndSessionURL(ctx context.Context, postLogoutRedirect string) string {
	m, err := p.Discover(ctx)
	if err != nil || m.EndSessionEndpoint == "" {
		return ""
	}
	u, err := url.Parse(m.EndSessionEndpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", p.cfg.ClientID)
	if postLogoutRedirect != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirect)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// KeyFetches reports how many times the JWKS was fetched (for tests and
// metrics).
func (p *Provider) KeyFetches() int {
	p.keys.mu.Lock()
	defer p.keys.mu.Unlock()
	return p.keys.fetches
}
