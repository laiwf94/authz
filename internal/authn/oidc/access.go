package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// ReasonAccessTokenPrefix starts the reason of every access token the
// provider's keys or claims refuse: "access_token_" and a jose reason
// ("access_token_wrong_audience"). A token refused because the provider's
// keys could not be fetched has ReasonJWKS instead, and one naming a key
// the provider does not publish ReasonUnknownKey.
const ReasonAccessTokenPrefix = "access_token_"

// DefaultAccessTokenLifetime is the longest-lived access token accepted
// unless the caller says otherwise.
const DefaultAccessTokenLifetime = 24 * time.Hour

// AccessToken is an access token the provider issued, verified.
type AccessToken struct {
	// Identity is who the token speaks for, read with the provider's claim
	// mapping (email, name, groups and kept claims) as a sign-in is, and
	// with Token, ClientID, Scopes and Audiences set.
	Identity policy.Identity
	// Auth is the user's authentication as the token describes it
	// (auth_time and acr), for step-up rules; zero when it says nothing.
	Auth policy.Auth
	// Expiry is the token's exp.
	Expiry time.Time
	// Claims are the verified claims, Confirmation among them.
	Claims *jose.AccessClaims
}

// AccessOptions say what VerifyAccessToken accepts.
type AccessOptions struct {
	// Audiences are the resource indicators the caller protects; the
	// token's aud must name one. Required.
	Audiences []string
	// MaxLifetime bounds exp - iat; 0 is DefaultAccessTokenLifetime.
	MaxLifetime time.Duration
}

// VerifyAccessToken checks a JWT access token (RFC 9068) the provider
// issued: typ at+jwt, one of the provider's algorithms, a signature by a
// key in its JWKS (an unknown kid refetches the keys, at most once a
// minute, as for ID tokens), its issuer, an audience in o.Audiences, the
// time claims with the provider's clock skew, the required claims, and a
// subject and claims fit for an identity. An opaque or otherwise
// non-JWT token fails with ReasonAccessTokenPrefix + "malformed_token".
func (p *Provider) VerifyAccessToken(ctx context.Context, raw string, o AccessOptions) (*AccessToken, error) {
	life := o.MaxLifetime
	if life <= 0 {
		life = DefaultAccessTokenLifetime
	}
	var keyErr error
	keys := func(kid, alg string) (jose.Key, error) {
		k, err := p.keys.key(ctx, kid, alg)
		keyErr = err
		return k, err
	}
	a, err := jose.VerifyAccessToken(raw, keys, jose.AccessExpect{Issuer: p.accessIssuer(raw), Audiences: o.Audiences,
		Algorithms: p.cfg.Algorithms, Now: p.cfg.Now(), Skew: p.cfg.Skew, MaxLifetime: life})
	if err != nil {
		var oe *Error
		if keyErr != nil && errors.As(keyErr, &oe) {
			return nil, oe
		}
		return nil, &Error{Reason: ReasonAccessTokenPrefix + jose.AccessReason(err), Err: err}
	}
	return p.accessToken(a, false)
}

// accessToken is the identity of a token whose claims were checked: its
// tenant and issuer for a multi-tenant provider, sub and client_id fit for
// one, the provider's claim mapping, and auth_time and acr for step-up
// rules. An introspection answer may leave iss out (RFC 7662 section
// 2.2); its tenant claim alone then names the tenant.
func (p *Provider) accessToken(a *jose.AccessClaims, introspected bool) (*AccessToken, error) {
	tenant, err := p.checkTenantIssuer(a.Claims, ReasonAccessTokenPrefix, introspected)
	if err != nil {
		return nil, err
	}
	if len(a.Subject) > maxSubjectLength || !isPrintableASCII(a.Subject) {
		return nil, fail(ReasonAccessTokenPrefix+jose.ReasonMalformed, "sub must be 1-%d printable ASCII characters", maxSubjectLength)
	}
	if len(a.ClientID) > maxSubjectLength || !isPrintableASCII(a.ClientID) {
		return nil, fail(ReasonAccessTokenPrefix+jose.ReasonMalformed, "client_id must be 1-%d printable ASCII characters", maxSubjectLength)
	}
	id, err := p.identity(a.Claims)
	if err != nil {
		return nil, &Error{Reason: ReasonAccessTokenPrefix + jose.ReasonMalformed, Err: err}
	}
	id.Subject = qualify(tenant, id.Subject)
	at, acr, err := authContext(a.Claims)
	if err != nil {
		return nil, &Error{Reason: ReasonAccessTokenPrefix + jose.ReasonMalformed, Err: err}
	}
	id.Token, id.ClientID = true, a.ClientID
	id.Scopes = a.Scopes
	if id.Scopes == nil {
		id.Scopes = []string{}
	}
	id.Audiences = slices.Clone([]string(a.Audience))
	return &AccessToken{Identity: id, Auth: policy.Auth{Time: at, ACR: acr}, Expiry: a.Expiry.Time(), Claims: a}, nil
}

// Issuer is the provider's configured issuer identifier, which the iss of
// every token it issues must equal unless it is multi-tenant (Issuers).
func (p *Provider) Issuer() string { return p.cfg.Issuer }

// accessIssuer is the issuer an access token is verified against: the
// configured one, or for a multi-tenant provider the token's own when it
// has the template's shape (expectIssuer); accessToken then holds the
// token's tenant to it.
func (p *Provider) accessIssuer(raw string) string {
	if !p.MultiTenant() {
		return p.cfg.Issuer
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if t, err := jose.Parse(raw); err == nil {
		_ = json.Unmarshal(t.Payload, &c)
	}
	return p.expectIssuer(c.Iss)
}
