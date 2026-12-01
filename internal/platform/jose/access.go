package jose

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Access tokens in JWT form, RFC 9068 (the JWT profile for OAuth 2.0
// access tokens), checked the way a resource server must (section 4).

// Reason codes for access token failures, besides those of ClaimError.
const (
	// ReasonTokenType is a JWT whose typ is not at+jwt: an ID token, a
	// logout token or any other JWT offered as an access token
	// (RFC 9068 section 4, RFC 8725 section 3.11).
	ReasonTokenType = "wrong_token_type"
	// ReasonLifetime is a token valid for longer than the resource server
	// accepts.
	ReasonLifetime = "lifetime_too_long"
	// ReasonScope is a scope claim that is not a list of RFC 6749 scope
	// tokens.
	ReasonScope = "malformed_scope"
)

// Reasons VerifyAccessToken's other errors map to (see AccessReason).
const (
	ReasonMalformedToken = "malformed_token"
	ReasonAlgorithm      = "algorithm_not_allowed"
	ReasonSignature      = "bad_signature"
	ReasonCritical       = "unsupported_critical_header"
	ReasonUnknownKey     = "unknown_key"
)

// AccessExpect is what VerifyAccessToken checks besides the signature.
type AccessExpect struct {
	// Issuer is the authorization server's issuer identifier, compared
	// exactly.
	Issuer string
	// Audiences are the resource indicators this resource server answers
	// to; the token's aud must name at least one of them. A token for
	// another resource is refused, so a token minted for one API cannot
	// be replayed at another (RFC 9068 section 4, step 4).
	Audiences []string
	// Algorithms are the JWS algorithms accepted. They must be asymmetric
	// (SupportedAlgorithms); "none" and HMAC are never accepted.
	Algorithms []string
	Now        time.Time
	Skew       time.Duration
	// MaxLifetime refuses a token whose exp is more than this after its
	// iat (0 = no bound), so a leaked long-lived token is not honoured.
	MaxLifetime time.Duration
}

// Confirmation is the cnf claim (RFC 7800): the key a sender-constrained
// token is bound to. JKT is a DPoP key's RFC 7638 thumbprint (RFC 9449
// section 6.1) and X5TS256 a client certificate's SHA-256 thumbprint
// (RFC 8705 section 3.1), both base64url.
type Confirmation struct {
	JKT     string `json:"jkt,omitempty"`
	X5TS256 string `json:"x5t#S256,omitempty"`
}

// CertificateThumbprint is the x5t#S256 of a DER certificate (RFC 8705
// section 3.1): its SHA-256, base64url without padding.
func CertificateThumbprint(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AccessClaims is a verified access token.
type AccessClaims struct {
	*Claims
	ClientID string
	JTI      string
	// Scopes are the space-separated values of the scope claim, in
	// order, without duplicates; nil when the token has no scope claim.
	Scopes []string
	// AuthTime and ACR describe the user's authentication when the
	// authorization server includes them (RFC 9068 section 2.2.1).
	AuthTime *NumericDate
	ACR      string
	// Confirmation is nil for a bearer token.
	Confirmation *Confirmation
}

// HasScope reports whether the token carries scope s.
func (a *AccessClaims) HasScope(s string) bool { return contains(a.Scopes, s) }

// accessExtra are the claims RFC 9068 adds to Claims.
type accessExtra struct {
	ClientID string          `json:"client_id"`
	JTI      string          `json:"jti"`
	Scope    *string         `json:"scope"`
	AuthTime *NumericDate    `json:"auth_time"`
	ACR      string          `json:"acr"`
	Cnf      json.RawMessage `json:"cnf"`
}

// KeyFunc finds the verification key for a token's kid and alg; an error
// is reported as ReasonUnknownKey unless it is a ClaimError.
type KeyFunc func(kid, alg string) (Key, error)

// IsAccessTokenType reports whether a typ header names an RFC 9068 access
// token: "at+jwt", or "application/at+jwt", compared case-insensitively as
// media types are (RFC 9068 section 2.1, RFC 7515 section 4.1.9).
func IsAccessTokenType(typ string) bool {
	return strings.EqualFold(typ, "at+jwt") || strings.EqualFold(typ, "application/at+jwt")
}

// VerifyAccessToken parses and checks a JWT access token: typ, alg, the
// signature with the key keyFor returns, iss, aud, exp, nbf and iat, the
// required sub, client_id and jti claims, the scope claim's syntax, and
// the shape of cnf. It does not check that a sender-constrained token's
// key was proven (DPoP or mTLS): the caller does that with Confirmation.
func VerifyAccessToken(raw string, keyFor KeyFunc, e AccessExpect) (*AccessClaims, error) {
	tok, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	return tok.VerifyAccess(keyFor, e)
}

// VerifyAccess is VerifyAccessToken for a token already parsed.
func (t *Token) VerifyAccess(keyFor KeyFunc, e AccessExpect) (*AccessClaims, error) {
	if !IsAccessTokenType(t.Header.Typ) {
		return nil, claimErr(ReasonTokenType, "typ %q is not at+jwt", clip(t.Header.Typ, 32))
	}
	// Refuse before any key lookup, so a token naming a symmetric or
	// unknown algorithm costs no JWKS fetch.
	if !contains(e.Algorithms, t.Header.Alg) || !IsSupported(t.Header.Alg) {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithm, clip(t.Header.Alg, 16))
	}
	key, err := keyFor(t.Header.Kid, t.Header.Alg)
	if err != nil {
		return nil, err
	}
	if err := t.Verify(key, e.Algorithms); err != nil {
		return nil, err
	}
	claims, err := ParseClaims(t.Payload)
	if err != nil {
		return nil, err
	}
	var x accessExtra
	if err := strictUnmarshal(t.Payload, &x, false); err != nil {
		return nil, claimErr(ReasonMalformed, "claims: %v", err)
	}
	a := &AccessClaims{Claims: claims, ClientID: x.ClientID, JTI: x.JTI, AuthTime: x.AuthTime, ACR: x.ACR}
	if err := a.validate(e, x, false); err != nil {
		return nil, err
	}
	return a, nil
}

// validate checks the claims of a JWT access token, or with introspected
// those of an introspection response (RFC 7662 section 2.2), where iss,
// iat and jti are optional: the authorization server itself answered, so
// an absent iss is its own, and a present one must still be.
func (a *AccessClaims) validate(e AccessExpect, x accessExtra, introspected bool) error {
	c := a.Claims
	if c.Issuer != e.Issuer && (!introspected || c.Issuer != "") {
		return claimErr(ReasonIssuer, "issuer %q, want %q", clip(c.Issuer, 128), e.Issuer)
	}
	if len(e.Audiences) == 0 {
		return claimErr(ReasonAudience, "no audience is accepted")
	}
	matched := false
	for _, want := range e.Audiences {
		if contains(c.Audience, want) {
			matched = true
			break
		}
	}
	if !matched {
		return claimErr(ReasonAudience, "audience %q names none of %q", clipList(c.Audience), e.Audiences)
	}
	if c.Expiry == nil {
		return claimErr(ReasonMissing, "no exp")
	}
	if !e.Now.Before(c.Expiry.Time().Add(e.Skew)) {
		return claimErr(ReasonExpired, "expired at %d", int64(*c.Expiry))
	}
	if c.NotBefore != nil && e.Now.Add(e.Skew).Before(c.NotBefore.Time()) {
		return claimErr(ReasonNotYet, "not valid before %d", int64(*c.NotBefore))
	}
	if c.IssuedAt == nil && !introspected {
		return claimErr(ReasonMissing, "no iat")
	}
	if c.IssuedAt != nil {
		if e.Now.Add(e.Skew).Before(c.IssuedAt.Time()) {
			return claimErr(ReasonIssuedAt, "issued in the future (%d)", int64(*c.IssuedAt))
		}
		if e.MaxLifetime > 0 && c.Expiry.Time().Sub(c.IssuedAt.Time()) > e.MaxLifetime {
			return claimErr(ReasonLifetime, "valid for %s, longer than %s",
				c.Expiry.Time().Sub(c.IssuedAt.Time()), e.MaxLifetime)
		}
	}
	if a.AuthTime != nil && e.Now.Add(e.Skew).Before(a.AuthTime.Time()) {
		return claimErr(ReasonIssuedAt, "auth_time in the future (%d)", int64(*a.AuthTime))
	}
	// RFC 9068 section 2.2: sub, client_id and jti are required. An
	// introspected token needs sub and client_id too, for its identity,
	// but RFC 7662 makes jti optional and the server keeps no replay
	// state for bearer tokens.
	for _, r := range [...]struct{ name, v string }{{"sub", c.Subject}, {"client_id", a.ClientID}, {"jti", a.JTI}} {
		if r.v == "" && (r.name != "jti" || !introspected) {
			return claimErr(ReasonMissing, "no %s", r.name)
		}
	}
	if x.Scope != nil {
		scopes, err := ParseScope(*x.Scope)
		if err != nil {
			return err
		}
		a.Scopes = scopes
	}
	if len(x.Cnf) > 0 && string(x.Cnf) != "null" {
		var cnf Confirmation
		if err := strictUnmarshal(x.Cnf, &cnf, false); err != nil {
			return claimErr(ReasonMalformed, "cnf must be an object: %v", err)
		}
		for _, v := range [...]struct{ name, v string }{{"jkt", cnf.JKT}, {"x5t#S256", cnf.X5TS256}} {
			if v.v == "" {
				continue
			}
			if b, err := b64(v.v); err != nil || len(b) != 32 {
				return claimErr(ReasonMalformed, "cnf %s must be a base64url SHA-256 thumbprint", v.name)
			}
		}
		if cnf.JKT == "" && cnf.X5TS256 == "" {
			return claimErr(ReasonMalformed, "cnf names no key (jkt or x5t#S256)")
		}
		a.Confirmation = &cnf
	}
	return nil
}

// MaxScopes bounds the scopes one token may carry.
const MaxScopes = 256

// ParseScope splits a scope claim or parameter (RFC 6749 section 3.3):
// scope tokens separated by single spaces, each of the characters
// %x21 / %x23-5B / %x5D-7E. Duplicates are dropped; an empty string is no
// scopes. Anything else is a ReasonScope ClaimError, so a scope list two
// parsers could read differently is refused rather than guessed at.
func ParseScope(s string) ([]string, error) {
	if s == "" {
		return []string{}, nil
	}
	parts := strings.Split(s, " ")
	if len(parts) > MaxScopes {
		return nil, claimErr(ReasonScope, "more than %d scopes", MaxScopes)
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if !IsScopeToken(p) {
			return nil, claimErr(ReasonScope, "scope %q is not a scope token", clip(p, 64))
		}
		if !contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// IsScopeToken reports whether s is one RFC 6749 scope token.
func IsScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// AccessReason is the stable reason code for an error VerifyAccessToken
// returned, for audit records, metrics and the error_description of a
// WWW-Authenticate challenge.
func AccessReason(err error) string {
	var ce *ClaimError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &ce):
		return ce.Reason
	case errors.Is(err, ErrMalformed):
		return ReasonMalformedToken
	case errors.Is(err, ErrAlgorithm), errors.Is(err, ErrKeyMismatch):
		return ReasonAlgorithm
	case errors.Is(err, ErrSignature):
		return ReasonSignature
	case errors.Is(err, ErrCritical):
		return ReasonCritical
	}
	return ReasonUnknownKey
}

// clip bounds an attacker-supplied value quoted in an error.
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func clipList(list []string) []string {
	if len(list) > 8 {
		list = list[:8]
	}
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = clip(s, 128)
	}
	return out
}
