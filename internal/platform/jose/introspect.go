package jose

import "strings"

// Token introspection responses (RFC 7662 section 2.2), checked as a
// resource server checks a JWT access token: the authorization server's
// answer about an opaque token is a set of claims like a JWT's payload,
// with "active" saying whether the token is still good.

// Reasons for introspected tokens, besides those VerifyAccessToken uses.
const (
	// ReasonInactive is a token the authorization server says is not
	// active: unknown, expired, revoked, or not issued to be used here.
	ReasonInactive = "inactive"
)

// MaxIntrospectionBytes bounds an introspection response.
const MaxIntrospectionBytes = 64 << 10

// Introspection is an introspection response, parsed but not yet checked
// against what one resource server accepts. It is immutable, so one
// response can be cached and checked again for each request and each
// resource server (Verify).
type Introspection struct {
	// Active is the response's active member.
	Active bool
	claims *Claims
	extra  accessExtra
	// tokenType is token_type, when the server sent one.
	tokenType string
}

// introspectionExtra are the members RFC 7662 adds to the claims.
type introspectionExtra struct {
	Active    *bool   `json:"active"`
	TokenType *string `json:"token_type"`
}

// ParseIntrospection decodes an introspection response. It must be one
// JSON object whose active member is a boolean (RFC 7662 section 2.2);
// for an active token its claims must decode as a JWT's would. Anything
// else is a ReasonMalformed ClaimError: a response that cannot be read is
// no answer, and the caller treats it as the server failing, not the
// token.
func ParseIntrospection(body []byte) (*Introspection, error) {
	if len(body) > MaxIntrospectionBytes {
		return nil, claimErr(ReasonMalformed, "introspection response larger than %d bytes", MaxIntrospectionBytes)
	}
	var ix introspectionExtra
	if err := strictUnmarshal(body, &ix, false); err != nil {
		return nil, claimErr(ReasonMalformed, "introspection response: %v", err)
	}
	if ix.Active == nil {
		return nil, claimErr(ReasonMalformed, "introspection response has no boolean active member")
	}
	if !*ix.Active {
		// Nothing else in an inactive answer is used, or may be relied on.
		return &Introspection{}, nil
	}
	c, err := ParseClaims(body)
	if err != nil {
		return nil, err
	}
	in := &Introspection{Active: true, claims: c}
	if err := strictUnmarshal(body, &in.extra, false); err != nil {
		return nil, claimErr(ReasonMalformed, "introspection response: %v", err)
	}
	if ix.TokenType != nil {
		in.tokenType = *ix.TokenType
	}
	return in, nil
}

// Expiry is an active token's exp, or zero.
func (in *Introspection) Expiry() (NumericDate, bool) {
	if !in.Active || in.claims.Expiry == nil {
		return 0, false
	}
	return *in.claims.Expiry, true
}

// Issuer is the iss of an active token's response, or "" when it names
// none.
func (in *Introspection) Issuer() string {
	if !in.Active {
		return ""
	}
	return in.claims.Issuer
}

// Verify checks an introspected token as VerifyAccessToken checks a JWT,
// for one resource server: active, iss (when the response names one) the
// expected issuer, an aud among e.Audiences, exp and nbf with skew, iat
// and the lifetime when iat is present, sub and client_id, the scope
// syntax and the shape of cnf. A token_type other than Bearer or DPoP is
// refused as ReasonTokenType, so a refresh token whose introspection says
// active is not taken for an access token. The response's exp is required:
// it is what bounds how long the answer may be cached. e.Algorithms is
// not used.
func (in *Introspection) Verify(e AccessExpect) (*AccessClaims, error) {
	if !in.Active {
		return nil, claimErr(ReasonInactive, "the authorization server says the token is not active")
	}
	if tt := in.tokenType; tt != "" && !strings.EqualFold(tt, "Bearer") && !strings.EqualFold(tt, "DPoP") {
		return nil, claimErr(ReasonTokenType, "token_type %q is not an access token's", clip(tt, 32))
	}
	x := in.extra
	a := &AccessClaims{Claims: in.claims, ClientID: x.ClientID, JTI: x.JTI, AuthTime: x.AuthTime, ACR: x.ACR}
	if err := a.validate(e, x, true); err != nil {
		return nil, err
	}
	return a, nil
}
