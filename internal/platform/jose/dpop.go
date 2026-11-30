package jose

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"time"
)

// DPoP proofs (RFC 9449): a JWT the client signs with its own key for
// each request, binding the request's method and URL, the access token it
// carries and the time to that key. A resource server checks the proof as
// section 4.3 asks, then that the token's cnf.jkt names the proof's key
// (section 7.1); jti replay is the caller's, which keeps the state.

// Reasons a DPoP proof is refused; each is a ClaimError's Reason.
const (
	// ReasonDPoPMalformed is a proof that is not a compact JWS with a
	// JSON header and claims of the right types, or lacks a claim.
	ReasonDPoPMalformed = "dpop_malformed"
	// ReasonDPoPType is a proof whose typ is not dpop+jwt, such as an
	// access token or an ID token sent as a proof.
	ReasonDPoPType = "dpop_wrong_type"
	// ReasonDPoPAlgorithm is a proof signed with "none", a symmetric or
	// an unknown algorithm, or one the caller does not accept.
	ReasonDPoPAlgorithm = "dpop_algorithm_not_allowed"
	// ReasonDPoPKey is a proof whose jwk header is missing, holds a
	// private key, or is not a usable public signing key for its alg.
	ReasonDPoPKey = "dpop_bad_key"
	// ReasonDPoPSignature is a proof its own jwk does not verify.
	ReasonDPoPSignature = "dpop_bad_signature"
	// ReasonDPoPMethod is a proof for another HTTP method (htm).
	ReasonDPoPMethod = "dpop_wrong_method"
	// ReasonDPoPURL is a proof for another URL (htu).
	ReasonDPoPURL = "dpop_wrong_url"
	// ReasonDPoPStale is a proof issued in the future or longer ago
	// than the caller accepts (iat).
	ReasonDPoPStale = "dpop_stale"
	// ReasonDPoPATH is a proof without the hash of the access token it
	// came with, or with another token's (ath).
	ReasonDPoPATH = "dpop_wrong_ath"
	// ReasonDPoPNonceMissing and ReasonDPoPNonceStale are a proof
	// without the server's nonce, or with one it no longer accepts
	// (section 9): the client retries with the nonce it is given.
	ReasonDPoPNonceMissing = "dpop_nonce_missing"
	ReasonDPoPNonceStale   = "dpop_nonce_stale"
)

// DefaultDPoPMaxAge is how long after its iat a proof is accepted unless
// the caller says otherwise.
const DefaultDPoPMaxAge = time.Minute

// MaxDPoPJTI bounds a proof's jti.
const MaxDPoPJTI = 256

// DPoPExpect is what VerifyDPoPProof checks a proof against.
type DPoPExpect struct {
	// Method and URL are the request's; the proof's htu is compared with
	// URL without its query and fragment, after RFC 3986 syntax-based
	// normalization (section 4.3, check 9).
	Method string
	URL    string
	// AccessToken is the token sent with the proof; its ath must be the
	// token's hash. "" checks no ath (a proof sent to a token endpoint).
	AccessToken string
	// Algorithms are the JWS algorithms accepted; nil is every one of
	// SupportedAlgorithms. "none" and HMAC are never accepted.
	Algorithms []string
	Now        time.Time
	Skew       time.Duration
	// MaxAge is how long after iat a proof is accepted (0 is
	// DefaultDPoPMaxAge).
	MaxAge time.Duration
	// Nonce, when set, must accept the proof's nonce claim: a proof
	// without one is refused as ReasonDPoPNonceMissing, one it refuses as
	// ReasonDPoPNonceStale. Nil requires no nonce.
	Nonce func(nonce string) bool
}

// DPoPProof is a verified proof.
type DPoPProof struct {
	// JKT is the RFC 7638 SHA-256 thumbprint of the proof's key,
	// base64url: what a bound token's cnf.jkt must be.
	JKT string
	JTI string
	// IssuedAt is the proof's iat; Expires the last moment it is
	// accepted, until when its jti must be remembered.
	IssuedAt time.Time
	Expires  time.Time
}

// IsDPoPNonceReason reports whether a reason asks the client to retry
// with a fresh nonce (the use_dpop_nonce error of section 9).
func IsDPoPNonceReason(reason string) bool {
	return reason == ReasonDPoPNonceMissing || reason == ReasonDPoPNonceStale
}

// IsDPoPReason reports whether a reason is a DPoP proof's.
func IsDPoPReason(reason string) bool { return strings.HasPrefix(reason, "dpop_") }

type dpopHeader struct {
	Typ string          `json:"typ"`
	Alg string          `json:"alg"`
	JWK json.RawMessage `json:"jwk"`
}

type dpopClaims struct {
	JTI   string       `json:"jti"`
	HTM   string       `json:"htm"`
	HTU   string       `json:"htu"`
	IAT   *NumericDate `json:"iat"`
	ATH   *string      `json:"ath"`
	Nonce *string      `json:"nonce"`
}

// VerifyDPoPProof checks a DPoP proof (RFC 9449 section 4.3): one compact
// JWS with typ dpop+jwt, an accepted asymmetric alg, a public jwk in its
// header that verifies its signature, the jti, htm, htu and iat claims,
// htm and htu naming this request, iat within MaxAge, ath the access
// token's hash, and the nonce when one is required. Every refusal is a
// ClaimError with one of the ReasonDPoP reasons.
func VerifyDPoPProof(raw string, e DPoPExpect) (*DPoPProof, error) {
	t, err := Parse(raw)
	if err != nil {
		if err == ErrCritical {
			return nil, claimErr(ReasonDPoPMalformed, "proof has a critical header")
		}
		return nil, claimErr(ReasonDPoPMalformed, "proof: %v", err)
	}
	// Parse decoded the header into Header; the jwk member it does not
	// model is read again from the header's own bytes.
	hb, _ := b64(string(t.signingInput[:strings.IndexByte(string(t.signingInput), '.')]))
	var h dpopHeader
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, claimErr(ReasonDPoPMalformed, "proof header: %v", err)
	}
	if !strings.EqualFold(h.Typ, "dpop+jwt") {
		return nil, claimErr(ReasonDPoPType, "typ %q is not dpop+jwt", clip(h.Typ, 32))
	}
	algs := e.Algorithms
	if algs == nil {
		algs = SupportedAlgorithms
	}
	if !contains(algs, h.Alg) || !IsSupported(h.Alg) {
		return nil, claimErr(ReasonDPoPAlgorithm, "alg %q is not accepted", clip(h.Alg, 16))
	}
	if len(h.JWK) == 0 || string(h.JWK) == "null" {
		return nil, claimErr(ReasonDPoPKey, "no jwk header")
	}
	key, ok, err := parseJWK(h.JWK)
	if err != nil {
		return nil, claimErr(ReasonDPoPKey, "jwk: %v", err)
	}
	if !ok {
		return nil, claimErr(ReasonDPoPKey, "jwk is not a public signing key this server can use")
	}
	jkt, err := JWKThumbprint(h.JWK)
	if err != nil {
		return nil, claimErr(ReasonDPoPKey, "jwk: %v", err)
	}
	if err := t.Verify(key, algs); err != nil {
		if err == ErrSignature {
			return nil, claimErr(ReasonDPoPSignature, "the proof's signature does not verify with its jwk")
		}
		return nil, claimErr(ReasonDPoPKey, "jwk cannot verify %s: %v", h.Alg, err)
	}
	var c dpopClaims
	if err := strictUnmarshal(t.Payload, &c, false); err != nil {
		return nil, claimErr(ReasonDPoPMalformed, "proof claims: %v", err)
	}
	switch {
	case c.JTI == "":
		return nil, claimErr(ReasonDPoPMalformed, "no jti")
	case len(c.JTI) > MaxDPoPJTI:
		return nil, claimErr(ReasonDPoPMalformed, "jti longer than %d bytes", MaxDPoPJTI)
	case c.HTM == "":
		return nil, claimErr(ReasonDPoPMalformed, "no htm")
	case c.HTU == "":
		return nil, claimErr(ReasonDPoPMalformed, "no htu")
	case c.IAT == nil:
		return nil, claimErr(ReasonDPoPMalformed, "no iat")
	}
	if c.HTM != e.Method {
		return nil, claimErr(ReasonDPoPMethod, "htm %q, request is %q", clip(c.HTM, 16), clip(e.Method, 16))
	}
	want, ok := NormalizeHTU(e.URL)
	if !ok {
		return nil, claimErr(ReasonDPoPURL, "the request's URL is not known")
	}
	if got, ok := NormalizeHTU(c.HTU); !ok || got != want {
		return nil, claimErr(ReasonDPoPURL, "htu %q, request is %q", clip(c.HTU, 256), want)
	}
	maxAge := e.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultDPoPMaxAge
	}
	iat := c.IAT.Time()
	if e.Now.Add(e.Skew).Before(iat) {
		return nil, claimErr(ReasonDPoPStale, "issued in the future (%d)", int64(*c.IAT))
	}
	expires := iat.Add(maxAge + e.Skew)
	if e.Now.After(expires) {
		return nil, claimErr(ReasonDPoPStale, "issued at %d, more than %s ago", int64(*c.IAT), maxAge)
	}
	if e.AccessToken != "" {
		sum := sha256.Sum256([]byte(e.AccessToken))
		ath := base64.RawURLEncoding.EncodeToString(sum[:])
		if c.ATH == nil {
			return nil, claimErr(ReasonDPoPATH, "no ath for the access token")
		}
		if subtle.ConstantTimeCompare([]byte(*c.ATH), []byte(ath)) != 1 {
			return nil, claimErr(ReasonDPoPATH, "ath is not the access token's hash")
		}
	}
	if e.Nonce != nil {
		if c.Nonce == nil || *c.Nonce == "" {
			return nil, claimErr(ReasonDPoPNonceMissing, "the server requires a nonce")
		}
		if !e.Nonce(*c.Nonce) {
			return nil, claimErr(ReasonDPoPNonceStale, "the nonce is not one the server accepts now")
		}
	}
	return &DPoPProof{JKT: jkt, JTI: c.JTI, IssuedAt: iat, Expires: expires}, nil
}

// DPoPReason is the stable reason of an error VerifyDPoPProof returned.
func DPoPReason(err error) string {
	if ce, ok := err.(*ClaimError); ok {
		return ce.Reason
	}
	if err == nil {
		return ""
	}
	return ReasonDPoPMalformed
}

// JWKThumbprint is the RFC 7638 SHA-256 thumbprint of a public JWK,
// base64url: a hash of its required members only (crv, kty, x and y for
// EC; e, kty and n for RSA; crv, kty and x for OKP), in lexicographic
// order with no whitespace. The members are taken as the key states
// them, so the key must parse (parseJWK refuses non-canonical numbers).
func JWKThumbprint(raw json.RawMessage) (string, error) {
	var j rawJWK
	if err := json.Unmarshal(raw, &j); err != nil {
		return "", ErrInvalidKey
	}
	var canon []byte
	member := func(name, v string) {
		if len(canon) == 0 {
			canon = append(canon, '{')
		} else {
			canon = append(canon, ',')
		}
		k, _ := json.Marshal(name)
		val, _ := json.Marshal(v)
		canon = append(append(append(canon, k...), ':'), val...)
	}
	switch j.Kty {
	case "EC":
		member("crv", j.Crv)
		member("kty", j.Kty)
		member("x", j.X)
		member("y", j.Y)
	case "RSA":
		member("e", j.E)
		member("kty", j.Kty)
		member("n", j.N)
	case "OKP":
		member("crv", j.Crv)
		member("kty", j.Kty)
		member("x", j.X)
	default:
		return "", ErrInvalidKey
	}
	canon = append(canon, '}')
	sum := sha256.Sum256(canon)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// NormalizeHTU is the form in which an htu claim and a request URL are
// compared (RFC 9449 section 4.3, RFC 3986 section 6.2.2): an absolute
// http or https URL without user information, its scheme and host in
// lower case, its default port dropped, an empty path as "/", percent-
// encoded unreserved characters decoded and other percent-encodings in
// upper case, and no query or fragment. ok is false for anything else.
func NormalizeHTU(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if host == "" {
		return "", false
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	authority := host
	if port != "" {
		authority = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	path, ok := normalizePercent(u.EscapedPath())
	if !ok {
		return "", false
	}
	if path == "" {
		path = "/"
	}
	return scheme + "://" + authority + path, true
}

// normalizePercent decodes percent-encoded unreserved characters and
// upper-cases the hex digits of every other percent-encoding.
func normalizePercent(p string) (string, bool) {
	if !strings.Contains(p, "%") {
		return p, true
	}
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); i++ {
		if p[i] != '%' {
			b.WriteByte(p[i])
			continue
		}
		if i+2 >= len(p) || !isHex(p[i+1]) || !isHex(p[i+2]) {
			return "", false
		}
		c := unhex(p[i+1])<<4 | unhex(p[i+2])
		if isUnreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteString(strings.ToUpper(p[i+1 : i+3]))
		}
		i += 2
	}
	return b.String(), true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

func isUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}
