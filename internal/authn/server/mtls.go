package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// Certificate-bound access tokens at forward-auth (#85, RFC 8705). A
// token whose cnf has an x5t#S256 is good only over a TLS connection on
// which the client proved it holds that certificate's key. That
// connection ends at the proxy, so on an app with bearer.mtls the proxy
// puts the certificate it verified in a header of the forward-auth
// request, and the gateway compares the certificate's SHA-256 with the
// token's. The header is believed only from a trusted proxy
// (Options.TrustedProxies), which must set it on every request and drop
// any copy the client sent. A certificate-bound token comes as a Bearer
// credential (RFC 8705 section 3), or as a DPoP one when it is bound to
// a DPoP key as well; then both are checked.

// Reasons for certificate-bound tokens.
const (
	// ReasonMTLSMissing is a certificate-bound token on a request the
	// proxy forwarded no client certificate with.
	ReasonMTLSMissing = "mtls_certificate_missing"
	// ReasonMTLSMalformed is a forwarded certificate that cannot be read
	// in the app's format, or that came in more than one header.
	ReasonMTLSMalformed = "mtls_certificate_malformed"
	// ReasonMTLSMismatch is a client certificate other than the one the
	// token is bound to: a stolen token used over the thief's own TLS
	// connection.
	ReasonMTLSMismatch = "mtls_certificate_mismatch"
	// ReasonMTLSUntrusted is a certificate header on a forward-auth
	// request that did not come from a trusted proxy: anyone could have
	// written it.
	ReasonMTLSUntrusted = "mtls_untrusted_proxy"
	// ReasonBearerNotCertBound is a token that is not certificate-bound
	// on an app with bearer.mtls.required.
	ReasonBearerNotCertBound = oidc.ReasonAccessTokenPrefix + "not_certificate_bound"
)

// maxCertHeader bounds a forwarded certificate header. A certificate is
// a few kilobytes; an XFCC element with Cert, Chain and names a little
// more.
const maxCertHeader = 32 << 10

// mtlsSettings are an app's bearer.mtls settings. A zero value accepts no
// certificate-bound token.
type mtlsSettings struct {
	format   string // "" when certificate-bound tokens are refused
	header   string // canonical
	required bool
}

func newMTLSSettings(m config.MTLS) mtlsSettings {
	if m.Format == "" {
		return mtlsSettings{required: m.Required}
	}
	h := m.Header
	if h == "" {
		h = config.DefaultMTLSHeader(m.Format)
	}
	return mtlsSettings{format: m.Format, header: http.CanonicalHeaderKey(h), required: m.Required}
}

// clientCert is the client certificate a proxy forwarded: the values of
// the app's certificate header, read only when a token is bound to one.
type clientCert struct {
	values []string
	// trusted says the forward-auth request came from a trusted proxy.
	trusted bool
}

// forwardedCert reads the certificate header of app a from r. It parses
// nothing: most tokens are not certificate-bound.
func (s *Server) forwardedCert(r *http.Request, a *app) clientCert {
	m := &a.bearer.mtls
	if m.format == "" {
		return clientCert{}
	}
	vals := r.Header[m.header]
	if len(vals) == 0 {
		return clientCert{}
	}
	return clientCert{values: vals, trusted: fromTrustedProxy(r, s.opts.TrustedProxies)}
}

// fromTrustedProxy reports whether r came straight from a trusted proxy.
func fromTrustedProxy(r *http.Request, trusted []netip.Prefix) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && isTrusted(addr.Unmap(), trusted)
}

// checkCertificate checks a verified token's certificate binding against
// the forwarded certificate. It returns the reason the request is
// refused, "" when it is not.
func checkCertificate(a *app, cnf *jose.Confirmation, cc clientCert) string {
	m := &a.bearer.mtls
	if cnf == nil || cnf.X5TS256 == "" {
		if m.required {
			return ReasonBearerNotCertBound
		}
		return ""
	}
	if m.format == "" {
		// No proxy forwards certificates for this app, so the binding
		// cannot be checked (RFC 9449 section 7.2 by analogy).
		return ReasonBearerBound
	}
	if len(cc.values) == 0 || (len(cc.values) == 1 && strings.TrimSpace(cc.values[0]) == "") {
		return ReasonMTLSMissing
	}
	if !cc.trusted {
		return ReasonMTLSUntrusted
	}
	if len(cc.values) != 1 {
		return ReasonMTLSMalformed
	}
	got, ok := forwardedThumbprint(m.format, cc.values[0])
	if !ok {
		return ReasonMTLSMalformed
	}
	want, err := base64.RawURLEncoding.DecodeString(cnf.X5TS256)
	if err != nil || subtle.ConstantTimeCompare(got[:], want) != 1 {
		return ReasonMTLSMismatch
	}
	return ""
}

// forwardedThumbprint is the SHA-256 of the client certificate in header value
// v of the given format.
func forwardedThumbprint(format, v string) (sum [32]byte, ok bool) {
	if len(v) > maxCertHeader {
		return sum, false
	}
	v = strings.Trim(v, " \t")
	var der []byte
	switch format {
	case config.MTLSFormatRFC9440:
		der, ok = sfBinary(v)
	case config.MTLSFormatEscapedPEM:
		der, ok = escapedPEM(v)
	case config.MTLSFormatBase64DER:
		der, ok = base64DER(v)
	case config.MTLSFormatXFCC:
		return xfccThumbprint(v)
	}
	if !ok || !isDERSequence(der) {
		return sum, false
	}
	return sha256.Sum256(der), true
}

// sfBinary decodes an RFC 8941 byte sequence, :base64:.
func sfBinary(v string) ([]byte, bool) {
	if len(v) < 2 || v[0] != ':' || v[len(v)-1] != ':' {
		return nil, false
	}
	return stdBase64(v[1 : len(v)-1])
}

// stdBase64 decodes standard base64, padded or not.
func stdBase64(s string) ([]byte, bool) {
	enc := base64.StdEncoding
	if len(s)%4 != 0 {
		enc = base64.RawStdEncoding
	}
	b, err := enc.Strict().DecodeString(s)
	return b, err == nil
}

// escapedPEM decodes the first certificate of a URL-escaped PEM text.
func escapedPEM(v string) ([]byte, bool) {
	s, err := url.PathUnescape(v)
	if err != nil {
		return nil, false
	}
	b, _ := pem.Decode([]byte(s))
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
		return nil, false
	}
	return b.Bytes, true
}

// base64DER decodes the first certificate of a comma-separated list of
// base64 DER certificates, URL-escaped or not.
func base64DER(v string) ([]byte, bool) {
	s, err := url.PathUnescape(v)
	if err != nil {
		return nil, false
	}
	s, _, _ = strings.Cut(s, ",")
	return stdBase64(strings.TrimSpace(s))
}

// isDERSequence reports whether b looks like a DER certificate: one
// SEQUENCE filling it. Its contents are not parsed: only the hash
// matters (RFC 8705 section 3.1), and the proxy verified the certificate.
func isDERSequence(b []byte) bool {
	if len(b) < 2 || b[0] != 0x30 {
		return false
	}
	n, l := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k || b[2] == 0 {
			return false
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		if n < 0x80 {
			return false
		}
		l += k
	}
	return len(b) == l+n
}

// xfccThumbprint reads Envoy's x-forwarded-client-cert, which must hold
// one element: its Hash (hex SHA-256 of the DER certificate) or, without
// one, its Cert (URL-escaped PEM). When both are given they must agree.
func xfccThumbprint(v string) (sum [32]byte, ok bool) {
	elems, ok := splitQuoted(v, ',')
	if !ok || len(elems) != 1 {
		return sum, false
	}
	pairs, ok := splitQuoted(elems[0], ';')
	if !ok {
		return sum, false
	}
	var hash, cert string
	var haveHash, haveCert bool
	for _, p := range pairs {
		k, val, found := strings.Cut(p, "=")
		if !found {
			return sum, false
		}
		val, ok = unquoteXFCC(val)
		if !ok {
			return sum, false
		}
		switch {
		case strings.EqualFold(k, "Hash"):
			if haveHash {
				return sum, false
			}
			hash, haveHash = val, true
		case strings.EqualFold(k, "Cert"):
			if haveCert {
				return sum, false
			}
			cert, haveCert = val, true
		}
	}
	if haveCert {
		der, ok := escapedPEM(cert)
		if !ok || !isDERSequence(der) {
			return sum, false
		}
		sum = sha256.Sum256(der)
	}
	if haveHash {
		b, err := hex.DecodeString(hash)
		if err != nil || len(b) != len(sum) {
			return sum, false
		}
		if haveCert && subtle.ConstantTimeCompare(b, sum[:]) != 1 {
			return sum, false
		}
		copy(sum[:], b)
	}
	return sum, haveHash || haveCert
}

// splitQuoted splits s at sep outside double quotes, where a backslash
// escapes the next character.
func splitQuoted(s string, sep byte) ([]string, bool) {
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && quoted:
			i++
		case c == '"':
			quoted = !quoted
		case c == sep && !quoted:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if quoted {
		return nil, false
	}
	return append(out, s[start:]), true
}

// unquoteXFCC is an XFCC value, unquoted when it is quoted.
func unquoteXFCC(v string) (string, bool) {
	if !strings.HasPrefix(v, `"`) {
		return v, !strings.ContainsAny(v, `"\`)
	}
	if len(v) < 2 || !strings.HasSuffix(v, `"`) {
		return "", false
	}
	var b strings.Builder
	for i := 1; i < len(v)-1; i++ {
		c := v[i]
		switch {
		case c == '\\':
			i++
			if i >= len(v)-1 {
				return "", false
			}
			b.WriteByte(v[i])
		case c == '"':
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}
