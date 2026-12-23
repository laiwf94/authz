package schema

// Independent readings of x-path-prefix and x-allowed-hosts, written for the
// differential fuzzers in differential_test.go (#102). They share no code with
// schema.go and use neither package path nor net/url nor net: the path oracle
// follows POSIX pathname resolution and the URL oracle is a parser for the
// grammar of RFC 3986, appendix A. Each oracle then states the policy the
// schema documents (canonical paths only; absolute http(s) URLs without user
// information to an allow-listed host), so a disagreement is either a bug in
// the schema or a rule the documentation does not state.

import (
	"errors"
	"strings"
)

// ---- Paths: POSIX.1-2024, 4.16 Pathname Resolution -------------------------

// posixPath is a pathname split the way POSIX describes it: a run of leading
// slashes (one means the root; exactly two are implementation-defined; three
// or more are the root), components between slashes, consecutive slashes
// that resolve like one, and trailing slashes that name a directory.
type posixPath struct {
	leading    int      // number of leading slashes
	components []string // non-empty names between slashes, in order
	repeated   bool     // two or more slashes in a row after the leading run
	trailing   bool     // one or more slashes after the last component
}

func splitPOSIX(p string) posixPath {
	var pp posixPath
	i := 0
	for i < len(p) && p[i] == '/' {
		i++
	}
	pp.leading = i
	start := i
	for j := i; j <= len(p); j++ {
		if j < len(p) && p[j] != '/' {
			continue
		}
		switch {
		case j > start:
			pp.components = append(pp.components, p[start:j])
		case j == len(p):
			// p ends in a slash, or is only slashes
		default:
			pp.repeated = true
		}
		start = j + 1
	}
	if pp.leading < len(p) && p[len(p)-1] == '/' {
		pp.trailing = true
	}
	return pp
}

// resolve applies "." and ".." lexically, as resolution does when no
// component is a symbolic link: "." names the directory it is in, ".." its
// parent, and ".." at the root is the root. A relative path that climbs above
// its start keeps the ".." it could not apply, and escapes is set.
func (pp posixPath) resolve() (out []string, escapes bool) {
	for _, c := range pp.components {
		switch {
		case c == ".":
		case c == ".." && len(out) > 0 && out[len(out)-1] != "..":
			out = out[:len(out)-1]
		case c == "..":
			if pp.leading == 0 {
				out = append(out, "..")
				escapes = true
			}
		default:
			out = append(out, c)
		}
	}
	return out, escapes
}

// oraclePathBytes is the policy on bytes the schema documents: no control
// characters (including NUL, which POSIX forbids in a pathname), no DEL and
// no backslash, which a Windows upstream reads as a separator.
func oraclePathBytes(p string) error {
	if p == "" || len(p) > MaxPathBytes {
		return errors.New("length")
	}
	for i := 0; i < len(p); i++ {
		if b := p[i]; b < 0x20 || b == 0x7f || b == '\\' {
			return errors.New("byte")
		}
	}
	return nil
}

// oracleCanonical reports whether p is written in the one form POSIX
// resolution leaves unchanged: no "." or ".." component, no repeated slash,
// not the implementation-defined "//" start, and trailing slashes only where
// allowTrailing (a prefix entry may end in one; an argument may not, except
// the root itself).
func oracleCanonical(p string, allowTrailing bool) (posixPath, bool) {
	if oraclePathBytes(p) != nil {
		return posixPath{}, false
	}
	pp := splitPOSIX(p)
	if pp.leading > 1 || pp.repeated || pp.trailing && !allowTrailing {
		return pp, false
	}
	resolved, escapes := pp.resolve()
	if escapes || len(resolved) != len(pp.components) {
		return pp, false
	}
	for i := range resolved {
		if resolved[i] != pp.components[i] {
			return pp, false
		}
	}
	return pp, true
}

// oraclePathPrefixes is the oracle's compile step: every entry must be
// canonical (a trailing slash allowed), and there must be 1 to MaxPrefixes.
func oraclePathPrefixes(entries []string) ([]posixPath, bool) {
	if len(entries) == 0 || len(entries) > MaxPrefixes {
		return nil, false
	}
	out := make([]posixPath, 0, len(entries))
	for _, e := range entries {
		pp, ok := oracleCanonical(e, true)
		if !ok {
			return nil, false
		}
		out = append(out, pp)
	}
	return out, true
}

// oraclePathAllowed is the oracle's decision: p is canonical and, compared
// component by component, starts with one prefix on the same side of the root.
// Because p has no "." or "..", where p resolves is where it is written, so
// lying under the prefix by components is lying under it on disk (symbolic
// links aside, which no lexical check can see).
func oraclePathAllowed(prefixes []posixPath, p string) bool {
	pp, ok := oracleCanonical(p, false)
	if !ok {
		return false
	}
	for _, pre := range prefixes {
		if (pre.leading > 0) != (pp.leading > 0) || len(pre.components) > len(pp.components) {
			continue
		}
		under := true
		for i, c := range pre.components {
			if pp.components[i] != c {
				under = false
				break
			}
		}
		if under {
			return true
		}
	}
	return false
}

// ---- URLs: RFC 3986, appendix A -------------------------------------------

type hostKind int

const (
	hostRegName hostKind = iota
	hostIPv4
	hostIPv6
	hostIPFuture
)

// rfcURI is a URI split by the RFC 3986 grammar. Every component is kept as
// written, percent-encoding included.
type rfcURI struct {
	scheme       string
	hasAuthority bool
	hasUserinfo  bool
	userinfo     string
	host         string
	kind         hostKind
	ip           [16]byte // for hostIPv4 (as ::ffff:a.b.c.d) and hostIPv6
	hasPort      bool
	port         string
	path         string
	hasQuery     bool
	query        string
	hasFragment  bool
	fragment     string
}

func isAlpha(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func isHex(b byte) bool   { return isDigit(b) || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' }

// unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
func isUnreserved(b byte) bool {
	return isAlpha(b) || isDigit(b) || b == '-' || b == '.' || b == '_' || b == '~'
}

// sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="
func isSubDelim(b byte) bool { return strings.IndexByte("!$&'()*+,;=", b) >= 0 }

// matchRun reports whether s is a sequence of pct-encoded triplets and bytes
// that allowed accepts.
func matchRun(s string, allowed func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
			continue
		}
		if !allowed(s[i]) {
			return false
		}
	}
	return true
}

// pchar = unreserved / pct-encoded / sub-delims / ":" / "@"
func isPchar(b byte) bool { return isUnreserved(b) || isSubDelim(b) || b == ':' || b == '@' }

// parseRFC3986 parses a URI (not a relative reference):
//
//	URI       = scheme ":" hier-part [ "?" query ] [ "#" fragment ]
//	hier-part = "//" authority path-abempty / path-absolute / path-rootless / path-empty
func parseRFC3986(s string) (rfcURI, error) {
	var u rfcURI
	colon := strings.IndexByte(s, ':')
	if colon < 1 || !isAlpha(s[0]) {
		return u, errors.New("no scheme")
	}
	for i := 1; i < colon; i++ {
		if b := s[i]; !isAlpha(b) && !isDigit(b) && b != '+' && b != '-' && b != '.' {
			return u, errors.New("scheme")
		}
	}
	u.scheme, s = s[:colon], s[colon+1:]
	if i := strings.IndexByte(s, '#'); i >= 0 {
		u.hasFragment, u.fragment, s = true, s[i+1:], s[:i]
		if !matchRun(u.fragment, func(b byte) bool { return isPchar(b) || b == '/' || b == '?' }) {
			return u, errors.New("fragment")
		}
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		u.hasQuery, u.query, s = true, s[i+1:], s[:i]
		if !matchRun(u.query, func(b byte) bool { return isPchar(b) || b == '/' || b == '?' }) {
			return u, errors.New("query")
		}
	}
	if rest, ok := strings.CutPrefix(s, "//"); ok {
		u.hasAuthority = true
		end := strings.IndexByte(rest, '/')
		if end < 0 {
			end = len(rest)
		}
		if err := u.parseAuthority(rest[:end]); err != nil {
			return u, err
		}
		s = rest[end:]
	}
	// path-abempty, path-absolute, path-rootless and path-empty are all
	// segments of pchar separated by "/"; a "//" start is an authority.
	if !matchRun(s, func(b byte) bool { return isPchar(b) || b == '/' }) {
		return u, errors.New("path")
	}
	u.path = s
	return u, nil
}

// authority = [ userinfo "@" ] host [ ":" port ]
func (u *rfcURI) parseAuthority(a string) error {
	if i := strings.IndexByte(a, '@'); i >= 0 {
		u.hasUserinfo, u.userinfo, a = true, a[:i], a[i+1:]
		if !matchRun(u.userinfo, func(b byte) bool { return isUnreserved(b) || isSubDelim(b) || b == ':' }) {
			return errors.New("userinfo")
		}
	}
	host := a
	if strings.HasPrefix(a, "[") {
		end := strings.IndexByte(a, ']')
		if end < 0 {
			return errors.New("IP-literal")
		}
		host, a = a[:end+1], a[end+1:]
		if a != "" && a[0] != ':' {
			return errors.New("after IP-literal")
		}
	} else if i := strings.IndexByte(a, ':'); i >= 0 {
		host, a = a[:i], a[i:]
	} else {
		a = ""
	}
	if a != "" {
		u.hasPort, u.port = true, a[1:]
		for i := 0; i < len(u.port); i++ {
			if !isDigit(u.port[i]) {
				return errors.New("port")
			}
		}
	}
	u.host = host
	switch {
	case strings.HasPrefix(host, "["):
		inner := host[1 : len(host)-1]
		if len(inner) > 0 && (inner[0] == 'v' || inner[0] == 'V') {
			// IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
			dot := strings.IndexByte(inner, '.')
			if dot < 2 || dot == len(inner)-1 || !matchRun(inner[1:dot], isHex) || strings.Contains(inner[1:dot], "%") ||
				!matchRun(inner[dot+1:], func(b byte) bool { return isUnreserved(b) || isSubDelim(b) || b == ':' }) ||
				strings.Contains(inner[dot+1:], "%") {
				return errors.New("IPvFuture")
			}
			u.kind = hostIPFuture
			return nil
		}
		ip, ok := parseIPv6Grammar(inner)
		if !ok {
			return errors.New("IPv6address")
		}
		u.kind, u.ip = hostIPv6, ip
	default:
		if v4, ok := parseIPv4Grammar(host); ok {
			u.kind = hostIPv4
			u.ip = v4mapped(v4)
			return nil
		}
		// reg-name = *( unreserved / pct-encoded / sub-delims )
		if !matchRun(host, func(b byte) bool { return isUnreserved(b) || isSubDelim(b) }) {
			return errors.New("reg-name")
		}
		u.kind = hostRegName
	}
	return nil
}

// dec-octet = DIGIT / %x31-39 DIGIT / "1" 2DIGIT / "2" %x30-34 DIGIT / "25" %x30-35
func parseDecOctet(s string) (byte, bool) {
	if len(s) == 0 || len(s) > 3 || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	if n > 255 {
		return 0, false
	}
	return byte(n), true
}

// IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet
func parseIPv4Grammar(s string) ([4]byte, bool) {
	var out [4]byte
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return out, false
	}
	for i, p := range parts {
		b, ok := parseDecOctet(p)
		if !ok {
			return out, false
		}
		out[i] = b
	}
	return out, true
}

func v4mapped(v4 [4]byte) [16]byte {
	var ip [16]byte
	ip[10], ip[11] = 0xff, 0xff
	copy(ip[12:], v4[:])
	return ip
}

// parseIPv6Grammar follows the nine alternatives of IPv6address in RFC 3986:
// eight 16-bit pieces of one to four hex digits, the last two of which may
// be an IPv4address, with at most one "::" standing for one or more zero
// pieces.
func parseIPv6Grammar(s string) ([16]byte, bool) {
	var ip [16]byte
	parseSide := func(side string, last bool) ([]uint16, bool) {
		if side == "" {
			return nil, true
		}
		var pieces []uint16
		fields := strings.Split(side, ":")
		for i, f := range fields {
			if last && i == len(fields)-1 && strings.Contains(f, ".") {
				v4, ok := parseIPv4Grammar(f)
				if !ok {
					return nil, false
				}
				pieces = append(pieces, uint16(v4[0])<<8|uint16(v4[1]), uint16(v4[2])<<8|uint16(v4[3]))
				continue
			}
			if len(f) < 1 || len(f) > 4 {
				return nil, false
			}
			var n uint16
			for j := 0; j < len(f); j++ {
				if !isHex(f[j]) {
					return nil, false
				}
				n = n<<4 | uint16(hexValue(f[j]))
			}
			pieces = append(pieces, n)
		}
		return pieces, true
	}
	var head, tail []uint16
	switch n := strings.Count(s, "::"); {
	case n == 0:
		pieces, ok := parseSide(s, true)
		if !ok || len(pieces) != 8 {
			return ip, false
		}
		head = pieces
	case n == 1:
		i := strings.Index(s, "::")
		left, right := s[:i], s[i+2:]
		var ok bool
		if head, ok = parseSide(left, false); !ok {
			return ip, false
		}
		if tail, ok = parseSide(right, true); !ok || len(head)+len(tail) > 7 {
			return ip, false
		}
	default:
		return ip, false
	}
	for i, p := range head {
		ip[2*i], ip[2*i+1] = byte(p>>8), byte(p)
	}
	for i, p := range tail {
		at := 16 - 2*len(tail) + 2*i
		ip[at], ip[at+1] = byte(p>>8), byte(p)
	}
	return ip, true
}

func hexValue(b byte) byte {
	switch {
	case isDigit(b):
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	default:
		return b - 'A' + 10
	}
}

// ---- The x-allowed-hosts policy over the RFC 3986 reading -----------------

// oracleName checks a lower-case DNS name in the LDH form of RFC 1123:
// labels of 1 to 63 letters, digits and hyphens, not starting or ending in a
// hyphen, 253 bytes at most. A name whose last label is a number (all digits,
// or 0x and hex digits) is refused: WHATWG URL parsers read such a host as an
// IPv4 address ("2852039166", "0251.0376.0251.0376", "0x7f.1"), so the name
// the policy compares is not the address a browser-grade fetcher dials.
func oracleName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			if b := l[i]; !(b >= 'a' && b <= 'z' || isDigit(b) || b == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		allDigits = allDigits && isDigit(last[i])
	}
	if allDigits {
		return false
	}
	if hex, ok := strings.CutPrefix(last, "0x"); ok {
		for i := 0; i < len(hex); i++ {
			if !isHex(hex[i]) {
				return true
			}
		}
		return false
	}
	return true
}

// oraclePort parses a port the policy accepts: 1 to 65535, written without
// leading zeros.
func oraclePort(p string) (int, bool) {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return 0, false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if !isDigit(p[i]) {
			return 0, false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n, n <= 65535
}

type oracleHostRule struct {
	name     string // lower case; "" for an address
	isIP     bool
	ip       [16]byte
	wildcard bool // matches names below name, not name itself
	port     int  // 0: the scheme's default port
}

// oracleHostRules is the oracle's compile step for x-allowed-hosts. An entry
// is, case-insensitively, one of
//
//	name [":" port]        an LDH name
//	"*." name [":" port]   names below it
//	IPv4address [":" port]
//	"[" IPv6address "]" [":" port]
//	IPv6address            bare, without a port
func oracleHostRules(entries []string) ([]oracleHostRule, bool) {
	if len(entries) == 0 || len(entries) > MaxHosts {
		return nil, false
	}
	out := make([]oracleHostRule, 0, len(entries))
	for _, e := range entries {
		r, ok := oracleHostRule1(strings.ToLower(e))
		if !ok {
			return nil, false
		}
		out = append(out, r)
	}
	return out, true
}

func oracleHostRule1(e string) (oracleHostRule, bool) {
	var r oracleHostRule
	if strings.HasPrefix(e, "[") {
		end := strings.IndexByte(e, ']')
		if end < 0 {
			return r, false
		}
		ip, ok := parseIPv6Grammar(e[1:end])
		if !ok {
			return r, false
		}
		r.isIP, r.ip = true, ip
		if rest := e[end+1:]; rest != "" {
			port, ok := strings.CutPrefix(rest, ":")
			if r.port, ok = portIf(ok, port); !ok {
				return r, false
			}
		}
		return r, true
	}
	if strings.Count(e, ":") > 1 {
		ip, ok := parseIPv6Grammar(e)
		r.isIP, r.ip = true, ip
		return r, ok
	}
	host := e
	if i := strings.IndexByte(e, ':'); i >= 0 {
		var ok bool
		if r.port, ok = oraclePort(e[i+1:]); !ok {
			return r, false
		}
		host = e[:i]
	}
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		r.wildcard, host = true, rest
		if _, isIP := parseIPv4Grammar(host); isIP {
			return r, false
		}
	} else if v4, ok := parseIPv4Grammar(host); ok {
		r.isIP, r.ip = true, v4mapped(v4)
		return r, true
	}
	r.name = host
	return r, oracleName(host)
}

func portIf(ok bool, p string) (int, bool) {
	if !ok {
		return 0, false
	}
	return oraclePort(p)
}

// oracleURLAllowed is the oracle's decision: raw is at most MaxURLBytes, a
// URI by the RFC 3986 grammar, with scheme http or https (in any case), an
// authority without user information, a host that is an IPv4 or IPv6
// address or an LDH name (one trailing dot ignored; percent-encoding refused,
// since resolvers disagree on decoding it), a port that is empty or 1 to
// 65535 without leading zeros, and the host and effective port allowed by
// one rule. Addresses are compared as 16 bytes, so an IPv4 address and its
// IPv4-mapped IPv6 form are one host, as they are to a dialer.
func oracleURLAllowed(rules []oracleHostRule, raw string) bool {
	if len(raw) > MaxURLBytes {
		return false
	}
	u, err := parseRFC3986(raw)
	if err != nil || !u.hasAuthority || u.hasUserinfo {
		return false
	}
	var defaultPort int
	switch strings.ToLower(u.scheme) {
	case "http":
		defaultPort = 80
	case "https":
		defaultPort = 443
	default:
		return false
	}
	port := defaultPort
	if u.hasPort && u.port != "" {
		var ok bool
		if port, ok = oraclePort(u.port); !ok {
			return false
		}
	}
	var name string
	switch u.kind {
	case hostIPFuture:
		return false
	case hostRegName:
		if strings.Contains(u.host, "%") {
			return false
		}
		name = strings.TrimSuffix(strings.ToLower(u.host), ".")
		if !oracleName(name) {
			return false
		}
	}
	for _, r := range rules {
		rulePort := r.port
		if rulePort == 0 {
			rulePort = defaultPort
		}
		if rulePort != port {
			continue
		}
		switch {
		case u.kind == hostIPv4 || u.kind == hostIPv6:
			if r.isIP && r.ip == u.ip {
				return true
			}
		case r.isIP:
		case r.wildcard:
			if strings.HasSuffix(name, "."+r.name) {
				return true
			}
		case name == r.name:
			return true
		}
	}
	return false
}
