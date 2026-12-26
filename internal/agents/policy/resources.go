package policy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/agents/guard"
)

// Resource rules govern resources/list and resources/read. A rule that
// names "resources" instead of "tools" matches resource URIs, exactly or
// by a prefix ending in "*", on the upstreams it names; it never matches a
// tool call, and a tool rule never matches a resource. Evaluation is the
// same as for tools: default deny, and a matching deny rule wins over any
// allow. A resource rule may have time windows and, when it allows, an
// output block whose patterns and max_bytes apply to the contents read.
// Argument schemas, when expressions, relationship checks, approvals and
// limits belong to tool calls and are refused in a resource rule.

// MaxResourceURIBytes bounds a resource URI and a URI matcher.
const MaxResourceURIBytes = 2048

type uriPattern struct {
	uri    string // its matchKey; "" with prefix is "*"
	prefix bool
}

// ValidResourceURI checks that uri is one a resource rule can be trusted to
// match by prefix: 1 to 2048 bytes of UTF-8 starting with a scheme
// ("file:", "db:"), with no spaces, control characters, backslashes or
// fragment, valid percent-encoding, and no "." or ".." path segment
// however often it is percent-encoded. Without that rule a matcher for
// file:///reports/ would also match file:///reports/../secrets.
//
// Nor may the path be spelled in a way that names another path to a
// server that decodes or resolves it (#299): no encoded "/" ("%2F"), no
// encoded "%" ("%2573" is "%73" decoded once and "s" twice), no empty
// segment after the authority ("file:////secrets" is /secrets on Linux),
// and a file URI written as file:///path, not as file:/path or
// file://localhost/path (RFC 8089 makes all three the same file). Other
// spellings of one URI, such as "%73" for "s" or "%c3%a9" for "é", are
// accepted and matched as one by matchKey.
func ValidResourceURI(uri string) error {
	if uri == "" || len(uri) > MaxResourceURIBytes {
		return fmt.Errorf("a resource URI must be 1 to %d bytes", MaxResourceURIBytes)
	}
	if !utf8.ValidString(uri) {
		return errors.New("a resource URI must be UTF-8")
	}
	end := schemeEnd(uri)
	if end < 0 {
		return errors.New(`a resource URI must start with a scheme, such as "file:"`)
	}
	for i := 0; i < len(uri); i++ {
		switch c := uri[i]; {
		case c <= ' ' || c == 0x7f:
			return errors.New("a resource URI must not have spaces or control characters")
		case c == '\\':
			return errors.New("a resource URI must not have backslashes")
		case c == '#':
			return errors.New("a resource URI must not have a fragment")
		}
	}
	hier, _, _ := strings.Cut(uri[end+1:], "?")
	if err := checkDotSegments(hier); err != nil {
		return err
	}
	return checkOneSpelling(strings.ToLower(uri[:end]), hier)
}

// checkDotSegments refuses "." and ".." segments in path, decoding until
// nothing changes, so a server that decodes twice cannot be handed a dot
// segment either.
func checkDotSegments(path string) error {
	for range 4 {
		if err := checkSegments(path); err != nil {
			return err
		}
		dec, err := url.PathUnescape(path)
		if err != nil {
			return errors.New("a resource URI must have valid percent-encoding")
		}
		if dec == path {
			return nil
		}
		for i := 0; i < len(dec); i++ {
			if c := dec[i]; c < ' ' || c == 0x7f || c == '\\' {
				return errors.New("a resource URI must not encode control characters or backslashes")
			}
		}
		path = dec
	}
	return errors.New("a resource URI must not be percent-encoded more than three times over")
}

func checkSegments(path string) error {
	for path != "" {
		seg, rest, _ := strings.Cut(path, "/")
		if seg == "." || seg == ".." {
			return errors.New(`a resource URI must not have "." or ".." path segments`)
		}
		path = rest
	}
	return nil
}

// checkOneSpelling refuses the spellings of a path that a server reads as
// another path: hier is the URI after its scheme's ":", without the query,
// and already known to have valid percent-encoding.
func checkOneSpelling(scheme, hier string) error {
	for i := 0; i+2 < len(hier); i++ {
		if hier[i] != '%' {
			continue
		}
		switch b := unhex(hier[i+1])<<4 | unhex(hier[i+2]); {
		case b == '/':
			return errors.New(`a resource URI must not encode "/" ("%2F")`)
		case b == '%':
			// "%2573" is "%73" decoded once and "s" twice, and so is
			// "%25%37%33"; a "%" a single decoding leaves is no escape.
			return errors.New(`a resource URI must not encode "%" ("%25") in its path`)
		}
	}
	path := hier
	authority, hasAuthority := "", false
	if rest, ok := strings.CutPrefix(hier, "//"); ok {
		hasAuthority = true
		authority, path = rest, ""
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			authority, path = rest[:i], rest[i:]
		}
	}
	if strings.Contains(path, "//") {
		return errors.New(`a resource URI must not have empty path segments ("//")`)
	}
	if scheme == "file" && hier != "" {
		// "file:" alone is the start of a "file:*" matcher.
		if !hasAuthority || strings.EqualFold(authority, "localhost") {
			return errors.New("a file URI must be written file:///path (not file:/path or file://localhost/path)")
		}
	}
	return nil
}

func ishex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}

// schemeEnd returns the index of the ':' that ends uri's scheme, or -1.
func schemeEnd(uri string) int {
	for i := 0; i < len(uri); i++ {
		c := uri[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		case i > 0 && c == ':':
			return i
		default:
			return -1
		}
	}
	return -1
}

// pathRaw reports whether c may stand unescaped in a URI path (RFC 3986:
// unreserved, sub-delims, ":" and "@"), so that "%XX" for it and c itself
// are one URI to a server that decodes the path.
func pathRaw(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~!$&'()*+,;=:@", c) >= 0
}

// matchKey is the form of a valid URI that resource matchers compare: the
// scheme in lower case and, before any query, escapes of characters a path
// may carry raw decoded, other escapes in upper case, and bytes outside
// ASCII escaped. Two spellings of one URI that a server decoding its path
// cannot tell apart ("%73ecrets" and "secrets", "%c3%a9" and "é") have
// one key, so a deny matcher written either way catches both. The URI
// sent upstream is unchanged. A URI that needs none of this, the usual
// case, is returned as it is, or with only its scheme lowered.
func matchKey(uri string) string {
	end := schemeEnd(uri)
	if end < 0 {
		return uri
	}
	q := strings.IndexByte(uri, '?')
	if q < 0 {
		q = len(uri)
	}
	plain := true
	for i := end + 1; i < q && plain; i++ {
		plain = uri[i] != '%' && uri[i] < 0x80
	}
	lower := false
	for j := 0; j < end; j++ {
		if c := uri[j]; c >= 'A' && c <= 'Z' {
			lower = true
			break
		}
	}
	if plain {
		if lower {
			return strings.ToLower(uri[:end]) + uri[end:]
		}
		return uri
	}
	const upper = "0123456789ABCDEF"
	b := make([]byte, 0, len(uri)+16)
	b = append(b, strings.ToLower(uri[:end+1])...)
	for i := end + 1; i < q; i++ {
		switch c := uri[i]; {
		case c == '%' && i+2 < len(uri) && ishex(uri[i+1]) && ishex(uri[i+2]):
			d := unhex(uri[i+1])<<4 | unhex(uri[i+2])
			if pathRaw(d) {
				b = append(b, d)
			} else {
				b = append(b, '%', upper[d>>4], upper[d&15])
			}
			i += 2
		case c >= 0x80:
			b = append(b, '%', upper[c>>4], upper[c&15])
		default:
			b = append(b, c)
		}
	}
	return string(append(b, uri[q:]...))
}

func compileResources(r *Rule, fr fileRule) error {
	if len(fr.Resources) > MaxSelectorItems {
		return fmt.Errorf("resources must have 1 to %d entries", MaxSelectorItems)
	}
	if err := compileNonTool(r, fr, "resources"); err != nil {
		return err
	}
	for _, m := range fr.Resources {
		if m == Wildcard {
			r.resources = append(r.resources, uriPattern{prefix: true})
			continue
		}
		base, prefix := strings.CutSuffix(m, Wildcard)
		if strings.Contains(base, Wildcard) {
			return fmt.Errorf("resource %q: \"*\" may only end a matcher", m)
		}
		if err := ValidResourceURI(base); err != nil {
			return fmt.Errorf("resource %q: %w", m, err)
		}
		r.resources = append(r.resources, uriPattern{uri: matchKey(base), prefix: prefix})
	}
	return nil
}

// compileNonTool checks that a resource or prompt rule (field names which)
// has none of the fields that belong to tool calls, and compiles its time
// windows and output block.
func compileNonTool(r *Rule, fr fileRule, field string) error {
	for _, f := range []struct {
		set  bool
		name string
	}{
		{fr.Arguments != nil, "arguments"}, {fr.RequiresApproval, "requires_approval"}, {fr.Approvers != nil, "approvers"},
		{fr.ApprovalsRequired != 0, "approvals_required"}, {fr.Check != nil, "check"}, {fr.When != nil, "when"},
		{fr.Limits != nil, "limits"},
	} {
		if f.set {
			return fmt.Errorf("%s applies only to tool rules, not to a rule with %s", f.name, field)
		}
	}
	if r.Effect == Deny && fr.Output != nil {
		return errors.New("output applies only to allow rules")
	}
	if len(fr.Windows) > MaxWindows {
		return fmt.Errorf("at most %d windows", MaxWindows)
	}
	for i, fw := range fr.Windows {
		w, err := compileWindow(i, fw)
		if err != nil {
			return err
		}
		r.windows = append(r.windows, w)
	}
	if fr.Output != nil {
		o := fr.Output
		var err error
		if r.Output, err = guard.NewRules(guard.Rules{Redact: o.Redact, RedactPatterns: o.RedactPatterns,
			Deny: o.Deny, DenyPatterns: o.DenyPatterns, MaxBytes: o.MaxBytes}); err != nil {
			return fmt.Errorf("output: %w", err)
		}
	}
	return nil
}

func (r *Rule) matchesResource(uri string) bool {
	for _, p := range r.resources {
		if p.prefix && strings.HasPrefix(uri, p.uri) || !p.prefix && uri == p.uri {
			return true
		}
	}
	return false
}

// DecideResource decides a resources/read of uri on upstream at now (the
// zero time is unknown, which fails windows closed). uri must have passed
// ValidResourceURI; an invalid one is denied. An allowing decision carries
// the rule's output guard for the contents.
func (p *Policy) DecideResource(now time.Time, s Subject, upstream, uri string) Decision {
	if ValidResourceURI(uri) != nil {
		return Decision{RuleID: DefaultDenyID, Reason: "the resource URI is not valid"}
	}
	uri = matchKey(uri)
	in := condInput{now: now, s: s, up: upstream}
	cands := p.candidates(upstream)
	for _, i := range cands {
		r := p.Rules[i]
		if r.Effect != Deny || !r.matchesSubject(s) || !r.matchesResource(uri) {
			continue
		}
		if r.conditional() {
			out, why := r.conditions(&in)
			if out == condFalse {
				continue
			}
			if out == condUnknown {
				return Decision{RuleID: r.ID, Reason: "rule " + r.ID + " forbids this resource: " + why}
			}
		}
		return Decision{RuleID: r.ID, Reason: "rule " + r.ID + " forbids this resource"}
	}
	var constraint *Rule
	var constraintWhy string
	for _, i := range cands {
		r := p.Rules[i]
		if r.Effect != Allow || !r.matchesSubject(s) || !r.matchesResource(uri) {
			continue
		}
		if r.conditional() {
			if out, why := r.conditions(&in); out != condTrue {
				if constraint == nil {
					constraint, constraintWhy = r, why
				}
				continue
			}
		}
		return Decision{Allowed: true, RuleID: r.ID, Reason: "allowed by rule " + r.ID, Output: r.Output}
	}
	if constraint != nil {
		return Decision{RuleID: DefaultDenyID, ConstraintRuleID: constraint.ID, Reason: constraintWhy, constraint: byCondition}
	}
	return Decision{RuleID: DefaultDenyID, Reason: "no rule allows this resource"}
}

// ResourceVisible reports whether a resource should appear in the
// subject's resources/list: some allow rule could permit reading it, and
// no deny rule without time windows forbids it. An invalid URI is never
// visible.
func (p *Policy) ResourceVisible(s Subject, upstream, uri string) bool {
	if ValidResourceURI(uri) != nil {
		return false
	}
	uri = matchKey(uri)
	visible := false
	for _, i := range p.candidates(upstream) {
		r := p.Rules[i]
		if r.resources == nil || !r.matchesSubject(s) || !r.matchesResource(uri) {
			continue
		}
		if r.Effect == Deny && !r.conditional() {
			return false
		}
		if r.Effect == Allow {
			visible = true
		}
	}
	return visible
}
