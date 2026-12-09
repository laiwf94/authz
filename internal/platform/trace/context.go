// Package trace is the platform's distributed tracing: W3C Trace Context
// (traceparent and tracestate) read from every request a listener of
// internal/platform/httpserver answers, carried into every outbound request
// made with the request's context, and spans for the stages a request goes
// through: the forward-auth decision, the in-process check, the MCP call
// and its upstream request.
//
// A Tracer decides which traces are recorded. Its spans go to an Exporter
// when they end; without one, or for a trace the sampler leaves out, a span
// is not recorded and costs a context value and a random span ID: the trace
// is still propagated, under the server span's ID, with the caller's
// sampling decision. Stage spans (Start) under a span that is not recorded
// are not created at all, so the hot paths of check and tool call pay one
// context lookup.
//
// The trace ID of the server span is the request's correlation ID (see
// internal/platform/logging), so log lines, audit records and spans of one
// request share it.
package trace

import (
	"encoding/hex"
	"math/rand/v2"
	"strings"

	"github.com/laiwf94/authz/internal/platform/logging"
)

// Header names, in the canonical form http.Header keys have, so looking
// them up does not allocate.
const (
	HeaderTraceparent = "Traceparent"
	HeaderTracestate  = "Tracestate"
)

// FlagSampled is the sampled bit of the trace flags.
const FlagSampled byte = 0x01

// TraceID is a W3C trace ID.
type TraceID [16]byte

// String returns the 32 lowercase hex characters of t.
func (t TraceID) String() string { return hex.EncodeToString(t[:]) }

// IsValid reports whether t is not all zeros.
func (t TraceID) IsValid() bool { return t != TraceID{} }

// SpanID is a W3C parent ID, the ID of one span.
type SpanID [8]byte

// String returns the 16 lowercase hex characters of s.
func (s SpanID) String() string { return hex.EncodeToString(s[:]) }

// IsValid reports whether s is not all zeros.
func (s SpanID) IsValid() bool { return s != SpanID{} }

// newSpanID returns a random span ID that is not all zeros. Span IDs need
// to be unique within a trace, not secret, so the runtime's per-thread
// generator is enough.
func newSpanID() SpanID {
	for {
		v := rand.Uint64()
		if v != 0 {
			var s SpanID
			for i := range s {
				s[i] = byte(v >> (56 - 8*i))
			}
			return s
		}
	}
}

// SpanContext is what one hop passes the next: the trace, the span the
// next hop's spans are children of, the trace flags and the tracestate.
type SpanContext struct {
	TraceID TraceID
	SpanID  SpanID
	Flags   byte
	// State is a valid tracestate in its normal form (see
	// ParseTracestate), or "".
	State string
}

// IsValid reports whether both IDs are set.
func (sc SpanContext) IsValid() bool { return sc.TraceID.IsValid() && sc.SpanID.IsValid() }

// Sampled reports whether the sampled flag is set.
func (sc SpanContext) Sampled() bool { return sc.Flags&FlagSampled != 0 }

// Traceparent returns sc as a version 00 traceparent header value, or ""
// when sc is not valid.
func (sc SpanContext) Traceparent() string {
	if !sc.IsValid() {
		return ""
	}
	var b [55]byte
	b[0], b[1], b[2] = '0', '0', '-'
	hex.Encode(b[3:35], sc.TraceID[:])
	b[35] = '-'
	hex.Encode(b[36:52], sc.SpanID[:])
	b[52] = '-'
	hex.Encode(b[53:55], []byte{sc.Flags})
	return string(b[:])
}

// ParseTraceparent parses a traceparent header value under the rules of
// logging.ParseTraceparent: version 00 exactly, a later version when its
// first 55 characters have the version 00 layout, never version ff,
// uppercase hex or all-zero IDs. For a later version only the flags
// version 00 defines (sampled) are kept.
func ParseTraceparent(v string) (SpanContext, bool) {
	if _, ok := logging.ParseTraceparent(v); !ok {
		return SpanContext{}, false
	}
	var sc SpanContext
	// The layout is checked, so the decoding cannot fail.
	hex.Decode(sc.TraceID[:], []byte(v[3:35]))
	hex.Decode(sc.SpanID[:], []byte(v[36:52]))
	var f [1]byte
	hex.Decode(f[:], []byte(v[53:55]))
	sc.Flags = f[0]
	if v[:2] != "00" {
		sc.Flags &= FlagSampled
	}
	return sc, true
}

// Limits on tracestate (W3C Trace Context, section 3.3).
const (
	MaxTracestateMembers = 32
	// MaxTracestateBytes is the length past which a tracestate is cut
	// down before it is passed on: members longer than
	// maxTracestateMember go first, then members from the right.
	MaxTracestateBytes  = 512
	maxTracestateMember = 128
)

// ParseTracestate validates the tracestate header fields of one request
// (several fields are one list, joined with commas) and returns the list
// in normal form: members joined by "," with the optional whitespace and
// empty members removed, cut to MaxTracestateBytes as the specification
// suggests. A list with a malformed member, a repeated key or more than
// MaxTracestateMembers members is discarded whole: ok is false. No fields,
// or only empty members, give "" and true.
func ParseTracestate(fields []string) (string, bool) {
	var members []string
	for _, f := range fields {
		for m := range strings.SplitSeq(f, ",") {
			m = strings.Trim(m, " \t")
			if m == "" {
				continue
			}
			if len(members) == MaxTracestateMembers {
				return "", false
			}
			key, value, ok := strings.Cut(m, "=")
			if !ok || !validKey(key) || !validValue(value) {
				return "", false
			}
			for _, prev := range members {
				if strings.HasPrefix(prev, key) && prev[len(key)] == '=' {
					return "", false
				}
			}
			members = append(members, m)
		}
	}
	return joinWithin(members), true
}

// joinWithin joins members with commas, first leaving out members longer
// than maxTracestateMember and then members from the right until the
// result fits in MaxTracestateBytes.
func joinWithin(members []string) string {
	size := func(ms []string) int {
		n := 0
		for i, m := range ms {
			if i > 0 {
				n++
			}
			n += len(m)
		}
		return n
	}
	if size(members) > MaxTracestateBytes {
		kept := members[:0:0]
		for _, m := range members {
			if len(m) <= maxTracestateMember {
				kept = append(kept, m)
			}
		}
		members = kept
		for size(members) > MaxTracestateBytes {
			members = members[:len(members)-1]
		}
	}
	return strings.Join(members, ",")
}

// validKey reports whether k is a tracestate key: a simple key, or a
// multi-tenant key tenant@system.
func validKey(k string) bool {
	tenant, system, multi := strings.Cut(k, "@")
	if !multi {
		return len(k) >= 1 && len(k) <= 256 && lcalpha(k[0]) && keyChars(k[1:])
	}
	return len(tenant) >= 1 && len(tenant) <= 241 && (lcalpha(tenant[0]) || digit(tenant[0])) && keyChars(tenant[1:]) &&
		len(system) >= 1 && len(system) <= 14 && lcalpha(system[0]) && keyChars(system[1:])
}

func keyChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !lcalpha(c) && !digit(c) && c != '_' && c != '-' && c != '*' && c != '/' {
			return false
		}
	}
	return true
}

// validValue reports whether v is a tracestate value: 1 to 256 printable
// ASCII characters other than "," and "=", the last not a space.
func validValue(v string) bool {
	if len(v) == 0 || len(v) > 256 || v[len(v)-1] == ' ' {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x20 || c > 0x7e || c == ',' || c == '=' {
			return false
		}
	}
	return true
}

func lcalpha(c byte) bool { return c >= 'a' && c <= 'z' }
func digit(c byte) bool   { return c >= '0' && c <= '9' }
