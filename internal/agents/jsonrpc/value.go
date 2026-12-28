package jsonrpc

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"sync"
	"unicode/utf8"
)

// This file holds the hot-path value codec: DecodeValue builds the decoded
// value in one pass of the pooled scanner, and AppendCanonical writes one
// into a caller's buffer without reflection. Each gives exactly what the
// encoding/json path it stands in for gives (decodeValueReference and
// Marshal), which FuzzDecodeValueMatchesReference and
// FuzzAppendCanonicalMatchesMarshal hold them to. Anything outside the
// shapes they know (a body that is not valid UTF-8, a refused body, a Go
// type a decoder never produces) goes to the encoding/json path, so errors
// and unusual values come out as they always did.

// DecodeValue parses one JSON value, keeping numbers as json.Number so that
// re-encoding reproduces them exactly. Objects become map[string]any and
// arrays []any. A duplicate key at any level, nesting deeper than MaxDepth
// or anything after the value is refused.
func DecodeValue(data []byte) (any, error) {
	if v, ok := decodeValueFast(data); ok {
		return v, nil
	}
	return decodeValueReference(data)
}

// decodeValueReference is the encoding/json decoder DecodeValue stands in
// for. It gives DecodeValue's errors, and its values for bodies that are not
// valid UTF-8 (encoding/json replaces each bad byte with U+FFFD).
func decodeValueReference(data []byte) (any, error) {
	if err := CheckStructure(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// decodeValueFast builds the value of a valid UTF-8 body, or reports false
// for any body it does not accept.
func decodeValueFast(data []byte) (any, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	s := getScanner(data)
	defer func() { s.whole = ""; putScanner(s) }()
	// Unescaped strings and keys are slices of one copy of the body.
	s.whole = string(data)
	s.skipSpace()
	v, ok := s.build(0)
	if !ok {
		return nil, false
	}
	s.skipSpace()
	return v, s.pos == len(s.data)
}

// sub is the string just read by str, whose unescaped contents are raw, as
// a slice of s.whole.
func (s *scanner) sub(raw []byte) string {
	end := s.pos - 1 // the closing quote
	return s.whole[end-len(raw) : end]
}

// build reads one value at s.pos with depth containers open around it.
func (s *scanner) build(depth int) (any, bool) {
	if s.pos >= len(s.data) {
		return nil, s.failAt("")
	}
	switch c := s.data[s.pos]; {
	case c == '{':
		return s.buildObject(depth + 1)
	case c == '[':
		return s.buildArray(depth + 1)
	case c == '"':
		raw, escaped, ok := s.str()
		if !ok {
			return nil, false
		}
		if !escaped {
			return s.sub(raw), true
		}
		n := len(s.scratch)
		s.scratch = appendUnquoted(s.scratch, raw)
		str := string(s.scratch[n:])
		s.scratch = s.scratch[:n]
		return str, true
	case c == '-' || '0' <= c && c <= '9':
		start := s.pos
		if !s.number() {
			return nil, false
		}
		return json.Number(s.whole[start:s.pos]), true
	case c == 't':
		return true, s.literal("true")
	case c == 'f':
		return false, s.literal("false")
	case c == 'n':
		return nil, s.literal("null")
	default:
		return nil, s.failAt("looking for beginning of value")
	}
}

func (s *scanner) buildArray(depth int) (any, bool) {
	if depth > MaxDepth {
		return nil, s.fail("nested deeper than %d levels", MaxDepth)
	}
	s.pos++
	s.skipSpace()
	a := []any{}
	if s.pos < len(s.data) && s.data[s.pos] == ']' {
		s.pos++
		return a, true
	}
	for {
		v, ok := s.build(depth)
		if !ok {
			return nil, false
		}
		a = append(a, v)
		s.skipSpace()
		if s.pos >= len(s.data) {
			return nil, s.failAt("")
		}
		switch s.data[s.pos] {
		case ',':
			s.pos++
			s.skipSpace()
		case ']':
			s.pos++
			return a, true
		default:
			return nil, s.failAt("after array element")
		}
	}
}

// buildObject is object with the members kept: the duplicate check is the
// same one, on the same frames.
func (s *scanner) buildObject(depth int) (any, bool) {
	if depth > MaxDepth {
		return nil, s.fail("nested deeper than %d levels", MaxDepth)
	}
	s.frames = append(s.frames, objFrame{keys: len(s.keys), scratch: len(s.scratch)})
	m := map[string]any{}
	ok := s.buildMembers(depth, m)
	f := &s.frames[len(s.frames)-1]
	clear(s.keys[f.keys:])
	s.keys, s.scratch = s.keys[:f.keys], s.scratch[:f.scratch]
	*f = objFrame{}
	s.frames = s.frames[:len(s.frames)-1]
	if !ok {
		return nil, false
	}
	return m, true
}

func (s *scanner) buildMembers(depth int, m map[string]any) bool {
	s.pos++
	s.skipSpace()
	if s.pos < len(s.data) && s.data[s.pos] == '}' {
		s.pos++
		return true
	}
	for {
		if s.pos >= len(s.data) || s.data[s.pos] != '"' {
			return s.failAt("looking for beginning of object key string")
		}
		raw, escaped, ok := s.str()
		if !ok {
			return false
		}
		key := raw
		var name string
		if escaped {
			n := len(s.scratch)
			s.scratch = appendUnquoted(s.scratch, raw)
			key = s.scratch[n:len(s.scratch):len(s.scratch)]
			name = string(key)
		} else {
			name = s.sub(raw)
		}
		if !s.addKey(key) {
			return false
		}
		s.skipSpace()
		if s.pos >= len(s.data) || s.data[s.pos] != ':' {
			return s.failAt("after object key")
		}
		s.pos++
		s.skipSpace()
		v, ok := s.build(depth)
		if !ok {
			return false
		}
		m[name] = v
		s.skipSpace()
		if s.pos >= len(s.data) {
			return s.failAt("")
		}
		switch s.data[s.pos] {
		case ',':
			s.pos++
			s.skipSpace()
		case '}':
			s.pos++
			return true
		default:
			return s.failAt("after object key:value pair")
		}
	}
}

// Canonical re-encodes a decoded value deterministically: object keys sorted,
// numbers as received, no insignificant whitespace. Equal values give equal
// bytes, which is what argument hashes need.
func Canonical(v any) ([]byte, error) { return AppendCanonical(nil, v) }

// maxCanonicalDepth is how deep AppendCanonical walks before it leaves the
// rest to encoding/json, which refuses a value that contains itself.
const maxCanonicalDepth = 1000

// canonState holds the keys of the maps being written, innermost last.
type canonState struct{ keys []string }

var canonStates = sync.Pool{New: func() any { return &canonState{keys: make([]string, 0, 64)} }}

// AppendCanonical appends the canonical encoding of v (what Marshal gives:
// object keys sorted, no HTML escaping, no insignificant whitespace) to dst.
// Values a decoder produces (maps, slices, strings, json.Number, bools and
// nil) are written directly; any other value is encoded by Marshal. On an
// error dst is returned as it was.
func AppendCanonical(dst []byte, v any) ([]byte, error) {
	st := canonStates.Get().(*canonState)
	out, err := st.append(dst, v, 0)
	if cap(st.keys) <= 1024 {
		clear(st.keys[:cap(st.keys)])
		st.keys = st.keys[:0]
		canonStates.Put(st)
	}
	if err != nil {
		return dst, err
	}
	return out, nil
}

func (st *canonState) append(dst []byte, v any, depth int) ([]byte, error) {
	if depth > maxCanonicalDepth {
		return appendMarshal(dst, v)
	}
	switch t := v.(type) {
	case nil:
		return append(dst, "null"...), nil
	case bool:
		return strconv.AppendBool(dst, t), nil
	case string:
		return AppendString(dst, t), nil
	case json.Number:
		if !validNumber(t) {
			return appendMarshal(dst, t)
		}
		return append(dst, t...), nil
	case map[string]any:
		if t == nil {
			return append(dst, "null"...), nil
		}
		base := len(st.keys)
		for k := range t {
			st.keys = append(st.keys, k)
		}
		keys := st.keys[base:]
		slices.Sort(keys)
		dst = append(dst, '{')
		var err error
		for i, k := range keys {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = AppendString(dst, k)
			dst = append(dst, ':')
			if dst, err = st.append(dst, t[k], depth+1); err != nil {
				break
			}
		}
		clear(keys)
		st.keys = st.keys[:base]
		return append(dst, '}'), err
	case []any:
		if t == nil {
			return append(dst, "null"...), nil
		}
		dst = append(dst, '[')
		var err error
		for i, e := range t {
			if i > 0 {
				dst = append(dst, ',')
			}
			if dst, err = st.append(dst, e, depth+1); err != nil {
				break
			}
		}
		return append(dst, ']'), err
	default:
		return appendMarshal(dst, v)
	}
}

func appendMarshal(dst []byte, v any) ([]byte, error) {
	b, err := Marshal(v)
	if err != nil {
		return dst, err
	}
	return append(dst, b...), nil
}

// validNumber reports whether n is a JSON number literal, the check
// encoding/json makes before it writes a json.Number.
func validNumber(n json.Number) bool {
	s := string(n)
	if s == "" {
		return false
	}
	if s[0] == '-' {
		s = s[1:]
	}
	digits := func() bool {
		i := 0
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
		s = s[i:]
		return i > 0
	}
	switch {
	case s == "":
		return false
	case s[0] == '0':
		s = s[1:]
	case !digits():
		return false
	}
	if s != "" && s[0] == '.' {
		s = s[1:]
		if !digits() {
			return false
		}
	}
	if s != "" && (s[0] == 'e' || s[0] == 'E') {
		s = s[1:]
		if s != "" && (s[0] == '+' || s[0] == '-') {
			s = s[1:]
		}
		if !digits() {
			return false
		}
	}
	return s == ""
}

const hexDigits = "0123456789abcdef"

// AppendString appends s as a JSON string the way Marshal writes it: no
// HTML escaping, control characters escaped, each byte of invalid UTF-8 as
// U+FFFD, and U+2028 and U+2029 escaped.
func AppendString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		if b := s[i]; b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch b {
			case '"', '\\':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0xf])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			dst = append(dst, s[start:i]...)
			dst = append(dst, "\uFFFD"...)
			i += size
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			dst = append(dst, s[start:i]...)
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[c&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}
