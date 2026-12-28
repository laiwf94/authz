package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// The decoder below reads a message in one pass over its bytes. It checks
// the whole body (the JSON grammar, the depth limit, duplicate keys at every
// level) and, at the top level, keeps where the id, method, params, result
// and error are, without building a value for any of them: params, result
// and an id stay slices of the body. It holds its working state in a pooled
// scanner, so a request costs a Message and nothing else when the body is
// owned (DecodeOwned), and one buffer more when it is copied (Decode).
//
// It reads exactly what the encoding/json decoder it replaces read: the same
// bodies are accepted, refused with the same code and id, and give the same
// message. FuzzDecodeMatchesReference holds it to that.

// smallObject is how many keys an object may have before its duplicate check
// moves from comparing every pair to a map.
const smallObject = 16

type objFrame struct {
	keys    int // index of the object's first key in scanner.keys
	scratch int // length of scanner.scratch when the object opened
	set     map[string]struct{}
}

type scanner struct {
	data    []byte
	pos     int
	keys    [][]byte // the keys of every open object, outermost first
	frames  []objFrame
	scratch []byte // unescaped keys that held an escape
	whole   string // DecodeValue's copy of data
	err     error
}

var scanners = sync.Pool{New: func() any {
	return &scanner{keys: make([][]byte, 0, 32), frames: make([]objFrame, 0, 8), scratch: make([]byte, 0, 256)}
}}

func getScanner(data []byte) *scanner {
	s := scanners.Get().(*scanner)
	s.data, s.pos, s.err = data, 0, nil
	return s
}

// reusable reports whether s is small enough to go back to the pool; one
// grown for an unusual body is left to the garbage collector.
func reusable(s *scanner) bool {
	return cap(s.keys) <= 1024 && cap(s.frames) <= MaxDepth && cap(s.scratch) <= 1<<16
}

func putScanner(s *scanner) {
	if !reusable(s) {
		return
	}
	clear(s.keys[:cap(s.keys)])
	clear(s.frames[:cap(s.frames)])
	s.data, s.keys, s.frames, s.scratch = nil, s.keys[:0], s.frames[:0], s.scratch[:0]
	scanners.Put(s)
}

func (s *scanner) fail(format string, args ...any) bool {
	if s.err == nil {
		s.err = fmt.Errorf(format, args...)
	}
	return false
}

func (s *scanner) failAt(what string) bool {
	if s.pos >= len(s.data) {
		return s.fail("unexpected end of JSON input")
	}
	return s.fail("invalid character %q %s at offset %d", s.data[s.pos], what, s.pos)
}

func (s *scanner) skipSpace() {
	for s.pos < len(s.data) {
		switch s.data[s.pos] {
		case ' ', '\t', '\n', '\r':
			s.pos++
		default:
			return
		}
	}
}

// value checks one value starting at s.pos (no leading space) with depth
// containers already open around it.
func (s *scanner) value(depth int) bool {
	if s.pos >= len(s.data) {
		return s.failAt("")
	}
	switch c := s.data[s.pos]; {
	case c == '{':
		return s.object(depth+1, nil)
	case c == '[':
		return s.array(depth + 1)
	case c == '"':
		_, _, ok := s.str()
		return ok
	case c == '-' || '0' <= c && c <= '9':
		return s.number()
	case c == 't':
		return s.literal("true")
	case c == 'f':
		return s.literal("false")
	case c == 'n':
		return s.literal("null")
	default:
		return s.failAt("looking for beginning of value")
	}
}

func (s *scanner) literal(lit string) bool {
	for i := 0; i < len(lit); i++ {
		if s.pos >= len(s.data) || s.data[s.pos] != lit[i] {
			return s.failAt("in literal " + lit)
		}
		s.pos++
	}
	return true
}

func (s *scanner) digits() bool {
	start := s.pos
	for s.pos < len(s.data) && '0' <= s.data[s.pos] && s.data[s.pos] <= '9' {
		s.pos++
	}
	if s.pos == start {
		return s.failAt("in numeric literal")
	}
	return true
}

func (s *scanner) number() bool {
	if s.data[s.pos] == '-' {
		s.pos++
	}
	if s.pos < len(s.data) && s.data[s.pos] == '0' {
		s.pos++
	} else if !s.digits() {
		return false
	}
	if s.pos < len(s.data) && s.data[s.pos] == '.' {
		s.pos++
		if !s.digits() {
			return false
		}
	}
	if s.pos < len(s.data) && (s.data[s.pos] == 'e' || s.data[s.pos] == 'E') {
		s.pos++
		if s.pos < len(s.data) && (s.data[s.pos] == '+' || s.data[s.pos] == '-') {
			s.pos++
		}
		if !s.digits() {
			return false
		}
	}
	return true
}

// str checks the string at s.pos and returns its contents without the quotes
// and whether they hold an escape. The body was checked as UTF-8 already.
func (s *scanner) str() (raw []byte, escaped, ok bool) {
	s.pos++ // the opening quote
	start := s.pos
	for s.pos < len(s.data) {
		switch c := s.data[s.pos]; {
		case c == '"':
			raw = s.data[start:s.pos]
			s.pos++
			return raw, escaped, true
		case c == '\\':
			escaped = true
			s.pos++
			if s.pos >= len(s.data) {
				return nil, false, s.failAt("")
			}
			switch s.data[s.pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				s.pos++
			case 'u':
				s.pos++
				for i := 0; i < 4; i++ {
					if s.pos >= len(s.data) || hexVal(s.data[s.pos]) < 0 {
						return nil, false, s.failAt("in \\u hexadecimal character escape")
					}
					s.pos++
				}
			default:
				return nil, false, s.failAt("in string escape code")
			}
		case c < 0x20:
			return nil, false, s.failAt("in string literal")
		default:
			s.pos++
		}
	}
	return nil, false, s.failAt("")
}

func (s *scanner) array(depth int) bool {
	if depth > MaxDepth {
		return s.fail("nested deeper than %d levels", MaxDepth)
	}
	s.pos++
	s.skipSpace()
	if s.pos < len(s.data) && s.data[s.pos] == ']' {
		s.pos++
		return true
	}
	for {
		if !s.value(depth) {
			return false
		}
		s.skipSpace()
		if s.pos >= len(s.data) {
			return s.failAt("")
		}
		switch s.data[s.pos] {
		case ',':
			s.pos++
			s.skipSpace()
		case ']':
			s.pos++
			return true
		default:
			return s.failAt("after array element")
		}
	}
}

// member is called for each member of the top-level object, with the key
// (unescaped) and the value's bytes.
type member func(key, val []byte) bool

// object checks the object at s.pos, refusing a key that appears twice (as
// encoding/json reads keys: escapes resolved). When each is set it is called
// for every member.
func (s *scanner) object(depth int, each member) bool {
	if depth > MaxDepth {
		return s.fail("nested deeper than %d levels", MaxDepth)
	}
	s.frames = append(s.frames, objFrame{keys: len(s.keys), scratch: len(s.scratch)})
	ok := s.members(depth, each)
	f := &s.frames[len(s.frames)-1]
	clear(s.keys[f.keys:])
	s.keys, s.scratch = s.keys[:f.keys], s.scratch[:f.scratch]
	*f = objFrame{}
	s.frames = s.frames[:len(s.frames)-1]
	return ok
}

func (s *scanner) members(depth int, each member) bool {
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
		if escaped {
			n := len(s.scratch)
			s.scratch = appendUnquoted(s.scratch, raw)
			key = s.scratch[n:len(s.scratch):len(s.scratch)]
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
		start := s.pos
		if !s.value(depth) {
			return false
		}
		if each != nil && !each(key, s.data[start:s.pos]) {
			return false
		}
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

// addKey records key in the innermost open object, refusing a repeat.
func (s *scanner) addKey(key []byte) bool {
	f := &s.frames[len(s.frames)-1]
	if f.set != nil {
		if _, dup := f.set[string(key)]; dup {
			return s.duplicate(key)
		}
		f.set[string(key)] = struct{}{}
		return true
	}
	seen := s.keys[f.keys:]
	for _, k := range seen {
		if bytes.Equal(k, key) {
			return s.duplicate(key)
		}
	}
	if len(seen) < smallObject {
		s.keys = append(s.keys, key)
		return true
	}
	f.set = make(map[string]struct{}, 2*smallObject)
	for _, k := range seen {
		f.set[string(k)] = struct{}{}
	}
	f.set[string(key)] = struct{}{}
	return true
}

func (s *scanner) duplicate(key []byte) bool {
	if s.err == nil {
		s.err = fmt.Errorf("%w %q", ErrDuplicateKey, key)
	}
	return false
}

func hexVal(c byte) rune {
	switch {
	case '0' <= c && c <= '9':
		return rune(c - '0')
	case 'a' <= c && c <= 'f':
		return rune(c - 'a' + 10)
	case 'A' <= c && c <= 'F':
		return rune(c - 'A' + 10)
	}
	return -1
}

// u4 reads the four hex digits after "\u" at b[0:6], or returns -1.
func u4(b []byte) rune {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return -1
	}
	var r rune
	for _, c := range b[2:6] {
		v := hexVal(c)
		if v < 0 {
			return -1
		}
		r = r<<4 | v
	}
	return r
}

// appendUnquoted appends the contents of a checked JSON string (without its
// quotes) with escapes resolved as encoding/json resolves them: a surrogate
// that is not half of a valid pair becomes U+FFFD.
func appendUnquoted(dst, raw []byte) []byte {
	for i := 0; i < len(raw); {
		c := raw[i]
		if c != '\\' {
			dst = append(dst, c)
			i++
			continue
		}
		switch raw[i+1] {
		case 'b':
			dst = append(dst, '\b')
		case 'f':
			dst = append(dst, '\f')
		case 'n':
			dst = append(dst, '\n')
		case 'r':
			dst = append(dst, '\r')
		case 't':
			dst = append(dst, '\t')
		case 'u':
			r := u4(raw[i:])
			i += 6
			if utf16.IsSurrogate(r) {
				if dec := utf16.DecodeRune(r, u4(raw[i:])); dec != unicode.ReplacementChar {
					r = dec
					i += 6
				} else {
					r = unicode.ReplacementChar
				}
			}
			dst = utf8.AppendRune(dst, r)
			continue
		default: // '"', '\\', '/'
			dst = append(dst, raw[i+1])
		}
		i += 2
	}
	return dst
}

// knownMethods are the method names a gateway sees most, so that reading
// one costs no allocation.
var knownMethods = func() map[string]string {
	m := map[string]string{}
	for _, s := range []string{
		"initialize", "ping", "tools/list", "tools/call", "resources/list", "resources/read",
		"resources/templates/list", "resources/subscribe", "resources/unsubscribe",
		"prompts/list", "prompts/get", "completion/complete", "logging/setLevel",
		"sampling/createMessage", "elicitation/create", "roots/list",
		"tasks/get", "tasks/list", "tasks/cancel", "tasks/result",
		"notifications/initialized", "notifications/cancelled", "notifications/progress",
		"notifications/message", "notifications/tools/list_changed",
		"notifications/resources/list_changed", "notifications/resources/updated",
		"notifications/prompts/list_changed", "notifications/roots/list_changed",
	} {
		m[s] = s
	}
	return m
}()

// fields is what one pass over a message finds at its top level. A nil
// slice is a member that is absent.
type fields struct {
	jsonrpc, id, method, params, result, err []byte
	// badMember is set when "jsonrpc" or "method" is not a string or null,
	// or when a member's name is a JSON-RPC member's with case folded:
	// encoding/json refused the first and misread the second.
	badMember string
}

var (
	memberJSONRPC = []byte("jsonrpc")
	memberID      = []byte("id")
	memberMethod  = []byte("method")
	memberParams  = []byte("params")
	memberResult  = []byte("result")
	memberError   = []byte("error")
	memberCode    = []byte("code")
	memberMessage = []byte("message")
	memberData    = []byte("data")
	messageNames  = [][]byte{memberJSONRPC, memberID, memberMethod, memberParams, memberResult, memberError}
	errorNames    = [][]byte{memberCode, memberMessage, memberData}
)

// foldedName reports the member of names that key equals only with case
// folded (as encoding/json matches field names), or nil.
func foldedName(key []byte, names [][]byte) []byte {
	for _, n := range names {
		if bytes.EqualFold(key, n) && !bytes.Equal(key, n) {
			return n
		}
	}
	return nil
}

func isStringOrNull(v []byte) bool { return v[0] == '"' || v[0] == 'n' }

// scanMessage checks data (trimmed, non-empty, valid UTF-8) and returns the
// members of its top-level object; isObject is false when data is another
// kind of value.
func scanMessage(data []byte) (f fields, isObject bool, err error) {
	s := getScanner(data)
	defer putScanner(s)
	ok := false
	if data[0] == '{' {
		isObject = true
		ok = s.object(1, func(key, val []byte) bool {
			switch {
			case bytes.Equal(key, memberJSONRPC):
				f.jsonrpc = val
				if !isStringOrNull(val) && f.badMember == "" {
					f.badMember = `"jsonrpc" must be a string`
				}
			case bytes.Equal(key, memberID):
				f.id = val
			case bytes.Equal(key, memberMethod):
				f.method = val
				if !isStringOrNull(val) && f.badMember == "" {
					f.badMember = `"method" must be a string`
				}
			case bytes.Equal(key, memberParams):
				f.params = val
			case bytes.Equal(key, memberResult):
				f.result = val
			case bytes.Equal(key, memberError):
				f.err = val
			default:
				if n := foldedName(key, messageNames); n != nil && f.badMember == "" {
					f.badMember = fmt.Sprintf("member %q is not %q: member names are case-sensitive", key, n)
				}
			}
			return true
		})
	} else {
		ok = s.value(0)
	}
	if ok {
		s.skipSpace()
		if s.pos < len(data) {
			ok = s.fail("unexpected data after the JSON value at offset %d", s.pos)
		}
	}
	if !ok {
		return fields{}, isObject, s.err
	}
	return f, isObject, nil
}

// stringValue returns a checked JSON string's contents with escapes resolved.
// It allocates only when there is an escape.
func stringValue(v []byte) []byte {
	raw := v[1 : len(v)-1]
	if bytes.IndexByte(raw, '\\') < 0 {
		return raw
	}
	return appendUnquoted(make([]byte, 0, len(raw)), raw)
}

// Decode parses one message. On failure it returns a JSON-RPC error with the
// code a server should answer with, and the message's ID when it was readable
// (so the error response can carry it). The message's ID, Params and Result
// are copies: data may be reused once Decode returns.
//
// Member names are matched exactly, as JSON-RPC defines them. A member whose
// name differs from one of them only in case ("Method", "ID") is refused, so
// a case-insensitive reader (encoding/json) and a case-sensitive one never
// act on different messages.
func Decode(data []byte) (*Message, json.RawMessage, *Error) {
	m, id, err := DecodeOwned(data)
	if m != nil {
		n := len(m.ID) + len(m.Params) + len(m.Result)
		buf := make([]byte, 0, n)
		m.ID, buf = clip(buf, m.ID)
		m.Params, buf = clip(buf, m.Params)
		m.Result, _ = clip(buf, m.Result)
		return m, m.ID, nil
	}
	if id != nil {
		id = bytes.Clone(id)
	}
	return nil, id, err
}

// clip appends v to buf and returns the copy, keeping nil as nil.
func clip(buf, v []byte) (json.RawMessage, []byte) {
	if v == nil {
		return nil, buf
	}
	n := len(buf)
	buf = append(buf, v...)
	return buf[n:len(buf):len(buf)], buf
}

// DecodeOwned is Decode without the copies: the message's ID, Params and
// Result, and the returned ID, are slices of data, so data must not change
// while they are in use. It is for a body read for this one message.
func DecodeOwned(data []byte) (*Message, json.RawMessage, *Error) {
	data = trimSpace(data)
	if len(data) == 0 {
		return nil, nil, NewError(CodeParseError, "empty body")
	}
	if !utf8.Valid(data) {
		return nil, nil, NewError(CodeParseError, "body is not valid UTF-8")
	}
	w, isObject, err := scanMessage(data)
	if err != nil {
		return nil, nil, NewError(CodeParseError, "invalid JSON: %v", err)
	}
	if data[0] == '[' {
		return nil, nil, NewError(CodeInvalidRequest, "batch requests are not supported: send one JSON-RPC message per HTTP request")
	}
	if !isObject {
		return nil, nil, NewError(CodeInvalidRequest, "a message must be a JSON object")
	}
	if w.badMember != "" {
		return nil, nil, NewError(CodeInvalidRequest, "invalid message: %s", w.badMember)
	}
	// "null" is how encoding/json read an absent jsonrpc or method.
	if w.jsonrpc != nil && w.jsonrpc[0] == 'n' {
		w.jsonrpc = nil
	}
	if w.method != nil && w.method[0] == 'n' {
		w.method = nil
	}
	id, idErr := checkID(w.id)
	if w.jsonrpc == nil || string(stringValue(w.jsonrpc)) != Version {
		return nil, id, NewError(CodeInvalidRequest, `"jsonrpc" must be "2.0"`)
	}
	isResponse := w.result != nil || w.err != nil
	if w.method != nil {
		if isResponse {
			return nil, id, NewError(CodeInvalidRequest, "a message cannot have both method and result/error")
		}
		method := stringValue(w.method)
		m := &Message{Kind: KindNotification}
		if len(method) == 0 || len(method) > MaxMethodBytes {
			return nil, id, NewError(CodeInvalidRequest, "method must be 1 to %d bytes", MaxMethodBytes)
		}
		if known, ok := knownMethods[string(method)]; ok {
			m.Method = known
		} else {
			m.Method = string(method)
		}
		if w.id != nil {
			if idErr != nil {
				return nil, nil, idErr
			}
			m.Kind, m.ID = KindRequest, id
		}
		if w.params != nil {
			if w.params[0] != '{' {
				return nil, m.ID, NewError(CodeInvalidRequest, "params must be a JSON object")
			}
			m.Params = w.params
		}
		return m, m.ID, nil
	}
	if !isResponse {
		return nil, id, NewError(CodeInvalidRequest, "a message needs a method, a result or an error")
	}
	if w.result != nil && w.err != nil {
		return nil, id, NewError(CodeInvalidRequest, "a response cannot have both result and error")
	}
	m := &Message{Kind: KindResponse}
	switch {
	case w.id == nil || string(w.id) == "null":
		// MCP lets an error response omit the id (JSON-RPC uses null) when
		// the request's id could not be read.
		if w.err == nil {
			return nil, nil, NewError(CodeInvalidRequest, "only an error response may omit the id")
		}
	case idErr != nil:
		return nil, nil, idErr
	default:
		m.ID = id
	}
	if w.result != nil {
		m.Result = w.result
		return m, m.ID, nil
	}
	e, rpcErr := decodeErrorObject(w.err)
	if rpcErr != nil {
		return nil, m.ID, rpcErr
	}
	m.Error = e
	return m, m.ID, nil
}

var errBadErrorObject = errors.New("error must be an object with an integer code and a message")

// decodeErrorObject reads a response's checked error member: an object with
// an integer code and a string message, and any data.
func decodeErrorObject(v []byte) (*Error, *Error) {
	bad := NewError(CodeInvalidRequest, "%v", errBadErrorObject)
	if v[0] != '{' {
		return nil, bad
	}
	var code, message, data []byte
	var folded *Error
	s := getScanner(v)
	s.object(1, func(key, val []byte) bool {
		switch {
		case bytes.Equal(key, memberCode):
			code = val
		case bytes.Equal(key, memberMessage):
			message = val
		case bytes.Equal(key, memberData):
			data = val
		default:
			if n := foldedName(key, errorNames); n != nil && folded == nil {
				folded = NewError(CodeInvalidRequest, "member %q is not %q: member names are case-sensitive", key, n)
			}
		}
		return true
	})
	putScanner(s)
	if folded != nil {
		return nil, folded
	}
	if code == nil || message == nil || code[0] == 'n' || message[0] == 'n' {
		return nil, bad
	}
	// encoding/json read code into an int, so a fraction or an exponent
	// ("1.0", "1e2") or a value out of range was refused.
	if code[0] != '-' && (code[0] < '0' || code[0] > '9') {
		return nil, bad
	}
	n, err := strconv.ParseInt(string(code), 10, strconv.IntSize)
	if err != nil || message[0] != '"' {
		return nil, bad
	}
	e := &Error{Code: int(n), Message: string(stringValue(message))}
	if data != nil && data[0] != 'n' {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&e.Data); err != nil {
			return nil, bad
		}
	}
	return e, nil
}

// trimSpace removes the whitespace JSON allows around a value (space, tab,
// line feed and carriage return) and no other.
func trimSpace(b []byte) []byte {
	return bytes.Trim(b, " \t\n\r")
}
