// Package jsonrpc decodes and encodes JSON-RPC 2.0 messages as MCP uses them.
//
// MCP narrows JSON-RPC 2.0: request IDs are strings or integers and never
// null, params are objects, and since revision 2025-06-18 a message is never a
// batch. Decode enforces all of that, plus rules a gateway needs so that it and
// the servers behind it read the same message the same way: the body must be
// valid UTF-8, hold exactly one JSON value, nest at most MaxDepth levels and
// repeat no object key.
package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Version is the only accepted value of the "jsonrpc" member.
const Version = "2.0"

// Standard JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// Decoding limits.
const (
	MaxDepth       = 64
	MaxMethodBytes = 256
	MaxIDBytes     = 256
)

// Kind says what a decoded message is.
type Kind int

// Message kinds.
const (
	KindRequest Kind = iota + 1
	KindNotification
	KindResponse
)

// Message is one decoded JSON-RPC message.
type Message struct {
	Kind   Kind
	ID     json.RawMessage // request and response only; the exact bytes received
	Method string          // request and notification only
	Params json.RawMessage // nil when absent; otherwise a JSON object
	Result json.RawMessage // response only
	Error  *Error          // response only
}

// Error is a JSON-RPC error object. It is also a Go error.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *Error) Error() string { return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message) }

// NewError builds an error object.
func NewError(code int, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// WithData returns a copy of e carrying data.
func (e *Error) WithData(data any) *Error {
	c := *e
	c.Data = data
	return &c
}

// Response is an outgoing response. Exactly one of Result and Error is set.
// ID is omitted when the request's ID could not be read.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Request is an outgoing request or, without ID, notification.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  any             `json:"params,omitempty"`
}

// ResultResponse builds a success response.
func ResultResponse(id json.RawMessage, result any) Response {
	return Response{JSONRPC: Version, ID: id, Result: result}
}

// ErrorResponse builds an error response.
func ErrorResponse(id json.RawMessage, err *Error) Response {
	return Response{JSONRPC: Version, ID: id, Error: err}
}

// checkID validates a request ID: a string or an integer, never null.
func checkID(raw json.RawMessage) (json.RawMessage, *Error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) > MaxIDBytes {
		return nil, NewError(CodeInvalidRequest, "id is longer than %d bytes", MaxIDBytes)
	}
	switch {
	case raw[0] == '"':
		return raw, nil
	case isInteger(raw):
		return raw, nil
	case string(raw) == "null":
		return nil, NewError(CodeInvalidRequest, "id must not be null")
	default:
		return nil, NewError(CodeInvalidRequest, "id must be a string or an integer")
	}
}

// isInteger reports whether a checked JSON value is an integer literal: a
// number without a fraction or an exponent.
func isInteger(v []byte) bool {
	if v[0] != '-' && (v[0] < '0' || v[0] > '9') {
		return false
	}
	return !bytes.ContainsAny(v, ".eE")
}

// ErrDuplicateKey reports an object key that appears twice.
var ErrDuplicateKey = errors.New("duplicate object key")

// CheckStructure verifies that data is exactly one well-formed JSON value,
// nested at most MaxDepth deep, with no repeated key in any object.
//
// Duplicate keys matter at a security boundary: parsers disagree on which
// copy wins, so a gateway and an upstream could otherwise validate and
// execute different arguments.
func CheckStructure(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		obj     bool
		keyNext bool
		keys    map[string]struct{}
	}
	var stack []frame
	done := false
	valueDone := func() {
		if n := len(stack); n > 0 {
			if stack[n-1].obj {
				stack[n-1].keyNext = true
			}
		} else {
			done = true
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if !done {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		if err != nil {
			return err
		}
		if done {
			return errors.New("unexpected data after the JSON value")
		}
		if n := len(stack); n > 0 && stack[n-1].obj && stack[n-1].keyNext {
			if tok == json.Delim('}') {
				stack = stack[:n-1]
				valueDone()
				continue
			}
			k, _ := tok.(string)
			if _, dup := stack[n-1].keys[k]; dup {
				return fmt.Errorf("%w %q", ErrDuplicateKey, k)
			}
			stack[n-1].keys[k] = struct{}{}
			stack[n-1].keyNext = false
			continue
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			if len(stack) >= MaxDepth {
				return fmt.Errorf("nested deeper than %d levels", MaxDepth)
			}
			obj := tok == json.Delim('{')
			f := frame{obj: obj, keyNext: obj}
			if obj {
				f.keys = map[string]struct{}{}
			}
			stack = append(stack, f)
		case json.Delim(']'), json.Delim('}'):
			stack = stack[:len(stack)-1]
			valueDone()
		default:
			valueDone()
		}
	}
}

// Marshal encodes v without HTML escaping, so hashes and previews of
// arguments read naturally.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// DecodeValue parses one JSON value, keeping numbers as json.Number so that
// re-encoding reproduces them exactly.
func DecodeValue(data []byte) (any, error) {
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

// Canonical re-encodes a decoded value deterministically: object keys sorted,
// numbers as received, no insignificant whitespace. Equal values give equal
// bytes, which is what argument hashes need.
func Canonical(v any) ([]byte, error) { return Marshal(v) }
