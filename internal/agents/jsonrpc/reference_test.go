package jsonrpc

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

var integerID = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

type referenceWire struct {
	JSONRPC *string         `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  *string         `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

// decodeReference is Decode as it was before the streaming decoder (#105),
// built on encoding/json and CheckStructure, kept to fuzz the streaming
// decoder against: Decode must accept, refuse and read every body as this
// does.
//
// It parses one message. On failure it returns a JSON-RPC error with the
// code a server should answer with, and the message's ID when it was readable
// (so the error response can carry it).
//
// Member names are matched exactly, as JSON-RPC defines them. A member whose
// name differs from one of them only in case ("Method", "ID") is refused:
// encoding/json would have read it in place of the real member, and a
// case-sensitive upstream would not, so the two would act on different
// messages.
func decodeReference(data []byte) (*Message, json.RawMessage, *Error) {
	data = bytes.Trim(data, " \t\n\r")
	if len(data) == 0 {
		return nil, nil, NewError(CodeParseError, "empty body")
	}
	if !utf8.Valid(data) {
		return nil, nil, NewError(CodeParseError, "body is not valid UTF-8")
	}
	if data[0] == '[' {
		if err := CheckStructure(data); err != nil {
			return nil, nil, NewError(CodeParseError, "invalid JSON: %v", err)
		}
		return nil, nil, NewError(CodeInvalidRequest, "batch requests are not supported: send one JSON-RPC message per HTTP request")
	}
	if err := CheckStructure(data); err != nil {
		return nil, nil, NewError(CodeParseError, "invalid JSON: %v", err)
	}
	if data[0] != '{' {
		return nil, nil, NewError(CodeInvalidRequest, "a message must be a JSON object")
	}
	if err := checkMemberNamesReference(data, referenceMessageMembers); err != nil {
		return nil, nil, err
	}
	var w referenceWire
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, nil, NewError(CodeInvalidRequest, "invalid message: %v", err)
	}
	id, idErr := checkIDReference(w.ID)
	if w.JSONRPC == nil || *w.JSONRPC != Version {
		return nil, id, NewError(CodeInvalidRequest, `"jsonrpc" must be "2.0"`)
	}
	isResponse := w.Result != nil || w.Error != nil
	if w.Method != nil {
		if isResponse {
			return nil, id, NewError(CodeInvalidRequest, "a message cannot have both method and result/error")
		}
		m := &Message{Method: *w.Method, Kind: KindNotification}
		if m.Method == "" || len(m.Method) > MaxMethodBytes {
			return nil, id, NewError(CodeInvalidRequest, "method must be 1 to %d bytes", MaxMethodBytes)
		}
		if w.ID != nil {
			if idErr != nil {
				return nil, nil, idErr
			}
			m.Kind, m.ID = KindRequest, id
		}
		if w.Params != nil {
			if w.Params[0] != '{' {
				return nil, m.ID, NewError(CodeInvalidRequest, "params must be a JSON object")
			}
			m.Params = w.Params
		}
		return m, m.ID, nil
	}
	if !isResponse {
		return nil, id, NewError(CodeInvalidRequest, "a message needs a method, a result or an error")
	}
	if w.Result != nil && w.Error != nil {
		return nil, id, NewError(CodeInvalidRequest, "a response cannot have both result and error")
	}
	m := &Message{Kind: KindResponse}
	switch {
	case w.ID == nil || string(w.ID) == "null":
		// MCP lets an error response omit the id (JSON-RPC uses null) when
		// the request's id could not be read.
		if w.Error == nil {
			return nil, nil, NewError(CodeInvalidRequest, "only an error response may omit the id")
		}
	case idErr != nil:
		return nil, nil, idErr
	default:
		m.ID = id
	}
	if w.Result != nil {
		m.Result = w.Result
		return m, m.ID, nil
	}
	if w.Error[0] == '{' {
		if err := checkMemberNamesReference(w.Error, referenceErrorMembers); err != nil {
			return nil, m.ID, err
		}
	}
	var e struct {
		Code    *int    `json:"code"`
		Message *string `json:"message"`
		Data    any     `json:"data"`
	}
	dec := json.NewDecoder(bytes.NewReader(w.Error))
	dec.UseNumber()
	if err := dec.Decode(&e); err != nil || e.Code == nil || e.Message == nil {
		return nil, m.ID, NewError(CodeInvalidRequest, "error must be an object with an integer code and a message")
	}
	m.Error = &Error{Code: *e.Code, Message: *e.Message, Data: e.Data}
	return m, m.ID, nil
}

// The members of a message and of an error object.
var (
	referenceMessageMembers = []string{"jsonrpc", "id", "method", "params", "result", "error"}
	referenceErrorMembers   = []string{"code", "message", "data"}
)

// checkMemberNamesReference refuses a member of the JSON object obj whose name is not
// one of names but equals one of them with case folded, the way encoding/json
// matches struct fields. obj has passed CheckStructure.
func checkMemberNamesReference(obj []byte, names []string) *Error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(obj, &members); err != nil {
		return NewError(CodeInvalidRequest, "invalid message: %v", err)
	}
	for k := range members {
		for _, n := range names {
			if k != n && strings.EqualFold(k, n) {
				return NewError(CodeInvalidRequest, "member %q is not %q: member names are case-sensitive", k, n)
			}
		}
	}
	return nil
}

// checkIDReference is checkID as it was, with a regular expression.
func checkIDReference(raw json.RawMessage) (json.RawMessage, *Error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) > MaxIDBytes {
		return nil, NewError(CodeInvalidRequest, "id is longer than %d bytes", MaxIDBytes)
	}
	switch {
	case raw[0] == '"':
		return raw, nil
	case integerID.Match(raw):
		return raw, nil
	case string(raw) == "null":
		return nil, NewError(CodeInvalidRequest, "id must not be null")
	default:
		return nil, NewError(CodeInvalidRequest, "id must be a string or an integer")
	}
}
