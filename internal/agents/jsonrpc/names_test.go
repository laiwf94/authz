package jsonrpc

import "testing"

// A member whose name matches a JSON-RPC member only with case folded was
// read in place of the real one by encoding/json; it is now refused, so the
// gateway and a case-sensitive upstream can never read different methods,
// ids or params from one body.
func TestMemberNamesAreCaseSensitive(t *testing.T) {
	refused := []struct{ in, id string }{
		{`{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}`, ""},
		{`{"jsonrpc":"2.0","id":1,"METHOD":"tools/call"}`, ""},
		{`{"jsonrpc":"2.0","id":1,"method":"x","\u0050arams":{"a":1}}`, ""},
		{`{"JSONRPC":"2.0","id":1,"method":"x"}`, ""},
		{`{"jsonrpc":"2.0","Id":7,"id":1,"method":"x"}`, ""},
		{`{"jsonrpc":"2.0","id":1,"Result":{}}`, ""},
		{`{"jsonrpc":"2.0","id":1,"ERROR":{"code":1,"message":"m"}}`, ""},
		// U+017F LATIN SMALL LETTER LONG S folds to "s".
		{"{\"j\u017fonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}", ""},
		{`{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"m","Code":2}}`, "3"},
		{`{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"m","MESSAGE":"n"}}`, "3"},
		{`{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"m","Data":{}}}`, "3"},
	}
	for _, c := range refused {
		m, id, err := Decode([]byte(c.in))
		if err == nil {
			t.Errorf("%s: accepted as %+v", c.in, m)
			continue
		}
		if err.Code != CodeInvalidRequest || string(id) != c.id {
			t.Errorf("%s: got code %d id %q, want %d %q (%s)", c.in, err.Code, id, CodeInvalidRequest, c.id, err.Message)
		}
	}
	accepted := []string{
		`{"jsonrpc":"2.0","id":1,"method":"x","methods":1,"Params2":{}}`,
		`{"jsonrpc":"2.0","id":1,"\u006dethod":"x"}`,
		`{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"m","detail":"d"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"Name":1,"name":2}}`,
	}
	for _, s := range accepted {
		if _, _, err := Decode([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// Only JSON's own whitespace may surround the message: anything else
// bytes.TrimSpace removed (vertical tab, form feed, NEL, no-break space) is
// refused, as every JSON parser behind the gateway would refuse it.
func TestOnlyJSONWhitespaceAroundTheBody(t *testing.T) {
	msg := `{"jsonrpc":"2.0","id":1,"method":"x"}`
	if m, _, err := Decode([]byte(" \t\r\n" + msg + "\n\r\t ")); err != nil || m.Method != "x" {
		t.Fatalf("JSON whitespace: %+v %v", m, err)
	}
	for _, ws := range []string{"\v", "\f", "\u0085", "\u00a0", "\u2028", "\u3000"} {
		for _, in := range []string{ws + msg, msg + ws} {
			if _, _, err := Decode([]byte(in)); err == nil || err.Code != CodeParseError {
				t.Errorf("%q: got %v, want a parse error", in, err)
			}
		}
	}
	if _, _, err := Decode([]byte(" \t\n\r ")); err == nil || err.Code != CodeParseError {
		t.Fatalf("blank body: %v", err)
	}
}
