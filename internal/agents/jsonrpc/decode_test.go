package jsonrpc

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// decodeSeeds are bodies at the edges of what Decode reads: every case of
// TestDecodeKinds and TestDecodeRejects is in the fuzz corpus as well.
var decodeSeeds = []string{
	`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":[1,2],"b":{"c":null}}}}`,
	`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	`{"jsonrpc":"2.0","id":"x","result":{"tools":[]}}`,
	`{"jsonrpc":"2.0","id":null,"error":{"code":1,"message":"m"}}`,
	`{"jsonrpc":"2.0","id":3,"error":{"code":-1,"message":"m","data":{"x":1.50,"y":[true,false,null]}}}`,
	`{"jsonrpc":"2.0","error":{"code":-31000,"message":"who"}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","extra":true}`,
	`{"jsonrpc":"2\u002e0","id":"a\"b","method":"tools\/call","params":{}}`,
	`{"jsonrpc":"2.0","id":1,"\u006dethod":"m\u00e9thode"}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"\ud800":1,"\udc00":2}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"\ud83d\ude00":1,"😀":2}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":{"k":1},"b":{"k":1},"k":{"k":{"k":1}}}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1,"\u0061":2}}`,
	`{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}`,
	`{"jsonrpc":2,"id":1,"method":"x"}`,
	`{"jsonrpc":"2.0","id":1,"method":["x"]}`,
	`{"jsonrpc":null,"id":1,"method":"x"}`,
	`{"jsonrpc":"2.0","id":1,"method":null,"result":{}}`,
	`{"jsonrpc":"2.0","id":1,"result":null}`,
	`{"jsonrpc":"2.0","id":1,"error":null}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":1.0,"message":"m"}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":1e2,"message":"m"}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":-0,"message":"m"}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":9223372036854775808,"message":"m"}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":"1","message":"m"}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":null}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":7}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"m","data":null}}`,
	`{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"m","Code":2}}`,
	`{"jsonrpc":"2.0","id":1,"error":[1]}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1e+5,"b":-0.0e-0,"c":"\b\f\n\r\t\\\/"}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":01}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1.}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":-}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":tru}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":"\x"}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":"\u12g4"}}`,
	"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"params\":{\"a\":\"\x01\"}}",
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":[1,]}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1,}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{,}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a" 1}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x"}x`,
	` {"jsonrpc":"2.0","id":1,"method":"x"} ` + "\n",
	"\v{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}",
	`{"jsonrpc":"2.0","id":` + `"` + strings.Repeat("i", MaxIDBytes) + `","method":"x"}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":` + strings.Repeat(`{"a":`, MaxDepth-1) + `1` + strings.Repeat(`}`, MaxDepth-1) + `}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":` + strings.Repeat(`[`, MaxDepth) + strings.Repeat(`]`, MaxDepth) + `}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{` + manyKeys(40, "k7") + `}}`,
	`{"jsonrpc":"2.0","id":1,"method":"x","params":{` + manyKeys(40, "") + `}}`,
	`[{"jsonrpc":"2.0","id":1,"method":"x"}]`, `[1,`, `"hello"`, `12`, `null`,
	`{}`, `{"a":1,"a":2}`, `{`, ``, "\xff\xfe", `{} {}`,
}

// manyKeys lists n members k0 to k(n-1), then dup again when it is set.
func manyKeys(n int, dup string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%d":%d`, i, i)
	}
	if dup != "" {
		fmt.Fprintf(&b, `,"%s":0`, dup)
	}
	return b.String()
}

// sameDecode fails t unless the streaming decoder and the reference read
// data the same way: both accept it as the same message, or both refuse it
// with the same code and id.
func sameDecode(t *testing.T, data []byte) {
	t.Helper()
	want, wantID, wantErr := decodeReference(data)
	for name, decode := range map[string]func([]byte) (*Message, []byte, *Error){
		"Decode": func(b []byte) (*Message, []byte, *Error) { m, id, err := Decode(b); return m, id, err },
		"DecodeOwned": func(b []byte) (*Message, []byte, *Error) {
			m, id, err := DecodeOwned(b)
			return m, id, err
		},
	} {
		got, gotID, gotErr := decode(bytes.Clone(data))
		if (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("%s(%q): error %v, the reference's %v", name, data, gotErr, wantErr)
		}
		if !bytes.Equal(gotID, wantID) || (gotID == nil) != (wantID == nil) {
			t.Fatalf("%s(%q): id %q, the reference's %q", name, data, gotID, wantID)
		}
		if wantErr != nil {
			if gotErr.Code != wantErr.Code {
				t.Fatalf("%s(%q): code %d (%s), the reference's %d (%s)", name, data, gotErr.Code, gotErr.Message, wantErr.Code, wantErr.Message)
			}
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s(%q):\n got %+v (error %+v)\nwant %+v (error %+v)", name, data, got, got.Error, want, want.Error)
		}
		for _, raw := range [][]byte{got.ID, got.Params, got.Result} {
			if raw != nil && len(raw) == 0 {
				t.Fatalf("%s(%q): an empty member slice", name, data)
			}
		}
	}
}

func TestDecodeMatchesReference(t *testing.T) {
	for _, s := range decodeSeeds {
		sameDecode(t, []byte(s))
	}
	// Every prefix of every seed: each way a body can end early.
	for _, s := range decodeSeeds {
		for i := range len(s) {
			sameDecode(t, []byte(s[:i]))
		}
	}
}

// FuzzDecodeMatchesReference holds the streaming decoder to the encoding/json
// decoder it replaced (decodeReference): the same bodies accepted, the same
// refused with the same code and id, the same message read.
func FuzzDecodeMatchesReference(f *testing.F) {
	for _, s := range decodeSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		sameDecode(t, data)
	})
}

// Decode copies what the message keeps, so the caller may reuse its buffer;
// DecodeOwned keeps slices of it.
func TestDecodeCopiesAndDecodeOwnedBorrows(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":"r-1","method":"tools/call","params":{"name":"x"}}`)
	m, id, err := Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	o, oid, err := DecodeOwned(body)
	if err != nil {
		t.Fatal(err)
	}
	for i := range body {
		body[i] = 'z'
	}
	if string(m.ID) != `"r-1"` || string(id) != `"r-1"` || string(m.Params) != `{"name":"x"}` || m.Method != "tools/call" {
		t.Fatalf("Decode's message changed with the buffer: %+v", m)
	}
	if string(o.ID) == `"r-1"` || string(oid) == `"r-1"` || string(o.Params) == `{"name":"x"}` {
		t.Fatalf("DecodeOwned copied: %+v", o)
	}
	if o.Method != "tools/call" {
		t.Fatalf("method %q changed with the buffer", o.Method)
	}
	// Appending to a copied member must not run into the next one.
	m, _, _ = Decode([]byte(`{"jsonrpc":"2.0","id":7,"method":"x","params":{"a":1}}`))
	_ = append(m.ID, '9')
	if string(m.Params) != `{"a":1}` {
		t.Fatalf("append to ID overwrote params: %s", m.Params)
	}
	r, rid, err := Decode([]byte(`{"jsonrpc":"2.0","id":5,"result":{"ok":true}}`))
	if err != nil || string(r.Result) != `{"ok":true}` || string(rid) != "5" || r.Params != nil {
		t.Fatalf("response: %+v %s %v", r, rid, err)
	}
	// A refused message's id is a copy too.
	bad := []byte(`{"jsonrpc":"1.0","id":"q","method":"x"}`)
	_, bid, rerr := Decode(bad)
	bad[25] = 'z'
	if rerr == nil || string(bid) != `"q"` {
		t.Fatalf("refused id: %s %v", bid, rerr)
	}
}

func TestDecodeDuplicateKeys(t *testing.T) {
	cases := map[string]bool{ // body: refused as a duplicate
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1,"\u0061":2}}`:                                              true,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"\ud800":1,"\udfff":2}}`:                                         true, // both read as U+FFFD
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"\ud83d\ude00":1,"😀":2}}`:                                        true,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"\ud83d\ude00":1,"\ud83d":2}}`:                                   false,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":{"b":1},"c":{"b":1},"b":1}}`:                                 false,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":{"b":1,"b":2}}}`:                                             true,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":[{"k":1},{"k":1,"k":1}]}`:                                         true,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"\u00e9":{"\u00e9":1},"é":2}}`:                                   true,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"\u00e9":{"\u00e9":1},"e":2}}`:                                   false,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{` + manyKeys(17, "k16") + `}}`:                                   true,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{` + manyKeys(17, "k0") + `}}`:                                    true,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{` + manyKeys(300, "k150") + `}}`:                                 true,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{` + manyKeys(300, "") + `}}`:                                     false,
		`{"jsonrpc":"2.0","id":1,"method":"x","params":{"o":{` + manyKeys(20, "") + `},"p":{` + manyKeys(20, "") + `}}}`: false,
	}
	for in, dup := range cases {
		_, _, err := Decode([]byte(in))
		switch {
		case dup && (err == nil || err.Code != CodeParseError || !strings.Contains(err.Message, ErrDuplicateKey.Error())):
			t.Errorf("%.80s: got %v, want a duplicate key", in, err)
		case !dup && err != nil:
			t.Errorf("%.80s: %v", in, err)
		}
		sameDecode(t, []byte(in))
	}
	// The scanner reports the duplicate as ErrDuplicateKey.
	if _, _, err := scanMessage([]byte(`{"a":1,"a":2}`)); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("want ErrDuplicateKey, got %v", err)
	}
}

func TestDecodeErrorObjects(t *testing.T) {
	m, _, err := Decode([]byte(`{"jsonrpc":"2.0","id":3,"error":{"code":-32001,"message":"caf\u00e9","data":{"n":1.50,"l":[1]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := &Error{Code: -32001, Message: "café", Data: map[string]any{"n": jsonNumber("1.50"), "l": []any{jsonNumber("1")}}}
	if !reflect.DeepEqual(m.Error, want) {
		t.Fatalf("got %+v, want %+v", m.Error, want)
	}
	for _, in := range []string{
		`{"jsonrpc":"2.0","id":3,"error":{"code":1.5,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":3,"error":{"code":-9223372036854775809,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":3,"error":{"code":true,"message":"m"}}`,
		`{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":{}}}`,
		`{"jsonrpc":"2.0","id":3,"error":{"message":"m"}}`,
		`{"jsonrpc":"2.0","id":3,"error":"m"}`,
		`{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"m","dAta":1}}`,
	} {
		_, id, err := Decode([]byte(in))
		if err == nil || err.Code != CodeInvalidRequest || string(id) != "3" {
			t.Errorf("%s: got %v id %s", in, err, id)
		}
		sameDecode(t, []byte(in))
	}
}

func TestDecodeKnownMethodsCostNothing(t *testing.T) {
	for name := range knownMethods {
		body := []byte(`{"jsonrpc":"2.0","method":"` + name + `"}`)
		m, _, err := DecodeOwned(body)
		if err != nil || m.Method != name || m.Kind != KindNotification {
			t.Fatalf("%s: %+v %v", name, m, err)
		}
		sameDecode(t, body)
	}
	if raceEnabled {
		return // the pool drops scanners on purpose under the race detector
	}
	body := []byte(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"deploy","arguments":{"env":"prod","replicas":3,"tags":["a","b"]}}}`)
	if n := testing.AllocsPerRun(100, func() { _, _, _ = DecodeOwned(body) }); n > 1 {
		t.Fatalf("DecodeOwned of a tools/call: %.0f allocations, want 1 (the Message)", n)
	}
	if n := testing.AllocsPerRun(100, func() { _, _, _ = Decode(body) }); n > 2 {
		t.Fatalf("Decode of a tools/call: %.0f allocations, want 2 (the Message and its copy)", n)
	}
}

func TestDecodeScannerReuse(t *testing.T) {
	// A pooled scanner must forget the last body's keys: the same keys in
	// the next body are not duplicates.
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"x","params":{"\u0061":{"b":1},` + manyKeys(30, "") + `}}`)
	for range 50 {
		if _, _, err := DecodeOwned(body); err != nil {
			t.Fatal(err)
		}
		if _, _, err := DecodeOwned([]byte(`{"a":1,"a":2}`)); err == nil {
			t.Fatal("duplicate accepted")
		}
	}
	// A scanner grown past the pool's bounds by an unusual body is dropped.
	s := getScanner(nil)
	if !reusable(s) {
		t.Fatal("a fresh scanner is not reusable")
	}
	s.scratch = make([]byte, 0, 1<<17)
	if reusable(s) {
		t.Fatal("a scanner with 128 KiB of scratch is kept")
	}
	s.scratch = s.scratch[:0:256]
	s.keys = make([][]byte, 0, 2048)
	if reusable(s) {
		t.Fatal("a scanner with 2048 key slots is kept")
	}
}

func jsonNumber(s string) any { v, _ := DecodeValue([]byte(s)); return v }

var benchBodies = map[string]string{
	"tools-call": `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"deploy","arguments":{"env":"prod","replicas":3,"tags":["a","b"],"config":{"image":"registry.example/app:1.4.2","timeout_seconds":30,"dry_run":false}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
	"tools-list": `{"jsonrpc":"2.0","id":"r-9","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
	"result-4kb": `{"jsonrpc":"2.0","id":12,"result":{"content":[{"type":"text","text":"` + strings.Repeat("lorem ipsum ", 340) + `"}],"isError":false}}`,
}

// BenchmarkDecode compares the streaming decoder (Decode, DecodeOwned) with
// the encoding/json decoder it replaced (reference).
func BenchmarkDecode(b *testing.B) {
	for _, name := range []string{"tools-call", "tools-list", "result-4kb"} {
		body := []byte(benchBodies[name])
		for _, d := range []struct {
			name string
			fn   func([]byte) (*Message, []byte, *Error)
		}{
			{"reference", func(b []byte) (*Message, []byte, *Error) { m, id, err := decodeReference(b); return m, id, err }},
			{"Decode", func(b []byte) (*Message, []byte, *Error) { m, id, err := Decode(b); return m, id, err }},
			{"DecodeOwned", func(b []byte) (*Message, []byte, *Error) { m, id, err := DecodeOwned(b); return m, id, err }},
		} {
			b.Run(name+"/"+d.name, func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(body)))
				for b.Loop() {
					if _, _, err := d.fn(body); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
