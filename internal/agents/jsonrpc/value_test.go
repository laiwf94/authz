package jsonrpc

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// valueSeeds are values at the edges of what DecodeValue builds, on top of
// every message in decodeSeeds.
var valueSeeds = []string{
	`{"name":"deploy","arguments":{"env":"prod","replicas":3,"tags":["a","b"]}}`,
	`[]`, `{}`, `[[]]`, `[{}]`, `{"a":[]}`, `{"a":{}}`, `""`, `"\u0000"`, `-0`, `0.5e-7`, `1E+2`, `true`, `false`,
	`{"a":"\ud800"}`, `{"a":"\ud800\u0041"}`, `{"a":"\udbff\udfff"}`, `{"\u00e9":1,"é":2}`, `{"é":1,"\u00e9":2}`,
	`{"a":1,"b":{"a":1,"b":{"a":1}}}`, `{"a":{"b":1},"c":{"b":2,"b":3}}`,
	`{"` + strings.Repeat("k", 300) + `":"` + strings.Repeat("\\n", 200) + `"}`,
	`{"a":1}` + " \t\r\n", "\t[1, 2 ,3 ]\n", `{"a":1} x`, `[1] [2]`, `{"a" : 1 , "b":[ ]}`,
	"\"\xff\"", "{\"\xc3\":1}", `"` + "\u2028\u2029" + `"`,
	strings.Repeat(`[`, MaxDepth) + strings.Repeat(`]`, MaxDepth),
	strings.Repeat(`[`, MaxDepth+1) + strings.Repeat(`]`, MaxDepth+1),
	strings.Repeat(`{"a":`, MaxDepth) + `1` + strings.Repeat(`}`, MaxDepth),
	strings.Repeat(`{"a":`, MaxDepth+1) + `1` + strings.Repeat(`}`, MaxDepth+1),
	`{` + manyKeys(40, "") + `}`, `{` + manyKeys(40, "k39") + `}`, `{` + manyKeys(17, "k0") + `}`,
}

// sameValue fails t unless DecodeValue and the encoding/json decoder it
// stands in for read data the same way: the same value, or both refuse it.
func sameValue(t *testing.T, data []byte) {
	t.Helper()
	want, wantErr := decodeValueReference(data)
	in := bytes.Clone(data)
	got, gotErr := DecodeValue(in)
	if (gotErr == nil) != (wantErr == nil) {
		t.Fatalf("DecodeValue(%q): error %v, the reference's %v", data, gotErr, wantErr)
	}
	if wantErr != nil {
		if gotErr.Error() != wantErr.Error() {
			t.Fatalf("DecodeValue(%q): error %q, the reference's %q", data, gotErr, wantErr)
		}
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeValue(%q):\n got %#v\nwant %#v", data, got, want)
	}
	// The value must not borrow the body.
	for i := range in {
		in[i] = 'x'
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeValue(%q): the value changed with the body", data)
	}
}

func TestDecodeValueMatchesReference(t *testing.T) {
	seeds := append(append([]string{}, valueSeeds...), decodeSeeds...)
	for _, s := range seeds {
		sameValue(t, []byte(s))
	}
	for _, s := range seeds {
		for i := range len(s) {
			sameValue(t, []byte(s[:i]))
		}
	}
}

// FuzzDecodeValueMatchesReference holds DecodeValue to the encoding/json
// decoder it stands in for: the same bodies accepted with the same value,
// the same refused with the same error.
func FuzzDecodeValueMatchesReference(f *testing.F) {
	for _, s := range valueSeeds {
		f.Add([]byte(s))
	}
	for _, s := range decodeSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		sameValue(t, data)
	})
}

// sameCanonical fails t unless AppendCanonical writes what Marshal writes,
// or both refuse v, and leaves what dst held alone.
func sameCanonical(t *testing.T, v any) {
	t.Helper()
	want, wantErr := Marshal(v)
	prefix := []byte("prefix:")
	got, gotErr := AppendCanonical(bytes.Clone(prefix), v)
	if (gotErr == nil) != (wantErr == nil) {
		t.Fatalf("AppendCanonical(%#v): error %v, Marshal's %v", v, gotErr, wantErr)
	}
	if wantErr != nil {
		if string(got) != string(prefix) {
			t.Fatalf("AppendCanonical(%#v) failed and left %q", v, got)
		}
		return
	}
	if !bytes.HasPrefix(got, prefix) || string(got[len(prefix):]) != string(want) {
		t.Fatalf("AppendCanonical(%#v):\n got %s\nwant %s", v, got, want)
	}
	if c, err := Canonical(v); err != nil || string(c) != string(want) {
		t.Fatalf("Canonical(%#v) = %s, %v; want %s", v, c, err, want)
	}
}

func TestAppendCanonicalMatchesMarshal(t *testing.T) {
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	type point struct{ X, Y int }
	values := []any{
		nil, true, false, "", "plain", "\"\\/\b\f\n\r\t\x00\x01\x1f\x7f", "<&>", "\u2028\u2029", "é😀", "\xff", "a\xc3", "\xed\xa0\x80",
		json.Number("12"), json.Number("-0.5e+3"), json.Number(""), json.Number("01"), json.Number("1."), json.Number("x"),
		json.Number("-"), json.Number("1e"), json.Number(" 1"),
		map[string]any{}, map[string]any(nil), []any{}, []any(nil),
		map[string]any{"b": 1.5, "a": []any{"x", nil, map[string]any{"z": true, "y": json.Number("3")}}},
		map[string]any{"é": 1, "e": 2, "\U0001F600": 3, "\uffff": 4, "": 5, "A": 6, "a\x00": 7, "\xff": 8},
		map[string]any{"bad": json.Number("1.")}, []any{json.Number("--")},
		map[string]any{"f": math.Inf(1)}, []any{make(chan int)},
		3, int64(-7), 2.5, 1e21, float32(0.1), point{1, 2}, map[string]string{"b": "1", "a": "2"}, []string{"x"},
		json.RawMessage(`{"b":1, "a":2}`), cyclic,
	}
	for _, v := range values {
		sameCanonical(t, v)
	}
	var deep any = "end"
	for range maxCanonicalDepth + 5 {
		deep = []any{map[string]any{"k": deep}}
	}
	sameCanonical(t, deep)
	// Every decodable seed, as a value.
	for _, s := range append(append([]string{}, valueSeeds...), decodeSeeds...) {
		if v, err := decodeValueReference([]byte(s)); err == nil {
			sameCanonical(t, v)
		}
	}
}

// FuzzAppendCanonicalMatchesMarshal holds AppendCanonical and AppendString
// to Marshal: for any decodable body, its value encodes to the same bytes,
// and any byte string, as a string or as a key, does too.
func FuzzAppendCanonicalMatchesMarshal(f *testing.F) {
	for _, s := range valueSeeds {
		f.Add([]byte(s))
	}
	f.Add([]byte("\x00\x1f\"\\\u2028\xff\xed\xa0\x80"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if v, err := decodeValueReference(data); err == nil {
			sameCanonical(t, v)
		}
		s := string(data)
		sameCanonical(t, s)
		sameCanonical(t, map[string]any{s: s, "k": 1, "\uffff": []any{s}})
		if utf8.ValidString(s) {
			got := AppendString(nil, s)
			var back string
			if err := json.Unmarshal(got, &back); err != nil || back != s {
				t.Fatalf("AppendString(%q) = %s, which reads back as %q (%v)", s, got, back, err)
			}
		}
	})
}

func TestValueCodecAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the pool drops scanners on purpose under the race detector")
	}
	args := []byte(`{"env":"prod","replicas":3,"tags":["a","b"],"config":{"image":"registry.example/app:1.4.2","dry_run":false}}`)
	// One copy of the body that the strings are cut from, two maps, one
	// slice and its growth, and the boxing of four strings and a number:
	// 13, where encoding/json took 68.
	if n := testing.AllocsPerRun(100, func() { _, _ = DecodeValue(args) }); n > 13 {
		t.Fatalf("DecodeValue: %.0f allocations, want at most 13", n)
	}
	v, err := DecodeValue(args)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 0, 512)
	if n := testing.AllocsPerRun(100, func() { buf, _ = AppendCanonical(buf[:0], v) }); n != 0 {
		t.Fatalf("AppendCanonical into a buffer with room: %.0f allocations, want 0", n)
	}
	if n := testing.AllocsPerRun(100, func() { buf = AppendString(buf[:0], "a\n\"b\"\u2028\xff") }); n != 0 {
		t.Fatalf("AppendString into a buffer with room: %.0f allocations, want 0", n)
	}
}

// BenchmarkDecodeValue compares DecodeValue with the encoding/json decoder
// it stands in for.
func BenchmarkDecodeValue(b *testing.B) {
	bodies := map[string]string{
		"arguments":  `{"env":"prod","replicas":3,"tags":["a","b"],"config":{"image":"registry.example/app:1.4.2","timeout_seconds":30,"dry_run":false}}`,
		"result-4kb": `{"content":[{"type":"text","text":"` + strings.Repeat("lorem ipsum ", 340) + `"}],"isError":false}`,
	}
	for _, name := range []string{"arguments", "result-4kb"} {
		body := []byte(bodies[name])
		for _, d := range []struct {
			name string
			fn   func([]byte) (any, error)
		}{{"reference", decodeValueReference}, {"DecodeValue", DecodeValue}} {
			b.Run(name+"/"+d.name, func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(body)))
				for b.Loop() {
					if _, err := d.fn(body); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkCanonical compares AppendCanonical into a reused buffer with
// Marshal.
func BenchmarkCanonical(b *testing.B) {
	v, err := DecodeValue([]byte(`{"env":"prod","replicas":3,"tags":["a","b"],"config":{"image":"registry.example/app:1.4.2","timeout_seconds":30,"dry_run":false}}`))
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Marshal", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := Marshal(v); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("AppendCanonical", func(b *testing.B) {
		b.ReportAllocs()
		var buf []byte
		for b.Loop() {
			if buf, err = AppendCanonical(buf[:0], v); err != nil {
				b.Fatal(err)
			}
		}
	})
}
