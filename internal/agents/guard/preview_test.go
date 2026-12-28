package guard

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
)

// previewReference is how Preview was written before it encoded into a
// pooled buffer: a redacted copy of the arguments, marshalled, then cut.
func previewReference(args any, maxChars int) string {
	var r Report
	v := previewValueReference(args, previewGuard, &r)
	b, err := jsonrpc.Marshal(v)
	if err != nil {
		return ""
	}
	s := string(b)
	if len([]rune(s)) <= maxChars {
		return s
	}
	return string([]rune(s)[:maxChars]) + "…"
}

func previewValueReference(v any, g *Guard, r *Report) any {
	switch t := v.(type) {
	case string:
		return g.redactStringReference(t, r)
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, e := range t {
			if sensitiveKey.MatchString(k) {
				m[k] = Placeholder
				continue
			}
			m[k] = previewValueReference(e, g, r)
		}
		return m
	case []any:
		a := make([]any, len(t))
		for i, e := range t {
			a[i] = previewValueReference(e, g, r)
		}
		return a
	case json.Number, bool, nil:
		return t
	default:
		return fmt.Sprintf("%T", t)
	}
}

// redactStringReference is redactString without its MatchString check.
func (g *Guard) redactStringReference(s string, r *Report) string {
	for _, re := range g.patterns {
		s = re.ReplaceAllStringFunc(s, func(string) string {
			r.Redactions++
			return Placeholder
		})
	}
	return s
}

var previewSeeds = []string{
	`{"text":"hello"}`, `{}`, `[]`, `null`, `"s"`, `12.50`, `true`,
	`{"path":"reports/q1.txt","api_key":"abc","nested":{"Password":"x","list":[1,"AKIAIOSFODNN7EXAMPLE",{"token":"t"}]}}`,
	`{"b":"é😀","a":"\u2028\u0000\"\\","\u00e9":"key","z":[null,false,{"session_id":"s"}]}`,
	`{"note":"key AKIAIOSFODNN7EXAMPLE and ghp_0123456789abcdefghijklmnopqrstuvwxyz01 here"}`,
	`{"long":"` + strings.Repeat("ab😀", 200) + `"}`,
}

func samePreview(t *testing.T, v any, maxChars int) {
	t.Helper()
	if got, want := Preview(v, maxChars), previewReference(v, maxChars); got != want {
		t.Fatalf("Preview(%#v, %d):\n got %q\nwant %q", v, maxChars, got, want)
	}
	var r1, r2 Report
	for _, s := range []string{"", "plain", "AKIAIOSFODNN7EXAMPLE AKIAIOSFODNN7EXAMPLE"} {
		if a, b := previewGuard.redactString(s, &r1), previewGuard.redactStringReference(s, &r2); a != b || r1 != r2 {
			t.Fatalf("redactString(%q) = %q (%+v), want %q (%+v)", s, a, r1, b, r2)
		}
	}
}

func TestPreviewMatchesReference(t *testing.T) {
	values := []any{
		nil, map[string]any(nil), []any(nil), map[string]any{"m": map[string]any(nil), "a": []any(nil)},
		map[string]any{"f": 1.5, "n": json.Number("x"), "c": make(chan int)}, []any{json.Number("1.")}, func() {},
		map[string]any{"bad": "\xff\xfe", "\xff": 1},
	}
	for _, s := range previewSeeds {
		v, err := jsonrpc.DecodeValue([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, v)
	}
	for _, v := range values {
		for _, n := range []int{0, 1, 5, 17, 40, 200, 1000} {
			samePreview(t, v, n)
		}
	}
}

// FuzzPreviewMatchesReference holds Preview to the way it was written before
// it encoded into a pooled buffer.
func FuzzPreviewMatchesReference(f *testing.F) {
	for _, s := range previewSeeds {
		f.Add([]byte(s), 40)
	}
	f.Fuzz(func(t *testing.T, data []byte, maxChars int) {
		v, err := jsonrpc.DecodeValue(data)
		if err != nil {
			v = string(data)
		}
		if maxChars < 0 {
			maxChars = -(maxChars + 1)
		}
		samePreview(t, v, maxChars%1100)
	})
}

func TestPreviewAllocations(t *testing.T) {
	v, err := jsonrpc.DecodeValue([]byte(`{"path":"reports/q1.txt","api_key":"abc","opts":{"depth":2,"tags":["a","b"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	Preview(v, 200)
	// The returned string; the reference took 21.
	if n := testing.AllocsPerRun(100, func() { Preview(v, 200) }); n > 1 && !raceEnabled {
		t.Fatalf("Preview: %.0f allocations, want 1", n)
	}
}

func BenchmarkPreview(b *testing.B) {
	v, err := jsonrpc.DecodeValue([]byte(`{"path":"reports/q1.txt","api_key":"abc","opts":{"depth":2,"tags":["a","b"]}}`))
	if err != nil {
		b.Fatal(err)
	}
	for _, p := range []struct {
		name string
		fn   func(any, int) string
	}{{"reference", previewReference}, {"Preview", Preview}} {
		b.Run(p.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				p.fn(v, 200)
			}
		})
	}
}
