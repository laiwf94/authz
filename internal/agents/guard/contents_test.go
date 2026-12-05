package guard

import (
	"strings"
	"testing"
)

func item(uri, kind, v string) map[string]any {
	return map[string]any{"uri": uri, kind: v}
}

func TestApplyContents(t *testing.T) {
	g, err := NewRules(Rules{Redact: []string{"aws_access_key_id"}, DenyPatterns: []string{"TOP ?SECRET"}, MaxBytes: 20})
	if err != nil {
		t.Fatal(err)
	}
	// Redaction of text, never of a blob; nothing to cut.
	res := map[string]any{"contents": []any{item("a:1", "text", "key AKIAIOSFODNN7EXAMPLE"), item("a:2", "blob", "AKIAIOSFODNN7EXAMPLE")}}
	g2, _ := NewRules(Rules{Redact: []string{"aws_access_key_id"}})
	rep := g2.ApplyContents(res)
	c := res["contents"].([]any)
	if c[0].(map[string]any)["text"] != "key [REDACTED]" || c[1].(map[string]any)["blob"] != "AKIAIOSFODNN7EXAMPLE" ||
		rep.Redactions != 1 || rep.Truncated || rep.Decision() != "redact" {
		t.Fatalf("%v %+v", res, rep)
	}
	// A deny pattern anywhere but a blob refuses the whole result,
	// unchanged.
	res = map[string]any{"contents": []any{item("a:1", "text", "fine"), item("a:2", "text", "the TOPSECRET plan")}}
	if rep := g.ApplyContents(res); rep.Refused != "deny_patterns[0]" || rep.BytesAfter != rep.BytesBefore ||
		res["contents"].([]any)[1].(map[string]any)["text"] != "the TOPSECRET plan" {
		t.Fatalf("%+v", rep)
	}
	res = map[string]any{"contents": []any{item("a:1", "blob", "TOPSECRET")}}
	if rep := g.ApplyContents(res); rep.Refused != "" {
		t.Fatalf("a blob was scanned: %+v", rep)
	}
	// max_bytes: text fits, text is cut at a character boundary, and
	// what follows is omitted, keeping its uri.
	res = map[string]any{"contents": []any{
		item("a:1", "text", "0123456789"),
		item("a:2", "text", "abcdefgh€xyz"),
		item("a:3", "blob", "AAAA"),
		item("a:4", "text", ""),
	}}
	rep = g.ApplyContents(res)
	c = res["contents"].([]any)
	if !rep.Truncated || len(c) != 4 || c[0].(map[string]any)["text"] != "0123456789" ||
		c[1].(map[string]any)["text"] != "abcdefgh"+truncatedMarker ||
		c[2].(map[string]any)["text"] != OmittedContents || c[2].(map[string]any)["uri"] != "a:3" || c[2].(map[string]any)["blob"] != nil ||
		c[3].(map[string]any)["text"] != "" || rep.Decision() != "redact" {
		t.Fatalf("%v %+v", c, rep)
	}
	// A blob that fits is kept; one that does not is omitted, and so is
	// everything after it.
	res = map[string]any{"contents": []any{item("b:1", "blob", "AAAA"), item("b:2", "blob", strings.Repeat("A", 40)),
		item("b:3", "text", "short")}}
	g.ApplyContents(res)
	c = res["contents"].([]any)
	if c[0].(map[string]any)["blob"] != "AAAA" || c[1].(map[string]any)["text"] != OmittedContents ||
		c[2].(map[string]any)["text"] != OmittedContents || c[2].(map[string]any)["uri"] != "b:3" {
		t.Fatalf("%v", c)
	}
	// Under the limit, nothing changes; a nil guard does nothing.
	res = map[string]any{"contents": []any{item("c:1", "text", "small")}}
	if rep := g.ApplyContents(res); rep.Truncated || rep.Decision() != "allow" || rep.BytesBefore != rep.BytesAfter {
		t.Fatalf("%+v", rep)
	}
	var none *Guard
	if rep := none.ApplyContents(res); rep.BytesBefore == 0 || rep.Decision() != "allow" {
		t.Fatalf("%+v", rep)
	}
}
