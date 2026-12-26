package policy

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestValidResourceURI(t *testing.T) {
	for _, ok := range []string{
		"file:///reports/q1.txt", "FILE:///reports/q1.txt", "db://orders/42?view=summary", "wiki://pages/home",
		"urn:isbn:0451450523", "file:///reports/..hidden", "file:///reports/.config", "file:", "s3+x.y-z://b/k",
		"file:///reports/%20name", "file:///a/..b/c.", "file:///reports/q?x=../y",
	} {
		if err := ValidResourceURI(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, c := range []struct{ uri, why string }{
		{"", "1 to 2048"},
		{"file:///" + strings.Repeat("a", MaxResourceURIBytes), "1 to 2048"},
		{"file:///\xff", "UTF-8"},
		{"reports/q1.txt", "scheme"},
		{"1file:///x", "scheme"},
		{":x", "scheme"},
		{"file:///a b", "spaces"},
		{"file:///a\tb", "spaces"},
		{"file:///a\x7f", "control"},
		{`file:///a\..\b`, "backslash"},
		{"file:///a#frag", "fragment"},
		{"file:///reports/../secrets", `".."`},
		{"file:///reports/./q1", `"."`},
		{"file:///reports/..", `".."`},
		{"file:..", `".."`},
		{"file:///reports/%2e%2e/secrets", `".."`},
		{"file:///reports/%2E%2e/secrets", `".."`},
		{"file:///reports/.%2e/secrets", `".."`},
		{"file:///reports%2f..%2fsecrets", `".."`},
		{"file:///reports/%252e%252e/secrets", `".."`},
		{"file:///reports/%25252e%25252e/secrets", `".."`},
		{"file:///reports/%2525252e%2525252e/secrets", "three times"},
		{"file:///reports/%zz", "percent-encoding"},
		{"file:///reports/%5c..%5csecrets", "backslash"},
		{"file:///reports/%00", "control"},
	} {
		err := ValidResourceURI(c.uri)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%q: %v, want %q", c.uri, err, c.why)
		}
	}
}

func TestResourceRuleErrors(t *testing.T) {
	rule := func(extra string) string {
		return `{"version":1,"rules":[{"id":"r","effect":"allow","agents":["*"],"upstreams":["docs"]` + extra + `}]}`
	}
	for _, c := range []struct{ src, want string }{
		{rule(`,"resources":["file:///a"],"tools":["t"]`), "one of tools, resources or prompts"},
		{rule(`,"resources":[]`), "resources must have 1 to 256"},
		{rule(`,"resources":[` + strings.Repeat(`"file:///a",`, MaxSelectorItems) + `"file:///b"]`), "resources must have 1 to 256"},
		{rule(`,"resources":["file:///a/*/b"]`), `"*" may only end`},
		{rule(`,"resources":["file:///a/../b*"]`), `".."`},
		{rule(`,"resources":["reports/*"]`), "scheme"},
		{rule(`,"resources":["file:///a"],"arguments":{"type":"object"}`), "arguments applies only to tool rules"},
		{rule(`,"resources":["file:///a"],"requires_approval":true`), "requires_approval applies only to tool rules"},
		{rule(`,"resources":["file:///a"],"approvers":{"users":["carol"]}`), "approvers applies only"},
		{rule(`,"resources":["file:///a"],"approvals_required":2`), "approvals_required applies only"},
		{rule(`,"resources":["file:///a"],"check":{"resource":"doc:{args.id}","permission":"read"}`), "check applies only"},
		{rule(`,"resources":["file:///a"],"when":"true"`), "when applies only"},
		{rule(`,"resources":["file:///a"],"limits":{"daily":3}`), "limits applies only"},
		{rule(`,"resources":["file:///a"],"output":{"max_bytes":-1}`), "output"},
		{rule(`,"resources":["file:///a"],"windows":[{"zone":"Nowhere/Land","from":"09:00","to":"17:00"}]`), "zone"},
		{rule(`,"resources":["file:///a"],"windows":[` + strings.Repeat(`{"zone":"UTC","from":"01:00","to":"02:00"},`, MaxWindows) + `{"zone":"UTC","from":"01:00","to":"02:00"}]`), "at most 16 windows"},
		{`{"version":1,"rules":[{"id":"r","effect":"deny","agents":["*"],"upstreams":["docs"],"resources":["file:///a"],"output":{"max_bytes":5}}]}`, "output applies only to allow rules"},
	} {
		_, err := Parse([]byte(c.src))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.src, err, c.want)
		}
	}
}

const resPolicy = `{"version":1,"rules":[
 {"id":"no-secrets","effect":"deny","agents":["*"],"upstreams":["*"],"resources":["file:///reports/secret*"]},
 {"id":"night-lock","effect":"deny","agents":["*"],"upstreams":["docs"],"resources":["file:///reports/payroll"],
  "windows":[{"zone":"UTC","from":"20:00","to":"06:00"}]},
 {"id":"reports","effect":"allow","scopes":["files:read"],"upstreams":["docs"],"resources":["file:///reports/*"],
  "output":{"max_bytes":100}},
 {"id":"home","effect":"allow","agents":["*"],"upstreams":["*"],"resources":["wiki://pages/home"]},
 {"id":"office","effect":"allow","agents":["*"],"upstreams":["docs"],"resources":["file:///office/*"],
  "windows":[{"zone":"UTC","days":["mon","tue","wed","thu","fri"],"from":"09:00","to":"17:00"}]},
 {"id":"everything","effect":"allow","agents":["root-bot"],"upstreams":["docs"],"resources":["*"]},
 {"id":"read-tool","effect":"allow","agents":["*"],"upstreams":["docs"],"tools":["*"]}
]}`

func TestDecideResource(t *testing.T) {
	p, err := Parse([]byte(resPolicy))
	if err != nil {
		t.Fatal(err)
	}
	reader := Subject{AgentID: "a", Scopes: []string{"files:read"}}
	other := Subject{AgentID: "b"}
	root := Subject{AgentID: "root-bot"}
	noon := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) // a Wednesday
	night := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	saturday := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		s          Subject
		up, uri    string
		now        time.Time
		allowed    bool
		rule       string
		constraint string
	}{
		{reader, "docs", "file:///reports/q1.txt", noon, true, "reports", ""},
		{reader, "docs", "FILE:///reports/q1.txt", noon, true, "reports", ""}, // schemes ignore case
		{reader, "wiki", "file:///reports/q1.txt", noon, false, DefaultDenyID, ""},
		{reader, "docs", "file:///reports", noon, false, DefaultDenyID, ""}, // the prefix has the slash
		{reader, "docs", "file:///reports/secret.txt", noon, false, "no-secrets", ""},
		{reader, "docs", "File:///reports/secrets/x", noon, false, "no-secrets", ""},
		{root, "docs", "file:///reports/secret.txt", noon, false, "no-secrets", ""}, // a deny wins over "*"
		{root, "docs", "anything:at-all", noon, true, "everything", ""},
		{reader, "docs", "file:///reports/payroll", noon, true, "reports", ""},
		{reader, "docs", "file:///reports/payroll", night, false, "night-lock", ""},
		{reader, "docs", "file:///reports/payroll", time.Time{}, false, "night-lock", ""}, // unknown time: a deny holds
		{other, "docs", "file:///reports/q1.txt", noon, false, DefaultDenyID, ""},
		{other, "wiki", "wiki://pages/home", noon, true, "home", ""},
		{other, "wiki", "wiki://pages/home2", noon, false, DefaultDenyID, ""}, // exact matchers are exact
		{other, "docs", "file:///office/plan", noon, true, "office", ""},
		{other, "docs", "file:///office/plan", saturday, false, DefaultDenyID, "office"},
		{other, "docs", "file:///office/plan", time.Time{}, false, DefaultDenyID, "office"},
		{root, "docs", "file:///reports/../secret.txt", noon, false, DefaultDenyID, ""}, // invalid URIs are denied
	} {
		d := p.DecideResource(c.now, c.s, c.up, c.uri)
		if d.Allowed != c.allowed || d.RuleID != c.rule || d.ConstraintRuleID != c.constraint || d.Reason == "" {
			t.Errorf("%s %s %s at %v: %+v", c.s.AgentID, c.up, c.uri, c.now, d)
		}
		if d.Allowed && d.RuleID == "reports" && d.Output == nil {
			t.Errorf("%s: the output guard is not passed on", c.uri)
		}
	}
	// Resource rules do not match tool calls, and tool rules do not
	// match resources.
	if d := p.Evaluate(other, "docs", "file:///reports/q1.txt", nil); !d.Allowed || d.RuleID != "read-tool" {
		t.Fatalf("tool call: %+v", d)
	}
	if d := p.Evaluate(root, "wiki", "anything", nil); d.Allowed {
		t.Fatalf("a resource rule allowed a tool: %+v", d)
	}
	if p.Visible(root, "wiki", "home") {
		t.Fatal("a resource rule made a tool visible")
	}
}

func TestResourceVisible(t *testing.T) {
	p, err := Parse([]byte(resPolicy))
	if err != nil {
		t.Fatal(err)
	}
	reader := Subject{AgentID: "a", Scopes: []string{"files:read"}}
	for _, c := range []struct {
		s       Subject
		up, uri string
		want    bool
	}{
		{reader, "docs", "file:///reports/q1.txt", true},
		{reader, "docs", "file:///reports/secret.txt", false}, // an unconditional deny hides it
		{reader, "docs", "file:///reports/payroll", true},     // a deny with windows does not
		{reader, "docs", "file:///office/plan", true},         // nor does an allow's window
		{reader, "docs", "file:///nothing", false},
		{reader, "docs", "file:///reports/a/../b", false},
		{Subject{AgentID: "root-bot"}, "docs", "x:y", true},
		{Subject{AgentID: "root-bot"}, "wiki", "x:y", false},
	} {
		if got := p.ResourceVisible(c.s, c.up, c.uri); got != c.want {
			t.Errorf("%s %s: %v", c.up, c.uri, got)
		}
	}
}

func BenchmarkDecideResource(b *testing.B) {
	p, err := Parse([]byte(resPolicy))
	if err != nil {
		b.Fatal(err)
	}
	s := Subject{AgentID: "a", Scopes: []string{"files:read"}}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	b.ReportAllocs()
	for b.Loop() {
		if !p.DecideResource(now, s, "docs", "file:///reports/2026/q1.txt").Allowed {
			b.Fatal("denied")
		}
	}
}

// Spellings of one path that a server reads as another (#299).
func TestValidResourceURIOneSpelling(t *testing.T) {
	for _, ok := range []string{
		"file:", "file://", "file:///", "file://server/share/a.txt", "file:///%73ecrets", "file:///a%20b",
		"file:///r%C3%A9sum%C3%A9", "file:///r\u00e9sum\u00e9", "db://x/?q=100%25", "db://orders/42?q=a//b",
		"urn:isbn:0451450523", "wiki://pages/home", "s3://bucket/a%2Bb",
	} {
		if err := ValidResourceURI(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, c := range []struct{ uri, why string }{
		{"file:///secrets%2Fkey", `"/"`},
		{"file:///secrets%2fkey", `"/"`},
		{"file:/%2Fsecrets/key", `"/"`},
		{"file:///%2573ecrets/key", `"%25"`},
		{"file:///a%2541", `"%25"`},
		{"file:///s%25a%61", `"%25"`},
		{"file:////secrets/key", "empty path segments"},
		{"file:///secrets//key", "empty path segments"},
		{"db://orders//42", "empty path segments"},
		{"db:a//b", "empty path segments"},
		{"file:/secrets/key", "file:///path"},
		{"file:secrets", "file:///path"},
		{"file://localhost/secrets/key", "file:///path"},
		{"FILE://LocalHost/secrets/key", "file:///path"},
		{"file://localhost", "file:///path"},
	} {
		err := ValidResourceURI(c.uri)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%q: %v, want %q", c.uri, err, c.why)
		}
	}
}

func TestMatchKey(t *testing.T) {
	for in, want := range map[string]string{
		"file:///a/b":               "file:///a/b",
		"FILE:///a/b":               "file:///a/b",
		"file:///%73ecrets/%7e%2D":  "file:///secrets/~-",
		"file:///a%3a%40%2c%28%29":  "file:///a:@,()",
		"file:///a%20b%3f%23%25%5b": "file:///a%20b%3F%23%25%5B",
		"file:///r\u00e9sum\u00e9":  "file:///r%C3%A9sum%C3%A9",
		"file:///r%c3%a9sum%C3%a9":  "file:///r%C3%A9sum%C3%A9",
		"db://x/%61?q=%61&r=\u00e9": "db://x/a?q=%61&r=\u00e9",
	} {
		if got := matchKey(in); got != want {
			t.Errorf("matchKey(%q) = %q, want %q", in, got, want)
		}
		if again := matchKey(matchKey(in)); again != matchKey(in) {
			t.Errorf("matchKey is not idempotent on %q: %q", in, again)
		}
	}
	if n := testing.AllocsPerRun(100, func() { _ = matchKey("file:///reports/q1.txt") }); n != 0 {
		t.Errorf("a plain URI's key allocates %v times", n)
	}
}

// TestResourceAliases: with a deny matcher for one directory, every other
// spelling of a path in it is either refused as invalid or denied by that
// matcher, however the matcher itself is spelled (#299).
func TestResourceAliases(t *testing.T) {
	for _, matcher := range []string{"file:///secrets/*", "file:///%73ecrets/*", "FILE:///s%65crets/*"} {
		p, err := Parse([]byte(`{"version":1,"rules":[
 {"id":"no-secrets","effect":"deny","agents":["*"],"upstreams":["*"],"resources":["` + matcher + `"]},
 {"id":"all","effect":"allow","agents":["*"],"upstreams":["*"],"resources":["*"]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		for _, uri := range []string{
			"file:///secrets/key", "file:///secrets%2Fkey", "file:///secrets%2fkey", "file:///%73ecrets/key",
			"file://localhost/secrets/key", "file:////secrets/key", "file:/secrets/key",
			"file://%2Fsecrets/key", "file:/%2Fsecrets/key", "FILE:///secrets/key", "file:///%2573ecrets/key",
			"file:///secrets//key", "file:///secrets/%6b%65%79", "file:///%73%65%63%72%65%74%73/key",
		} {
			d := p.DecideResource(time.Now(), Subject{AgentID: "a"}, "u", uri)
			if d.Allowed || d.RuleID != "no-secrets" && ValidResourceURI(uri) == nil {
				t.Errorf("%s with %s: allowed %v by %s", uri, matcher, d.Allowed, d.RuleID)
			}
		}
		// %53 is "S": another directory to a case-sensitive file system.
		for _, uri := range []string{"file:///Secrets/key", "file:///%53ecrets/key"} {
			if d := p.DecideResource(time.Now(), Subject{AgentID: "a"}, "u", uri); !d.Allowed {
				t.Errorf("%s with %s: %s", uri, matcher, d.Reason)
			}
		}
	}
}

// respell writes uri another way that a server decoding its path cannot
// tell from it: some characters a path may carry raw percent-encoded, some
// escapes' hex in the other case, some non-ASCII bytes escaped.
func respell(r *rand.Rand, uri string) string {
	end := schemeEnd(uri)
	q := strings.IndexByte(uri, '?')
	if q < 0 {
		q = len(uri)
	}
	hexes := []string{"0123456789ABCDEF", "0123456789abcdef"}
	var b strings.Builder
	b.WriteString(uri[:end+1])
	for i := end + 1; i < q; i++ {
		c := uri[i]
		h := hexes[r.IntN(2)]
		switch {
		case c == '%':
			d := unhex(uri[i+1])<<4 | unhex(uri[i+2])
			b.WriteByte('%')
			b.WriteByte(h[d>>4])
			b.WriteByte(h[d&15])
			i += 2
		case c >= 0x80:
			// A character outside ASCII is escaped whole or not at all.
			_, n := utf8.DecodeRuneInString(uri[i:])
			escape := r.IntN(3) == 0
			for _, c := range []byte(uri[i : i+n]) {
				if escape {
					b.WriteByte('%')
					b.WriteByte(h[c>>4])
					b.WriteByte(h[c&15])
				} else {
					b.WriteByte(c)
				}
			}
			i += n - 1
		case pathRaw(c) && r.IntN(3) == 0:
			b.WriteByte('%')
			b.WriteByte(h[c>>4])
			b.WriteByte(h[c&15])
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString(uri[q:])
	return b.String()
}

// TestResourceRespellings decides random URIs and random re-spellings of
// them under matchers built from the same pieces: a re-spelling is valid
// exactly when the URI is, and is then decided the same way.
func TestResourceRespellings(t *testing.T) {
	pieces := []string{"/", "/", "a", "b", "s", "secrets", ".", "-", "~", ":", "@", "!", "(", "%20", "%3F", "%25", "%5B",
		"\u00e9", "\u4e16", "+", ",", ";", "=", "%41", "%e9"}
	r := rand.New(rand.NewPCG(299, 1))
	gen := func(n int) string {
		var b strings.Builder
		for range r.IntN(n) + 1 {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		return b.String()
	}
	schemes := []string{"file://", "file:///", "db://h/", "x:"}
	for round := range 2000 {
		var matchers []string
		for range 3 {
			m := schemes[r.IntN(len(schemes))] + gen(3)
			if ValidResourceURI(m) != nil {
				continue
			}
			if r.IntN(2) == 0 {
				m += "*"
			}
			matchers = append(matchers, respell(r, m))
		}
		if len(matchers) == 0 {
			continue
		}
		src, _ := json.Marshal(matchers)
		p, err := Parse([]byte(`{"version":1,"rules":[{"id":"d","effect":"deny","agents":["*"],"upstreams":["*"],"resources":` +
			string(src) + `}, {"id":"all","effect":"allow","agents":["*"],"upstreams":["*"],"resources":["*"]}]}`))
		if err != nil {
			t.Fatalf("round %d: %s: %v", round, src, err)
		}
		for range 20 {
			base := strings.TrimSuffix(matchers[r.IntN(len(matchers))], "*")
			uri := base + gen(3)
			if r.IntN(4) == 0 {
				uri = schemes[r.IntN(len(schemes))] + gen(5)
			}
			alias := respell(r, uri)
			if (ValidResourceURI(uri) == nil) != (ValidResourceURI(alias) == nil) {
				t.Fatalf("%q valid %v, its re-spelling %q valid %v", uri, ValidResourceURI(uri), alias, ValidResourceURI(alias))
			}
			d1 := p.DecideResource(time.Now(), Subject{AgentID: "a"}, "u", uri)
			d2 := p.DecideResource(time.Now(), Subject{AgentID: "a"}, "u", alias)
			if d1.Allowed != d2.Allowed || d1.RuleID != d2.RuleID {
				t.Fatalf("matchers %s: %q is %v by %s, its re-spelling %q %v by %s", src, uri, d1.Allowed, d1.RuleID, alias, d2.Allowed, d2.RuleID)
			}
		}
	}
}
