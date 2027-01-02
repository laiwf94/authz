package schematest

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
)

const docsSchema = `definition user {}
definition group {
  relation member: user | group#member
}
definition doc {
  relation owner: user
  relation viewer: user | user:* | group#member
  relation banned: user
  permission view = owner + viewer - banned
}`

func noFiles(name string) ([]byte, error) { return nil, errors.New("no file " + name) }

func files(m map[string]string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		if s, ok := m[name]; ok {
			return []byte(s), nil
		}
		return nil, os.ErrNotExist
	}
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(s, "\n", "\n  ")
}

func TestParseFile(t *testing.T) {
	src := "schema: |-\n" + indent(docsSchema) + `
relationships: |-
  // a comment
  # another
  doc:a#viewer@user:alice

  doc:a#viewer@group:eng#member
  doc:a#viewer@user:carol[on_vpn]
  doc:a#viewer@user:dan[on_vpn:{"vpn": true, "n": 12345678901234567890}]
  doc:a#viewer@user:erin[on_vpn {"vpn": false}][expiration:2030-01-02T03:04:05Z]
  doc:a#viewer@user:frank[expiration:2031-01-01T00:00:00.5+01:00]
assertions:
  assertTrue:
    - doc:a#view@user:alice
    - 'doc:a#view@user:carol with {"vpn": true}'
  assertFalse:
    - doc:a#view@group:eng#member
  assertCaveated: [doc:a#view@user:carol]
validation:
  doc:a#view:
    - "[user:alice] is <doc:a#viewer>"
    - "[user:carol[...]]"
    - "[user:* - {user:zed, user:bob, user:bob}] is <doc:a#viewer>/<doc:b#viewer>"
  doc:b#view: []
  doc:c#view:
`
	f, err := Parse("t.yaml", []byte(src), noFiles)
	if err != nil {
		t.Fatal(err)
	}
	if f.Schema != docsSchema || f.SchemaLine != 1 {
		t.Errorf("schema %q at line %d", f.Schema, f.SchemaLine)
	}
	rels := f.Relationships
	if len(rels) != 6 {
		t.Fatalf("relationships: %+v", rels)
	}
	if rels[0].Line != 15 || rels[0].Update.Relationship.String() != "doc:a#viewer@user:alice" || rels[0].Update.Op != store.OpTouch {
		t.Errorf("first: %+v", rels[0])
	}
	if rels[1].Line != 17 || rels[1].Update.Relationship.SubjectRelation != "member" {
		t.Errorf("second: %+v", rels[1])
	}
	if c := rels[2].Update.Caveat; c == nil || c.Name != "on_vpn" || c.Context != nil {
		t.Errorf("caveat without context: %+v", c)
	}
	if c := rels[3].Update.Caveat; c == nil || c.Context["vpn"] != true || c.Context["n"].(interface{ String() string }).String() != "12345678901234567890" {
		t.Errorf("caveat with context: %+v", c)
	}
	if u := rels[4].Update; u.Caveat == nil || u.Caveat.Context["vpn"] != false || !u.ExpiresAt.Equal(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("caveat and expiry: %+v", u)
	}
	if u := rels[5].Update; u.Caveat != nil || !u.ExpiresAt.Equal(time.Date(2030, 12, 31, 23, 0, 0, 5e8, time.UTC)) {
		t.Errorf("expiry: %+v", u)
	}

	as := f.Assertions
	if len(as) != 4 {
		t.Fatalf("assertions: %+v", as)
	}
	if as[0].Expect != ExpectAllowed || as[0].Line != 24 || as[0].Request.String() != "doc:a#view@user:alice" || as[0].Context != nil {
		t.Errorf("assertTrue: %+v", as[0])
	}
	if as[1].Context["vpn"] != true || as[1].Text != `doc:a#view@user:carol with {"vpn": true}` {
		t.Errorf("with context: %+v", as[1])
	}
	if as[2].Expect != ExpectDenied || as[2].Request.Subject.Relation != "member" {
		t.Errorf("assertFalse: %+v", as[2])
	}
	if as[3].Expect != ExpectConditional || as[3].Line != 28 {
		t.Errorf("assertCaveated: %+v", as[3])
	}

	vs := f.Validations
	if len(vs) != 3 || vs[0].Target() != "doc:a#view" || vs[0].Line != 30 || len(vs[1].Subjects) != 0 || len(vs[2].Subjects) != 0 {
		t.Fatalf("validations: %+v", vs)
	}
	s := vs[0].Subjects
	if s[0].Key() != "user:alice" || s[0].Conditional || len(s[0].Via) != 1 || s[0].Via[0].String() != "doc:a#viewer" || s[0].Line != 31 {
		t.Errorf("alice: %+v", s[0])
	}
	if !s[1].Conditional || s[1].Key() != "user:carol" {
		t.Errorf("carol: %+v", s[1])
	}
	if s[2].ID != "*" || strings.Join(s[2].Excluded, ",") != "bob,zed" || len(s[2].Via) != 2 || s[2].Via[1].String() != "doc:b#viewer" {
		t.Errorf("wildcard: %+v", s[2])
	}
}

func TestParseFileErrors(t *testing.T) {
	sch := "schema: definition user {}\n"
	for _, tc := range []struct{ name, src, want string }{
		{"empty", "", "t.yaml:1: the file is empty"},
		{"not a mapping", "- a\n", "t.yaml:1: the file must be a mapping, not a list"},
		{"yaml error", "a: &x\n", "t.yaml:1: anchors (&) are not supported"},
		{"unknown key", sch + "relationship: x\n", `t.yaml:2: unknown key "relationship"`},
		{"nothing to test", "# only a comment\nrelationships:\n", "the file has no schema and no toolPolicies"},
		{"schema twice", sch + "schemaFile: x\n", "t.yaml:2: give schema or schemaFile, not both"},
		{"schema a list", "schema: [a]\n", "t.yaml:1: schema must be a scalar, not a list"},
		{"schema empty", "schema: |\n\nassertions:\n", "t.yaml:1: schema is empty"},
		{"schemaFile missing", "schemaFile: nope.schema\n", "t.yaml:1: schemaFile: no file nope.schema"},
		{"bad relationship", sch + "relationships: |\n  doc:a#viewer@user:b\n  doc:a@user:b\n", `t.yaml:4: invalid argument: relationship "doc:a@user:b" has no '#relation'`},
		{"relationships a list", sch + "relationships:\n  - a\n", "t.yaml:3: relationships must be a scalar, not a list"},
		{"unclosed caveat", sch + "relationships: doc:a#viewer@user:b[c\n", "t.yaml:2: a [ is not closed"},
		{"bad caveat context", sch + "relationships: 'doc:a#viewer@user:b[c:{x]'\n", "t.yaml:2: caveat c: the context must be a JSON object"},
		{"caveat context not an object", sch + "relationships: 'doc:a#viewer@user:b[c:[1]]'\n", "caveat c: the context must be a JSON object"},
		{"caveat no close", sch + "relationships: 'doc:a#viewer@user:b[c:{} x]'\n", "caveat c: expected ]"},
		{"two caveats", sch + "relationships: doc:a#viewer@user:b[c][d]\n", "two caveats"},
		{"empty caveat", sch + "relationships: doc:a#viewer@user:b[]\n", "[] needs a caveat name"},
		{"bad expiry", sch + "relationships: doc:a#viewer@user:b[expiration:soon]\n", "expiration: parsing time"},
		{"two expiries", sch + "relationships: doc:a#viewer@user:b[expiration:2030-01-01T00:00:00Z][expiration:2030-01-01T00:00:00Z]\n", "two expirations"},
		{"expiry no close", sch + "relationships: doc:a#viewer@user:b[expiration:2030\n", "a [ is not closed"},
		{"text after suffix", sch + "relationships: doc:a#viewer@user:b[c] x\n", `unexpected "x" after the relationship`},
		{"assertions a list", sch + "assertions: [a]\n", "t.yaml:2: assertions must be a mapping, not a list"},
		{"unknown assertion list", sch + "assertions:\n  assertMaybe: []\n", `t.yaml:3: unknown assertion list "assertMaybe"`},
		{"assertion list a scalar", sch + "assertions:\n  assertTrue: x\n", "t.yaml:3: assertTrue must be a list, not a scalar"},
		{"assertion a mapping", sch + "assertions:\n  assertTrue:\n    - a: b\n", "t.yaml:4: an assertion must be a scalar, not a mapping"},
		{"assertion no subject", sch + "assertions:\n  assertTrue: [doc:a#view]\n", `t.yaml:3: assertTrue: "doc:a#view": want resource#permission@subject`},
		{"assertion no permission", sch + "assertions:\n  assertTrue: [doc:a@user:b]\n", "want resource#permission@subject"},
		{"assertion wildcard", sch + "assertions:\n  assertTrue: ['doc:a#view@user:*']\n", "t.yaml:3: assertTrue: invalid argument"},
		{"assertion bad context", sch + "assertions:\n  assertFalse: ['doc:a#view@user:b with [1]']\n", `the context after "with" must be a JSON object`},
		{"assertion text after context", sch + "assertions:\n  assertFalse: ['doc:a#view@user:b with {} x']\n", "text after the context"},
		{"validation a list", sch + "validation: [a]\n", "t.yaml:2: validation must be a mapping, not a list"},
		{"validation bad key", sch + "validation:\n  doc:a: []\n", `t.yaml:3: validation key "doc:a": want resource#permission`},
		{"validation not a list", sch + "validation:\n  doc:a#view: x\n", "t.yaml:3: validation of doc:a#view must be a list, not a scalar"},
		{"expected without brackets", sch + "validation:\n  doc:a#view: [user:a]\n", `t.yaml:3: doc:a#view: "user:a": an expected subject is written [type:id]`},
		{"expected unclosed", sch + "validation:\n  doc:a#view: ['[user:a']\n", "[ is not closed"},
		{"expected userset", sch + "validation:\n  doc:a#view: ['[group:g#member]']\n", "expected subjects are objects, not usersets"},
		{"expected twice", sch + "validation:\n  doc:a#view:\n    - '[user:a]'\n    - '[user:a[...]]'\n", "t.yaml:5: doc:a#view: user:a is listed twice (first on line 4)"},
		{"exceptions on an object", sch + "validation:\n  doc:a#view: ['[user:a - {user:b}]']\n", "only a wildcard has exceptions"},
		{"exceptions unbraced", sch + "validation:\n  doc:a#view: ['[user:* - user:b]']\n", "exceptions are written {type:a, type:b}"},
		{"exception of another type", sch + "validation:\n  doc:a#view: ['[user:* - {group:b}]']\n", "exception group:b is not a user object"},
		{"exception invalid", sch + "validation:\n  doc:a#view: ['[user:* - {user}]']\n", "invalid argument"},
		{"expected trailing text", sch + "validation:\n  doc:a#view: ['[user:a] via x']\n", `expected "is <resource#relation>"`},
		{"via unbracketed", sch + "validation:\n  doc:a#view: ['[user:a] is doc:a#viewer']\n", "relations are written <resource#relation>"},
		{"via no relation", sch + "validation:\n  doc:a#view: ['[user:a] is <doc:a>']\n", "relations are written <resource#relation>"},
		{"expected bad subject", sch + "validation:\n  doc:a#view: ['[usera]']\n", "invalid argument"},
		{"tool policies a mapping", "toolPolicies: {}\n", "t.yaml:1: toolPolicies must be a list, not a mapping"},
		{"tool policy a scalar", "toolPolicies: [x]\n", "t.yaml:1: a tool policy must be a mapping, not a scalar"},
		{"tool policy unknown key", "toolPolicies:\n  - policy: p\n    case: c\n", `t.yaml:3: unknown key "case" in a tool policy`},
		{"tool policy no cases", "toolPolicies:\n  - policy: p\n", "t.yaml:2: a tool policy needs policy and cases"},
		{"tool policy name a list", "toolPolicies:\n  - name: [a]\n", "t.yaml:2: name must be a scalar, not a list"},
		{"tool policy file missing", "toolPolicies:\n  - policy: p.json\n    cases: c.json\n", "t.yaml:2: policy: no file p.json"},
		{"tool policy empty", "toolPolicies:\n  - policy:\n    cases: c.json\n", "t.yaml:2: policy is empty"},
		{"relationships without schema", "relationships: doc:a#viewer@user:b\ntoolPolicies: []\n", "need a schema"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("t.yaml", []byte(tc.src), noFiles)
			if err == nil {
				t.Fatalf("parsed:\n%s", tc.src)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q\nwant it to contain %q", err, tc.want)
			}
		})
	}
}

func TestParseToolPolicyErrors(t *testing.T) {
	read := files(map[string]string{
		"bad.json":   `{"version": 1, "rules": [{"id": "x"}]}`,
		"p.json":     `{"version": 1, "rules": [{"id": "echo", "effect": "allow", "agents": ["*"], "upstreams": ["fake"], "tools": ["echo"]}]}`,
		"cases.json": `{"version": 1, "cases": []}`,
	})
	for _, tc := range []struct{ name, src, want string }{
		{"policy refused", "toolPolicies:\n  - policy: bad.json\n    cases: cases.json\n", "t.yaml:2: policy bad.json: "},
		{"cases refused", "toolPolicies:\n  - policy: p.json\n    cases: cases.json\n", "t.yaml:3: cases cases.json: cases: no cases"},
		{"inline cases refused", "toolPolicies:\n  - policy: p.json\n    cases:\n      version: 2\n", "t.yaml:3: cases (inline): cases: version must be 1"},
		{"inline cases with unknown field", "toolPolicies:\n  - policy: p.json\n    cases: {version: 1, cases: [{name: a, subject: {agent: x}, call: {tool: fake.echo}, expect: {decision: allow}, extra: 1}]}\n", "unknown field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("t.yaml", []byte(tc.src), read)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestReadFileLimits(t *testing.T) {
	dir := t.TempDir()
	big := dir + "/big.yaml"
	if err := os.WriteFile(big, make([]byte, MaxFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("big file: %v", err)
	}
	if _, err := Parse("x", make([]byte, MaxFileBytes+1), noFiles); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("big source: %v", err)
	}
	if _, err := ReadFile(dir + "/missing.yaml"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	// Named files are read relative to the test file; an absolute name as
	// it is.
	if err := os.WriteFile(dir+"/s.schema", []byte("definition user {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/rel.yaml", []byte("schemaFile: s.schema\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/abs.yaml", []byte("schemaFile: "+dir+"/s.schema\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rel.yaml", "abs.yaml"} {
		f, err := ReadFile(dir + "/" + name)
		if err != nil || f.Schema != "definition user {}\n" {
			t.Fatalf("%s: %v %+v", name, err, f)
		}
	}
}

// Any input is parsed or refused with an error naming the file; every
// relationship, assertion and validation of a file that parses names a
// line in it.
func FuzzParseFile(f *testing.F) {
	for _, s := range []string{
		"schema: definition user {}\n",
		"schema: |-\n  definition user {}\nrelationships: |-\n  doc:a#viewer@user:b[c:{\"x\": 1}][expiration:2030-01-01T00:00:00Z]\n",
		"schema: x\nassertions:\n  assertTrue: ['doc:a#view@user:b with {\"k\": 1}']\n",
		"schema: x\nvalidation:\n  doc:a#view: ['[user:* - {user:a}] is <doc:a#viewer>/<doc:b#v>', '[user:b[...]]']\n",
		"toolPolicies:\n  - policy: {version: 1, rules: []}\n    cases: {version: 1, cases: []}\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		file, err := Parse("f.yaml", src, noFiles)
		if err != nil {
			if !strings.HasPrefix(err.Error(), "f.yaml:") {
				t.Fatalf("error without the file name: %v", err)
			}
			return
		}
		lines := bytes.Count(src, []byte("\n")) + 1
		for _, r := range file.Relationships {
			if r.Line < 1 || r.Line > lines {
				t.Fatalf("relationship on line %d of %d", r.Line, lines)
			}
		}
		for _, a := range file.Assertions {
			if a.Line < 1 || a.Line > lines {
				t.Fatalf("assertion on line %d of %d", a.Line, lines)
			}
		}
		for _, v := range file.Validations {
			for _, s := range v.Subjects {
				if v.Line < 1 || s.Line < v.Line || s.Line > lines {
					t.Fatalf("validation on line %d, subject on %d, of %d", v.Line, s.Line, lines)
				}
			}
		}
	})
}
