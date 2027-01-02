package schematest

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// yamlJSON parses src and returns it as JSON, for comparing structure.
func yamlJSON(t *testing.T, src string) string {
	t.Helper()
	n, err := parseYAML([]byte(src))
	if err != nil {
		t.Fatalf("parse %q: %v", src, err)
	}
	return string(toJSON(n))
}

func TestYAMLStructures(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"empty", "", `null`},
		{"comments only", "# nothing\n\n  # here\n", `null`},
		{"mapping", "a: 1\nb: two\n", `{"a":1,"b":"two"}`},
		{"order kept", "z: 1\na: 2\nm: 3", `{"z":1,"a":2,"m":3}`},
		{"nested", "a:\n  b:\n    c: d\n  e: f\ng: h\n", `{"a":{"b":{"c":"d"},"e":"f"},"g":"h"}`},
		{"list under key", "a:\n  - x\n  - y\n", `{"a":["x","y"]}`},
		{"list at key indent", "a:\n- x\n- y\nb: z\n", `{"a":["x","y"],"b":"z"}`},
		{"compact mapping items", "- name: a\n  v: 1\n- name: b\n", `[{"name":"a","v":1},{"name":"b"}]`},
		{"nested list items", "- - a\n  - b\n- c\n", `[["a","b"],"c"]`},
		{"item on next line", "-\n  a: b\n- \n", `[{"a":"b"},null]`},
		{"empty values", "a:\nb: ~\nc: null\n", `{"a":null,"b":null,"c":null}`},
		{"plain keeps colons and hashes", "a: doc:x#view@user:y\n", `{"a":"doc:x#view@user:y"}`},
		{"key with colons", "doc:x#view:\n  - \"[user:a]\"\n", `{"doc:x#view":["[user:a]"]}`},
		{"comment after value", "a: b # why\nc: 'd # not a comment' # but this is\n", `{"a":"b","c":"d # not a comment"}`},
		{"quoted styles", `a: 'it''s'` + "\n" + `b: "tab\there \u00e9 \U0001F600 \x41 \"q\" \\"` + "\n",
			`{"a":"it's","b":"tab\there é 😀 A \"q\" \\"}`},
		{"surrogate pair", `a: "\ud83d\ude00"`, `{"a":"😀"}`},
		{"quoted keys", `"a b": 1` + "\n" + `'c': 2` + "\n", `{"a b":1,"c":2}`},
		{"quoted numbers stay strings", "a: \"1\"\nb: '2'\nc: 3\nd: -1.5e3\ne: 01\nf: 1_000\n",
			`{"a":"1","b":"2","c":3,"d":-1.5e3,"e":"01","f":"1_000"}`},
		{"no implicit booleans", "a: yes\nb: no\nc: on\nd: true\n", `{"a":"yes","b":"no","c":"on","d":true}`},
		{"literal clip", "a: |\n  one\n  two\n\nb: c\n", `{"a":"one\ntwo\n","b":"c"}`},
		{"literal strip", "a: |-\n  one\n    indented\n  two\n", `{"a":"one\n  indented\ntwo"}`},
		{"literal keep", "a: |+\n  one\n\n\nb: c\n", `{"a":"one\n\n\n","b":"c"}`},
		{"literal keeps comments and blank lines", "a: |-\n  x # y\n\n  # z\n  w\n", `{"a":"x # y\n\n# z\nw"}`},
		{"literal empty", "a: |\nb: c\n", `{"a":"","b":"c"}`},
		{"literal in a list", "- |-\n  x\n  y\n- z\n", `["x\ny","z"]`},
		{"flow", "a: {b: 1, c: [x, 'y', \"z\"], d: {}}\n", `{"a":{"b":1,"c":["x","y","z"],"d":{}}}`},
		{"flow trailing comma", "a: [1, 2,]\n", `{"a":[1,2]}`},
		{"json document", `{"version": 1, "cases": [{"name": "n", "expect": {"decision": "allow"}}]}`,
			`{"version":1,"cases":[{"name":"n","expect":{"decision":"allow"}}]}`},
		{"json without spaces", `{"a":1,"b":[true,false,null]}`, `{"a":1,"b":[true,false,null]}`},
		{"flow over lines", "a: {\n  b: 1,   # one\n  c: [\n    x,\n    y\n  ]\n}\nd: e\n", `{"a":{"b":1,"c":["x","y"]},"d":"e"}`},
		{"flow in a list", "- {a: 1}\n- [b]\n", `[{"a":1},["b"]]`},
		{"flow plain with colon", "a: [doc:x#view@user:y, 'k: v']\n", `{"a":["doc:x#view@user:y","k: v"]}`},
		{"leading document marker", "---\na: b\n", `{"a":"b"}`},
		{"byte order mark and CRLF", "\ufeffa: b\r\nc: d\r\n", `{"a":"b","c":"d"}`},
		{"scalar document", "hello\n", `"hello"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := yamlJSON(t, tc.src); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
			// The JSON is valid.
			var v any
			if err := json.Unmarshal([]byte(tc.want), &v); err != nil {
				t.Fatalf("bad want: %v", err)
			}
		})
	}
}

func TestYAMLLines(t *testing.T) {
	src := "a: 1\n\n# c\nb:\n  - x\n  - k: v\n    l: |\n      text\nc: {d: [1,\n  2]}\n"
	n, err := parseYAML([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	b := n.entries[1]
	c := n.entries[2]
	checks := []struct {
		what      string
		got, want int
	}{
		{"a", n.entries[0].line, 1},
		{"b", b.line, 4},
		{"b list", b.value.line, 5},
		{"b[0]", b.value.items[0].line, 5},
		{"b[1]", b.value.items[1].line, 6},
		{"b[1].l", b.value.items[1].entries[1].line, 7},
		{"b[1].l value", b.value.items[1].entries[1].value.line, 7},
		{"c.d[1]", c.value.entries[0].value.items[1].line, 10},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s: line %d, want %d", c.what, c.got, c.want)
		}
	}
}

func TestYAMLErrors(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"duplicate key", "a: 1\nb: 2\na: 3\n", `line 3: key "a" is repeated (first on line 1)`},
		{"duplicate flow key", "a: {b: 1, b: 2}\n", `line 1: key "b" is repeated`},
		{"anchor", "a: &x 1\n", "line 1: anchors (&) are not supported"},
		{"alias", "a: *x\n", "line 1: aliases (*) are not supported"},
		{"tag", "a: !!str 1\n", "line 1: tags (!) are not supported"},
		{"folded", "a: >\n  x\n", "line 1: folded scalars (>) are not supported; use |"},
		{"directive", "%YAML 1.2\n---\na: b\n", "line 1: directives (%) are not supported"},
		{"second document", "a: b\n---\nc: d\n", "line 2: a file holds one YAML document"},
		{"tab indent", "a:\n\tb: c\n", "line 2: tabs cannot indent YAML; use spaces"},
		{"multi-line plain", "a: one\n  two\n", `line 2: unexpected indentation or text "two"`},
		{"over-indented key", "a: 1\n  b: 2\n", `line 2: unexpected indentation`},
		{"key then item", "a: 1\n- b\n", "line 2: a list item where a key was expected"},
		{"unclosed quote", "a: \"b\n", "line 1: quoted value is not closed on its line"},
		{"text after quote", "a: \"b\" c\n", `line 1: text after a quoted value: "c"`},
		{"unknown escape", `a: "\q"`, `line 1: unknown escape \q`},
		{"bad unicode escape", `a: "\uzzzz"`, `line 1: bad escape \uzzzz`},
		{"lone surrogate", `a: "\ud800x"`, `line 1: unpaired surrogate \ud800`},
		{"unclosed flow", "a: [1, 2\nb: c\n", "line 2: expected ',' or ']' in a flow collection"},
		{"flow never closed", "a: [1, 2,\n", "line 1: the flow collection is not closed"},
		{"flow key never closed", "a: {b: 1,\n", "line 1: the flow collection is not closed"},
		{"flow key without colon", "a: {b}\n", `key "b" has no ':' in a flow mapping`},
		{"text after flow", "a: [1] x\n", `line 1: text after a flow collection: "x"`},
		{"mapping on key line", "a: b: c\n", "line 1: a mapping cannot start on the same line as its key"},
		{"item on key line", "a: - b\n", "line 1: a list item cannot follow on the same line"},
		{"complex key", "? a\n: b\n", "line 1: complex keys (?) are not supported"},
		{"bad block header", "a: |2\n  x\n", `line 1: block scalar header "|2" is not supported`},
		{"block dedent", "a:\n    b: |\n        x\n      y\n", "line 4: a line of the block is indented less than its first line"},
		{"indented document", "  a: b\n", "line 1: the document must start at the first column"},
		{"not utf8", "a: \xff\n", "line 1: the file is not UTF-8"},
		{"at sign", "a: @b\n", "line 1: a plain value cannot start with '@'; quote it"},
		{"too deep", strings.Repeat("[", maxYAMLDepth+2) + strings.Repeat("]", maxYAMLDepth+2), "nested deeper than"},
		{"flow value missing", "a: [,]\n", `expected a value, got ','`},
		{"flow anchor", "a: [&x 1]\n", `'&' cannot start a value in a flow collection`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseYAML([]byte(tc.src))
			if err == nil {
				t.Fatalf("parsed %q", tc.src)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// A deep block structure is refused, not a stack overflow.
func TestYAMLDeepBlocks(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxYAMLDepth+5; i++ {
		b.WriteString(strings.Repeat(" ", i) + "k:\n")
	}
	b.WriteString(strings.Repeat(" ", maxYAMLDepth+5) + "v\n")
	if _, err := parseYAML([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "nested deeper") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzParseYAML(f *testing.F) {
	for _, s := range []string{"a: 1\n", "- a\n- b: c\n", "a: |\n  x\n", "a: {b: [1, 'c']}\n", `{"a": "\u00e9"}`, "---\n", "a:\n- b\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		watch := time.AfterFunc(5*time.Second, func() { panic(fmt.Sprintf("parseYAML(%q) runs longer than 5s", src)) })
		defer watch.Stop()
		n, err := parseYAML(src)
		if err != nil {
			return
		}
		b := toJSON(n)
		if !json.Valid(b) {
			t.Fatalf("toJSON gave invalid JSON %q for %q", b, src)
		}
	})
}
