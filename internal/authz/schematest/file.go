// Package schematest runs schema test files: one YAML file holds a schema,
// relationships, assertions about checks, the exact subjects expected to
// hold permissions, and tool policy cases in toolgate's case format, so a
// change to a schema or to a tool policy is tested by the same file in the
// same pull request. "authz ctl test" runs them.
//
//	schema: |-
//	  definition user {}
//	  definition doc {
//	    relation viewer: user | user:*
//	    relation banned: user
//	    permission view = viewer - banned
//	  }
//	relationships: |-
//	  doc:readme#viewer@user:*
//	  doc:readme#banned@user:mallory
//	assertions:
//	  assertTrue:
//	    - doc:readme#view@user:alice
//	  assertFalse:
//	    - doc:readme#view@user:mallory
//	validation:
//	  doc:readme#view:
//	    - "[user:* - {user:mallory}]"
//	toolPolicies:
//	  - policy: ../toolgate/policy.json
//	    cases: ../toolgate/policy_cases.json
//
// The keys follow SpiceDB's validation files, so such a file mostly runs
// unchanged; the differences are listed in docs/DESIGN.md.
//
// schema is the schema text; schemaFile names a file holding it instead,
// relative to the test file. relationships holds one relationship per
// line as the API writes them, optionally followed by [caveat],
// [caveat:{json context}] and [expiration:RFC 3339 time]. Blank lines and
// lines starting with // or # are skipped. They are written as one
// revision.
//
// assertions has assertTrue (allowed), assertFalse (denied) and
// assertCaveated (conditional on caveat parameters the check does not
// supply), each a list of resource#permission@subject, optionally followed
// by "with" and a JSON object of caveat parameters.
//
// validation maps resource#permission to every subject that holds it, of
// every type the schema defines: [type:id], [type:id[...]] for a subject
// that holds it conditionally, and [type:* - {type:a, type:b}] for every
// object of a type but the ones listed. An entry may end with "is" and the
// relations that grant it, <resource#relation> separated by "/"; each named
// relation must find the subject too. The list must be exact: a subject
// found but not listed fails, and so does one listed but not found.
//
// toolPolicies is a list of {policy, cases} pairs (and an optional name):
// each is a file name, relative to the test file, or the document written
// in place. The policy is toolgate's policy format and the cases its case
// file format, both read by the same code as "authz mcp policy test".
package schematest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/authz/store"
)

// MaxFileBytes bounds a test file and every file it names.
const MaxFileBytes = 16 << 20

// File is a parsed test file.
type File struct {
	Name string // the file's name as given, for reports

	Schema     string
	SchemaLine int // the line of the schema key, or of schemaFile

	Relationships []Relationship
	Assertions    []Assertion
	Validations   []Validation
	ToolPolicies  []ToolPolicy
}

// Relationship is one line of relationships.
type Relationship struct {
	Line   int
	Update store.Update
}

// Expect is the answer an assertion expects.
type Expect uint8

// What an assertion expects.
const (
	ExpectAllowed Expect = iota
	ExpectDenied
	ExpectConditional
)

// Key is the assertion list's name in the file.
func (e Expect) Key() string {
	switch e {
	case ExpectDenied:
		return "assertFalse"
	case ExpectConditional:
		return "assertCaveated"
	}
	return "assertTrue"
}

// Assertion is one check and the answer it must give.
type Assertion struct {
	Line    int
	Text    string // as written
	Expect  Expect
	Request Request
	Context map[string]any // nil when none is given
}

// Request is a check: Subject holds Permission on ResourceType:ResourceID.
type Request struct {
	ResourceType, ResourceID, Permission string
	Subject                              store.Subject
}

func (r Request) String() string {
	return r.ResourceType + ":" + r.ResourceID + "#" + r.Permission + "@" + r.Subject.String()
}

// Validation is the exact list of subjects expected to hold a permission.
type Validation struct {
	Line                                 int
	ResourceType, ResourceID, Permission string
	Subjects                             []ExpectedSubject
}

// Target is "resource#permission".
func (v Validation) Target() string {
	return v.ResourceType + ":" + v.ResourceID + "#" + v.Permission
}

// ExpectedSubject is one entry of a validation.
type ExpectedSubject struct {
	Line        int
	Text        string
	Type, ID    string   // ID is "*" for a wildcard
	Excluded    []string // a wildcard's exceptions, IDs of Type, sorted
	Conditional bool
	Via         []Via // the relations that grant it; none when not given
}

// Key identifies the subject within a validation.
func (s ExpectedSubject) Key() string { return s.Type + ":" + s.ID }

// Via is one <resource#relation> of an expected subject.
type Via struct {
	ResourceType, ResourceID, Relation string
}

func (v Via) String() string { return v.ResourceType + ":" + v.ResourceID + "#" + v.Relation }

// ToolPolicy is a tool policy and its cases.
type ToolPolicy struct {
	Line   int
	Name   string
	Policy *policy.Policy
	Cases  *policy.Cases
}

// ReadFile reads and parses the test file at path.
func ReadFile(path string) (*File, error) {
	src, err := readLimited(path)
	if err != nil {
		return nil, err
	}
	return Parse(path, src, func(name string) ([]byte, error) {
		if !filepath.IsAbs(name) {
			name = filepath.Join(filepath.Dir(path), name)
		}
		return readLimited(name)
	})
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(io.LimitReader(f, MaxFileBytes+1)); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if b.Len() > MaxFileBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, MaxFileBytes)
	}
	return b.Bytes(), nil
}

// Parse parses a test file. name is used in errors; readFile reads the
// files the test file names (schemaFile, and tool policies and cases given
// by name).
func Parse(name string, src []byte, readFile func(string) ([]byte, error)) (*File, error) {
	if len(src) > MaxFileBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, MaxFileBytes)
	}
	root, err := parseYAML(src)
	if err != nil {
		var ye *yamlError
		if errors.As(err, &ye) {
			return nil, fmt.Errorf("%s:%d: %s", name, ye.line, ye.msg)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	d := &decoder{name: name, read: readFile, f: &File{Name: name}}
	if err := d.file(root); err != nil {
		return nil, err
	}
	return d.f, nil
}

type decoder struct {
	name string
	read func(string) ([]byte, error)
	f    *File
}

func (d *decoder) errf(line int, format string, args ...any) error {
	return fmt.Errorf("%s:%d: %s", d.name, line, fmt.Sprintf(format, args...))
}

func (d *decoder) want(n *node, kind nodeKind, what string) error {
	if n.kind != kind {
		return d.errf(n.line, "%s must be %s, not %s", what, kind, n.kind)
	}
	return nil
}

func (d *decoder) str(n *node, what string) (string, error) {
	if err := d.want(n, scalarNode, what); err != nil {
		return "", err
	}
	return n.value, nil
}

func (d *decoder) file(root *node) error {
	if root.isNull() {
		return d.errf(root.line, "the file is empty")
	}
	if err := d.want(root, mappingNode, "the file"); err != nil {
		return err
	}
	var schemaSet bool
	for _, e := range root.entries {
		var err error
		switch e.key {
		case "schema", "schemaFile":
			if schemaSet {
				return d.errf(e.line, "give schema or schemaFile, not both")
			}
			schemaSet = true
			err = d.schema(e)
		case "relationships":
			err = d.relationships(e.value)
		case "assertions":
			err = d.assertions(e.value)
		case "validation":
			err = d.validation(e.value)
		case "toolPolicies":
			err = d.toolPolicies(e.value)
		default:
			err = d.errf(e.line, "unknown key %q (schema, schemaFile, relationships, assertions, validation, toolPolicies)", e.key)
		}
		if err != nil {
			return err
		}
	}
	if !schemaSet && (len(d.f.Relationships) > 0 || len(d.f.Assertions) > 0 || len(d.f.Validations) > 0) {
		return d.errf(root.line, "relationships, assertions and validation need a schema")
	}
	if !schemaSet && len(d.f.ToolPolicies) == 0 {
		return d.errf(root.line, "the file has no schema and no toolPolicies")
	}
	return nil
}

func (d *decoder) schema(e entry) error {
	v, err := d.str(e.value, e.key)
	if err != nil {
		return err
	}
	d.f.SchemaLine = e.line
	if e.key == "schemaFile" {
		src, err := d.read(v)
		if err != nil {
			return d.errf(e.line, "schemaFile: %v", err)
		}
		v = string(src)
	}
	if strings.TrimSpace(v) == "" {
		return d.errf(e.line, "%s is empty", e.key)
	}
	d.f.Schema = v
	return nil
}

// lines calls fn for each line of a block of text that is not blank or a
// comment, with its line number in the file. A literal block's text starts
// on the line after its key.
func lines(n *node, fn func(line int, text string) error) error {
	first := n.line
	if n.style == literalStyle {
		first++
	}
	for i, l := range strings.Split(n.value, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") {
			continue
		}
		if err := fn(first+i, t); err != nil {
			return err
		}
	}
	return nil
}

func (d *decoder) relationships(n *node) error {
	if n.isNull() {
		return nil
	}
	if _, err := d.str(n, "relationships"); err != nil {
		return err
	}
	return lines(n, func(line int, t string) error {
		u, err := parseRelationship(t)
		if err != nil {
			return d.errf(line, "%v", err)
		}
		d.f.Relationships = append(d.f.Relationships, Relationship{Line: line, Update: u})
		return nil
	})
}

// parseRelationship parses a relationship line with its optional
// [caveat], [caveat:{context}] or [caveat {context}] and
// [expiration:time] suffixes.
func parseRelationship(t string) (store.Update, error) {
	relText, rest, _ := strings.Cut(t, "[")
	rel, err := store.ParseRelationship(strings.TrimSpace(relText))
	if err != nil {
		return store.Update{}, err
	}
	u := store.Update{Op: store.OpTouch, Relationship: rel}
	if rest == "" && !strings.Contains(t, "[") {
		return u, nil
	}
	rest = "[" + rest
	for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimSpace(rest) {
		if rest[0] != '[' {
			return store.Update{}, fmt.Errorf("unexpected %q after the relationship", clip(rest))
		}
		body := rest[1:]
		i := strings.IndexAny(body, ":]{ ")
		if i < 0 {
			return store.Update{}, errors.New("a [ is not closed")
		}
		word := body[:i]
		body = strings.TrimLeft(body[i:], " ")
		var ctx map[string]any
		if strings.HasPrefix(body, ":") || strings.HasPrefix(body, "{") {
			body = strings.TrimLeft(strings.TrimPrefix(body, ":"), " ")
			if word == "expiration" {
				end := strings.IndexByte(body, ']')
				if end < 0 {
					return store.Update{}, errors.New("a [ is not closed")
				}
				if !u.ExpiresAt.IsZero() {
					return store.Update{}, errors.New("two expirations")
				}
				at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(body[:end]))
				if err != nil {
					return store.Update{}, fmt.Errorf("expiration: %v", err)
				}
				u.ExpiresAt = at
				rest = body[end+1:]
				continue
			}
			dec := json.NewDecoder(strings.NewReader(body))
			dec.UseNumber()
			if err := dec.Decode(&ctx); err != nil || ctx == nil {
				return store.Update{}, fmt.Errorf("caveat %s: the context must be a JSON object", word)
			}
			body = strings.TrimLeft(body[dec.InputOffset():], " ")
		}
		if !strings.HasPrefix(body, "]") {
			return store.Update{}, fmt.Errorf("caveat %s: expected ]", word)
		}
		if word == "" || word == "expiration" {
			return store.Update{}, fmt.Errorf("[%s] needs a caveat name or expiration:time", word)
		}
		if u.Caveat != nil {
			return store.Update{}, errors.New("two caveats")
		}
		u.Caveat = &store.Caveat{Name: word, Context: ctx}
		rest = body[1:]
	}
	return u, nil
}

// parseRequest parses "resource#permission@subject".
func parseRequest(s string) (Request, error) {
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return Request{}, fmt.Errorf("%q: want resource#permission@subject", s)
	}
	res, sub := s[:at], s[at+1:]
	hash := strings.LastIndexByte(res, '#')
	typ, id, ok := strings.Cut(res[:max(hash, 0)], ":")
	if hash < 0 || !ok || typ == "" || id == "" || res[hash+1:] == "" {
		return Request{}, fmt.Errorf("%q: want resource#permission@subject", s)
	}
	subject, err := store.ParseSubject(sub, false)
	if err != nil {
		return Request{}, err
	}
	return Request{ResourceType: typ, ResourceID: id, Permission: res[hash+1:], Subject: subject}, nil
}

func (d *decoder) assertions(n *node) error {
	if n.isNull() {
		return nil
	}
	if err := d.want(n, mappingNode, "assertions"); err != nil {
		return err
	}
	for _, e := range n.entries {
		var want Expect
		switch e.key {
		case "assertTrue":
			want = ExpectAllowed
		case "assertFalse":
			want = ExpectDenied
		case "assertCaveated":
			want = ExpectConditional
		default:
			return d.errf(e.line, "unknown assertion list %q (assertTrue, assertFalse, assertCaveated)", e.key)
		}
		if e.value.isNull() {
			continue
		}
		if err := d.want(e.value, sequenceNode, e.key); err != nil {
			return err
		}
		for _, it := range e.value.items {
			t, err := d.str(it, "an assertion")
			if err != nil {
				return err
			}
			a, err := parseAssertion(strings.TrimSpace(t))
			if err != nil {
				return d.errf(it.line, "%s: %v", e.key, err)
			}
			a.Line, a.Text, a.Expect = it.line, strings.TrimSpace(t), want
			d.f.Assertions = append(d.f.Assertions, a)
		}
	}
	return nil
}

func parseAssertion(t string) (Assertion, error) {
	spec, ctxText, hasCtx := strings.Cut(t, " with ")
	req, err := parseRequest(strings.TrimSpace(spec))
	if err != nil {
		return Assertion{}, err
	}
	a := Assertion{Request: req}
	if hasCtx {
		dec := json.NewDecoder(strings.NewReader(ctxText))
		dec.UseNumber()
		if err := dec.Decode(&a.Context); err != nil || a.Context == nil {
			return Assertion{}, errors.New("the context after \"with\" must be a JSON object")
		}
		if strings.TrimSpace(ctxText[dec.InputOffset():]) != "" {
			return Assertion{}, errors.New("text after the context")
		}
	}
	return a, nil
}

func (d *decoder) validation(n *node) error {
	if n.isNull() {
		return nil
	}
	if err := d.want(n, mappingNode, "validation"); err != nil {
		return err
	}
	for _, e := range n.entries {
		hash := strings.LastIndexByte(e.key, '#')
		typ, id, ok := strings.Cut(e.key[:max(hash, 0)], ":")
		if hash < 0 || !ok || typ == "" || id == "" || e.key[hash+1:] == "" {
			return d.errf(e.line, "validation key %q: want resource#permission", e.key)
		}
		v := Validation{Line: e.line, ResourceType: typ, ResourceID: id, Permission: e.key[hash+1:]}
		if !e.value.isNull() {
			if err := d.want(e.value, sequenceNode, "validation of "+e.key); err != nil {
				return err
			}
			seen := map[string]int{}
			for _, it := range e.value.items {
				t, err := d.str(it, "an expected subject")
				if err != nil {
					return err
				}
				s, err := parseExpected(strings.TrimSpace(t))
				if err != nil {
					return d.errf(it.line, "%s: %v", e.key, err)
				}
				if prev, dup := seen[s.Key()]; dup {
					return d.errf(it.line, "%s: %s is listed twice (first on line %d)", e.key, s.Key(), prev)
				}
				seen[s.Key()] = it.line
				s.Line, s.Text = it.line, strings.TrimSpace(t)
				v.Subjects = append(v.Subjects, s)
			}
		}
		d.f.Validations = append(d.f.Validations, v)
	}
	return nil
}

// parseExpected parses "[type:id]", "[type:id[...]]" or
// "[type:* - {type:a, type:b}]", optionally followed by
// "is <resource#relation>/<...>".
func parseExpected(t string) (ExpectedSubject, error) {
	var s ExpectedSubject
	if !strings.HasPrefix(t, "[") {
		return s, fmt.Errorf("%q: an expected subject is written [type:id]", t)
	}
	end, depth := -1, 0
	for i := 0; i < len(t) && end < 0; i++ {
		switch t[i] {
		case '[':
			depth++
		case ']':
			if depth--; depth == 0 {
				end = i
			}
		}
	}
	if end < 0 {
		return s, fmt.Errorf("%q: [ is not closed", t)
	}
	body, rest := t[1:end], strings.TrimSpace(t[end+1:])
	if b, ok := strings.CutSuffix(body, "[...]"); ok {
		body, s.Conditional = b, true
	}
	subj, excl, hasExcl := strings.Cut(body, " - ")
	sub, err := store.ParseSubject(strings.TrimSpace(subj), true)
	if err != nil {
		return s, err
	}
	if sub.Relation != "" {
		return s, fmt.Errorf("%q: expected subjects are objects, not usersets", t)
	}
	s.Type, s.ID = sub.Type, sub.ID
	if hasExcl {
		if s.ID != "*" {
			return s, fmt.Errorf("%q: only a wildcard has exceptions", t)
		}
		excl = strings.TrimSpace(excl)
		if !strings.HasPrefix(excl, "{") || !strings.HasSuffix(excl, "}") {
			return s, fmt.Errorf("%q: exceptions are written {type:a, type:b}", t)
		}
		for _, x := range strings.Split(excl[1:len(excl)-1], ",") {
			xs, err := store.ParseSubject(strings.TrimSpace(x), false)
			if err != nil {
				return s, err
			}
			if xs.Type != s.Type || xs.Relation != "" {
				return s, fmt.Errorf("%q: exception %s is not a %s object", t, strings.TrimSpace(x), s.Type)
			}
			s.Excluded = append(s.Excluded, xs.ID)
		}
		sortUnique(&s.Excluded)
	}
	if rest == "" {
		return s, nil
	}
	via, ok := strings.CutPrefix(rest, "is ")
	if !ok {
		return s, fmt.Errorf("%q: expected \"is <resource#relation>\" after the subject", t)
	}
	for _, v := range strings.Split(via, "/") {
		v = strings.TrimSpace(v)
		if !strings.HasPrefix(v, "<") || !strings.HasSuffix(v, ">") {
			return s, fmt.Errorf("%q: relations are written <resource#relation>", t)
		}
		r := v[1 : len(v)-1]
		hash := strings.LastIndexByte(r, '#')
		typ, id, ok := strings.Cut(r[:max(hash, 0)], ":")
		if hash < 0 || !ok || typ == "" || id == "" || r[hash+1:] == "" {
			return s, fmt.Errorf("%q: relations are written <resource#relation>", t)
		}
		s.Via = append(s.Via, Via{typ, id, r[hash+1:]})
	}
	return s, nil
}

func (d *decoder) toolPolicies(n *node) error {
	if n.isNull() {
		return nil
	}
	if err := d.want(n, sequenceNode, "toolPolicies"); err != nil {
		return err
	}
	for i, it := range n.items {
		if err := d.want(it, mappingNode, "a tool policy"); err != nil {
			return err
		}
		tp := ToolPolicy{Line: it.line}
		var pol, cases *entry
		for j := range it.entries {
			e := &it.entries[j]
			switch e.key {
			case "name":
				v, err := d.str(e.value, "name")
				if err != nil {
					return err
				}
				tp.Name = v
			case "policy":
				pol = e
			case "cases":
				cases = e
			default:
				return d.errf(e.line, "unknown key %q in a tool policy (name, policy, cases)", e.key)
			}
		}
		if pol == nil || cases == nil {
			return d.errf(it.line, "a tool policy needs policy and cases")
		}
		src, polName, err := d.document(pol)
		if err != nil {
			return err
		}
		if tp.Policy, err = policy.Parse(src); err != nil {
			return d.errf(pol.line, "policy %s: %v", polName, err)
		}
		src, casesName, err := d.document(cases)
		if err != nil {
			return err
		}
		if tp.Cases, err = policy.ParseCases(src); err != nil {
			return d.errf(cases.line, "cases %s: %v", casesName, err)
		}
		if tp.Name == "" {
			tp.Name = casesName
			if casesName == "(inline)" {
				tp.Name = fmt.Sprintf("tool policy %d", i+1)
			}
		}
		d.f.ToolPolicies = append(d.f.ToolPolicies, tp)
	}
	return nil
}

// document is the JSON of a policy or cases entry: the file it names, or
// the document written in place.
func (d *decoder) document(e *entry) ([]byte, string, error) {
	if e.value.kind == scalarNode {
		if e.value.isNull() {
			return nil, "", d.errf(e.line, "%s is empty", e.key)
		}
		src, err := d.read(e.value.value)
		if err != nil {
			return nil, "", d.errf(e.line, "%s: %v", e.key, err)
		}
		return src, e.value.value, nil
	}
	return toJSON(e.value), "(inline)", nil
}

func sortUnique(s *[]string) {
	slices.Sort(*s)
	*s = slices.Compact(*s)
}
