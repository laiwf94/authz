package schematest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The test files are YAML, read by the small parser in this file rather
// than a third-party module (docs/DEPENDENCIES.md): it accepts the part of
// YAML that test files need and refuses the rest with the line it stopped
// at, so a file means one thing and a mistake is named.
//
// Accepted: block mappings and sequences (with "- key: value" items),
// plain, single-quoted and double-quoted scalars, literal block scalars
// (|, |- and |+), flow mappings and sequences ({...} and [...], which may
// span lines, so a JSON document is accepted as it is), comments, and one
// leading "---". Refused: anchors, aliases, tags, directives, folded
// scalars (>), more than one document, multi-line plain or quoted scalars,
// complex keys, tabs in indentation and duplicate keys.
//
// Every scalar is kept as text with its style. Nothing is converted on
// reading ("no" stays the string "no"); the reader of a field decides what
// it must be, and toJSON gives plain true, false, null and numbers their
// JSON meaning when a node is handed to a JSON format.

// Limits on a YAML document.
const (
	maxYAMLDepth = 64
)

// nodeKind is the kind of a YAML node.
type nodeKind uint8

const (
	scalarNode nodeKind = iota
	mappingNode
	sequenceNode
)

func (k nodeKind) String() string {
	switch k {
	case mappingNode:
		return "a mapping"
	case sequenceNode:
		return "a list"
	}
	return "a scalar"
}

// scalarStyle is how a scalar was written.
type scalarStyle uint8

const (
	plainStyle scalarStyle = iota
	quotedStyle
	literalStyle
)

// node is one parsed YAML value and the line (from 1) it starts on.
type node struct {
	kind    nodeKind
	line    int
	value   string      // scalars
	style   scalarStyle // scalars
	entries []entry     // mappings, in file order
	items   []*node     // sequences
}

// entry is one key of a mapping.
type entry struct {
	key   string
	line  int
	value *node
}

// isNull reports whether n is an empty or null plain scalar.
func (n *node) isNull() bool {
	return n.kind == scalarNode && n.style == plainStyle && (n.value == "" || n.value == "null" || n.value == "~")
}

// yamlError is a parse error at a line.
type yamlError struct {
	line int
	msg  string
}

func (e *yamlError) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

func errAt(line int, format string, args ...any) error {
	return &yamlError{line, fmt.Sprintf(format, args...)}
}

// parseYAML parses one YAML document. An empty document is a null scalar.
func parseYAML(src []byte) (*node, error) {
	if !utf8.Valid(src) {
		return nil, errAt(1, "the file is not UTF-8")
	}
	src = bytes.TrimPrefix(src, []byte("\ufeff"))
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	p := &yparser{lines: strings.Split(text, "\n")}
	if err := p.prologue(); err != nil {
		return nil, err
	}
	i, ok := p.nextContent()
	if !ok {
		return &node{kind: scalarNode, line: 1}, nil
	}
	ind, err := p.indent(i)
	if err != nil {
		return nil, err
	}
	if ind != 0 {
		return nil, errAt(i+1, "the document must start at the first column")
	}
	n, err := p.block(0, 0)
	if err != nil {
		return nil, err
	}
	if i, ok := p.nextContent(); ok {
		return nil, p.unexpected(i)
	}
	return n, nil
}

type yparser struct {
	lines []string
	pos   int // the next line to read
}

// prologue skips comments and one leading "---", and refuses directives.
func (p *yparser) prologue() error {
	for i := p.pos; i < len(p.lines); i++ {
		t := strings.TrimRight(p.lines[i], " \t")
		switch {
		case t == "" || strings.HasPrefix(strings.TrimLeft(t, " "), "#"):
			continue
		case strings.HasPrefix(t, "%"):
			return errAt(i+1, "directives (%%) are not supported")
		case t == "---" || strings.HasPrefix(t, "--- #"):
			p.lines[i] = ""
		}
		return nil
	}
	return nil
}

// blankOrComment reports whether line i holds nothing but a comment.
func (p *yparser) blankOrComment(i int) bool {
	t := strings.TrimLeft(p.lines[i], " \t")
	return t == "" || t[0] == '#'
}

// nextContent finds the next line from p.pos that is not blank or a
// comment, and moves p.pos to it.
func (p *yparser) nextContent() (int, bool) {
	for p.pos < len(p.lines) && p.blankOrComment(p.pos) {
		p.pos++
	}
	return p.pos, p.pos < len(p.lines)
}

// indent is the number of leading spaces of line i; a tab among them is an
// error.
func (p *yparser) indent(i int) (int, error) {
	l := p.lines[i]
	n := 0
	for n < len(l) && l[n] == ' ' {
		n++
	}
	if n < len(l) && l[n] == '\t' {
		return 0, errAt(i+1, "tabs cannot indent YAML; use spaces")
	}
	return n, nil
}

func (p *yparser) unexpected(i int) error {
	t := strings.TrimSpace(p.lines[i])
	if t == "---" || t == "..." {
		return errAt(i+1, "a file holds one YAML document")
	}
	return errAt(i+1, "unexpected indentation or text %q", clip(t))
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:37] + "..."
	}
	return s
}

// block parses the block node that starts at the next content line, whose
// indentation is ind.
func (p *yparser) block(ind, depth int) (*node, error) {
	if depth > maxYAMLDepth {
		return nil, errAt(p.pos+1, "nested deeper than %d levels", maxYAMLDepth)
	}
	i, _ := p.nextContent()
	body := p.lines[i][ind:]
	if isSeqItem(body) {
		return p.sequence(ind, depth)
	}
	if _, _, ok, err := splitKey(body, i+1); err != nil {
		return nil, err
	} else if ok {
		return p.mapping(ind, depth)
	}
	// A value on a line of its own.
	p.pos++
	n, err := p.inlineValue(body, i, ind-1, depth)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func isSeqItem(body string) bool {
	return body == "-" || strings.HasPrefix(body, "- ") || strings.HasPrefix(body, "-\t")
}

// sequence parses "- item" lines at indentation ind.
func (p *yparser) sequence(ind, depth int) (*node, error) {
	i, _ := p.nextContent()
	n := &node{kind: sequenceNode, line: i + 1}
	for {
		i, ok := p.nextContent()
		if !ok {
			return n, nil
		}
		in, err := p.indent(i)
		if err != nil {
			return nil, err
		}
		if in < ind {
			return n, nil
		}
		body := p.lines[i][in:]
		if in > ind || !isSeqItem(body) {
			if in == ind {
				return n, nil // the parent mapping's next key
			}
			return nil, p.unexpected(i)
		}
		rest := strings.TrimLeft(body[1:], " ")
		if strings.HasPrefix(rest, "\t") {
			return nil, errAt(i+1, "tabs cannot indent YAML; use spaces")
		}
		var item *node
		switch {
		case rest == "" || rest[0] == '#':
			// The item is on the following lines, or empty.
			p.pos++
			item, err = p.nested(ind, i, depth)
		case isSeqItem(rest) || startsKey(rest, i+1):
			// "- key: value" or "- - x": the item is a block node whose
			// indentation is the column its text starts at.
			col := len(p.lines[i]) - len(rest)
			p.lines[i] = strings.Repeat(" ", col) + rest
			item, err = p.block(col, depth+1)
		default:
			p.pos++
			item, err = p.inlineValue(rest, i, ind, depth)
		}
		if err != nil {
			return nil, err
		}
		n.items = append(n.items, item)
	}
}

func startsKey(s string, line int) bool {
	_, _, ok, err := splitKey(s, line)
	return ok || err != nil
}

// mapping parses "key: value" lines at indentation ind.
func (p *yparser) mapping(ind, depth int) (*node, error) {
	i, _ := p.nextContent()
	n := &node{kind: mappingNode, line: i + 1}
	seen := map[string]int{}
	for {
		i, ok := p.nextContent()
		if !ok {
			return n, nil
		}
		in, err := p.indent(i)
		if err != nil {
			return nil, err
		}
		if in < ind {
			return n, nil
		}
		if in > ind {
			return nil, p.unexpected(i)
		}
		body := p.lines[i][in:]
		if isSeqItem(body) {
			return nil, errAt(i+1, "a list item where a key was expected")
		}
		key, rest, ok, err := splitKey(body, i+1)
		if err != nil {
			return nil, err
		}
		if !ok {
			if t := strings.TrimSpace(body); t == "---" || t == "..." {
				return nil, p.unexpected(i)
			}
			return nil, errAt(i+1, "expected \"key: value\", got %q", clip(strings.TrimSpace(body)))
		}
		if prev, dup := seen[key]; dup {
			return nil, errAt(i+1, "key %q is repeated (first on line %d)", key, prev)
		}
		seen[key] = i + 1
		var v *node
		if rest == "" || rest[0] == '#' {
			p.pos++
			v, err = p.nested(ind, i, depth)
		} else {
			p.pos++
			v, err = p.inlineValue(rest, i, ind, depth)
		}
		if err != nil {
			return nil, err
		}
		n.entries = append(n.entries, entry{key: key, line: i + 1, value: v})
	}
}

// nested parses the value of a key or item whose line (line i, at
// indentation ind) ends after the indicator: a deeper block, a list at the
// same indentation (for a key), or nothing.
func (p *yparser) nested(ind, i, depth int) (*node, error) {
	j, ok := p.nextContent()
	if ok {
		in, err := p.indent(j)
		if err != nil {
			return nil, err
		}
		if in > ind {
			return p.block(in, depth+1)
		}
		if in == ind && isSeqItem(p.lines[j][in:]) && !isSeqItem(p.lines[i][ind:]) {
			return p.sequence(ind, depth+1)
		}
	}
	return &node{kind: scalarNode, line: i + 1}, nil
}

// splitKey splits "key: rest" (rest trimmed). ok is false when s is not a
// mapping entry.
func splitKey(s string, line int) (key, rest string, ok bool, err error) {
	if s == "" {
		return "", "", false, nil
	}
	switch s[0] {
	case '"', '\'':
		k, n, err := quoted(s, line)
		if err != nil {
			return "", "", false, err
		}
		after := s[n:]
		trimmed := strings.TrimLeft(after, " ")
		if !strings.HasPrefix(trimmed, ":") {
			return "", "", false, nil
		}
		after = trimmed[1:]
		if after != "" && after[0] != ' ' {
			return "", "", false, nil
		}
		return k, strings.TrimSpace(after), true, nil
	case '[', '{', '#', '|', '>', '&', '*', '!', '%', '@', '`':
		return "", "", false, nil
	case '?':
		if len(s) == 1 || s[1] == ' ' {
			return "", "", false, errAt(line, "complex keys (?) are not supported")
		}
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ':':
			if i+1 == len(s) || s[i+1] == ' ' {
				k := strings.TrimRight(s[:i], " ")
				return k, strings.TrimSpace(s[i+1:]), true, nil
			}
		case '#':
			if i > 0 && s[i-1] == ' ' {
				return "", "", false, nil
			}
		}
	}
	return "", "", false, nil
}

// inlineValue parses the value that starts within line i (text s, after
// "key:" or "- "), belonging to a node at indentation ind. p.pos is
// already past line i.
func (p *yparser) inlineValue(s string, i, ind, depth int) (*node, error) {
	line := i + 1
	switch s[0] {
	case '&':
		return nil, errAt(line, "anchors (&) are not supported")
	case '*':
		return nil, errAt(line, "aliases (*) are not supported")
	case '!':
		return nil, errAt(line, "tags (!) are not supported")
	case '>':
		return nil, errAt(line, "folded scalars (>) are not supported; use |")
	case '@', '`':
		return nil, errAt(line, "a plain value cannot start with %q; quote it", s[0])
	case '|':
		return p.literal(s, i, ind)
	case '"', '\'':
		v, n, err := quoted(s, line)
		if err != nil {
			return nil, err
		}
		if rest := strings.TrimLeft(s[n:], " "); rest != "" && rest[0] != '#' {
			return nil, errAt(line, "text after a quoted value: %q", clip(rest))
		}
		return &node{kind: scalarNode, line: line, value: v, style: quotedStyle}, nil
	case '{', '[':
		return p.flowValue(i, len(p.lines[i])-len(s), depth)
	}
	v := stripComment(s)
	if strings.HasPrefix(v, "- ") || v == "-" {
		return nil, errAt(line, "a list item cannot follow on the same line")
	}
	if _, _, ok, _ := splitKey(v, line); ok {
		return nil, errAt(line, "a mapping cannot start on the same line as its key")
	}
	return &node{kind: scalarNode, line: line, value: v}, nil
}

// stripComment removes a " #" comment and surrounding spaces from a plain
// scalar.
func stripComment(s string) string {
	for i := 1; i < len(s); i++ {
		if s[i] == '#' && (s[i-1] == ' ' || s[i-1] == '\t') {
			s = s[:i]
			break
		}
	}
	return strings.TrimSpace(s)
}

// literal parses a literal block scalar whose header "|", "|-" or "|+" is
// s, on line i, under a node at indentation ind.
func (p *yparser) literal(s string, i, ind int) (*node, error) {
	line := i + 1
	header := stripComment(s)
	chomp := byte(0)
	switch header {
	case "|":
	case "|-":
		chomp = '-'
	case "|+":
		chomp = '+'
	default:
		return nil, errAt(line, "block scalar header %q is not supported; use |, |- or |+", header)
	}
	var b strings.Builder
	content := -1
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if strings.TrimLeft(l, " ") == "" {
			if content >= 0 && len(l) > content {
				b.WriteString(l[content:])
			}
			b.WriteByte('\n')
			p.pos++
			continue
		}
		in := len(l) - len(strings.TrimLeft(l, " "))
		if content < 0 {
			if in <= ind {
				break
			}
			content = in
		}
		if in < content {
			if in > ind {
				return nil, errAt(p.pos+1, "a line of the block is indented less than its first line")
			}
			break
		}
		b.WriteString(l[content:])
		b.WriteByte('\n')
		p.pos++
	}
	v := b.String()
	// Trailing blank lines belong to the value only under |+.
	body := strings.TrimRight(v, "\n")
	switch chomp {
	case '-':
		v = body
	case 0:
		if body != "" {
			v = body + "\n"
		} else {
			v = ""
		}
	}
	return &node{kind: scalarNode, line: line, value: v, style: literalStyle}, nil
}

// quoted decodes the quoted scalar at the start of s and returns its value
// and the number of bytes it took.
func quoted(s string, line int) (string, int, error) {
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if q == '\'' {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String(), i + 1, nil
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '"':
			return b.String(), i + 1, nil
		case '\\':
			r, n, err := escape(s[i+1:], line)
			if err != nil {
				return "", 0, err
			}
			b.WriteString(r)
			i += n
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, errAt(line, "quoted value is not closed on its line")
}

// escape decodes the escape after a backslash in a double-quoted scalar.
func escape(s string, line int) (string, int, error) {
	if s == "" {
		return "", 0, errAt(line, "quoted value is not closed on its line")
	}
	simple := map[byte]string{'"': "\"", '\\': "\\", '/': "/", 'b': "\b", 'f': "\f", 'n': "\n",
		'r': "\r", 't': "\t", '0': "\x00", 'a': "\a", 'v': "\v", 'e': "\x1b", ' ': " "}
	if r, ok := simple[s[0]]; ok {
		return r, 1, nil
	}
	size := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[0]]
	if size == 0 || len(s) < 1+size {
		return "", 0, errAt(line, "unknown escape \\%c", s[0])
	}
	v, err := strconv.ParseUint(s[1:1+size], 16, 32)
	if err != nil || v > utf8.MaxRune {
		return "", 0, errAt(line, "bad escape \\%s", s[:1+size])
	}
	n := 1 + size
	r := rune(v)
	if s[0] == 'u' && r >= 0xD800 && r < 0xDC00 {
		// A surrogate pair, as JSON writes characters outside the BMP.
		if len(s) >= n+6 && s[n] == '\\' && s[n+1] == 'u' {
			lo, err := strconv.ParseUint(s[n+2:n+6], 16, 32)
			if err == nil && lo >= 0xDC00 && lo < 0xE000 {
				return string(rune(0x10000 + (v-0xD800)<<10 + (lo - 0xDC00))), n + 6, nil
			}
		}
		return "", 0, errAt(line, "unpaired surrogate \\%s", s[:n])
	}
	if r >= 0xD800 && r < 0xE000 {
		return "", 0, errAt(line, "unpaired surrogate \\%s", s[:n])
	}
	return string(r), n, nil
}

// flowValue parses a flow collection that starts on line i at column col
// and may continue over the following lines. p.pos is past line i; it is
// left past the line the collection ends on.
func (p *yparser) flowValue(i, col, depth int) (*node, error) {
	f := &flow{p: p, line: i, col: col, start: i + 1}
	n, err := f.value(depth)
	if err != nil {
		return nil, err
	}
	// Only a comment may follow on the line the collection ends on.
	if rest := strings.TrimLeft(p.lines[f.line][f.col:], " \t"); rest != "" && rest[0] != '#' {
		return nil, errAt(f.line+1, "text after a flow collection: %q", clip(rest))
	}
	p.pos = f.line + 1
	return n, nil
}

// flow reads flow collections across lines.
type flow struct {
	p         *yparser
	line, col int
	start     int // the line the outermost collection opens on
}

func (f *flow) unclosed() error {
	return errAt(f.start, "the flow collection is not closed")
}

// peek returns the next byte, 0 at the end of a line and -1 (as 0xff) past
// the last line.
func (f *flow) peek() byte {
	if f.line >= len(f.p.lines) {
		return 0xff
	}
	l := f.p.lines[f.line]
	if f.col >= len(l) {
		return 0
	}
	return l[f.col]
}

// space skips spaces, comments and line ends, but not the end of the
// document.
func (f *flow) space() {
	for f.line < len(f.p.lines) {
		l := f.p.lines[f.line]
		for f.col < len(l) && (l[f.col] == ' ' || l[f.col] == '\t') {
			f.col++
		}
		if f.col < len(l) && l[f.col] == '#' && (f.col == 0 || l[f.col-1] == ' ' || l[f.col-1] == '\t') {
			f.col = len(l)
		}
		if f.col < len(l) {
			return
		}
		if f.line+1 >= len(f.p.lines) {
			return
		}
		f.line++
		f.col = 0
	}
}

func (f *flow) value(depth int) (*node, error) {
	if depth > maxYAMLDepth {
		return nil, errAt(f.line+1, "nested deeper than %d levels", maxYAMLDepth)
	}
	f.space()
	line := f.line + 1
	switch c := f.peek(); c {
	case '{', '[':
		f.col++
		closer := byte('}')
		n := &node{kind: mappingNode, line: line}
		if c == '[' {
			closer, n.kind = ']', sequenceNode
		}
		seen := map[string]int{}
		for {
			f.space()
			if f.peek() == closer {
				f.col++
				return n, nil
			}
			if c == '[' {
				v, err := f.value(depth + 1)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, v)
			} else {
				kl := f.line + 1
				k, err := f.key()
				if err != nil {
					return nil, err
				}
				if prev, dup := seen[k]; dup {
					return nil, errAt(kl, "key %q is repeated (first on line %d)", k, prev)
				}
				seen[k] = kl
				v, err := f.value(depth + 1)
				if err != nil {
					return nil, err
				}
				n.entries = append(n.entries, entry{key: k, line: kl, value: v})
			}
			f.space()
			switch f.peek() {
			case ',':
				f.col++
			case closer:
			case 0xff, 0:
				return nil, f.unclosed()
			default:
				return nil, errAt(f.line+1, "expected ',' or %q in a flow collection", closer)
			}
		}
	case '"', '\'':
		v, n, err := quoted(f.p.lines[f.line][f.col:], line)
		if err != nil {
			return nil, err
		}
		f.col += n
		return &node{kind: scalarNode, line: line, value: v, style: quotedStyle}, nil
	case 0xff, 0:
		return nil, f.unclosed()
	case '&', '*', '!', '|', '>', '@', '`', '%':
		return nil, errAt(line, "%q cannot start a value in a flow collection; quote it", c)
	case ',', ']', '}', ':':
		return nil, errAt(line, "expected a value, got %q", c)
	}
	return &node{kind: scalarNode, line: line, value: f.plain()}, nil
}

// plain reads a plain scalar in a flow collection: up to a flow indicator,
// ": ", a comment or the end of the line.
func (f *flow) plain() string {
	l := f.p.lines[f.line]
	start := f.col
	for f.col < len(l) {
		c := l[f.col]
		if c == ',' || c == '[' || c == ']' || c == '{' || c == '}' {
			break
		}
		if c == ':' && (f.col+1 == len(l) || strings.IndexByte(" ,[]{}", l[f.col+1]) >= 0) {
			break
		}
		if c == '#' && f.col > start && (l[f.col-1] == ' ' || l[f.col-1] == '\t') {
			break
		}
		f.col++
	}
	return strings.TrimSpace(l[start:f.col])
}

// key reads "key:" in a flow mapping.
func (f *flow) key() (string, error) {
	line := f.line + 1
	var k string
	switch c := f.peek(); c {
	case '"', '\'':
		v, n, err := quoted(f.p.lines[f.line][f.col:], line)
		if err != nil {
			return "", err
		}
		f.col += n
		k = v
	case 0xff, 0:
		return "", f.unclosed()
	case '{', '[', ',', '}', ']', '?':
		return "", errAt(line, "expected a key in a flow mapping, got %q", c)
	default:
		k = f.plain()
	}
	f.space()
	if f.peek() != ':' {
		return "", errAt(f.line+1, "key %q has no ':' in a flow mapping", clip(k))
	}
	f.col++
	return k, nil
}

// toJSON encodes n as JSON: mappings as objects in file order, lists as
// arrays, quoted and literal scalars as strings, and plain scalars as
// null, true, false, a JSON number or else a string.
func toJSON(n *node) []byte {
	var b bytes.Buffer
	writeJSON(&b, n)
	return b.Bytes()
}

func writeJSON(b *bytes.Buffer, n *node) {
	switch n.kind {
	case mappingNode:
		b.WriteByte('{')
		for i, e := range n.entries {
			if i > 0 {
				b.WriteByte(',')
			}
			k, _ := json.Marshal(e.key)
			b.Write(k)
			b.WriteByte(':')
			writeJSON(b, e.value)
		}
		b.WriteByte('}')
	case sequenceNode:
		b.WriteByte('[')
		for i, it := range n.items {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSON(b, it)
		}
		b.WriteByte(']')
	default:
		if n.style == plainStyle {
			switch n.value {
			case "", "null", "~":
				b.WriteString("null")
				return
			case "true", "false":
				b.WriteString(n.value)
				return
			}
			if jsonNumber(n.value) {
				b.WriteString(n.value)
				return
			}
		}
		s, _ := json.Marshal(n.value)
		b.Write(s)
	}
}

// jsonNumber reports whether s is a number in JSON's grammar.
func jsonNumber(s string) bool {
	if s == "" {
		return false
	}
	if s[0] != '-' && (s[0] < '0' || s[0] > '9') {
		return false
	}
	var v json.Number
	return json.Unmarshal([]byte(s), &v) == nil && string(v) == s
}
