package mail

import (
	"bytes"
	"cmp"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The built-in templates: one file per language, templates/<lang>.tmpl,
// each defining a subject and a text block for every kind of message.
//
//go:embed templates/*.tmpl
var builtinFS embed.FS

// DefaultLanguage is the language a message is written in when nothing
// asks for one the templates have.
const DefaultLanguage = "en"

// Kinds lists every kind of message the templates write, in the order
// they are checked.
var Kinds = []string{KindVerify, KindChange, KindChangedNotice, KindReset, KindMagic, KindResetNotice}

// Limits on what Negotiate and the template files take.
const (
	// MaxAcceptLanguage is the longest Accept-Language header read, in
	// bytes; the rest is ignored.
	MaxAcceptLanguage = 512
	// MaxLanguages is the most languages taken from one header.
	MaxLanguages = 16
	// MaxTemplateFile is the largest template file, in bytes.
	MaxTemplateFile = 256 << 10
)

// ErrTemplate is a template file that cannot be used, wrapped with the
// file and the reason.
var ErrTemplate = errors.New("mail: invalid template")

// Data is what a template writes a message from. Times are in UTC.
type Data struct {
	// Name greets the person: their display name, or their username.
	Name     string
	Username string
	// Email is the address the message goes to; for a change of address,
	// the new one.
	Email string
	// Previous is the address an account moved from (email_changed).
	Previous string
	// Link is the link the message carries; empty for a notice.
	Link string
	// Expires is when the link stops working; zero for a notice.
	Expires time.Time
	// At is when the change a notice reports was made.
	At time.Time
}

// Templates writes messages from the built-in templates, with overrides
// for every tenant and for single tenants, in the language the reader
// asks for. It is safe for concurrent use once made.
type Templates struct {
	def string
	// sets holds one complete template set per scope and language: scope
	// "" for tenants with no overrides of their own.
	sets map[string]map[string]*template.Template
}

// Builtin returns the built-in templates alone, in DefaultLanguage when
// nothing else fits. It panics if they are broken, which the package's
// tests rule out.
var Builtin = sync.OnceValue(func() *Templates {
	t, err := LoadTemplates(nil, DefaultLanguage)
	if err != nil {
		panic(err)
	}
	return t
})

// builtins parses the embedded templates, once.
var builtins = sync.OnceValues(func() (map[string]*template.Template, error) {
	return parseDir(builtinFS, "templates", true)
})

// BuiltinLanguages lists the languages of the built-in templates, sorted.
func BuiltinLanguages() []string {
	b, err := builtins()
	if err != nil {
		return nil
	}
	return sortedKeys(b)
}

// LoadTemplates returns the built-in templates with the overrides in
// fsys, and lang as the language used when the reader asks for none the
// templates have. fsys may be nil for none. It holds:
//
//	<lang>.tmpl           overrides for every tenant
//	<tenant>/<lang>.tmpl  overrides for one tenant
//
// where lang is a language tag such as "de" or "pt-BR". An override file
// defines any of the blocks "<kind>.subject" and "<kind>.text" and
// nothing else; a block it leaves out is the next layer's: every
// tenant's file, then the built-in template of the language, then that of
// lang. Every template that results is written once with sample data, so
// a file that cannot write a message is refused here and not when a
// message is sent.
func LoadTemplates(fsys fs.FS, lang string) (*Templates, error) {
	base, err := builtins()
	if err != nil {
		return nil, err
	}
	def := normalTag(lang)
	if base[def] == nil {
		return nil, fmt.Errorf("%w: language %q is not one of the built-in languages %s", ErrTemplate, lang,
			strings.Join(sortedKeys(base), ", "))
	}
	overrides := map[string]map[string]*template.Template{}
	if fsys != nil {
		if overrides, err = readOverrides(fsys); err != nil {
			return nil, err
		}
	}
	t := &Templates{def: def, sets: map[string]map[string]*template.Template{}}
	scopes := []string{""}
	for scope := range overrides {
		if scope != "" {
			scopes = append(scopes, scope)
		}
	}
	slices.Sort(scopes)
	for _, scope := range scopes {
		langs := map[string]bool{}
		for _, m := range []map[string]*template.Template{base, overrides[""], overrides[scope]} {
			for l := range m {
				langs[l] = true
			}
		}
		set := map[string]*template.Template{}
		for _, l := range sortedKeys(langs) {
			from := base[l]
			if from == nil {
				from = base[def]
			}
			c, err := from.Clone()
			if err != nil {
				return nil, err
			}
			layers := []*template.Template{overrides[""][l]}
			if scope != "" {
				layers = append(layers, overrides[scope][l])
			}
			for _, o := range layers {
				if o == nil {
					continue
				}
				for _, b := range o.Templates() {
					if b.Name() == o.Name() {
						continue
					}
					if _, err := c.AddParseTree(b.Name(), b.Tree); err != nil {
						return nil, err
					}
				}
			}
			if err := checkSet(c); err != nil {
				where := l + ".tmpl"
				if scope != "" {
					where = scope + "/" + where
				}
				return nil, fmt.Errorf("%w: %s: %v", ErrTemplate, where, err)
			}
			set[l] = c
		}
		t.sets[scope] = set
	}
	return t, nil
}

// Language is the default language of t.
func (t *Templates) Language() string { return t.def }

// Languages lists the languages t writes for tenant, sorted.
func (t *Templates) Languages(tenantID string) []string { return sortedKeys(t.set(tenantID)) }

func (t *Templates) set(tenantID string) map[string]*template.Template {
	if s, ok := t.sets[tenantID]; ok {
		return s
	}
	return t.sets[""]
}

// Pick returns the language t writes tenant's messages in for a reader
// who prefers the languages prefs, most wanted first: for each in turn,
// the language itself or else the tag with subtags cut from its end
// ("de-CH" takes "de"), as RFC 4647's lookup does; when none fits, t's
// default language.
func (t *Templates) Pick(tenantID string, prefs []string) string {
	set := t.set(tenantID)
	for _, p := range prefs {
		for p = normalTag(p); p != ""; {
			if set[p] != nil {
				return p
			}
			i := strings.LastIndexByte(p, '-')
			if i < 0 {
				break
			}
			p = strings.TrimSuffix(p[:i], "-x")
		}
	}
	return t.def
}

// Render writes a message of kind for tenant in the language Pick chooses
// for prefs, returning its subject, its text and the language.
func (t *Templates) Render(tenantID string, prefs []string, kind string, d Data) (subject, text, lang string, err error) {
	lang = t.Pick(tenantID, prefs)
	subject, text, err = render(t.set(tenantID)[lang], kind, d)
	return subject, text, lang, err
}

// render executes kind's blocks of set.
func render(set *template.Template, kind string, d Data) (subject, text string, err error) {
	if !slices.Contains(Kinds, kind) {
		return "", "", fmt.Errorf("%w: unknown kind %q", ErrTemplate, kind)
	}
	var b bytes.Buffer
	if err := set.ExecuteTemplate(&b, kind+".subject", d); err != nil {
		return "", "", err
	}
	subject = strings.TrimSpace(b.String())
	b.Reset()
	if err := set.ExecuteTemplate(&b, kind+".text", d); err != nil {
		return "", "", err
	}
	text = b.String()
	switch {
	case subject == "":
		return "", "", fmt.Errorf("%s.subject is empty", kind)
	case strings.ContainsAny(subject, "\r\n"):
		return "", "", fmt.Errorf("%s.subject is more than one line", kind)
	case len(subject) > MaxSubjectLen:
		return "", "", fmt.Errorf("%s.subject is longer than %d bytes", kind, MaxSubjectLen)
	case strings.TrimSpace(text) == "":
		return "", "", fmt.Errorf("%s.text is empty", kind)
	case len(text) > MaxBodyLen:
		return "", "", fmt.Errorf("%s.text is longer than %d bytes", kind, MaxBodyLen)
	case !utf8.ValidString(subject) || !utf8.ValidString(text):
		return "", "", fmt.Errorf("%s is not UTF-8", kind)
	}
	return subject, text, nil
}

// Sample is the data a template set is checked with.
func Sample() Data {
	return Data{Name: "Ada Lovelace", Username: "ada", Email: "ada@example.com", Previous: "ada@old.example",
		Link: "https://sso.example.com/verify-email?token=sample", Expires: time.Date(2031, 7, 9, 13, 45, 0, 0, time.UTC),
		At: time.Date(2031, 7, 9, 12, 30, 0, 0, time.UTC)}
}

// checkSet writes every kind of message from set with sample data.
func checkSet(set *template.Template) error {
	for _, k := range Kinds {
		if _, _, err := render(set, k, Sample()); err != nil {
			return err
		}
	}
	return nil
}

// blockNames are the blocks a template file may define.
var blockNames = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, k := range Kinds {
		m[k+".subject"], m[k+".text"] = true, true
	}
	return m
})

// parseDir parses every <lang>.tmpl file in dir of fsys. complete asks
// that each defines every block.
func parseDir(fsys fs.FS, dir string, complete bool) (map[string]*template.Template, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("mail: templates: %w", err)
	}
	out := map[string]*template.Template{}
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		name := path.Join(dir, e.Name())
		l, ok := strings.CutSuffix(e.Name(), ".tmpl")
		if !ok {
			return nil, fmt.Errorf("%w: %s: not a <language>.tmpl file", ErrTemplate, name)
		}
		tag := normalTag(l)
		if tag == "" {
			return nil, fmt.Errorf("%w: %s: %q is not a language tag such as de or pt-BR", ErrTemplate, name, l)
		}
		if out[tag] != nil {
			return nil, fmt.Errorf("%w: %s: a second file for language %s", ErrTemplate, name, tag)
		}
		t, err := parseFile(fsys, name, complete)
		if err != nil {
			return nil, err
		}
		out[tag] = t
	}
	return out, nil
}

// parseFile parses one template file, which defines only known blocks
// and has nothing but space outside them.
func parseFile(fsys fs.FS, name string, complete bool) (*template.Template, error) {
	fi, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, fmt.Errorf("mail: templates: %w", err)
	}
	if fi.Size() > MaxTemplateFile {
		return nil, fmt.Errorf("%w: %s: larger than %d bytes", ErrTemplate, name, MaxTemplateFile)
	}
	src, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, fmt.Errorf("mail: templates: %w", err)
	}
	if !utf8.Valid(src) {
		return nil, fmt.Errorf("%w: %s: not UTF-8", ErrTemplate, name)
	}
	t, err := template.New(name).Option("missingkey=error").Parse(string(src))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTemplate, err)
	}
	if t.Tree != nil && strings.TrimSpace(t.Tree.Root.String()) != "" {
		return nil, fmt.Errorf("%w: %s: text outside a {{define}} block", ErrTemplate, name)
	}
	var missing []string
	known := blockNames()
	for _, k := range Kinds {
		for _, b := range []string{k + ".subject", k + ".text"} {
			if t.Lookup(b) == nil {
				missing = append(missing, b)
			}
		}
	}
	for _, b := range t.Templates() {
		if b.Name() != name && !known[b.Name()] {
			return nil, fmt.Errorf("%w: %s: unknown block %q (the blocks are <kind>.subject and <kind>.text, for kinds %s)",
				ErrTemplate, name, b.Name(), strings.Join(Kinds, ", "))
		}
	}
	if complete && len(missing) > 0 {
		return nil, fmt.Errorf("%w: %s: missing %s", ErrTemplate, name, strings.Join(missing, ", "))
	}
	return t, nil
}

// readOverrides reads the override files of fsys by scope: "" for every
// tenant, else the tenant's ID.
func readOverrides(fsys fs.FS) (map[string]map[string]*template.Template, error) {
	all, err := parseDir(fsys, ".", false)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]*template.Template{"": all}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("mail: templates: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if err := tenant.ValidID(e.Name()); err != nil {
			return nil, fmt.Errorf("%w: %s: directory is not named for a tenant: %v", ErrTemplate, e.Name(), err)
		}
		m, err := parseDir(fsys, e.Name(), false)
		if err != nil {
			return nil, err
		}
		out[e.Name()] = m
	}
	return out, nil
}

// normalTag is tag in lower case with "_" read as "-", or "" when it is
// not a language tag: a primary language of 2-3 letters, then subtags of
// 1-8 letters and digits.
func normalTag(tag string) string {
	tag = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(tag), "_", "-"))
	if tag == "" || len(tag) > 35 {
		return ""
	}
	for i, p := range strings.Split(tag, "-") {
		if i == 0 && (len(p) < 2 || len(p) > 3) || len(p) < 1 || len(p) > 8 {
			return ""
		}
		for _, c := range p {
			if i == 0 && (c < 'a' || c > 'z') || (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return ""
			}
		}
	}
	return tag
}

// Negotiate returns the language tags of an Accept-Language header
// (RFC 9110, section 12.5.4), most wanted first: by quality, then in the
// order given. Ranges of quality 0, "*" and malformed entries are left
// out, and at most MaxLanguages are returned.
func Negotiate(header string) []string {
	if len(header) > MaxAcceptLanguage {
		header = header[:MaxAcceptLanguage]
		if i := strings.LastIndexByte(header, ','); i >= 0 {
			header = header[:i]
		}
	}
	type pref struct {
		tag string
		q   int
	}
	var prefs []pref
	for part := range strings.SplitSeq(header, ",") {
		tag, params, _ := strings.Cut(part, ";")
		tag = normalTag(tag)
		if tag == "" {
			continue
		}
		q := 1000
		if params = strings.TrimSpace(params); params != "" {
			v, ok := strings.CutPrefix(strings.ReplaceAll(params, " ", ""), "q=")
			if !ok {
				continue
			}
			if q = quality(v); q < 0 {
				continue
			}
		}
		if q == 0 || slices.ContainsFunc(prefs, func(p pref) bool { return p.tag == tag }) {
			continue
		}
		prefs = append(prefs, pref{tag, q})
	}
	slices.SortStableFunc(prefs, func(a, b pref) int { return cmp.Compare(b.q, a.q) })
	out := make([]string, 0, min(len(prefs), MaxLanguages))
	for _, p := range prefs {
		if len(out) == MaxLanguages {
			break
		}
		out = append(out, p.tag)
	}
	return out
}

// quality is a qvalue in thousandths, or -1 when v is not one.
func quality(v string) int {
	whole, frac, _ := strings.Cut(v, ".")
	if (whole != "0" && whole != "1") || len(frac) > 3 {
		return -1
	}
	for _, c := range frac {
		if c < '0' || c > '9' || whole == "1" && c != '0' {
			return -1
		}
	}
	n, _ := strconv.Atoi(whole)
	q := n * 1000
	if frac != "" {
		f, _ := strconv.Atoi(frac + strings.Repeat("0", 3-len(frac)))
		q += f
	}
	return q
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
