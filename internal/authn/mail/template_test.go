package mail

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// wantLanguages are the built-in languages the roadmap promises.
var wantLanguages = []string{"ar", "cs", "da", "de", "en", "es", "fi", "fr", "id", "it", "ja", "ko", "nb", "nl", "pl", "pt",
	"ru", "sv", "tr", "zh"}

// linkKinds carry a link that expires; the others are notices.
var linkKinds = map[string]bool{KindVerify: true, KindChange: true, KindReset: true, KindMagic: true}

// TestEveryTemplateRendersInEveryLanguage writes every kind of message in
// every built-in language and checks that each says what it must: the
// account, the addresses, the link and its expiry for a link, the time
// of the change for a notice, and in words of its own language.
func TestEveryTemplateRendersInEveryLanguage(t *testing.T) {
	if got := BuiltinLanguages(); !slices.Equal(got, wantLanguages) {
		t.Fatalf("built-in languages %v, want %v", got, wantLanguages)
	}
	tp := Builtin()
	d := Sample()
	english := map[string][2]string{}
	for _, k := range Kinds {
		s, x, _, err := tp.Render("", []string{"en"}, k, d)
		if err != nil {
			t.Fatal(err)
		}
		english[k] = [2]string{s, x}
	}
	for _, lang := range wantLanguages {
		for _, k := range Kinds {
			subject, text, got, err := tp.Render("", []string{lang}, k, d)
			if err != nil {
				t.Errorf("%s %s: %v", lang, k, err)
				continue
			}
			if got != lang {
				t.Errorf("%s %s: written in %s", lang, k, got)
			}
			want := []string{d.Username}
			if k == KindVerify || k == KindChange || k == KindChangedNotice {
				want = append(want, d.Email)
			}
			switch {
			case linkKinds[k]:
				want = append(want, d.Link, "13:45")
			case k == KindChangedNotice:
				want = append(want, d.Previous, "12:30")
			default:
				want = append(want, "12:30")
			}
			if k != KindChangedNotice && k != KindResetNotice {
				want = append(want, d.Name)
			}
			for _, w := range want {
				if !strings.Contains(text, w) {
					t.Errorf("%s %s: text lacks %q:\n%s", lang, k, w, text)
				}
			}
			if !linkKinds[k] && strings.Contains(text, "https://") {
				t.Errorf("%s %s: a notice carries a link:\n%s", lang, k, text)
			}
			if strings.Contains(text, "<no value>") || strings.Contains(subject, "<no value>") {
				t.Errorf("%s %s: a missing value", lang, k)
			}
			if !strings.HasSuffix(text, "\n") || strings.HasPrefix(text, "\n") {
				t.Errorf("%s %s: text does not start with a line and end with a newline: %q", lang, k, text)
			}
			if lang != "en" && (subject == english[k][0] || text == english[k][1]) {
				t.Errorf("%s %s: not translated from English", lang, k)
			}
			m := Message{From: "a@example.com", To: d.Email, Subject: subject, Text: text}
			if _, err := m.Encode(time.Unix(0, 0), strings.NewReader(strings.Repeat("x", 16))); err != nil {
				t.Errorf("%s %s: %v", lang, k, err)
			}
		}
	}
}

// TestEnglishUnchanged holds the English messages to the words they had
// before they were templates.
func TestEnglishUnchanged(t *testing.T) {
	d := Sample()
	until, at := "9 Jul 2031 13:45 UTC", "9 Jul 2031 12:30 UTC"
	want := map[string][2]string{
		KindVerify: {"Confirm your email address", "Hello Ada Lovelace,\n\nTo confirm that ada@example.com is the email address of your account ada, open this link:\n\n" +
			d.Link + "\n\nThe link works once, until " + until + ".\n\nIf you did not create this account, you can ignore this message.\n"},
		KindChange: {"Confirm your new email address", "Hello Ada Lovelace,\n\nYou asked to change the email address of your account ada to ada@example.com. To confirm, open this link:\n\n" +
			d.Link + "\n\nThe link works once, until " + until + ".\n\nIf you did not ask for this, ignore this message and the address will not change.\n"},
		KindChangedNotice: {"Your email address was changed", "Hello,\n\nThe email address of your account ada was changed from ada@old.example to ada@example.com at " +
			at + ".\n\nIf you did not make this change, tell your administrator right away.\n"},
		KindReset: {"Reset your password", "Hello Ada Lovelace,\n\nSomeone asked to reset the password of your account ada. To choose a new password, open this link:\n\n" +
			d.Link + "\n\nThe link works once, until " + until + ". Choosing a new password signs you out everywhere.\n\n" +
			"If you did not ask for this, ignore this message; your password has not changed.\n"},
		KindMagic: {"Your sign-in link", "Hello Ada Lovelace,\n\nTo sign in to your account ada, open this link:\n\n" + d.Link +
			"\n\nThe link works once, until " + until + ".\n\nIf you did not ask to sign in, ignore this message. Nobody can sign in with it but the holder of this mailbox.\n"},
		KindResetNotice: {"Your password was changed", "Hello,\n\nThe password of your account ada was changed with a reset link at " + at +
			", and every session of the account was signed out.\n\nIf you did not make this change, tell your administrator right away.\n"},
	}
	for _, k := range Kinds {
		s, x, _, err := Builtin().Render("", nil, k, d)
		if err != nil {
			t.Fatal(err)
		}
		if s != want[k][0] || x != want[k][1] {
			t.Errorf("%s:\n%q %q\nwant\n%q %q", k, s, x, want[k][0], want[k][1])
		}
	}
	if _, _, _, err := Builtin().Render("", nil, "welcome", d); !errors.Is(err, ErrTemplate) {
		t.Errorf("unknown kind: %v", err)
	}
}

// TestBuiltinMustBeComplete refuses a built-in language that leaves a
// block out, which the built-in files are read with.
func TestBuiltinMustBeComplete(t *testing.T) {
	src, err := builtinFS.ReadFile("templates/de.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	cut := strings.Replace(string(src), `{{define "magic_link.subject"}}Ihr Anmeldelink{{end}}`, "", 1)
	if cut == string(src) {
		t.Fatal("block not found")
	}
	_, err = parseDir(fstest.MapFS{"t/de.tmpl": {Data: []byte(cut)}}, "t", true)
	if !errors.Is(err, ErrTemplate) || !strings.Contains(err.Error(), "missing magic_link.subject") {
		t.Fatalf("got %v", err)
	}
}

func TestPick(t *testing.T) {
	tp := Builtin()
	for _, c := range []struct {
		prefs []string
		want  string
	}{
		{nil, "en"},
		{[]string{"de"}, "de"},
		{[]string{"DE-at"}, "de"},
		{[]string{"pt_BR"}, "pt"},
		{[]string{"zh-Hans-CN"}, "zh"},
		{[]string{"xx", "fr-CA", "de"}, "fr"}, // the first that fits, cut down
		{[]string{"de-CH", "fr"}, "de"},
		{[]string{"zh-x-private"}, "zh"},
		{[]string{"", "bad tag", "ja"}, "ja"},
		{[]string{"tlh"}, "en"},
	} {
		if got := tp.Pick("", c.prefs); got != c.want {
			t.Errorf("Pick(%q) = %s, want %s", c.prefs, got, c.want)
		}
	}
	de, err := LoadTemplates(nil, "de")
	if err != nil {
		t.Fatal(err)
	}
	if got := de.Pick("acme", []string{"tlh"}); got != "de" || de.Language() != "de" {
		t.Errorf("default de: %s", got)
	}
	if _, err := LoadTemplates(nil, "tlh"); !errors.Is(err, ErrTemplate) {
		t.Errorf("unknown default: %v", err)
	}
}

func TestNegotiate(t *testing.T) {
	for _, c := range []struct {
		header string
		want   []string
	}{
		{"", nil},
		{"de", []string{"de"}},
		{"fr-CH, fr;q=0.9, en;q=0.8, de;q=0.7, *;q=0.5", []string{"fr-ch", "fr", "en", "de"}},
		{"en;q=0.5, ja", []string{"ja", "en"}},
		{"en;q=0.5, de;q=0.5, fr;q=0.5", []string{"en", "de", "fr"}}, // stable
		{"de;q=0, en", []string{"en"}},
		{"de;q=1.0, en;q=0.001", []string{"de", "en"}},
		{"de;q=1.5, en;q=0.0001, fr;q=abc, es;level=1, it ; q = 0.3", []string{"it"}},
		{"*, en", []string{"en"}},
		{"en, en;q=0.1, EN", []string{"en"}},
		{"12, e, en-", nil},
	} {
		if got := Negotiate(c.header); !slices.Equal(got, c.want) {
			t.Errorf("Negotiate(%q) = %q, want %q", c.header, got, c.want)
		}
	}
	long := strings.Repeat("en-gb;q=0.5, ", 100) + "de"
	if got := Negotiate(long); !slices.Equal(got, []string{"en-gb"}) {
		t.Errorf("long header: %q", got)
	}
	var many []string
	for c := 'a'; c <= 'z'; c++ {
		many = append(many, "x"+string(c))
	}
	if got := Negotiate(strings.Join(many, ",")); len(got) != MaxLanguages || got[0] != "xa" {
		t.Errorf("many: %q", got)
	}
}

// TestOverrides layers an override for every tenant and one for a single
// tenant over the built-in templates, block by block.
func TestOverrides(t *testing.T) {
	fsys := fstest.MapFS{
		"de.tmpl":      {Data: []byte(`{{define "verify_email.subject"}}Willkommen bei Beispiel{{end}}`)},
		"pt-BR.tmpl":   {Data: []byte("{{/* Brazilian subjects only */}}\n" + `{{define "magic_link.subject"}}Seu link para entrar{{end}}` + "\n")},
		"acme/de.tmpl": {Data: []byte(`{{define "verify_email.text"}}Hallo {{.Name}}, bitte bestätigen: {{.Link}}` + "\n{{end}}")},
		"acme/fr.tmpl": {Data: []byte(`{{define "password_reset.subject"}}ACME : mot de passe{{end}}`)},
	}
	tp, err := LoadTemplates(fsys, "en")
	if err != nil {
		t.Fatal(err)
	}
	d := Sample()
	render := func(tenantID, lang, kind string) (string, string, string) {
		t.Helper()
		s, x, l, err := tp.Render(tenantID, []string{lang}, kind, d)
		if err != nil {
			t.Fatal(err)
		}
		return s, x, l
	}
	builtin := func(lang, kind string) (string, string) {
		s, x, _, err := Builtin().Render("", []string{lang}, kind, d)
		if err != nil {
			t.Fatal(err)
		}
		return s, x
	}
	// Every tenant gets the global subject, with the built-in German text.
	_, bx := builtin("de", KindVerify)
	if s, x, _ := render("other", "de", KindVerify); s != "Willkommen bei Beispiel" || x != bx {
		t.Errorf("other/de: %q %q", s, x)
	}
	// acme gets the global subject and its own text.
	if s, x, _ := render("acme", "de", KindVerify); s != "Willkommen bei Beispiel" || x != "Hallo Ada Lovelace, bitte bestätigen: "+d.Link+"\n" {
		t.Errorf("acme/de: %q %q", s, x)
	}
	// Blocks nobody overrides stay built in.
	if s, x, _ := render("acme", "de", KindMagic); s != "Ihr Anmeldelink" {
		t.Errorf("acme/de magic: %q %q", s, x)
	}
	if s, _, _ := render("acme", "fr", KindReset); s != "ACME : mot de passe" {
		t.Errorf("acme/fr: %q", s)
	}
	if s, _, _ := render("other", "fr", KindReset); s != "Réinitialisez votre mot de passe" {
		t.Errorf("other/fr: %q", s)
	}
	// A language only an override has: its blocks, then the default
	// language's.
	s, x, l := render("acme", "pt-BR", KindMagic)
	_, ex := builtin("en", KindMagic)
	if l != "pt-br" || s != "Seu link para entrar" || x != ex {
		t.Errorf("pt-BR: %s %q %q", l, s, x)
	}
	if _, _, l := render("other", "pt-PT", KindMagic); l != "pt" {
		t.Errorf("pt-PT picked %s", l)
	}
	if got := tp.Languages("acme"); !slices.Contains(got, "pt-br") || len(got) != 21 {
		t.Errorf("languages %v", got)
	}
}

func TestBadOverrides(t *testing.T) {
	file := func(name, src string) fstest.MapFS { return fstest.MapFS{name: {Data: []byte(src)}} }
	for _, c := range []struct {
		name string
		fsys fstest.MapFS
		want string
	}{
		{"unknown block", file("de.tmpl", `{{define "welcome.subject"}}Hi{{end}}`), `unknown block "welcome.subject"`},
		{"text outside", file("de.tmpl", `Hello {{define "magic_link.subject"}}Hi{{end}}`), "text outside a {{define}} block"},
		{"parse error", file("de.tmpl", `{{define "magic_link.subject"}}{{.Name{{end}}`), "de.tmpl"},
		{"unknown field", file("acme/de.tmpl", `{{define "magic_link.text"}}{{.Password}}{{end}}`), "acme/de.tmpl"},
		{"two-line subject", file("de.tmpl", "{{define \"magic_link.subject\"}}A\nB{{end}}"), "magic_link.subject is more than one line"},
		{"empty subject", file("de.tmpl", `{{define "magic_link.subject"}}{{if false}}x{{end}}{{end}}`), "magic_link.subject is empty"},
		{"empty text", file("de.tmpl", `{{define "magic_link.text"}}{{if false}}x{{end}} {{end}}`), "magic_link.text is empty"},
		{"long subject", file("de.tmpl", `{{define "magic_link.subject"}}`+strings.Repeat("x", MaxSubjectLen+1)+`{{end}}`), "longer than 998 bytes"},
		{"not a language", file("german.tmpl", `{{define "magic_link.subject"}}Hi{{end}}`), "is not a language tag"},
		{"not a template", file("notes.txt", "x"), "not a <language>.tmpl file"},
		{"not a tenant", file("Acme Corp/de.tmpl", `{{define "magic_link.subject"}}Hi{{end}}`), "not named for a tenant"},
		{"not UTF-8", file("de.tmpl", "{{define \"magic_link.subject\"}}\xff{{end}}"), "not UTF-8"},
		{"too large", file("de.tmpl", strings.Repeat(" ", MaxTemplateFile+1)), "larger than"},
		{"two files", fstest.MapFS{"de.tmpl": {Data: []byte(" ")}, "DE.tmpl": {Data: []byte(" ")}}, "a second file for language de"},
	} {
		_, err := LoadTemplates(c.fsys, "en")
		if !errors.Is(err, ErrTemplate) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func BenchmarkRender(b *testing.B) {
	tp, d := Builtin(), Sample()
	prefs := Negotiate("de-CH,de;q=0.9,en;q=0.8")
	b.ReportAllocs()
	for b.Loop() {
		if _, _, _, err := tp.Render("", prefs, KindReset, d); err != nil {
			b.Fatal(err)
		}
	}
}
