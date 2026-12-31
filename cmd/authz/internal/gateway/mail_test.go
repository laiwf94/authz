package gateway

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

func TestMailSettings(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{"WICKET_CONFIG": "/c.json", "WICKET_COOKIE_KEYS": strings.Repeat("ab", 32)}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	s, err := loadSettings(env(with()))
	if err != nil || s.mailDir != "" || s.mailFrom != "" {
		t.Fatalf("none: %+v %v", s, err)
	}
	s, err = loadSettings(env(with("WICKET_MAIL_DIR", dir, "WICKET_MAIL_FROM", " Example <no-reply@example.com> ")))
	if err != nil || s.mailDir != dir || s.mailFrom != "Example <no-reply@example.com>" {
		t.Fatalf("set: %+v %v", s, err)
	}
	for _, kv := range [][]string{
		{"WICKET_MAIL_DIR", dir},
		{"WICKET_MAIL_FROM", "no-reply@example.com"},
		{"WICKET_MAIL_DIR", filepath.Join(dir, "missing"), "WICKET_MAIL_FROM", "no-reply@example.com"},
		{"WICKET_MAIL_DIR", file, "WICKET_MAIL_FROM", "no-reply@example.com"},
		{"WICKET_MAIL_DIR", dir, "WICKET_MAIL_FROM", "not an address"},
		{"WICKET_MAIL_DIR", dir, "WICKET_MAIL_FROM", "a@example.com, b@example.com"},
	} {
		if _, err := loadSettings(env(with(kv...))); err == nil {
			t.Errorf("accepted %v", kv)
		}
	}
}

// TestOpenEmails: with a pickup directory, the directory's users get
// email links, written to it as messages; without one, or without a
// directory, there are none.
func TestOpenEmails(t *testing.T) {
	dir := t.TempDir()
	keys, err := seal.New([][]byte{seal.RandomKey()})
	if err != nil {
		t.Fatal(err)
	}
	plain := tenancyConfig(t, nil)
	ss, err := openSessionStorage(settings{sessionFile: filepath.Join(dir, "s.log")}, plain, nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.openEmails(keys, time.Now, dir, "a@example.com"); err != nil {
		t.Fatalf("no directory: %v", err)
	}
	ss.close()

	ss, err = openSessionStorage(settings{dataDir: filepath.Join(dir, "d")}, plain, nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.close()
	if err := ss.openDirectory(false, time.Now, config.Passwords{}); err != nil {
		t.Fatal(err)
	}
	if err := ss.openEmails(keys, time.Now, "", ""); err != nil || ss.directory.Emails != nil || ss.directory.Mail != nil {
		t.Fatalf("no pickup directory: %+v %v", ss.directory, err)
	}
	pickup := filepath.Join(dir, "mail")
	if err := os.Mkdir(pickup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ss.openEmails(keys, time.Now, pickup, "Example <no-reply@example.com>"); err != nil {
		t.Fatal(err)
	}
	d := ss.directory
	if d.Emails == nil || d.MailFrom != "Example <no-reply@example.com>" {
		t.Fatalf("emails: %+v", d)
	}
	if _, err := d.Users.CreateUser(tenant.Default, directory.User{ID: "u1", Username: "alice", Email: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	l, err := d.Emails.Issue(tenant.Default, "u1", emailtoken.Verify, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Mail.Send(context.Background(), mail.Message{From: d.MailFrom, To: l.Email, Subject: "Confirm", Text: l.Token}); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(pickup)
	if err != nil || len(ents) != 1 || !strings.HasSuffix(ents[0].Name(), ".eml") {
		t.Fatalf("pickup: %v %v", ents, err)
	}
	if res, err := d.Emails.Use(tenant.Default, l.Token); err != nil || !res.User.EmailVerified {
		t.Fatalf("use: %+v %v", res, err)
	}
}

func TestMailSection(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		dir, from, field string
	}{
		{"", "", ""},
		{dir, "no-reply@example.com", ""},
		{dir, "", "mail_from"},
		{"", "no-reply@example.com", "mail_dir"},
		{filepath.Join(dir, "missing"), "no-reply@example.com", "mail_dir"},
		{dir, "two@example.com, addresses@example.com", "mail_from"},
	} {
		if field, _ := mailProblem(c.dir, c.from); field != c.field {
			t.Errorf("%q %q: %q, want %q", c.dir, c.from, field, c.field)
		}
	}
	st, err := sectionSettings(&Settings{MailDir: dir, MailFrom: " no-reply@example.com ", LogLevel: "info", KeysFile: filepath.Join(dir, "keys.json")})
	if err != nil || st.mailDir != dir || st.mailFrom != "no-reply@example.com" {
		t.Fatalf("section: %+v %v", st, err)
	}
	if got := restartOnly(settings{}, settings{mailDir: dir, mailFrom: "a@example.com"}); len(got) != 1 || got[0] != "mail" {
		t.Fatalf("restartOnly: %v", got)
	}
}
