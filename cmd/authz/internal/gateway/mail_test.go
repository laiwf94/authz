package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/check"
	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/platform/metrics"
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
	if err := ss.openEmails(keys, time.Now, dir, "a@example.com", smtpSettings{}, quiet); err != nil {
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
	if err := ss.openEmails(keys, time.Now, "", "", smtpSettings{}, quiet); err != nil || ss.directory.Emails != nil || ss.directory.Mail != nil {
		t.Fatalf("no pickup directory: %+v %v", ss.directory, err)
	}
	pickup := filepath.Join(dir, "mail")
	if err := os.Mkdir(pickup, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ss.openEmails(keys, time.Now, pickup, "Example <no-reply@example.com>", smtpSettings{}, quiet); err != nil {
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
		if field, _ := mailProblem(c.dir, c.from, smtpSettings{}); field != c.field {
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

// dkimKeyFile writes an Ed25519 DKIM key as PKCS #8 PEM and returns its
// path and public key.
func dkimKeyFile(t *testing.T, dir string) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "dkim.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, pub
}

func TestSMTPSettings(t *testing.T) {
	dir := t.TempDir()
	keyFile, _ := dkimKeyFile(t, dir)
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{"WICKET_CONFIG": "/c.json", "WICKET_COOKIE_KEYS": strings.Repeat("ab", 32),
		"WICKET_MAIL_FROM": "no-reply@example.com"}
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
	s, err := loadSettings(env(with("WICKET_SMTP_ADDR", " smtp.example.com:587 ", "WICKET_SMTP_USERNAME", "relay",
		"WICKET_SMTP_PASSWORD", "pw", "WICKET_DKIM_DOMAIN", "example.com", "WICKET_DKIM_SELECTOR", "s2027",
		"WICKET_DKIM_KEY_FILE", keyFile)))
	want := smtpSettings{addr: "smtp.example.com:587", username: "relay", password: "pw", dkimDomain: "example.com",
		dkimSelector: "s2027", dkimKeyFile: keyFile}
	if err != nil || s.smtp != want || s.mailDir != "" {
		t.Fatalf("set: %+v %v", s.smtp, err)
	}
	for _, c := range []struct {
		kv   []string
		name string // in the error
	}{
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_MAIL_DIR", dir}, "WICKET_SMTP_ADDR"},
		{[]string{"WICKET_SMTP_USERNAME", "relay"}, "WICKET_SMTP_ADDR"},
		{[]string{"WICKET_DKIM_DOMAIN", "example.com"}, "WICKET_SMTP_ADDR"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com"}, "WICKET_SMTP_ADDR"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:25", "WICKET_SMTP_SECURITY", "none"}, "WICKET_SMTP_ADDR"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_SMTP_SECURITY", "ssl"}, "WICKET_SMTP_SECURITY"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_SMTP_PASSWORD", "pw"}, "WICKET_SMTP_USERNAME"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_SMTP_USERNAME", "relay"}, "WICKET_SMTP_PASSWORD"},
		{[]string{"WICKET_SMTP_ADDR", "127.0.0.1:25", "WICKET_SMTP_SECURITY", "none", "WICKET_SMTP_USERNAME", "u", "WICKET_SMTP_PASSWORD", "p"}, "WICKET_SMTP_ADDR"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_DKIM_SELECTOR", "s", "WICKET_DKIM_KEY_FILE", keyFile}, "WICKET_DKIM_DOMAIN"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_DKIM_DOMAIN", "example.com", "WICKET_DKIM_KEY_FILE", keyFile}, "WICKET_DKIM_SELECTOR"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_DKIM_DOMAIN", "example.com", "WICKET_DKIM_SELECTOR", "s"}, "WICKET_DKIM_KEY_FILE"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_DKIM_DOMAIN", "example.com", "WICKET_DKIM_SELECTOR", "s", "WICKET_DKIM_KEY_FILE", junk}, "WICKET_DKIM_KEY_FILE"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_DKIM_DOMAIN", "example.com", "WICKET_DKIM_SELECTOR", "s", "WICKET_DKIM_KEY_FILE", filepath.Join(dir, "missing")}, "WICKET_DKIM_KEY_FILE"},
		{[]string{"WICKET_SMTP_ADDR", "smtp.example.com:587", "WICKET_DKIM_DOMAIN", "example.com", "WICKET_DKIM_SELECTOR", "a.b", "WICKET_DKIM_KEY_FILE", keyFile}, "WICKET_DKIM_KEY_FILE"},
	} {
		_, err := loadSettings(env(with(c.kv...)))
		if err == nil || !strings.HasPrefix(err.Error(), c.name+":") {
			t.Errorf("%v: %v, want %s", c.kv, err, c.name)
		}
	}
	// smtp_addr needs mail_from.
	noFrom := with("WICKET_SMTP_ADDR", "smtp.example.com:587")
	delete(noFrom, "WICKET_MAIL_FROM")
	if _, err := loadSettings(env(noFrom)); err == nil || !strings.HasPrefix(err.Error(), "WICKET_MAIL_FROM:") {
		t.Fatalf("no from: %v", err)
	}
	// The section's members read the same way, and a change applies on
	// restart.
	st, err := sectionSettings(&Settings{MailFrom: "no-reply@example.com", SMTPAddr: "smtp.example.com:465", SMTPSecurity: "tls",
		LogLevel: "info", KeysFile: filepath.Join(dir, "keys.json")})
	if err != nil || st.smtp != (smtpSettings{addr: "smtp.example.com:465", security: "tls"}) {
		t.Fatalf("section: %+v %v", st.smtp, err)
	}
	if got := restartOnly(settings{}, settings{smtp: smtpSettings{addr: "smtp.example.com:587"}}); len(got) != 1 || got[0] != "mail" {
		t.Fatalf("restartOnly: %v", got)
	}
}

// relay is a plain SMTP server on loopback that keeps the messages it is
// given.
type relay struct {
	addr string
	mu   sync.Mutex
	msgs [][]byte
}

func startRelay(t *testing.T) *relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &relay{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tp := textproto.NewConn(c)
				_ = tp.PrintfLine("220 relay")
				for {
					line, err := tp.ReadLine()
					if err != nil {
						return
					}
					switch strings.ToUpper(strings.Fields(line + " x")[0]) {
					case "DATA":
						_ = tp.PrintfLine("354 go on")
						b, err := tp.ReadDotBytes()
						if err != nil {
							return
						}
						r.mu.Lock()
						r.msgs = append(r.msgs, b)
						r.mu.Unlock()
						_ = tp.PrintfLine("250 queued")
					case "QUIT":
						_ = tp.PrintfLine("221 bye")
						return
					default:
						_ = tp.PrintfLine("250 ok")
					}
				}
			}()
		}
	}()
	return r
}

func (r *relay) got() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.msgs...)
}

// TestOpenEmailsSMTP: with a submission server, the directory's emails
// are queued in the store, signed with the DKIM key, and delivered by
// runMail, which counts each attempt.
func TestOpenEmailsSMTP(t *testing.T) {
	dir := t.TempDir()
	keyFile, pub := dkimKeyFile(t, dir)
	keys, err := seal.New([][]byte{seal.RandomKey()})
	if err != nil {
		t.Fatal(err)
	}
	ss, err := openSessionStorage(settings{dataDir: filepath.Join(dir, "d")}, tenancyConfig(t, nil), nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.close()
	if err := ss.openDirectory(false, time.Now, config.Passwords{}); err != nil {
		t.Fatal(err)
	}
	r := startRelay(t)
	sm := smtpSettings{addr: r.addr, security: mail.SecurityNone, dkimDomain: "example.com", dkimSelector: "s1", dkimKeyFile: keyFile}
	if err := ss.openEmails(keys, time.Now, "", "no-reply@example.com", sm, quiet); err != nil {
		t.Fatal(err)
	}
	if ss.mailQueue == nil || ss.directory.Mail != ss.mailQueue || ss.directory.Emails == nil {
		t.Fatalf("not queued: %+v", ss.directory)
	}
	if err := ss.directory.Mail.Send(context.Background(), mail.Message{From: "no-reply@example.com", To: "alice@example.com",
		Subject: "Confirm", Text: "hello", Kind: mail.KindVerify, Tenant: tenant.Default}); err != nil {
		t.Fatal(err)
	}
	if n, err := ss.mailQueue.Pending(tenant.Default); err != nil || n != 1 {
		t.Fatalf("pending %d %v", n, err)
	}
	reg := metrics.New()
	stop := ss.runMail(context.Background(), reg)
	deadline := time.Now().Add(5 * time.Second)
	for len(r.got()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := r.got()
	if len(got) != 1 {
		t.Fatalf("relayed %d", len(got))
	}
	if err := mail.VerifyDKIM(bytes.ReplaceAll(got[0], []byte("\n"), []byte("\r\n")), pub); err != nil {
		t.Fatalf("dkim: %v", err)
	}
	for ; time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if n, _ := ss.mailQueue.Pending(tenant.Default); n == 0 {
			break
		}
	}
	stop()
	if n, _ := ss.mailQueue.Pending(tenant.Default); n != 0 {
		t.Fatalf("still pending %d", n)
	}
	if v := reg.Counter("wicket_email_deliveries_total", metrics.Labels("kind", mail.KindVerify, "result", mail.ResultDelivered),
		"Delivery attempts of queued emails, by kind and result.").Value(); v != 1 {
		t.Fatalf("counted %d", v)
	}
	// Without a queue, runMail does nothing; a bad key stops openEmails.
	(&sessionStorage{}).runMail(context.Background(), reg)()
	bad := sm
	bad.dkimKeyFile = filepath.Join(dir, "missing")
	if err := ss.openEmails(keys, time.Now, "", "no-reply@example.com", bad, quiet); err == nil {
		t.Fatal("missing key")
	}
}

// TestMailTemplateSettings reads the email template settings from the
// environment and the section, and refuses what would fail to write a
// message before the gateway starts.
func TestMailTemplateSettings(t *testing.T) {
	dir := t.TempDir()
	tmpl := filepath.Join(dir, "templates")
	if err := os.MkdirAll(filepath.Join(tmpl, "acme"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(tmpl, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("en.tmpl", `{{define "verify_email.subject"}}Welcome to Example{{end}}`)
	write("acme/de.tmpl", `{{define "verify_email.subject"}}Willkommen bei ACME{{end}}`)
	base := map[string]string{"WICKET_CONFIG": "/c.json", "WICKET_COOKIE_KEYS": strings.Repeat("ab", 32),
		"WICKET_MAIL_DIR": dir, "WICKET_MAIL_FROM": "no-reply@example.com"}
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
	s, err := loadSettings(env(with("WICKET_MAIL_TEMPLATES", tmpl, "WICKET_MAIL_LANGUAGE", " de ")))
	if err != nil || s.mailTemplates != tmpl || s.mailLanguage != "de" {
		t.Fatalf("set: %+v %v", s, err)
	}
	for _, c := range []struct {
		kv   []string
		want string
	}{
		{[]string{"WICKET_MAIL_LANGUAGE", "tlh"}, `WICKET_MAIL_LANGUAGE: "tlh" is not one of the built-in languages ar, cs,`},
		{[]string{"WICKET_MAIL_TEMPLATES", filepath.Join(dir, "missing")}, "is not a directory"},
		{[]string{"WICKET_MAIL_TEMPLATES", tmpl, "WICKET_MAIL_DIR", "", "WICKET_MAIL_FROM", ""}, "WICKET_MAIL_TEMPLATES: needs mail_dir or smtp_addr"},
		{[]string{"WICKET_MAIL_LANGUAGE", "de", "WICKET_MAIL_DIR", "", "WICKET_MAIL_FROM", ""}, "WICKET_MAIL_LANGUAGE: needs mail_dir or smtp_addr"},
	} {
		if _, err := loadSettings(env(with(c.kv...))); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v, want %q", c.kv, err, c.want)
		}
	}
	write("acme/fr.tmpl", `{{define "magic_link.text"}}{{.Password}}{{end}}`)
	_, err = loadSettings(env(with("WICKET_MAIL_TEMPLATES", tmpl)))
	if err == nil || !strings.Contains(err.Error(), "WICKET_MAIL_TEMPLATES: acme/fr.tmpl:") {
		t.Fatalf("bad override: %v", err)
	}
	// The section says the same, at the member.
	doc := `{"version": 1, "gateway": {"cookie_keys": "` + strings.Repeat("ab", 32) + `", "public_url": "https://auth.example.com",
  "mail_dir": ` + jsonString(dir) + `, "mail_from": "no-reply@example.com",
  "mail_templates": ` + jsonString(tmpl) + `}}`
	r := gatewaySchema(t, check.Options{}).Check([]byte(doc), nil)
	found := false
	for _, p := range r.Problems {
		if p.Path == "$.gateway.mail_templates" && p.Line == 3 && strings.Contains(p.Message, "acme/fr.tmpl") {
			found = true
		}
	}
	if !found {
		t.Fatalf("section problems: %v", r.Problems)
	}
	if err := os.Remove(filepath.Join(tmpl, "acme/fr.tmpl")); err != nil {
		t.Fatal(err)
	}
	r = gatewaySchema(t, check.Options{}).Check([]byte(doc), nil)
	for _, p := range r.Problems {
		if strings.HasPrefix(p.Path, "$.gateway.mail") {
			t.Errorf("good templates: %+v", p)
		}
	}
	a, _ := loadSettings(env(with()))
	b, _ := loadSettings(env(with("WICKET_MAIL_TEMPLATES", tmpl)))
	if ch := restartOnly(a, b); !slices.Contains(ch, "mail") {
		t.Errorf("changes %v", ch)
	}
}

// TestUseTemplates writes the directory's emails from the configured
// templates, once it sends any.
func TestUseTemplates(t *testing.T) {
	dir := t.TempDir()
	keys, err := seal.New([][]byte{seal.RandomKey()})
	if err != nil {
		t.Fatal(err)
	}
	ss, err := openSessionStorage(settings{dataDir: filepath.Join(dir, "d")}, tenancyConfig(t, nil), nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.close()
	if err := ss.openDirectory(false, time.Now, config.Passwords{}); err != nil {
		t.Fatal(err)
	}
	if err := ss.useTemplates("", "de"); err != nil || ss.directory.Templates != nil {
		t.Fatalf("without mail: %v %v", ss.directory.Templates, err)
	}
	if err := ss.openEmails(keys, time.Now, dir, "no-reply@example.com", smtpSettings{}, quiet); err != nil {
		t.Fatal(err)
	}
	tmpl := filepath.Join(dir, "t")
	if err := os.MkdirAll(filepath.Join(tmpl, tenant.Default), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpl, tenant.Default, "fr.tmpl"), []byte(`{{define "magic_link.subject"}}Lien{{end}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ss.useTemplates(tmpl, "de"); err != nil {
		t.Fatal(err)
	}
	tp := ss.directory.Templates
	if tp == nil || tp.Language() != "de" || tp.Pick(tenant.Default, nil) != "de" {
		t.Fatalf("templates %+v", tp)
	}
	if s, _, _, err := tp.Render(tenant.Default, []string{"fr"}, mail.KindMagic, mail.Sample()); err != nil || s != "Lien" {
		t.Fatalf("override: %q %v", s, err)
	}
	if err := ss.useTemplates(filepath.Join(dir, "missing"), ""); err == nil {
		t.Fatal("a missing directory was taken")
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
