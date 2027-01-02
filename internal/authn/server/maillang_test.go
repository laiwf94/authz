package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// TestMailInRequestLanguage writes a reset link and the notice that
// follows it in the language the browser asks for.
func TestMailInRequestLanguage(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{})
	b := h.browser()
	b.lang = "de-CH, fr;q=0.5"
	if resp, body := b.askFor(emailtoken.Reset, "alice"); resp.StatusCode != http.StatusOK {
		t.Fatalf("request: %d\n%s", resp.StatusCode, body)
	}
	h.settle()
	m := o.last(t, "alice@example.com", mail.KindReset)
	until := h.clk.Now().Add(emailtoken.ResetTTL).UTC().Format("2006-01-02 15:04 UTC")
	if m.Subject != "Setzen Sie Ihr Passwort zurück" || !strings.HasPrefix(m.Text, "Hallo Alice Liddell,\n") ||
		!strings.Contains(m.Text, "Kontos alice ") || !strings.Contains(m.Text, "bis "+until+".") {
		t.Fatalf("message %+v", m)
	}
	link := recoverLink(t, m, h.public, "/reset-password")
	if resp, body := b.resetWith(link, resetPassword, resetPassword); resp.StatusCode != http.StatusOK {
		t.Fatalf("reset: %d\n%s", resp.StatusCode, body)
	}
	n := o.last(t, "alice@example.com", mail.KindResetNotice)
	if n.Subject != "Ihr Passwort wurde geändert" || !strings.Contains(n.Text, "alle Sitzungen des Kontos wurden abgemeldet") {
		t.Fatalf("notice %+v", n)
	}
	// A language the templates lack falls back to English.
	b.lang = "tlh, i-klingon"
	if resp, _ := b.askFor(emailtoken.Reset, "bob"); resp.StatusCode != http.StatusOK {
		t.Fatal("reset request")
	}
	h.settle()
	if m := o.last(t, "bob@example.com", mail.KindReset); m.Subject != "Reset your password" {
		t.Fatalf("fallback %+v", m)
	}
}

// TestMailInAccountLocale prefers the language the account names to the
// one the browser asks for.
func TestMailInAccountLocale(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{"magic_link": true})
	if _, err := h.dl.Users.UpdateUser(tenant.Default, "u-alice", func(u *directory.User) error {
		u.Attributes = map[string]any{"locale": "ja-JP"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	b.lang = "de"
	if resp, body := b.askFor(emailtoken.Magic, "alice"); resp.StatusCode != http.StatusOK {
		t.Fatalf("request: %d\n%s", resp.StatusCode, body)
	}
	h.settle()
	m := o.last(t, "alice@example.com", mail.KindMagic)
	if m.Subject != "サインイン用リンク" || !strings.HasPrefix(m.Text, "Alice Liddell 様\n") {
		t.Fatalf("message %+v", m)
	}
	recoverLink(t, m, h.public, "/magic-link")
}

// TestMailRegistrationLanguage writes the verification link sent on
// registration in the registering browser's language.
func TestMailRegistrationLanguage(t *testing.T) {
	h := newRegHarness(t, map[string]any{})
	o := withMail(t, h)
	b := h.browser()
	b.lang = "es-MX,es;q=0.9,en;q=0.8"
	if resp, body := b.register(url.Values{"username": {"nina"}, "email": {"nina@example.com"}, "password": {ninaPassword}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register: %d\n%s", resp.StatusCode, body)
	}
	m := o.last(t, "nina@example.com", mail.KindVerify)
	if m.Subject != "Confirma tu dirección de correo electrónico" || !strings.HasPrefix(m.Text, "Hola, nina:\n") {
		t.Fatalf("message %+v", m)
	}
	mailLink(t, m, h.public)
}

// TestMailTenantTemplates writes a tenant's messages with its own
// templates, over the built-in ones.
func TestMailTenantTemplates(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{})
	tp, err := mail.LoadTemplates(fstest.MapFS{
		tenant.Default + "/en.tmpl": {Data: []byte(`{{define "password_reset.subject"}}Example: reset the password of {{.Username}}{{end}}`)},
		tenant.Default + "/de.tmpl": {Data: []byte(`{{define "password_reset.subject"}}Example: Passwort von {{.Username}}{{end}}`)},
		"acme/en.tmpl":              {Data: []byte(`{{define "password_reset.subject"}}ACME{{end}}`)},
	}, "en")
	if err != nil {
		t.Fatal(err)
	}
	h.dl.Templates = tp
	b := h.browser()
	if resp, _ := b.askFor(emailtoken.Reset, "alice"); resp.StatusCode != http.StatusOK {
		t.Fatal("request")
	}
	h.settle()
	m := o.last(t, "alice@example.com", mail.KindReset)
	if m.Subject != "Example: reset the password of alice" || !strings.HasPrefix(m.Text, "Hello Alice Liddell,") {
		t.Fatalf("message %+v", m)
	}
	h.clk.Advance(emailtoken.ResetTTL)
	b.lang = "de"
	if resp, _ := b.askFor(emailtoken.Reset, "alice"); resp.StatusCode != http.StatusOK {
		t.Fatal("request")
	}
	h.settle()
	if m := o.last(t, "alice@example.com", mail.KindReset); m.Subject != "Example: Passwort von alice" || !strings.HasPrefix(m.Text, "Hallo Alice") {
		t.Fatalf("message %+v", m)
	}
}
