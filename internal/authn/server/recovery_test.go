package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

const resetPassword = "a much newer passphrase"

// newRecoveryHarness is the password harness with mail on and recovery
// rc on the provider.
func newRecoveryHarness(t *testing.T, rc map[string]any) (*pwHarness, *outbox) {
	t.Helper()
	h := newPWHarness(t, nil)
	o := withMail(t, h)
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password", "display_name": "Example", "recovery": rc}}
	h.reload()
	return h, o
}

// settle waits for the recovery requests made so far to mail their link.
func (h *pwHarness) settle() {
	h.srv.mailWG.Wait()
}

// recoverLink is the link of path a message carries, which must be on
// public.
func recoverLink(t testing.TB, m mail.Message, public, path string) string {
	t.Helper()
	for line := range strings.SplitSeq(m.Text, "\n") {
		if strings.HasPrefix(line, "https://") {
			if !strings.HasPrefix(line, public+path+"?token=") {
				t.Fatalf("link %q is not %s on %s", line, path, public)
			}
			return line
		}
	}
	t.Fatalf("no link in %q", m.Text)
	return ""
}

// askFor follows the sign-in form's link to the request form of purpose
// and posts name, returning the answer.
func (b *pwBrowser) askFor(purpose, name string) (*http.Response, string) {
	b.h.t.Helper()
	resp, body := b.get(b.h.public + "/login?app=whoami")
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("login page: %d", resp.StatusCode)
	}
	text := "Forgot your password?"
	if purpose == emailtoken.Magic {
		text = "Email me a sign-in link"
	}
	link := linkBefore(b.h.t, body, text)
	resp, body = b.get(link)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Security-Policy") != formPolicy {
		b.h.t.Fatalf("request form: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	action, state := pwFormFields(b.h.t, body)
	return b.post(action, url.Values{"state": {state}, "username": {name}})
}

// linkBefore is the href of the link whose text is text.
func linkBefore(t testing.TB, body, text string) string {
	t.Helper()
	i := strings.Index(body, `">`+text+`</a>`)
	if i < 0 {
		t.Fatalf("no link %q in\n%s", text, body)
	}
	j := strings.LastIndex(body[:i], `href="`)
	return strings.ReplaceAll(body[j+len(`href="`):i], "&amp;", "&")
}

// resetWith opens a reset link and posts the new password twice.
func (b *pwBrowser) resetWith(link, pw, confirm string) (*http.Response, string) {
	b.h.t.Helper()
	resp, body := b.get(link)
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("reset page: %d\n%s", resp.StatusCode, body)
	}
	action, fields := formFields(strings.Replace(body, `<form class="login" method="post"`, `<form method="post"`, 1))
	if action != b.h.public+"/reset-password" || fields.Get("token") == "" {
		b.h.t.Fatalf("reset form %q %v\n%s", action, fields, body)
	}
	fields.Set("password", pw)
	fields.Set("confirm", confirm)
	return b.post(action, fields)
}

func TestRecoveryLinksOnSignInForm(t *testing.T) {
	h := newPWHarness(t, nil)
	_, body := h.browser().get(h.public + "/login?app=whoami")
	if strings.Contains(body, "Forgot your password?") {
		t.Fatal("reset offered without recovery")
	}
	// Recovery without mail offers nothing either, and its pages are not
	// there.
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password", "recovery": map[string]any{"magic_link": true}}}
	h.reload()
	_, body = h.browser().get(h.public + "/login?app=whoami")
	if strings.Contains(body, "Forgot your password?") || strings.Contains(body, "sign-in link") {
		t.Fatalf("recovery offered without mail:\n%s", body)
	}
	for _, p := range []string{"/reset/local?app=whoami", "/magic/local?app=whoami", "/reset-password?token=x", "/magic-link?token=x"} {
		if resp, _ := h.browser().get(h.public + p); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s without mail: %d", p, resp.StatusCode)
		}
	}
	withMail(t, h)
	_, body = h.browser().get(h.public + "/login?app=whoami&rd=" + url.QueryEscape(h.public+"/docs"))
	if linkBefore(t, body, "Forgot your password?") != h.public+"/reset/local?app=whoami&rd="+url.QueryEscape(h.public+"/docs") ||
		linkBefore(t, body, "Email me a sign-in link") != h.public+"/magic/local?app=whoami&rd="+url.QueryEscape(h.public+"/docs") {
		t.Fatalf("links:\n%s", body)
	}
	// Reset alone.
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password", "recovery": map[string]any{}}}
	h.reload()
	_, body = h.browser().get(h.public + "/login?app=whoami")
	if !strings.Contains(body, "Forgot your password?") || strings.Contains(body, "sign-in link") {
		t.Fatalf("reset alone:\n%s", body)
	}
	if resp, _ := h.browser().get(h.public + "/magic/local?app=whoami"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("magic form without magic_link: %d", resp.StatusCode)
	}
	if resp, _ := h.browser().get(h.public + "/reset/nope?app=whoami"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("reset form of no provider: %d", resp.StatusCode)
	}
	if resp, _ := h.browser().get(h.public + "/reset/local?app=nope"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("reset form of no app: %d", resp.StatusCode)
	}
}

func TestPasswordReset(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{})
	// Two sessions of alice, in two browsers, and one of bob.
	phone, laptop, other := h.browser(), h.browser(), h.browser()
	for _, b := range []*pwBrowser{phone, laptop} {
		if resp, body := b.signIn("alice", alicePassword); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
		}
	}
	if resp, _ := other.signIn("bob", bobPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("bob signs in")
	}
	// alice's failures lock her name out.
	lo := lockout.Attempt{Username: "alice", Account: "u-alice", Addr: "203.0.113.9"}
	pol := lockout.Policy{UserFailures: 1, AddrFailures: 100, Window: time.Hour, BaseLock: time.Hour, MaxLock: time.Hour}
	if _, err := h.dl.Lockout.Fail(tenant.Default, lo, pol); err != nil {
		t.Fatal(err)
	}
	if resp, _ := h.browser().signIn("alice", alicePassword); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked out: %d", resp.StatusCode)
	}

	b := h.browser()
	resp, body := b.askFor(emailtoken.Reset, "alice@example.com")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "If an account matches alice@example.com, we sent a link to its email address.") {
		t.Fatalf("request: %d\n%s", resp.StatusCode, body)
	}
	h.settle()
	m := o.last(t, "alice@example.com", mail.KindReset)
	if m.Subject != "Reset your password" || !strings.Contains(m.Text, "Hello Alice Liddell,") || !strings.Contains(m.Text, "your account alice.") ||
		!strings.Contains(m.Text, "until "+h.clk.Now().Add(emailtoken.ResetTTL).UTC().Format(pageTime)) {
		t.Fatalf("message %+v", m)
	}
	link := recoverLink(t, m, h.public, "/reset-password")

	// Opening the link, as a mail scanner would, uses nothing up.
	for range 2 {
		resp, body = b.get(link)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `For the account of <span class="who">alice@example.com</span>.`) ||
			resp.Header.Get("Content-Security-Policy") != formPolicy {
			t.Fatalf("reset page: %d %v\n%s", resp.StatusCode, resp.Header, body)
		}
	}
	// Two different passwords, and one the policy refuses, leave the
	// link working.
	resp, body = b.resetWith(link, resetPassword, resetPassword+"!")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "The two passwords don&#39;t match.") {
		t.Fatalf("mismatch: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("email_request_rejected", reasonMismatch)
	resp, body = b.resetWith(link, "short", "short")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "at least") {
		t.Fatalf("too short: %d\n%s", resp.StatusCode, body)
	}
	resp, body = b.resetWith(link, "alice", "alice")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("the username: %d\n%s", resp.StatusCode, body)
	}
	resp, body = b.resetWith(link, "", "")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Choose a new password.") {
		t.Fatalf("empty: %d\n%s", resp.StatusCode, body)
	}

	resp, body = b.resetWith(link, resetPassword, resetPassword)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Your password is changed") ||
		!strings.Contains(body, "Every session of your account was signed out.") ||
		linkBefore(t, body, "Sign in") != h.public+"/login?app=whoami&provider=local&rd="+url.QueryEscape("https://"+h.host+"/") {
		t.Fatalf("reset: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("password_reset", "")
	if !strings.Contains(h.logs.String(), `"sessions":2`) {
		t.Fatal("audit does not count the sessions ended")
	}
	// Every session of alice ended; bob's stands.
	for _, b := range []*pwBrowser{phone, laptop} {
		if resp := b.whoami(); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("alice's session after the reset: %d", resp.StatusCode)
		}
	}
	if resp := other.whoami(); resp.StatusCode != http.StatusOK {
		t.Fatalf("bob's session: %d", resp.StatusCode)
	}
	// The address was told.
	n := o.last(t, "alice@example.com", mail.KindResetNotice)
	if n.Subject != "Your password was changed" || !strings.Contains(n.Text, "every session of the account was signed out") {
		t.Fatalf("notice %+v", n)
	}
	// The link works once.
	mark := len(h.logs.String())
	resp, body = b.post(h.public+"/reset-password", url.Values{"token": {strings.TrimPrefix(link, h.public+"/reset-password?token=")},
		"password": {"yet another passphrase"}, "confirm": {"yet another passphrase"}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "This link doesn&#39;t work") {
		t.Fatalf("second use: %d\n%s", resp.StatusCode, body)
	}
	h.expectAuditAfter(mark, "email_request_rejected", reasonInvalidLink)
	if resp, _ := b.get(link); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("used link page: %d", resp.StatusCode)
	}
	// The old password is gone; the new one signs in, the lockout cleared.
	if resp, _ := h.browser().signIn("alice", alicePassword); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password: %d", resp.StatusCode)
	}
	if resp, body := h.browser().signIn("alice", resetPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("new password: %d\n%s", resp.StatusCode, body)
	}
}

// A reset verifies the address it was mailed to, and sets a password for
// a user who had none.
func TestPasswordResetVerifiesAddress(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{})
	if _, err := h.dl.Users.UpdateUser(tenant.Default, "u-dave", func(u *directory.User) error {
		u.Email = "dave@example.com"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.dl.Users.AddMember(tenant.Default, "eng", directory.UserMember("u-dave")); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	b.askFor(emailtoken.Reset, "dave")
	h.settle()
	link := recoverLink(t, o.last(t, "dave@example.com", mail.KindReset), h.public, "/reset-password")
	if resp, body := b.resetWith(link, resetPassword, resetPassword); resp.StatusCode != http.StatusOK ||
		strings.Contains(body, "Every session") {
		t.Fatalf("reset: %d\n%s", resp.StatusCode, body)
	}
	if u, _ := h.dl.Users.User(tenant.Default, "u-dave"); !u.EmailVerified {
		t.Fatal("address not verified")
	}
	nb := h.browser()
	if resp, body := nb.signIn("dave", resetPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
	}
	if resp := nb.whoami(); resp.Header.Get("X-Auth-Email") != "dave@example.com" {
		t.Fatalf("whoami: %v", resp.Header)
	}
}

// The answer to a request is the same whatever the name, and only a user
// who can be mailed gets a link.
func TestRecoveryRequestReadsTheSame(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{"magic_link": true, "requests_per_hour": 100})
	if _, err := h.dl.Users.UpdateUser(tenant.Default, "u-carol", func(u *directory.User) error {
		u.Email = "carol@example.com"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var first string
	for i, name := range []string{"alice", "nobody", "nobody@example.com", "carol", "dave"} {
		for _, purpose := range []string{emailtoken.Reset, emailtoken.Magic} {
			resp, body := h.browser().askFor(purpose, name)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s: %d", purpose, name, resp.StatusCode)
			}
			page := strings.ReplaceAll(body, name, "NAME")
			if purpose == emailtoken.Reset {
				if i == 0 {
					first = page
				} else if page != first {
					t.Fatalf("the page for %q differs from the page for alice:\n%s\n---\n%s", name, page, first)
				}
			}
		}
	}
	h.settle()
	if o.count() != 2 {
		t.Fatalf("%d messages, want alice's two", o.count())
	}
	h.expectAudit("email_request_rejected", reasonNoAccount)
	h.expectAudit("email_request_rejected", reasonUserDisabled)
	h.expectAudit("email_request_rejected", reasonNoEmail)

	// A second request within the minute sends nothing more, and says
	// nothing different.
	resp, body := h.browser().askFor(emailtoken.Reset, "alice")
	if resp.StatusCode != http.StatusOK || strings.ReplaceAll(body, "alice", "NAME") != first {
		t.Fatalf("second request: %d\n%s", resp.StatusCode, body)
	}
	h.settle()
	if o.count() != 2 {
		t.Fatalf("%d messages after a second request", o.count())
	}
	h.expectAudit("email_request_rejected", reasonTooSoon)
	// An empty name is asked for again.
	resp, body = h.browser().askFor(emailtoken.Reset, " ")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, msgRecoverName) {
		t.Fatalf("empty name: %d\n%s", resp.StatusCode, body)
	}
}

func TestRecoveryRateLimit(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{"magic_link": true, "requests_per_hour": 2})
	for _, purpose := range []string{emailtoken.Reset, emailtoken.Magic} {
		if resp, _ := h.browser().askFor(purpose, "nobody"); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", purpose, resp.StatusCode)
		}
	}
	resp, body := h.browser().askFor(emailtoken.Reset, "alice")
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "1800" || !strings.Contains(body, msgRecoverLimited) {
		t.Fatalf("third request: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	h.settle()
	if o.count() != 0 {
		t.Fatal("a refused request sent mail")
	}
	h.expectAudit("email_request_rejected", reasonRateLimited)
	h.clk.Advance(30 * time.Minute)
	if resp, _ := h.browser().askFor(emailtoken.Reset, "alice"); resp.StatusCode != http.StatusOK {
		t.Fatalf("after the wait: %d", resp.StatusCode)
	}
	h.settle()
	if o.count() != 1 {
		t.Fatalf("%d messages after the wait", o.count())
	}
}

func TestMagicLink(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{"magic_link": true})
	rd := h.public + "/docs"
	b := h.browser()
	resp, body := b.get(h.public + "/magic/local?app=whoami&rd=" + url.QueryEscape(rd))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("magic form: %d\n%s", resp.StatusCode, body)
	}
	action, state := pwFormFields(t, body)
	resp, body = b.post(action, url.Values{"state": {state}, "username": {"alice"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "we sent a sign-in link") {
		t.Fatalf("request: %d\n%s", resp.StatusCode, body)
	}
	// The form is single use, like a sign-in form.
	if resp, _ := b.post(action, url.Values{"state": {state}, "username": {"alice"}}); resp.StatusCode == http.StatusOK {
		t.Fatal("a form posted twice")
	}
	h.settle()
	m := o.last(t, "alice@example.com", mail.KindMagic)
	if m.Subject != "Your sign-in link" || !strings.Contains(m.Text, "until "+h.clk.Now().Add(emailtoken.MagicTTL).UTC().Format(pageTime)) {
		t.Fatalf("message %+v", m)
	}
	link := recoverLink(t, m, h.public, "/magic-link")
	// A reset link's page refuses a magic link, and the other way round.
	tok := strings.TrimPrefix(link, h.public+"/magic-link?token=")
	if resp, _ := b.get(h.public + "/reset-password?token=" + url.QueryEscape(tok)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("magic link as a reset link: %d", resp.StatusCode)
	}
	if resp, _ := b.get(h.public + "/verify-email?token=" + url.QueryEscape(tok)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("magic link as an email link: %d", resp.StatusCode)
	}

	// Opened on the phone, nothing is used; confirmed, the phone signs in
	// and goes where the sign-in was going.
	phone := h.browser()
	for range 2 {
		resp, body = phone.get(link)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `Sign in to the account of <span class="who">alice@example.com</span>.`) ||
			resp.Header.Get("Content-Security-Policy") != contentSecurityPolicy {
			t.Fatalf("magic page: %d\n%s", resp.StatusCode, body)
		}
	}
	if resp := phone.whoami(); resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("signed in by a GET")
	}
	action, fields := formFields(body)
	if action != h.public+"/magic-link" {
		t.Fatalf("action %q", action)
	}
	resp, body = phone.post(action, fields)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != rd {
		t.Fatalf("magic sign-in: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	if resp := phone.whoami(); resp.StatusCode != http.StatusOK || resp.Header.Get("X-Auth-Email") != "alice@example.com" {
		t.Fatalf("whoami: %d %v", resp.StatusCode, resp.Header)
	}
	h.expectAudit("login_succeeded", "")
	// Once.
	mark := len(h.logs.String())
	if resp, body := h.browser().post(action, fields); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("second use: %d\n%s", resp.StatusCode, body)
	}
	h.expectAuditAfter(mark, "email_request_rejected", reasonInvalidLink)
}

// A magic link is refused for a user who may no longer sign in that way,
// and keeps working for one who can once they can.
func TestMagicLinkRefusals(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{"magic_link": true})
	b := h.browser()
	b.askFor(emailtoken.Magic, "alice")
	h.settle()
	link := recoverLink(t, o.last(t, "alice@example.com", mail.KindMagic), h.public, "/magic-link")
	fields := url.Values{"token": {strings.TrimPrefix(link, h.public+"/magic-link?token=")}}

	// Magic links turned off: the link is refused, and kept.
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password", "recovery": map[string]any{}}}
	h.reload()
	if resp, _ := b.post(h.public+"/magic-link", fields); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("magic links off: %d", resp.StatusCode)
	}
	h.expectAudit("email_request_rejected", reasonRecoveryOff)
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password", "recovery": map[string]any{"magic_link": true}}}
	h.reload()

	// alice disabled: refused, and kept.
	if _, err := h.dl.Users.UpdateUser(tenant.Default, "u-alice", func(u *directory.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if resp, _ := b.post(h.public+"/magic-link", fields); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled: %d", resp.StatusCode)
	}
	h.expectAudit("email_request_rejected", reasonUserDisabled)
	if _, err := h.dl.Users.UpdateUser(tenant.Default, "u-alice", func(u *directory.User) error { u.Disabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	// Expired.
	h.clk.Advance(emailtoken.MagicTTL)
	if resp, _ := b.post(h.public+"/magic-link", fields); resp.StatusCode != http.StatusGone {
		t.Fatalf("expired: %d", resp.StatusCode)
	}
	h.expectAudit("email_request_rejected", reasonLinkExpired)

	// A new link, then a reset: the reset ends the magic link.
	b.askFor(emailtoken.Magic, "alice")
	b.askFor(emailtoken.Reset, "alice")
	h.settle()
	magic := recoverLink(t, o.last(t, "alice@example.com", mail.KindReset), h.public, "/reset-password")
	o.mu.Lock()
	var ml string
	for _, m := range o.msgs {
		if m.Kind == mail.KindMagic {
			ml = recoverLink(t, m, h.public, "/magic-link")
		}
	}
	o.mu.Unlock()
	if resp, body := b.resetWith(magic, resetPassword, resetPassword); resp.StatusCode != http.StatusOK {
		t.Fatalf("reset: %d\n%s", resp.StatusCode, body)
	}
	if resp, _ := b.get(ml); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("magic link after a reset: %d", resp.StatusCode)
	}

	// An address changed since the link was sent.
	h.clk.Advance(emailtoken.ResendAfter)
	b.askFor(emailtoken.Magic, "alice")
	h.settle()
	ml = recoverLink(t, o.last(t, "alice@example.com", mail.KindMagic), h.public, "/magic-link")
	if _, err := h.dl.Users.UpdateUser(tenant.Default, "u-alice", func(u *directory.User) error {
		u.Email = "alice@elsewhere.example"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if resp, _ := b.get(ml); resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale: %d", resp.StatusCode)
	}
	h.expectAudit("email_request_rejected", reasonEmailStale)
}

// A link's answer goes to the configured public URL, never to the Host
// or X-Forwarded-Host the request named.
func TestRecoveryLinkIgnoresRequestHost(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{"magic_link": true})
	for _, hdr := range []map[string]string{{"Host": "evil.example"}, {"X-Forwarded-Host": "evil.example"}} {
		b := h.browser()
		resp, body := b.get(h.public + "/reset/local?app=whoami")
		if resp.StatusCode != http.StatusOK {
			t.Fatal(resp.StatusCode)
		}
		action, state := pwFormFields(t, body)
		req, _ := http.NewRequest(http.MethodPost, action, strings.NewReader(url.Values{"state": {state}, "username": {"alice"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// The jar keys cookies by the request's Host; send this browser's.
		pu, _ := url.Parse(h.public)
		for _, c := range b.jar.Cookies(pu) {
			req.AddCookie(c)
		}
		for k, v := range hdr {
			if k == "Host" {
				req.Host = v
			} else {
				req.Header.Set(k, v)
			}
		}
		resp, body = b.send(req)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%v: %d\n%s", hdr, resp.StatusCode, body)
		}
		h.settle()
		recoverLink(t, o.last(t, "alice@example.com", mail.KindReset), h.public, "/reset-password")
		h.clk.Advance(emailtoken.ResendAfter)
	}
}

// Close waits for the links still being mailed.
func TestCloseWaitsForRecoveryMail(t *testing.T) {
	h, o := newRecoveryHarness(t, map[string]any{})
	h.browser().askFor(emailtoken.Reset, "alice")
	if err := h.srv.Close(); err != nil {
		t.Fatal(err)
	}
	if o.count() != 1 {
		t.Fatalf("%d messages after Close", o.count())
	}
}

// A reset ends the user's sessions at every open store of its tenant, its
// organizations' included, and no other tenant's.
func TestResetEndsSessionsAcrossTheTenantsStores(t *testing.T) {
	h, _ := newRecoveryHarness(t, map[string]any{})
	open := func() *session.Store {
		st, err := session.Open(session.Options{Now: h.clk.Now})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		return st
	}
	org, other, opening := open(), open(), open()
	ready := func(st *session.Store) *scopeStore {
		e := &scopeStore{ready: make(chan struct{}), sessions: st}
		close(e.ready)
		return e
	}
	// A store still opening holds nothing yet and is passed over.
	h.srv.tenants = &tenantStores{m: map[tenant.Scope]*scopeStore{
		{Org: "eng"}:               ready(org),
		{Tenant: "globex"}:         ready(other),
		{Tenant: "acme", Org: "x"}: {ready: make(chan struct{}), sessions: opening},
	}}
	alice := policy.Identity{Provider: "local", Subject: "u-alice"}
	for _, st := range []*session.Store{h.srv.sessions, h.srv.sessions, org, other} {
		if _, _, err := st.Create(alice, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	// The same subject at a provider of another kind is someone else.
	if _, _, err := org.Create(policy.Identity{Provider: "corp", Subject: "u-alice"}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	here := &site{sessions: h.srv.sessions}
	if n := h.srv.endUserSessions(context.Background(), h.srv.rt.Load(), here, "u-alice"); n != 3 {
		t.Fatalf("ended %d sessions, want 3", n)
	}
	if n, _ := other.RevokeSubject("local", "u-alice"); n != 1 {
		t.Fatalf("another tenant's session was ended: %d left", n)
	}
	if n, _ := org.RevokeSubject("corp", "u-alice"); n != 1 {
		t.Fatal("another provider's session was ended")
	}
}
