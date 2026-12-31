package server

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/emailtoken"
	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// outbox is a mail.Sender that keeps what it is given, or fails with err.
type outbox struct {
	mu   sync.Mutex
	msgs []mail.Message
	err  error
}

func (o *outbox) Send(_ context.Context, m mail.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return o.err
	}
	o.msgs = append(o.msgs, m)
	return nil
}

func (o *outbox) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.msgs)
}

// last is the last message sent, which must be to to and of kind.
func (o *outbox) last(t testing.TB, to, kind string) mail.Message {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.msgs) == 0 {
		t.Fatal("no message sent")
	}
	m := o.msgs[len(o.msgs)-1]
	if m.To != to || m.Kind != kind || m.From != "Example <no-reply@example.com>" || m.Tenant != tenant.Default {
		t.Fatalf("message to %q of kind %q from %q for %q, want to %q of kind %q", m.To, m.Kind, m.From, m.Tenant, to, kind)
	}
	return m
}

// mailLink is the link a message carries, which must be on public.
func mailLink(t testing.TB, m mail.Message, public string) string {
	t.Helper()
	for line := range strings.SplitSeq(m.Text, "\n") {
		if strings.HasPrefix(line, "https://") {
			if !strings.HasPrefix(line, public+"/verify-email?token=") {
				t.Fatalf("link %q is not on %s", line, public)
			}
			return line
		}
	}
	t.Fatalf("no link in %q", m.Text)
	return ""
}

// withMail turns email links on in h's directory, sending to a new
// outbox.
func withMail(t testing.TB, h *pwHarness) *outbox {
	t.Helper()
	kr, err := seal.New([][]byte{seal.RandomKey()})
	if err != nil {
		t.Fatal(err)
	}
	es, err := emailtoken.New(h.ts, kr, h.dl.Users, emailtoken.Options{Clock: h.clk})
	if err != nil {
		t.Fatal(err)
	}
	o := &outbox{}
	h.dl.Emails, h.dl.Mail, h.dl.MailFrom = es, o, "Example <no-reply@example.com>"
	return o
}

// confirm opens a mailed link and presses its button.
func (b *pwBrowser) confirm(link string) (*http.Response, string) {
	b.h.t.Helper()
	resp, body := b.get(link)
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("link page: %d\n%s", resp.StatusCode, body)
	}
	action, fields := formFields(body)
	if action != b.h.public+"/verify-email" || fields.Get("token") == "" {
		b.h.t.Fatalf("link page form %q %v\n%s", action, fields, body)
	}
	return b.post(action, fields)
}

// accountForm opens the account email page and returns its CSRF token.
func (b *pwBrowser) accountForm() (string, string) {
	b.h.t.Helper()
	resp, body := b.get(b.h.public + "/account/email")
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("account page: %d\n%s", resp.StatusCode, body)
	}
	_, fields := formFields(strings.Replace(body, `<form class="login" method="post"`, `<form method="post"`, 1))
	if fields.Get("csrf") == "" {
		b.h.t.Fatalf("no csrf in\n%s", body)
	}
	return fields.Get("csrf"), body
}

// account posts the account email form with action and form.
func (b *pwBrowser) account(action string, form url.Values) (*http.Response, string) {
	b.h.t.Helper()
	csrf, _ := b.accountForm()
	f := url.Values{"csrf": {csrf}, "action": {action}}
	for k, v := range form {
		f[k] = v
	}
	return b.post(b.h.public+"/account/email", f)
}

func TestRegistrationSendsVerificationLink(t *testing.T) {
	h := newRegHarness(t, map[string]any{})
	o := withMail(t, h)
	b := h.browser()
	resp, body := b.register(url.Values{"username": {"nina"}, "email": {"Nina@Example.com"}, "password": {ninaPassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register: %d\n%s", resp.StatusCode, body)
	}
	m := o.last(t, "nina@example.com", mail.KindVerify)
	if m.Subject != "Confirm your email address" || !strings.Contains(m.Text, "your account nina") ||
		!strings.Contains(m.Text, "until "+h.clk.Now().Add(emailtoken.VerifyTTL).UTC().Format(pageTime)) {
		t.Fatalf("message %+v", m)
	}
	link := mailLink(t, m, h.public)
	u, _ := h.dl.Users.UserByUsername(tenant.Default, "nina")

	// Opening the link, as a mail scanner would, uses nothing up.
	for range 2 {
		resp, body = b.get(link)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `Confirm that <span class="who">nina@example.com</span> is your email address.`) ||
			resp.Header.Get("Content-Security-Policy") != contentSecurityPolicy || resp.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("link page: %d %v\n%s", resp.StatusCode, resp.Header, body)
		}
	}
	if got, _ := h.dl.Users.User(tenant.Default, u.ID); got.EmailVerified {
		t.Fatal("verified by a GET")
	}

	// Confirming it from another browser, as from a phone's mail app,
	// verifies the address.
	other := h.browser()
	resp, body = other.confirm(link)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Your email address is confirmed") {
		t.Fatalf("confirm: %d\n%s", resp.StatusCode, body)
	}
	if got, _ := h.dl.Users.User(tenant.Default, u.ID); !got.EmailVerified || got.Email != "nina@example.com" {
		t.Fatalf("user %+v", got)
	}
	h.expectAudit("email_confirmed", "")

	// The link works once.
	mark := len(h.logs.String())
	resp, body = other.post(h.public+"/verify-email", url.Values{"token": {strings.TrimPrefix(link, h.public+"/verify-email?token=")}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "This link doesn&#39;t work") {
		t.Fatalf("second use: %d\n%s", resp.StatusCode, body)
	}
	h.expectAuditAfter(mark, "email_request_rejected", reasonInvalidLink)
	if resp, _ := b.get(link); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("used link page: %d", resp.StatusCode)
	}
	// From then on a sign-in carries the address.
	nb := h.browser()
	if resp, body := nb.signIn("nina", ninaPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
	}
	if resp := nb.whoami(); resp.Header.Get("X-Auth-Email") != "nina@example.com" {
		t.Fatalf("whoami: %d %v", resp.StatusCode, resp.Header)
	}
}

func TestRegistrationStandsWhenMailFails(t *testing.T) {
	h := newRegHarness(t, map[string]any{})
	o := withMail(t, h)
	o.err = errors.New("pickup directory is full")
	resp, body := h.browser().register(url.Values{"username": {"nina"}, "email": {"nina@example.com"}, "password": {ninaPassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register: %d\n%s", resp.StatusCode, body)
	}
	if _, err := h.dl.Users.UserByUsername(tenant.Default, "nina"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.logs.String(), "verification link not sent after registration") ||
		!strings.Contains(registryText(t, h.srv), `wicket_emails_total{kind="verify_email",result="failure"} 1`) {
		t.Fatalf("failure not logged or counted:\n%s", h.logs.String())
	}
	// A registration without an address sends nothing.
	o.err = nil
	if resp, body := h.browser().register(url.Values{"username": {"nora"}, "password": {ninaPassword}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("email is required: %d\n%s", resp.StatusCode, body)
	}
	if o.count() != 0 {
		t.Fatal("sent mail")
	}
}

func TestResendVerificationLink(t *testing.T) {
	h := newPWHarness(t, nil)
	o := withMail(t, h)
	b := h.browser()
	if resp, body := b.signIn("bob", bobPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
	}
	_, page := b.accountForm()
	if !strings.Contains(page, `Your address is <span class="who">bob@example.com</span>, not yet confirmed.`) ||
		!strings.Contains(page, `value="resend"`) {
		t.Fatalf("page:\n%s", page)
	}
	resp, body := b.account("resend", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "We sent a new link to bob@example.com.") {
		t.Fatalf("resend: %d\n%s", resp.StatusCode, body)
	}
	first := mailLink(t, o.last(t, "bob@example.com", mail.KindVerify), h.public)

	// Again at once is too soon: a form must not flood a mailbox.
	resp, body = b.account("resend", nil)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "60" ||
		!strings.Contains(body, "We sent a link moments ago.") || o.count() != 1 {
		t.Fatalf("too soon: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	h.expectAudit("email_request_rejected", reasonTooSoon)

	// A minute on, a new link replaces the first.
	h.clk.Advance(emailtoken.ResendAfter)
	if resp, body := b.account("resend", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("resend: %d\n%s", resp.StatusCode, body)
	}
	second := mailLink(t, o.last(t, "bob@example.com", mail.KindVerify), h.public)
	if resp, _ := b.get(first); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replaced link: %d", resp.StatusCode)
	}
	if resp, body := b.confirm(second); resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm: %d\n%s", resp.StatusCode, body)
	}
	_, page = b.accountForm()
	if !strings.Contains(page, ", confirmed.") || strings.Contains(page, `value="resend"`) {
		t.Fatalf("page after confirming:\n%s", page)
	}
	if resp, body := b.account("resend", nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, "confirmed already") {
		t.Fatalf("resend when verified: %d\n%s", resp.StatusCode, body)
	}

	// A failing sender says so.
	h.clk.Advance(emailtoken.ResendAfter)
	if _, err := h.dl.Users.UpdateUser(tenant.Default, "u-bob", func(u *directory.User) error { u.EmailVerified = false; return nil }); err != nil {
		t.Fatal(err)
	}
	o.err = errors.New("down")
	if resp, body := b.account("resend", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("sender down: %d\n%s", resp.StatusCode, body)
	}
}

func TestChangeEmail(t *testing.T) {
	h := newPWHarness(t, nil)
	o := withMail(t, h)
	b := h.browser()
	if resp, body := b.signIn("alice", alicePassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
	}
	resp, page := b.get(h.public + "/account/email")
	if resp.Header.Get("Content-Security-Policy") != formPolicy ||
		!strings.Contains(page, `Your address is <span class="who">alice@example.com</span>, confirmed.`) {
		t.Fatalf("page: %v\n%s", resp.Header, page)
	}

	// A wrong password changes nothing and counts against the account.
	resp, body := b.account("change", url.Values{"new_email": {"alice@new.example"}, "password": {"wrong"}})
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "That password isn&#39;t right.") || o.count() != 0 {
		t.Fatalf("wrong password: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("email_request_rejected", reasonBadCredentials)
	for _, c := range []url.Values{
		{"new_email": {"not an address"}, "password": {alicePassword}},
		{"new_email": {"alice@new.example"}},
	} {
		if resp, body := b.account("change", c); resp.StatusCode != http.StatusBadRequest || o.count() != 0 {
			t.Fatalf("bad form %v: %d\n%s", c, resp.StatusCode, body)
		}
	}
	if resp, body := b.account("change", url.Values{"new_email": {"ALICE@example.com"}, "password": {alicePassword}}); resp.StatusCode != http.StatusOK ||
		!strings.Contains(body, "That is your address already.") || o.count() != 0 {
		t.Fatalf("same address: %d\n%s", resp.StatusCode, body)
	}

	// The right password mails a link to the new address; nothing changes
	// until it is followed.
	resp, body = b.account("change", url.Values{"new_email": {"Alice@New.example"}, "password": {alicePassword}})
	sent := html.EscapeString("If Alice@New.example can be used, we sent a link to it.")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, sent) ||
		!strings.Contains(body, `A change to <span class="who">alice@new.example</span> is waiting for its link`) {
		t.Fatalf("change: %d\n%s", resp.StatusCode, body)
	}
	m := o.last(t, "alice@new.example", mail.KindChange)
	if m.Subject != "Confirm your new email address" || !strings.Contains(m.Text, "Hello Alice Liddell,") {
		t.Fatalf("message %+v", m)
	}
	link := mailLink(t, m, h.public)
	if u, _ := h.dl.Users.User(tenant.Default, "u-alice"); u.Email != "alice@example.com" {
		t.Fatalf("changed early: %+v", u)
	}
	resp, body = b.get(link)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Change to alice@new.example") {
		t.Fatalf("link page: %d\n%s", resp.StatusCode, body)
	}
	resp, body = b.confirm(link)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Your email address is changed") {
		t.Fatalf("confirm: %d\n%s", resp.StatusCode, body)
	}
	u, _ := h.dl.Users.User(tenant.Default, "u-alice")
	if u.Email != "alice@new.example" || !u.EmailVerified {
		t.Fatalf("user %+v", u)
	}
	// The old address is told.
	notice := o.last(t, "alice@example.com", mail.KindChangedNotice)
	if !strings.Contains(notice.Text, "changed from alice@example.com to alice@new.example") || strings.Contains(notice.Text, "https://") {
		t.Fatalf("notice %+v", notice)
	}
	h.expectAudit("email_confirmed", "")

	// A change to an address another account holds reads the same, and
	// mails nothing: the page does not say who has an account.
	h.clk.Advance(emailtoken.ResendAfter)
	n := o.count()
	resp, body = b.account("change", url.Values{"new_email": {"bob@example.com"}, "password": {alicePassword}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, html.EscapeString("If bob@example.com can be used, we sent a link to it.")) ||
		o.count() != n || strings.Contains(body, "is waiting for its link") {
		t.Fatalf("taken address: %d (%d messages)\n%s", resp.StatusCode, o.count()-n, body)
	}

	// A change can be cancelled, and its link stops working.
	if resp, body := b.account("change", url.Values{"new_email": {"alice@third.example"}, "password": {alicePassword}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("change: %d\n%s", resp.StatusCode, body)
	}
	cancelled := mailLink(t, o.last(t, "alice@third.example", mail.KindChange), h.public)
	if resp, body := b.account("change", url.Values{"new_email": {"alice@fourth.example"}, "password": {alicePassword}}); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("change too soon: %d\n%s", resp.StatusCode, body)
	}
	if resp, body := b.account("cancel", nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, "The change is cancelled") ||
		strings.Contains(body, "is waiting for its link") {
		t.Fatalf("cancel: %d\n%s", resp.StatusCode, body)
	}
	if resp, _ := b.get(cancelled); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cancelled link: %d", resp.StatusCode)
	}
	if resp, body := b.account("nonsense", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown action: %d\n%s", resp.StatusCode, body)
	}
}

func TestChangeEmailLockout(t *testing.T) {
	h := newPWHarness(t, map[string]any{"user_failures": 2, "address_failures": 100})
	withMail(t, h)
	b := h.browser()
	if resp, body := b.signIn("alice", alicePassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
	}
	var resp *http.Response
	var body string
	for range 2 {
		resp, body = b.account("change", url.Values{"new_email": {"alice@new.example"}, "password": {"wrong"}})
	}
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("locked: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	// Locked, the right password is not checked either.
	resp, body = b.account("change", url.Values{"new_email": {"alice@new.example"}, "password": {alicePassword}})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked, right password: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("email_request_rejected", reasonLockedOut)
}

func TestEmailLinkRefusals(t *testing.T) {
	h := newPWHarness(t, nil)
	o := withMail(t, h)
	b := h.browser()
	if resp, body := b.signIn("bob", bobPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
	}
	if resp, body := b.account("resend", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("resend: %d\n%s", resp.StatusCode, body)
	}
	link := mailLink(t, o.last(t, "bob@example.com", mail.KindVerify), h.public)
	tok := strings.TrimPrefix(link, h.public+"/verify-email?token=")

	// A form posted from another site is refused before the link is
	// looked at, and the link still works.
	req, _ := http.NewRequest(http.MethodPost, h.public+"/verify-email", strings.NewReader(url.Values{"token": {tok}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if resp, _ := b.send(req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, h.public+"/verify-email", strings.NewReader(`{"token":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	if resp, _ := b.send(req); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("not a form: %d", resp.StatusCode)
	}
	for name, l := range map[string]string{"none": h.public + "/verify-email", "garbage": h.public + "/verify-email?token=abc",
		"tampered": link[:len(link)-2] + "AA"} {
		if resp, body := b.get(l); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "This link doesn&#39;t work") {
			t.Errorf("%s: %d\n%s", name, resp.StatusCode, body)
		}
	}

	// An admin moves bob to another address: the link was for the old one.
	if _, err := h.dl.Users.UpdateUser(tenant.Default, "u-bob", func(u *directory.User) error { u.Email = "robert@example.com"; return nil }); err != nil {
		t.Fatal(err)
	}
	mark := len(h.logs.String())
	if resp, body := b.post(h.public+"/verify-email", url.Values{"token": {tok}}); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(body, "This link is out of date") {
		t.Fatalf("stale: %d\n%s", resp.StatusCode, body)
	}
	h.expectAuditAfter(mark, "email_request_rejected", reasonEmailStale)

	// An expired link says so.
	h.clk.Advance(emailtoken.ResendAfter)
	if resp, body := b.account("resend", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("resend: %d\n%s", resp.StatusCode, body)
	}
	link = mailLink(t, o.last(t, "robert@example.com", mail.KindVerify), h.public)
	h.clk.Advance(emailtoken.VerifyTTL)
	if resp, body := b.get(link); resp.StatusCode != http.StatusGone || !strings.Contains(body, "This link has expired") {
		t.Fatalf("expired: %d\n%s", resp.StatusCode, body)
	}

	// The account page refuses a missing or foreign CSRF token. (The day
	// that expired the link ended the session too.)
	if resp, body := b.signIn("bob", bobPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
	}
	if resp, _ := b.post(h.public+"/account/email", url.Values{"csrf": {"x"}, "action": {"resend"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad csrf: %d", resp.StatusCode)
	}
	h.expectAudit("email_request_rejected", reasonCSRF)
	alice := h.browser()
	if resp, _ := alice.signIn("alice", alicePassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("alice signs in")
	}
	csrf, _ := b.accountForm()
	if resp, _ := alice.post(h.public+"/account/email", url.Values{"csrf": {csrf}, "action": {"change"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("another session's csrf: %d", resp.StatusCode)
	}
	// Not signed in, there is no account page.
	anon := h.browser()
	if resp, _ := anon.get(h.public + "/account/email"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous page: %d", resp.StatusCode)
	}
	if resp, _ := anon.post(h.public+"/account/email", url.Values{"action": {"resend"}}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous post: %d", resp.StatusCode)
	}
}

func TestEmailLinksHostHeader(t *testing.T) {
	h := newPWHarness(t, nil)
	o := withMail(t, h)
	b := h.browser()
	if resp, body := b.signIn("bob", bobPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d\n%s", resp.StatusCode, body)
	}
	csrf, _ := b.accountForm()
	// A request naming another host still mails a link to the gateway's
	// own public URL.
	for _, hdr := range []map[string]string{{"Host": "evil.example"}, {"X-Forwarded-Host": "evil.example"}} {
		req, _ := http.NewRequest(http.MethodPost, h.public+"/account/email",
			strings.NewReader(url.Values{"csrf": {csrf}, "action": {"resend"}}.Encode()))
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
		resp, body := b.send(req)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%v: %d\n%s", hdr, resp.StatusCode, body)
		}
		mailLink(t, o.last(t, "bob@example.com", mail.KindVerify), h.public)
		h.clk.Advance(emailtoken.ResendAfter)
	}
}

func TestEmailLinksOff(t *testing.T) {
	h := newRegHarness(t, map[string]any{})
	b := h.browser()
	if resp, body := b.register(url.Values{"username": {"nina"}, "email": {"nina@example.com"}, "password": {ninaPassword}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register without mail: %d\n%s", resp.StatusCode, body)
	}
	if resp, _ := b.get(h.public + "/verify-email?token=x"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("link page: %d", resp.StatusCode)
	}
	if resp, _ := b.post(h.public+"/verify-email", url.Values{"token": {"x"}}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("link post: %d", resp.StatusCode)
	}
	if resp, _ := b.get(h.public + "/account/email"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("account page: %d", resp.StatusCode)
	}
	// A deleted user's session finds no account.
	o := withMail(t, h)
	u, _ := h.dl.Users.UserByUsername(tenant.Default, "nina")
	if err := h.dl.Users.DeleteUser(tenant.Default, u.ID); err != nil {
		t.Fatal(err)
	}
	if resp, _ := b.get(h.public + "/account/email"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted user's page: %d", resp.StatusCode)
	}
	if o.count() != 0 {
		t.Fatal("sent mail")
	}
}

func registryText(t testing.TB, s *Server) string {
	t.Helper()
	var b strings.Builder
	if err := s.m.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
