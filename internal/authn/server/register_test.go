package server

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/challenge"
	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

const ninaPassword = "a garden of forking paths"

func ptr(f float64) *float64 { return &f }

// newRegHarness is the password harness with registration on the local
// provider (reg is its "registration" member), an app any signed-in user
// may use, and a user schema of company (a string of at most 20
// characters), plan (free or pro), age (an integer of at least 13),
// newsletter (a yes or no) and tags (a list).
func newRegHarness(t *testing.T, reg map[string]any) *pwHarness {
	t.Helper()
	h := newPWHarness(t, nil)
	if err := h.dl.Users.SetSchema(tenant.Default, directory.KindUser, directory.Schema{Attributes: map[string]directory.Attribute{
		"company":    {Type: directory.TypeString, MaxLength: 20},
		"plan":       {Type: directory.TypeString, Enum: []string{"free", "pro"}},
		"age":        {Type: directory.TypeInteger, Min: ptr(13)},
		"newsletter": {Type: directory.TypeBoolean},
		"tags":       {Type: directory.TypeStrings, MaxItems: 3},
	}}); err != nil {
		t.Fatal(err)
	}
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password", "display_name": "Example", "registration": reg}}
	h.cfg["apps"] = []any{map[string]any{"id": "whoami", "hosts": []string{h.host}, "providers": []string{"local"},
		"allow": map[string]any{"any_user": true}}}
	h.reload()
	return h
}

// expectAuditAfter is expectAudit for the log written after mark, a
// length of the log.
func (h *pwHarness) expectAuditAfter(mark int, event, reason string) {
	h.t.Helper()
	for _, line := range strings.Split(h.logs.String()[mark:], "\n") {
		if strings.Contains(line, `"event":"`+event+`"`) && strings.Contains(line, `"reason":"`+reason+`"`) {
			return
		}
	}
	h.t.Fatalf("no audit event %s (reason %q) after %d in logs:\n%s", event, reason, mark, h.logs.String()[mark:])
}

func (h *pwHarness) reload() {
	h.t.Helper()
	h.writeConfig()
	if err := h.srv.Reload(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

// fullReg asks for everything: a required full name, the custom fields
// and two consents, the terms required.
var fullReg = map[string]any{
	"display_name": "required",
	"fields": []any{
		map[string]any{"attribute": "company", "label": "Company", "required": true},
		map[string]any{"attribute": "plan", "label": "Plan"},
		map[string]any{"attribute": "age", "label": "Age"},
		map[string]any{"attribute": "newsletter", "label": "Send me the newsletter"},
		map[string]any{"attribute": "tags", "label": "Interests"},
	},
	"consents": []any{
		map[string]any{"id": "terms", "version": "2026-12", "label": "I accept the terms of service",
			"url": "https://example.com/terms", "required": true},
		map[string]any{"id": "marketing", "version": "v1", "label": "You may email me offers"},
	},
}

// registerPage opens the registration form and returns its action,
// state and page.
func (b *pwBrowser) registerPage() (string, string, string) {
	b.h.t.Helper()
	resp, body := b.get(b.h.public + "/register/local?app=whoami")
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("registration page: %d %s", resp.StatusCode, body)
	}
	action, state := pwFormFields(b.h.t, body)
	return action, state, body
}

// register opens the form, waits the least fill time and posts form
// with the form's state.
func (b *pwBrowser) register(form url.Values) (*http.Response, string) {
	b.h.t.Helper()
	action, state, _ := b.registerPage()
	b.h.clk.Advance(3 * time.Second)
	f := url.Values{}
	for k, v := range form {
		f[k] = v
	}
	f.Set("state", state)
	return b.post(action, f)
}

// ninaForm is a complete form for fullReg.
func ninaForm() url.Values {
	return url.Values{"username": {"Nina"}, "email": {"nina@example.com"}, "display_name": {"Nina Simone"},
		"password": {ninaPassword}, "attr.company": {"Example Ltd"}, "attr.plan": {"pro"}, "attr.age": {"42"},
		"attr.newsletter": {"true"}, "attr.tags": {"jazz, piano ,,"}, "consent.terms": {"2026-12"}}
}

func TestRegister(t *testing.T) {
	h := newRegHarness(t, fullReg)
	b := h.browser()

	// The sign-in form links to registration, for the same app and
	// return address.
	_, body := b.get(h.public + "/login?app=whoami&rd=" + url.QueryEscape(h.public+"/after"))
	link := `<a href="` + strings.ReplaceAll(registerURL(h.public, "local", "whoami", h.public+"/after"), "&", "&amp;") + `">Create an account</a>`
	if !strings.Contains(body, link) {
		t.Fatalf("no registration link %s in:\n%s", link, body)
	}

	resp, body := b.get(h.public + "/register/local?app=whoami")
	csp := resp.Header.Get("Content-Security-Policy")
	if resp.StatusCode != http.StatusOK || csp != registrationPolicy(challenge.Sources{}) || strings.Contains(csp, "script-src") ||
		!strings.Contains(csp, styleHash(registerCSS)) {
		t.Fatalf("page: %d %q", resp.StatusCode, csp)
	}
	for _, want := range []string{
		`name="username"`, `type="email" name="email"`, `name="display_name" value="" autocomplete="name" maxlength="256" required`,
		`autocomplete="new-password"`,
		`<label>Company<input name="attr.company" value="" maxlength="20" required></label>`,
		`<select name="attr.plan"><option value=""></option><option value="free">free</option><option value="pro">pro</option></select>`,
		`type="number" step="1" name="attr.age"`,
		`<input type="checkbox" name="attr.newsletter" value="true"><span>Send me the newsletter</span>`,
		`Interests (optional) <span class="hint">separate them with commas</span>`,
		`<input type="checkbox" name="consent.terms" value="2026-12" required><span>I accept the terms of service (<a href="https://example.com/terms" target="_blank" rel="noopener">read it</a>)</span>`,
		`<input type="checkbox" name="consent.marketing" value="v1"><span>You may email me offers (optional)</span>`,
		`<div class="hp" aria-hidden="true"><label>Leave this field empty<input name="website" tabindex="-1" autocomplete="off">`,
		`Have an account? <a href="` + strings.ReplaceAll(loginURL(h.public, "whoami", h.public+"/", "local"), "&", "&amp;") + `">Sign in</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %s", want)
		}
	}

	// Posted at once, the form is refused as too fast for a person, and
	// shown again filled in, but for the password.
	action, state := pwFormFields(t, body)
	form := ninaForm()
	form.Set("state", state)
	resp, body = b.post(action, form)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, html.EscapeString(msgNotAPerson)) ||
		!strings.Contains(body, `value="Nina Simone"`) || !strings.Contains(body, `<option value="pro" selected>`) ||
		!strings.Contains(body, `name="attr.newsletter" value="true" checked`) || !strings.Contains(body, `value="jazz, piano ,,"`) ||
		!strings.Contains(body, `name="consent.terms" value="2026-12" checked`) || strings.Contains(body, ninaPassword) {
		t.Fatalf("too fast: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("registration_rejected", challenge.ReasonTooFast)
	if _, err := h.dl.Users.UserByUsername(tenant.Default, "nina"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("a refused form made a user: %v", err)
	}

	// The form shown again is a new one, with its own state, and the
	// person takes their time.
	_, state = pwFormFields(t, body)
	h.clk.Advance(5 * time.Second)
	form.Set("state", state)
	resp, body = b.post(action, form)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != h.public+"/" {
		t.Fatalf("register: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	u, err := h.dl.Users.UserByUsername(tenant.Default, "NINA")
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "nina" || u.Email != "nina@example.com" || u.EmailVerified || u.DisplayName != "Nina Simone" || u.Disabled {
		t.Fatalf("user %+v", u)
	}
	wantAttrs := `map[age:42 company:Example Ltd newsletter:true plan:pro tags:[jazz piano]]`
	if got := fmt.Sprint(u.Attributes); got != wantAttrs {
		t.Fatalf("attributes %s, want %s", got, wantAttrs)
	}
	cs, err := h.dl.Users.Consents(tenant.Default, u.ID)
	if err != nil || len(cs) != 1 || cs[0].ID != "terms" || cs[0].Version != "2026-12" || !cs[0].Given.Equal(h.clk.Now()) {
		t.Fatalf("consents %+v %v", cs, err)
	}
	st, err := h.dl.Passwords.Status(tenant.Default, u.ID)
	if err != nil || st.Algorithm != password.Argon2id || !st.Current || st.Imported {
		t.Fatalf("password %+v %v", st, err)
	}
	// Signed in: the session is the new user's, without the unverified
	// address.
	if resp := b.whoami(); resp.StatusCode != http.StatusOK || resp.Header.Get("X-Auth-User") != u.ID ||
		resp.Header.Get("X-Auth-Email") != "" {
		t.Fatalf("whoami: %d %v", resp.StatusCode, resp.Header)
	}
	h.expectAudit("user_registered", "")
	h.expectAudit("login_succeeded", "")
	if !strings.Contains(h.logs.String(), `"consents":["terms@2026-12"]`) || !strings.Contains(h.logs.String(), `"challenges":["honeypot"]`) {
		t.Fatalf("audit record lacks consents or challenges:\n%s", h.logs.String())
	}
	if strings.Contains(h.logs.String(), ninaPassword) {
		t.Fatal("the password was logged")
	}
	// The form's state was used up.
	resp, _ = b.post(action, form)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed form: %d", resp.StatusCode)
	}

	// The new user signs in with the password chosen.
	b2 := h.browser()
	if resp, body := b2.signIn("nina@example.com", ninaPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d %s", resp.StatusCode, body)
	}
	// The optional consent, given, is recorded too.
	f := ninaForm()
	f.Set("username", "otto")
	f.Set("email", "otto@example.com")
	f.Set("consent.marketing", "v1")
	f.Set("attr.newsletter", "")
	f.Del("attr.plan")
	f.Del("attr.age")
	f.Del("attr.tags")
	if resp, body := h.browser().register(f); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("otto: %d %s", resp.StatusCode, body)
	}
	otto, err := h.dl.Users.UserByUsername(tenant.Default, "otto")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(otto.Attributes); got != "map[company:Example Ltd newsletter:false]" {
		t.Fatalf("otto's attributes %s", got)
	}
	if cs, _ := h.dl.Users.Consents(tenant.Default, otto.ID); len(cs) != 2 || cs[1].ID != "marketing" || cs[1].Version != "v1" {
		t.Fatalf("otto's consents %+v", cs)
	}
}

// TestRegisterRefusals: each refusal shows the form again saying why,
// with its reason in the audit record, and makes no user.
func TestRegisterRefusals(t *testing.T) {
	h := newRegHarness(t, fullReg)
	if err := h.dl.Passwords.SetPolicy(tenant.Default, password.Policy{MinLength: 12}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(url.Values)
		status int
		reason string
		msg    string
	}{
		{"honeypot", func(f url.Values) { f.Set(challenge.HoneypotField, "https://spam.example") }, 400, challenge.ReasonHoneypot, msgNotAPerson},
		{"no username", func(f url.Values) { f.Set("username", " ") }, 400, reasonFieldMissing, "Choose a username."},
		{"bad username", func(f url.Values) { f.Set("username", "nina simone") }, 400, reasonFieldInvalid, "A username has 1 to 128 letters"},
		{"no email", func(f url.Values) { f.Del("email") }, 400, reasonFieldMissing, "Enter your email address."},
		{"bad email", func(f url.Values) { f.Set("email", "nina@") }, 400, reasonFieldInvalid, "like name@example.com"},
		{"no name", func(f url.Values) { f.Set("display_name", "") }, 400, reasonFieldMissing, "Enter your full name."},
		{"control in name", func(f url.Values) { f.Set("display_name", "Nina\x07") }, 400, reasonFieldInvalid, "Enter your name"},
		{"no company", func(f url.Values) { f.Del("attr.company") }, 400, reasonFieldMissing, "Company is required."},
		{"company too long", func(f url.Values) { f.Set("attr.company", strings.Repeat("x", 21)) }, 400, reasonFieldInvalid,
			"Check Company: longer than 20 characters."},
		{"plan not offered", func(f url.Values) { f.Set("attr.plan", "gold") }, 400, reasonFieldInvalid, "Check Plan: not one of the allowed values."},
		{"age not a number", func(f url.Values) { f.Set("attr.age", "forty") }, 400, reasonFieldInvalid, "Age is not a number."},
		{"too young", func(f url.Values) { f.Set("attr.age", "12") }, 400, reasonFieldInvalid, "Check Age: less than 13."},
		{"not an integer", func(f url.Values) { f.Set("attr.age", "1.5") }, 400, reasonFieldInvalid, "Check Age: not an integer."},
		{"forged checkbox", func(f url.Values) { f.Set("attr.newsletter", "maybe") }, 400, reasonFieldInvalid, "Send me the newsletter is not a yes or no."},
		{"too many tags", func(f url.Values) { f.Set("attr.tags", "a,b,c,d") }, 400, reasonFieldInvalid, "Check Interests"},
		{"terms not accepted", func(f url.Values) { f.Del("consent.terms") }, 400, reasonConsentMissing,
			"To create an account, accept: I accept the terms of service."},
		{"old terms", func(f url.Values) { f.Set("consent.terms", "2026-01") }, 400, reasonConsentOutdated, msgConsentOutdated},
		{"old optional terms", func(f url.Values) { f.Set("consent.marketing", "v0") }, 400, reasonConsentOutdated, msgConsentOutdated},
		{"no password", func(f url.Values) { f.Del("password") }, 400, reasonFieldMissing, "Choose a password."},
		{"short password", func(f url.Values) { f.Set("password", "short one") }, 400, password.ReasonTooShort,
			"A password needs at least 12 characters."},
		{"password is the email", func(f url.Values) { f.Set("password", "NINA@example.com") }, 400, password.ReasonMatchesUser,
			"A password may not be the user's email address."},
		{"password too large", func(f url.Values) { f.Set("password", "\xff"+strings.Repeat("x", 20)) }, 400, reasonFieldInvalid,
			"Choose a password of at most"},
		{"username taken", func(f url.Values) { f.Set("username", "ALICE") }, 409, reasonUsernameTaken, msgUsernameTaken},
		{"email taken", func(f url.Values) { f.Set("email", "Alice@Example.com") }, 409, reasonEmailTaken,
			"An account already uses that email address."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := ninaForm()
			tc.change(f)
			mark := len(h.logs.String())
			resp, body := h.browser().register(f)
			if resp.StatusCode != tc.status || !strings.Contains(body, `<p class="error" role="alert">`) || !strings.Contains(body, html.EscapeString(tc.msg)) {
				t.Fatalf("%d, want %d with %q:\n%s", resp.StatusCode, tc.status, tc.msg, body)
			}
			if strings.Contains(body, ninaPassword) {
				t.Fatal("the password was shown again")
			}
			h.expectAuditAfter(mark, "registration_rejected", tc.reason)
			for _, n := range []string{"nina", "nina simone"} {
				if _, err := h.dl.Users.UserByUsername(tenant.Default, n); err == nil {
					t.Fatal("a refused form made a user")
				}
			}
		})
	}
	// Each refusal counts.
	var m strings.Builder
	if err := h.srv.m.Write(&m); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.String(), `wicket_registrations_total{result="failure",reason="username_taken"} 1`) {
		t.Errorf("metrics:\n%s", m.String())
	}
}

// TestRegisterFieldsOff: a registration that asks for neither an email
// address nor a name, against a tenant with no schema, keeps custom
// fields as strings.
func TestRegisterFieldsOff(t *testing.T) {
	h := newRegHarness(t, map[string]any{"email": "off", "display_name": "off",
		"fields": []any{map[string]any{"attribute": "company"}}})
	if err := h.dl.Users.DeleteSchema(tenant.Default, directory.KindUser); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	_, _, body := b.registerPage()
	if strings.Contains(body, `name="email"`) || strings.Contains(body, `name="display_name"`) ||
		!strings.Contains(body, `<label>company (optional)<input name="attr.company" value=""></label>`) {
		t.Fatalf("page:\n%s", body)
	}
	resp, body := b.register(url.Values{"username": {"quiet"}, "email": {"ignored@example.com"}, "display_name": {"Ignored"},
		"password": {ninaPassword}, "attr.company": {"  "}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	u, err := h.dl.Users.UserByUsername(tenant.Default, "quiet")
	if err != nil || u.Email != "" || u.DisplayName != "" || u.Attributes != nil {
		t.Fatalf("%+v %v", u, err)
	}
	if resp := b.whoami(); resp.StatusCode != http.StatusOK || resp.Header.Get("X-Auth-User") != u.ID {
		t.Fatalf("whoami: %d", resp.StatusCode)
	}
	// With an optional address, one left out is fine and a bad one is
	// not.
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password", "registration": map[string]any{"email": "optional"}}}
	h.reload()
	if resp, body := h.browser().register(url.Values{"username": {"quiet2"}, "password": {ninaPassword}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("no address: %d %s", resp.StatusCode, body)
	}
	if resp, _ := h.browser().register(url.Values{"username": {"quiet3"}, "email": {"not-an-address"}, "password": {ninaPassword}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad optional address: %d", resp.StatusCode)
	}
}

// TestRegisterNotOffered: registration needs a provider that offers it,
// for an app that uses it, and a form from this browser.
func TestRegisterNotOffered(t *testing.T) {
	h := newPWHarness(t, nil)
	b := h.browser()
	_, body := b.get(h.public + "/login?app=whoami")
	if strings.Contains(body, "Create an account") {
		t.Fatal("registration offered without a registration")
	}
	for _, tc := range []struct {
		path   string
		status int
		text   string
	}{
		{"/register/local?app=whoami", 404, "Registration not available"},
		{"/register/nosuch?app=whoami", 404, "Registration not available"},
		{"/register/local?app=nosuch", 400, "Unknown application"},
		{"/register/local?app=whoami&rd=https://evil.example/", 400, "Return address not allowed"},
	} {
		if resp, body := b.get(h.public + tc.path); resp.StatusCode != tc.status || !strings.Contains(body, tc.text) {
			t.Errorf("%s: %d %s", tc.path, resp.StatusCode, body)
		}
	}

	h = newRegHarness(t, map[string]any{})
	b = h.browser()
	action, state, _ := b.registerPage()
	h.clk.Advance(3 * time.Second)
	form := url.Values{"state": {state}, "username": {"nina"}, "email": {"nina@example.com"}, "password": {ninaPassword}}
	// Not a form post.
	req, _ := http.NewRequest(http.MethodPost, action, strings.NewReader(`{"username":"nina"}`))
	req.Header.Set("Content-Type", "application/json")
	if resp, _ := b.send(req); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("JSON post: %d", resp.StatusCode)
	}
	h.expectAudit("login_failed", "malformed_request")
	// Too large a form.
	big := url.Values{"state": {state}, "username": {strings.Repeat("x", MaxFormBody)}}
	if resp, _ := b.post(action, big); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("large form: %d", resp.StatusCode)
	}
	// Another browser cannot post this browser's form.
	if resp, _ := h.browser().post(action, form); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("other browser: %d", resp.StatusCode)
	}
	h.expectAudit("login_failed", "state_cookie_missing")
	// A sign-in form's state is not a registration's.
	signAction, signState := b.form("")
	_ = signAction
	if resp, _ := b.post(action, url.Values{"state": {signState}, "username": {"nina"}, "password": {ninaPassword}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("sign-in state: %d", resp.StatusCode)
	}
	h.expectAudit("login_failed", "state_wrong_provider")

	// Registration turned off between showing the form and posting it.
	_, state, _ = b.registerPage()
	h.clk.Advance(3 * time.Second)
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password"}}
	h.reload()
	form.Set("state", state)
	if resp, _ := b.post(action, form); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("registration turned off: %d", resp.StatusCode)
	}
	h.expectAudit("login_failed", "registration_off")
	if _, err := h.dl.Users.UserByUsername(tenant.Default, "nina"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatal("a user was made")
	}
}

// TestRegisterSiteVerify: a third-party challenge loads its script on the
// page, which its Content-Security-Policy allows, and the form passes
// only with a token the provider vouches for; a provider that cannot be
// asked refuses the form.
func TestRegisterSiteVerify(t *testing.T) {
	var down bool
	asked := 0
	verify := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		asked++
		switch {
		case down:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case r.PostForm.Get("secret") == "turnstile-secret" && r.PostForm.Get("response") == "human":
			_, _ = io.WriteString(w, `{"success":true,"hostname":"127.0.0.1"}`)
		default:
			_, _ = io.WriteString(w, `{"success":false,"error-codes":["invalid-input-response"]}`)
		}
	}))
	defer verify.Close()
	t.Setenv("TURNSTILE_SECRET", "turnstile-secret")
	h := newPWHarness(t, nil)
	h.srv.opts.HTTPClient = func(*config.Provider) (*http.Client, error) { return verify.Client(), nil }
	// The configuration is read with the process environment.
	h.srv.opts.Load = func() (*config.Config, error) { return config.Load(h.dir+"/wicket.json", os.Getenv) }
	h.cfg["providers"] = []any{map[string]any{"id": "local", "type": "password", "registration": map[string]any{
		"email": "off", "challenge": map[string]any{"type": "turnstile", "site_key": "0x4AAAA", "secret_env": "TURNSTILE_SECRET",
			"verify_url": verify.URL + "/siteverify"}}}}
	h.reload()

	b := h.browser()
	resp, body := b.get(h.public + "/register/local?app=whoami")
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "; script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com;") ||
		!strings.Contains(body, `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script><div class="cf-turnstile" data-sitekey="0x4AAAA"></div>`) {
		t.Fatalf("csp %q\n%s", csp, body)
	}
	form := url.Values{"username": {"nina"}, "password": {ninaPassword}}
	if resp, body := b.register(form); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, html.EscapeString(msgNotAPerson)) {
		t.Fatalf("no token: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("registration_rejected", challenge.ReasonMissing)
	form.Set("cf-turnstile-response", "bot")
	if resp, _ := b.register(form); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad token: %d", resp.StatusCode)
	}
	h.expectAudit("registration_rejected", challenge.ReasonRejected)
	down = true
	form.Set("cf-turnstile-response", "human")
	if resp, body := b.register(form); resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, html.EscapeString(msgChallengeDown)) {
		t.Fatalf("provider down: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("registration_rejected", challenge.ReasonUnavailable)
	down = false
	// The honeypot comes first: a bot that fills it in costs no call.
	before := asked
	form.Set(challenge.HoneypotField, "x")
	if resp, _ := b.register(form); resp.StatusCode != http.StatusBadRequest || asked != before {
		t.Fatalf("honeypot: %d, %d calls", resp.StatusCode, asked-before)
	}
	form.Del(challenge.HoneypotField)
	if resp, body := b.register(form); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("human: %d\n%s", resp.StatusCode, body)
	}
	if !strings.Contains(h.logs.String(), `"challenges":["honeypot","turnstile"]`) {
		t.Fatal("the audit record does not name both challenges")
	}
}

// TestRegisterBreachCheck: a breached password is refused, and a breach
// check that fails closed refuses the form for now.
func TestRegisterBreachCheck(t *testing.T) {
	h := newRegHarness(t, map[string]any{"email": "off"})
	src := &breachSource{bad: map[string]bool{}}
	pre, suf := breach.Hash("password1234")
	src.bad[pre+suf] = true
	ck, err := breach.New(breach.Options{Source: src, FailClosed: true})
	if err != nil {
		t.Fatal(err)
	}
	pws, err := password.NewStore(h.ts, password.Options{Defaults: testParams, Clock: h.clk, Breach: ck})
	if err != nil {
		t.Fatal(err)
	}
	h.dl.Passwords = pws
	if resp, body := h.browser().register(url.Values{"username": {"nina"}, "password": {"password1234"}}); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(body, "This password has appeared in a data breach") {
		t.Fatalf("breached: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("registration_rejected", password.ReasonBreached)
	src.down = true
	if resp, body := h.browser().register(url.Values{"username": {"nina"}, "password": {ninaPassword}}); resp.StatusCode != http.StatusServiceUnavailable ||
		!strings.Contains(body, html.EscapeString(msgBreachDown)) {
		t.Fatalf("check down: %d\n%s", resp.StatusCode, body)
	}
	h.expectAudit("registration_rejected", reasonBreachDown)
	// Failing open, it is allowed and logged.
	ck, _ = breach.New(breach.Options{Source: src})
	if h.dl.Passwords, err = password.NewStore(h.ts, password.Options{Defaults: testParams, Clock: h.clk, Breach: ck}); err != nil {
		t.Fatal(err)
	}
	if resp, body := h.browser().register(url.Values{"username": {"nina"}, "password": {ninaPassword}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("failing open: %d\n%s", resp.StatusCode, body)
	}
	if !strings.Contains(h.logs.String(), "breached-password check unavailable; password allowed unchecked") {
		t.Fatal("not logged")
	}
}

type breachSource struct {
	bad  map[string]bool
	down bool
}

func (b *breachSource) Lookup(_ context.Context, prefix, suffix string) (int64, error) {
	if b.down {
		return 0, errors.New("range file missing")
	}
	if b.bad[prefix+suffix] {
		return 5, nil
	}
	return 0, nil
}

func TestRegistrationHelpers(t *testing.T) {
	if got := policyMessage(&password.PolicyError{Reason: "x"}); got != "" {
		t.Fatalf("empty policy message %q", got)
	}
	if originHost("https://a.example:8443") != "a.example:8443" || originHost("nonsense") != "" {
		t.Fatal("originHost")
	}
	if fieldMessage("Age", "is required") != "Age is required." || fieldMessage("Age", "less than 13") != "Check Age: less than 13." {
		t.Fatal("fieldMessage")
	}
	if !printable("Zoë Ångström") || printable("a\tb") || printable("\xff") {
		t.Fatal("printable")
	}
	if _, err := newRegistration(&config.Registration{Challenge: &config.Challenge{Type: "nope", SiteKey: "k", Secret: "s"}}, nil); err == nil {
		t.Fatal("unknown challenge built")
	}
	p := registrationPolicy(challenge.Providers["hcaptcha"].Sources)
	if !strings.Contains(p, "style-src "+styleHash(pageCSS)+" "+styleHash(formCSS)+" "+styleHash(registerCSS)+" https://hcaptcha.com https://*.hcaptcha.com;") ||
		!strings.Contains(p, "; connect-src https://hcaptcha.com https://*.hcaptcha.com;") {
		t.Fatalf("hcaptcha policy %q", p)
	}
}
