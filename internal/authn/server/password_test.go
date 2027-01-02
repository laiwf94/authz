package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/authn/session"
	pclock "github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The cheapest argon2id parameters the password store accepts, so the
// tests hash quickly.
var testParams = password.Params{Time: 5, MemoryKiB: password.MinMemoryKiB, Threads: 1}

const (
	alicePassword = "correct horse battery staple"
	bobPassword   = "imported long ago"
)

// pwHarness runs the gateway with a password provider over the directory
// of the default tenant.
type pwHarness struct {
	t      testing.TB
	srv    *Server
	pub    *httptest.Server
	public string
	host   string
	clk    *pclock.Fake
	logs   *syncBuffer
	dl     *DirectoryLogin
	ts     *tenant.Store
	dir    string
	cfg    map[string]any
}

func newPWHarness(t testing.TB, lockoutCfg map[string]any) *pwHarness {
	t.Helper()
	h := &pwHarness{t: t, clk: pclock.NewFake(time.Now().Truncate(time.Second)), logs: &syncBuffer{}, dir: t.TempDir()}
	h.pub = httptest.NewUnstartedServer(nil)
	h.host = h.pub.Listener.Addr().String()
	h.public = "https://" + h.host

	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	h.ts = ts
	users, err := directory.New(ts, directory.Options{Clock: h.clk})
	if err != nil {
		t.Fatal(err)
	}
	pws, err := password.NewStore(ts, password.Options{Defaults: testParams, Clock: h.clk})
	if err != nil {
		t.Fatal(err)
	}
	lo, err := lockout.New(ts, lockout.Options{Clock: h.clk})
	if err != nil {
		t.Fatal(err)
	}
	h.dl = &DirectoryLogin{Users: users, Passwords: pws, Lockout: lo}
	h.seed()

	passwords := map[string]any{}
	if lockoutCfg != nil {
		passwords["lockout"] = lockoutCfg
	}
	h.cfg = map[string]any{
		"public_url": h.public,
		"passwords":  passwords,
		"providers":  []any{map[string]any{"id": "local", "type": "password", "display_name": "Example"}},
		"apps": []any{
			map[string]any{"id": "whoami", "hosts": []string{h.host}, "providers": []string{"local"},
				"allow": map[string]any{"groups": []string{"eng"}}},
		},
	}
	h.writeConfig()
	sessions, err := session.Open(session.Options{Now: h.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sessions.Close() })
	keys, _ := seal.New([][]byte{seal.RandomKey()})
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, _ := jose.NewSigner(ek)
	h.srv, err = New(Options{
		Load:     func() (*config.Config, error) { return config.Load(filepath.Join(h.dir, "wicket.json"), nil) },
		Sessions: sessions, Keys: keys, Signers: []*jose.Signer{signer},
		Logger:  slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Metrics: metrics.New(), LoginRate: 10_000, Now: h.clk.Now, Directory: h.dl,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.pub.Config.Handler = h.srv.Handler()
	h.pub.StartTLS()
	t.Cleanup(h.pub.Close)
	return h
}

func (h *pwHarness) writeConfig() {
	b, _ := json.Marshal(h.cfg)
	writeFile(h.t, h.dir, "wicket.json", b)
}

// seed makes alice (in devs, which is in eng), bob (in eng, with an
// imported bcrypt hash), carol (disabled), dave (no password) and erin
// (in sales only).
func (h *pwHarness) seed() {
	t, d, ctx := h.t, h.dl.Users, context.Background()
	tn := tenant.Default
	for _, g := range []string{"eng", "devs", "sales"} {
		if _, err := d.CreateGroup(tn, directory.Group{ID: g}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.AddMember(tn, "eng", directory.GroupMember("devs")); err != nil {
		t.Fatal(err)
	}
	for _, u := range []directory.User{
		{ID: "u-alice", Username: "alice", Email: "alice@example.com", EmailVerified: true, DisplayName: "Alice Liddell"},
		{ID: "u-bob", Username: "bob", Email: "bob@example.com"},
		{ID: "u-carol", Username: "carol", Disabled: true},
		{ID: "u-dave", Username: "dave"},
		{ID: "u-erin", Username: "erin"},
	} {
		if _, err := d.CreateUser(tn, u); err != nil {
			t.Fatal(err)
		}
	}
	for g, u := range map[string]string{"devs": "u-alice", "eng": "u-bob", "sales": "u-erin"} {
		if err := d.AddMember(tn, g, directory.UserMember(u)); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{"u-alice", "u-carol", "u-erin"} {
		if err := h.dl.Passwords.Set(ctx, tn, u, alicePassword); err != nil {
			t.Fatal(err)
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(bobPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.dl.Passwords.Import(tn, "u-bob", string(hash)); err != nil {
		t.Fatal(err)
	}
}

type pwBrowser struct {
	h   *pwHarness
	c   *http.Client
	jar *cookiejar.Jar
	// lang, when set, is the Accept-Language of every request.
	lang string
}

func (h *pwHarness) browser() *pwBrowser {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: h.pub.Client().Transport, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &pwBrowser{h: h, c: c, jar: jar}
}

func (b *pwBrowser) send(req *http.Request) (*http.Response, string) {
	b.h.t.Helper()
	req.Header.Set("Accept", "text/html")
	if b.lang != "" {
		req.Header.Set("Accept-Language", b.lang)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.h.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func (b *pwBrowser) get(u string) (*http.Response, string) {
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	return b.send(req)
}

func (b *pwBrowser) post(u string, form url.Values) (*http.Response, string) {
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.send(req)
}

// form opens the sign-in page and returns its action and state.
func (b *pwBrowser) form(rd string) (string, string) {
	b.h.t.Helper()
	u := b.h.public + "/login?app=whoami"
	if rd != "" {
		u += "&rd=" + url.QueryEscape(rd)
	}
	resp, body := b.get(u)
	if resp.StatusCode != http.StatusOK {
		b.h.t.Fatalf("login page: %d %s", resp.StatusCode, body)
	}
	return pwFormFields(b.h.t, body)
}

func pwFormFields(t testing.TB, body string) (string, string) {
	t.Helper()
	action, fields := formFields(strings.Replace(body, `<form class="login" method="post"`, `<form method="post"`, 1))
	if action == "" || fields.Get("state") == "" {
		t.Fatalf("no password form in:\n%s", body)
	}
	return action, fields.Get("state")
}

// signIn fills in the form and posts it.
func (b *pwBrowser) signIn(user, pw string) (*http.Response, string) {
	b.h.t.Helper()
	action, state := b.form("")
	return b.post(action, url.Values{"state": {state}, "username": {user}, "password": {pw}})
}

// whoami asks forward-auth about the app with the browser's cookies.
func (b *pwBrowser) whoami() *http.Response {
	b.h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, b.h.public+"/auth", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", b.h.host)
	req.Header.Set("X-Forwarded-Uri", "/")
	u, _ := url.Parse(b.h.public)
	for _, c := range b.jar.Cookies(u) {
		req.AddCookie(c)
	}
	resp, err := b.h.pub.Client().Do(req)
	if err != nil {
		b.h.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (h *pwHarness) expectAudit(event, reason string) {
	h.t.Helper()
	for _, line := range strings.Split(h.logs.String(), "\n") {
		if strings.Contains(line, `"event":"`+event+`"`) && (reason == "" || strings.Contains(line, `"reason":"`+reason+`"`)) {
			return
		}
	}
	h.t.Fatalf("no audit event %s (reason %q) in logs:\n%s", event, reason, h.logs.String())
}

func TestPasswordLogin(t *testing.T) {
	h := newPWHarness(t, nil)
	b := h.browser()
	if resp := b.whoami(); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("before sign-in: %d", resp.StatusCode)
	}
	resp, body := b.get(h.public + "/login?app=whoami")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Security-Policy") != formPolicy ||
		!strings.Contains(formPolicy, styleHash(formCSS)) || !strings.Contains(body, `autocomplete="current-password"`) ||
		!strings.Contains(body, "Example account") {
		t.Fatalf("login page: %d %q\n%s", resp.StatusCode, resp.Header.Get("Content-Security-Policy"), body)
	}
	action, state := pwFormFields(t, body)
	if action != h.public+"/login/password/local" {
		t.Fatalf("form action %q", action)
	}
	resp, body = b.post(action, url.Values{"state": {state}, "username": {"  Alice "}, "password": {alicePassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d %s", resp.StatusCode, body)
	}
	if resp := b.whoami(); resp.StatusCode != http.StatusOK || resp.Header.Get("X-Auth-User") != "u-alice" ||
		resp.Header.Get("X-Auth-Email") != "alice@example.com" || resp.Header.Get("X-Auth-Groups") != "devs,eng" {
		t.Fatalf("alice through nested groups: %d %v", resp.StatusCode, resp.Header)
	}
	h.expectAudit("login_succeeded", "")
	// The form's state was used up.
	resp, _ = b.post(action, url.Values{"state": {state}, "username": {"alice"}, "password": {alicePassword}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed form: %d", resp.StatusCode)
	}

	// bob signs in with his email address; his imported bcrypt hash is
	// replaced by argon2id, and his unverified address is not passed on.
	b = h.browser()
	if resp, body := b.signIn("BOB@example.com", bobPassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob: %d %s", resp.StatusCode, body)
	}
	if resp := b.whoami(); resp.StatusCode != http.StatusOK || resp.Header.Get("X-Auth-User") != "u-bob" ||
		resp.Header.Get("X-Auth-Email") != "" {
		t.Fatalf("bob: %d %v", resp.StatusCode, resp.Header)
	}
	c, err := h.dl.Passwords.Credential(tenant.Default, "u-bob")
	if err != nil || !strings.HasPrefix(c.Hash, "$argon2id$") || c.Imported {
		t.Fatalf("bob's credential after sign-in: %+v %v", c, err)
	}
	if !strings.Contains(h.logs.String(), "password rehashed") {
		t.Error("the rehash was not logged")
	}

	// erin signs in but is not in eng.
	b = h.browser()
	if resp, _ := b.signIn("erin", alicePassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("erin: %d", resp.StatusCode)
	}
	if resp := b.whoami(); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("erin outside eng: %d", resp.StatusCode)
	}
}

// TestPasswordLoginRefusals: every wrong answer reads the same, and the
// form comes back with a new state.
func TestPasswordLoginRefusals(t *testing.T) {
	h := newPWHarness(t, nil)
	b := h.browser()
	for _, tc := range []struct{ user, pw string }{
		{"alice", "wrong"},
		{"alice", alicePassword + " "},
		{"mallory", alicePassword},         // no such user
		{"carol", alicePassword},           // disabled
		{"dave", alicePassword},            // no password
		{"nobody@example.com", "x"},        // no such address
		{"bad name with spaces", "x"},      // no user could have it
		{"alice@example.com.", "anything"}, // not her address
	} {
		resp, body := b.signIn(tc.user, tc.pw)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "don&#39;t match") {
			t.Fatalf("%s: %d %s", tc.user, resp.StatusCode, body)
		}
		if _, state := pwFormFields(t, body); state == "" {
			t.Fatalf("%s: no new state", tc.user)
		}
	}
	h.expectAudit("login_failed", reasonBadCredentials)
	if resp := b.whoami(); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after refusals: %d", resp.StatusCode)
	}
	// The form shown again works.
	_, body := b.signIn("alice", "wrong")
	action, state := pwFormFields(t, body)
	if !strings.Contains(body, `value="alice"`) {
		t.Error("the username was not kept")
	}
	if resp, _ := b.post(action, url.Values{"state": {state}, "username": {"alice"}, "password": {alicePassword}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("second try: %d", resp.StatusCode)
	}

	// Missing fields.
	for _, f := range []url.Values{{"username": {"alice"}}, {"password": {"x"}}, {"username": {strings.Repeat("a", 321)}, "password": {"x"}}} {
		action, state := b.form("")
		f.Set("state", state)
		if resp, body := b.post(action, f); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, msgMissingFields) {
			t.Fatalf("%v: %d %s", f, resp.StatusCode, body)
		}
	}
	h.expectAudit("login_failed", reasonMissingFields)
}

// TestPasswordLoginState: the form posts only with its own login cookie,
// as a form, to the provider it was made for.
func TestPasswordLoginState(t *testing.T) {
	h := newPWHarness(t, nil)
	b := h.browser()
	action, state := b.form("")
	// Another browser, without the cookie: login CSRF.
	other := h.browser()
	if resp, _ := other.post(action, url.Values{"state": {state}, "username": {"alice"}, "password": {alicePassword}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("without the login cookie: %d", resp.StatusCode)
	}
	h.expectAudit("login_failed", "state_cookie_missing")
	// JSON instead of a form.
	req, _ := http.NewRequest(http.MethodPost, action, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	if resp, _ := b.send(req); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("JSON body: %d", resp.StatusCode)
	}
	// A body too large to be a form.
	big := url.Values{"state": {state}, "username": {"alice"}, "password": {strings.Repeat("x", MaxFormBody)}}
	if resp, _ := b.post(action, big); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized form: %d", resp.StatusCode)
	}
	// The state at another provider's address.
	action, state = b.form("")
	if resp, _ := b.post(h.public+"/login/password/other", url.Values{"state": {state}, "username": {"alice"},
		"password": {alicePassword}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("another provider: %d", resp.StatusCode)
	}
	h.expectAudit("login_failed", "state_wrong_provider")
	_ = action
	// An expired form.
	action, state = b.form("")
	h.clk.Advance(loginTTL)
	if resp, _ := b.post(action, url.Values{"state": {state}, "username": {"alice"}, "password": {alicePassword}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired form: %d", resp.StatusCode)
	}
	h.expectAudit("login_failed", "login_expired")
	// A return address is kept through a refusal.
	action, state = b.form(h.public + "/after")
	_, body := b.post(action, url.Values{"state": {state}, "username": {"alice"}, "password": {"wrong"}})
	action, state = pwFormFields(t, body)
	resp, _ := b.post(action, url.Values{"state": {state}, "username": {"alice"}, "password": {alicePassword}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != h.public+"/after" {
		t.Fatalf("return address after a refusal: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestPasswordLockout(t *testing.T) {
	h := newPWHarness(t, map[string]any{"user_failures": 3, "address_failures": 9, "lock": "1m", "max_lock": "10m"})
	b := h.browser()
	for i := 1; i <= 2; i++ {
		if resp, _ := b.signIn("alice", "wrong"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i, resp.StatusCode)
		}
	}
	resp, body := b.signIn("alice", "wrong")
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "60" || !strings.Contains(body, msgLockedOut) {
		t.Fatalf("third failure: %d %q %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	h.expectAudit("login_failed", reasonLockedOut)
	// Locked: even the right password is refused, without being checked.
	if resp, _ := b.signIn("ALICE", alicePassword); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("right password while locked: %d", resp.StatusCode)
	}
	// A name nobody has locks the same way, so the lockout does not say
	// which names exist.
	for i := 1; i <= 3; i++ {
		resp, _ := b.signIn("mallory", "wrong")
		if want := map[bool]int{true: http.StatusTooManyRequests, false: http.StatusUnauthorized}[i == 3]; resp.StatusCode != want {
			t.Fatalf("mallory, failure %d: %d", i, resp.StatusCode)
		}
	}
	h.clk.Advance(time.Minute)
	if resp, body := b.signIn("alice", alicePassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("after the lock: %d %s", resp.StatusCode, body)
	}
	// The success cleared alice's count: two more failures don't lock.
	b = h.browser()
	for i := 1; i <= 2; i++ {
		if resp, _ := b.signIn("alice", "wrong"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("after success, failure %d: %d", i, resp.StatusCode)
		}
	}
	// The address has failed eight times (the try while locked did not
	// count): a ninth, with another name, locks it for every name.
	if resp, _ := b.signIn("erin", "wrong"); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("ninth failure from the address: %d", resp.StatusCode)
	}
	resp, _ = b.signIn("bob", bobPassword)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked address, right password: %d", resp.StatusCode)
	}
	if !strings.Contains(h.logs.String(), `"locked":"address"`) {
		t.Error("the address lock was not logged")
	}
}

func TestPasswordProviderNeedsDirectory(t *testing.T) {
	dir := t.TempDir()
	cfg := map[string]any{
		"public_url": "https://auth.example.com",
		"providers":  []any{map[string]any{"id": "local", "type": "password"}},
		"apps": []any{map[string]any{"id": "a", "hosts": []string{"app.example.com"}, "providers": []string{"local"},
			"allow": map[string]any{"any_user": true}}},
	}
	b, _ := json.Marshal(cfg)
	writeFile(t, dir, "wicket.json", b)
	sessions, err := session.Open(session.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer sessions.Close()
	keys, _ := seal.New([][]byte{seal.RandomKey()})
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, _ := jose.NewSigner(ek)
	o := Options{Load: func() (*config.Config, error) { return config.Load(filepath.Join(dir, "wicket.json"), nil) },
		Sessions: sessions, Keys: keys, Signers: []*jose.Signer{signer}}
	if _, err := New(o); err == nil || !strings.Contains(err.Error(), "needs a user directory") {
		t.Fatalf("password provider without a directory: %v", err)
	}
	o.Directory = &DirectoryLogin{}
	if _, err := New(o); err == nil || !strings.Contains(err.Error(), "Directory needs") {
		t.Fatalf("incomplete directory: %v", err)
	}
}

// TestPasswordLoginStoreErrors: a directory that cannot be read fails the
// sign-in as an internal error, never as a wrong password or a success.
func TestPasswordLoginStoreErrors(t *testing.T) {
	h := newPWHarness(t, nil)
	b := h.browser()
	if _, err := h.ts.UpdateTenant(tenant.Default, func(x *tenant.Tenant) error { x.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	resp, body := b.signIn("alice", alicePassword)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("disabled tenant: %d %s", resp.StatusCode, body)
	}
	h.expectAudit("login_failed", "internal_error")
}

// TestPasswordLockoutAccount: a user's username and email address count
// against one account, so taking turns with them gets no more guesses.
func TestPasswordLockoutAccount(t *testing.T) {
	h := newPWHarness(t, map[string]any{"user_failures": 3, "address_failures": 100, "lock": "1m"})
	b := h.browser()
	for _, name := range []string{"alice", "Alice@Example.com"} {
		if resp, _ := b.signIn(name, "wrong"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: %d", name, resp.StatusCode)
		}
	}
	if resp, _ := b.signIn("alice@example.com", "wrong"); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("third failure across both names: %d", resp.StatusCode)
	}
	for _, name := range []string{"alice", "ALICE@example.com"} {
		if resp, _ := b.signIn(name, alicePassword); resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("%s while the account is locked: %d", name, resp.StatusCode)
		}
	}
	// Another account is untouched.
	if resp, _ := b.signIn("erin", alicePassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("erin: %d", resp.StatusCode)
	}
	h.clk.Advance(time.Minute)
	if resp, _ := b.signIn("alice@example.com", alicePassword); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("after the lock, by address: %d", resp.StatusCode)
	}
}

// TestPasswordRefusalsPaced: a wrong password for bob, whose imported
// bcrypt hash (cost 4) checks in about a millisecond, and for users with
// no password or a disabled account, is not answered before the tenant's
// pace, which the decoy's argon2id sets.
func TestPasswordRefusalsPaced(t *testing.T) {
	h := newPWHarness(t, map[string]any{"user_failures": 100})
	b := h.browser()
	if resp, _ := b.signIn("mallory", "wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("mallory: %d", resp.StatusCode)
	}
	if h.dl.Passwords.Pace(tenant.Default) <= 0 {
		t.Fatal("the decoy was not timed")
	}
	for _, name := range []string{"bob", "bob@example.com", "dave", "carol", "mallory"} {
		action, state := b.form("")
		start := time.Now()
		resp, _ := b.post(action, url.Values{"state": {state}, "username": {name}, "password": {"wrong"}})
		took := time.Since(start)
		// This request's own check was the last one timed: the pace now
		// is the one it waited for.
		if pace := h.dl.Passwords.Pace(tenant.Default); resp.StatusCode != http.StatusUnauthorized || took < pace {
			t.Fatalf("%s: %d after %s, before the pace of %s", name, resp.StatusCode, took, pace)
		}
	}
}

// TestPasswordBurst: forty wrong passwords for one account sent at once
// get no more checked than sending them one by one would: the five it
// takes to lock it.
func TestPasswordBurst(t *testing.T) {
	h := newPWHarness(t, map[string]any{"user_failures": 5, "address_failures": 1000})
	type try struct {
		b             *pwBrowser
		action, state string
	}
	tries := make([]try, 40)
	for i := range tries {
		b := h.browser()
		action, state := b.form("")
		tries[i] = try{b, action, state}
	}
	codes := make([]int, len(tries))
	var wg sync.WaitGroup
	for i, tr := range tries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, tr.action, strings.NewReader(url.Values{"state": {tr.state},
				"username": {"alice"}, "password": {"guess-" + strconv.Itoa(i)}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Accept", "text/html")
			resp, err := tr.b.c.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			codes[i] = resp.StatusCode
		}()
	}
	wg.Wait()
	checked := 0
	for _, line := range strings.Split(h.logs.String(), "\n") {
		if strings.Contains(line, `"reason":"bad_credentials"`) || strings.Contains(line, `"checked":true`) {
			checked++
		}
	}
	if checked != 5 {
		t.Fatalf("%d of %d guesses checked, want 5; answers %v", checked, len(tries), codes)
	}
	if n := h.dl.Lockout.InFlight(); n != 0 {
		t.Fatalf("%d tries still under way", n)
	}
	if resp, _ := h.browser().signIn("alice", alicePassword); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after the burst: %d", resp.StatusCode)
	}
}
