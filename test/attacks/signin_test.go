package attacks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/server"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/seal"
)

// The sign-in world: the sign-on gateway in front of one app, signing in
// through an OpenID Connect provider (fakeidp), both over TLS. The app
// lets the eng group in, has a public /static prefix, takes access tokens
// for https://api.example.com, and may send browsers back to
// app.example.com.

const (
	apiAudience  = "https://api.example.com"
	clientSecret = "attack-corpus-client-secret"
	cookieName   = "__Host-wicket"
)

type signInWorld struct {
	t      *testing.T
	idp    *fakeidp.IdP
	public string // the gateway's public URL
	host   string // its host:port, also the app's host
	client http.RoundTripper
	keys   *seal.Keyring
	logs   *lockedBuffer
	now    func() time.Time
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func newSignInWorld(t *testing.T) *signInWorld {
	t.Helper()
	dir := t.TempDir()
	idpSrv := httptest.NewUnstartedServer(nil)
	pub := httptest.NewUnstartedServer(nil)
	issuer := "https://" + idpSrv.Listener.Addr().String()
	w := &signInWorld{t: t, host: pub.Listener.Addr().String(), logs: &lockedBuffer{}, now: time.Now}
	w.public = "https://" + w.host

	var err error
	w.idp, err = fakeidp.New(fakeidp.Config{Issuer: issuer,
		Clients: []fakeidp.Client{{ID: "gateway", Secret: clientSecret, RedirectURIs: []string{w.public + "/callback/corp"}}}})
	if err != nil {
		t.Fatal(err)
	}
	idpSrv.Config.Handler = w.idp
	idpSrv.StartTLS()
	t.Cleanup(idpSrv.Close)

	cfg := map[string]any{
		"public_url":     w.public,
		"redirect_hosts": []string{"app.example.com"},
		"providers": []any{map[string]any{"id": "corp", "type": "oidc", "display_name": "Corp SSO", "issuer": issuer,
			"client_id": "gateway", "client_secret_env": "CORP_SECRET"}},
		"apps": []any{map[string]any{"id": "app", "hosts": []string{w.host}, "providers": []string{"corp"},
			"allow": map[string]any{"groups": []string{"eng"}}, "public": []string{"/static"},
			"bearer": map[string]any{"audiences": []string{apiAudience}}}},
	}
	src, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "gateway.json")
	if err := os.WriteFile(cfgPath, src, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := session.Open(session.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sessions.Close() })
	w.keys, err = seal.New([][]byte{seal.RandomKey()})
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, err := jose.NewSigner(ek)
	if err != nil {
		t.Fatal(err)
	}
	idpTransport := idpSrv.Client().Transport.(*http.Transport)
	srv, err := server.New(server.Options{
		Load: func() (*config.Config, error) {
			return config.Load(cfgPath, func(k string) string {
				if k == "CORP_SECRET" {
					return clientSecret
				}
				return ""
			})
		},
		Sessions: sessions, Keys: w.keys, Signers: []*jose.Signer{signer},
		Logger:  slog.New(slog.NewJSONHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Metrics: metrics.New(), LoginRate: 10_000,
		HTTPClient: func(*config.Provider) (*http.Client, error) { return oidc.NewHTTPClient(idpTransport.Clone()), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	pub.Config.Handler = srv.Handler()
	pub.StartTLS()
	t.Cleanup(pub.Close)
	w.client = pub.Client().Transport
	return w
}

// browser is a cookie jar that shows each redirect instead of following it.
type browser struct {
	w   *signInWorld
	c   *http.Client
	jar *cookiejar.Jar
}

func (w *signInWorld) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{w: w, jar: jar, c: &http.Client{Transport: w.client, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b *browser) do(req *http.Request) (*http.Response, string) {
	b.w.t.Helper()
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "text/html")
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.w.t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(data)
}

func (b *browser) get(u string) (*http.Response, string) {
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	return b.do(req)
}

func (b *browser) post(u string, form url.Values, h map[string]string) (*http.Response, string) {
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	return b.do(req)
}

var (
	hiddenRe = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
	actionRe = regexp.MustCompile(`<form method="post" action="([^"]+)">`)
)

func formFields(page string) (string, url.Values) {
	fields := url.Values{}
	for _, m := range hiddenRe.FindAllStringSubmatch(page, -1) {
		fields.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	action := ""
	if m := actionRe.FindStringSubmatch(page); m != nil {
		action = html.UnescapeString(m[1])
	}
	return action, fields
}

// startLogin starts alice's sign-in in b and signs in at the provider,
// returning the callback URL the provider sends the browser to, without
// visiting it.
func (b *browser) startLogin() string {
	b.w.t.Helper()
	resp, page := b.get(b.w.public + "/login?app=app&provider=corp")
	if resp.StatusCode != http.StatusFound {
		b.w.t.Fatalf("login: %d %s", resp.StatusCode, page)
	}
	resp, page = b.get(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusOK {
		b.w.t.Fatalf("authorize: %d %s", resp.StatusCode, page)
	}
	action, fields := formFields(page)
	fields.Set("username", "alice")
	fields.Set("password", "alice-pass")
	resp, page = b.post(action, fields, nil)
	if resp.StatusCode != http.StatusFound {
		b.w.t.Fatalf("sign-in at the provider: %d %s", resp.StatusCode, page)
	}
	return resp.Header.Get("Location")
}

// login signs alice in, in b.
func (b *browser) login() {
	b.w.t.Helper()
	if resp, page := b.get(b.startLogin()); resp.StatusCode != http.StatusFound {
		b.w.t.Fatalf("callback: %d %s\n%s", resp.StatusCode, page, b.w.logs.String())
	}
	if code := b.auth("/", nil); code != http.StatusOK {
		b.w.t.Fatalf("signed in, forward-auth answers %d", code)
	}
}

func (b *browser) cookie() string {
	for _, c := range b.jar.Cookies(&url.URL{Scheme: "https", Host: b.w.host}) {
		if c.Name == cookieName {
			return c.Value
		}
	}
	return ""
}

// auth asks forward-auth about path, as a proxy would, with b's cookies
// (b may be nil) and these extra headers.
func (b *browser) auth(path string, h map[string]string) int {
	return b.w.forwardAuth(path, b.cookie(), h)
}

func (w *signInWorld) forwardAuth(path, cookie string, h map[string]string) int {
	w.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, w.public+"/auth", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", w.host)
	req.Header.Set("X-Forwarded-Uri", path)
	req.Header.Set("Accept", "application/json")
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Transport: w.client,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// loginFailed visits u in b and fails unless the sign-in is refused, the
// refusal is logged with reason, and b holds no session.
func (b *browser) loginFailed(u, reason string) {
	b.w.t.Helper()
	resp, page := b.get(u)
	if resp.StatusCode < 400 || !strings.Contains(page, "Sign-in failed") {
		b.w.t.Fatalf("%s: %d %s", reason, resp.StatusCode, page)
	}
	b.w.expectLog("login_failed", reason)
	if code := b.auth("/", nil); code != http.StatusUnauthorized {
		b.w.t.Fatalf("the refused sign-in left a session: forward-auth %d", code)
	}
}

func (w *signInWorld) expectLog(event, reason string) {
	w.t.Helper()
	for _, line := range strings.Split(w.logs.String(), "\n") {
		if strings.Contains(line, `"event":"`+event+`"`) && strings.Contains(line, `"reason":"`+reason+`"`) {
			return
		}
	}
	w.t.Fatalf("no %s with reason %s logged:\n%s", event, reason, w.logs.String())
}

// accessToken is a token the provider signs for alice, changed by change.
func (w *signInWorld) accessToken(typ string, change func(map[string]any)) string {
	w.t.Helper()
	now := w.now()
	c := map[string]any{"iss": w.idp.Issuer(), "sub": "alice", "aud": apiAudience, "client_id": "reports-cli",
		"jti": oidc.RandomToken(), "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"scope": "docs:read", "groups": []string{"eng"}, "auth_time": now.Add(-time.Minute).Unix()}
	if change != nil {
		change(c)
	}
	var tok string
	var err error
	if typ == "" {
		tok, err = w.idp.SignJWT(c)
	} else {
		tok, err = w.idp.SignJWTType(typ, c)
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return tok
}

// bearerRefused proves a good access token is accepted, then that tok is
// answered 401 with an invalid_token challenge naming reason.
func (w *signInWorld) bearerRefused(tok, reason string) {
	w.t.Helper()
	if code := w.forwardAuth("/", "", map[string]string{"Authorization": "Bearer " + w.accessToken("at+jwt", nil)}); code != http.StatusOK {
		w.t.Fatalf("a good access token is refused: %d\n%s", code, w.logs.String())
	}
	if code := w.forwardAuth("/", "", map[string]string{"Authorization": "Bearer " + tok}); code != http.StatusUnauthorized {
		w.t.Fatalf("forward-auth answered %d", code)
	}
	if !strings.Contains(w.logs.String(), `"reason":"`+reason+`"`) {
		w.t.Fatalf("no refusal with reason %s logged:\n%s", reason, w.logs.String())
	}
}

func signInCase(class Class, name, control, attack string, run func(w *signInWorld)) Case {
	return Case{ID: string(class) + "/" + name, Class: class, Surface: SignIn, Attack: attack, Control: control,
		Run: func(t *testing.T) { run(newSignInWorld(t)) }}
}

func withQuery(t *testing.T, u string, change func(url.Values)) string {
	t.Helper()
	p, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	q := p.Query()
	change(q)
	p.RawQuery = q.Encode()
	return p.String()
}

func init() {
	register(
		// Login CSRF: signing the victim in as the attacker.
		signInCase(LoginCSRF, "foreign-callback", "authn.state",
			"The attacker signs in at the provider, stops before the callback and makes the victim's browser visit it, signing the victim in as the attacker",
			func(w *signInWorld) {
				cb := w.browser().startLogin()
				w.browser().loginFailed(cb, "state_cookie_missing")
			}),
		signInCase(LoginCSRF, "swapped-state", "authn.state",
			"The victim has a login of their own under way; the attacker's callback arrives with the attacker's state",
			func(w *signInWorld) {
				attackerCB := w.browser().startLogin()
				victim := w.browser()
				victim.startLogin()
				victim.loginFailed(attackerCB, "state_cookie_missing")
			}),
		signInCase(LoginCSRF, "swapped-code", "authn.pkce",
			"The attacker's authorization code injected into the victim's own callback, with the victim's state",
			func(w *signInWorld) {
				attackerCB := w.browser().startLogin()
				code, _ := url.Parse(attackerCB)
				victim := w.browser()
				cb := withQuery(w.t, victim.startLogin(), func(q url.Values) { q.Set("code", code.Query().Get("code")) })
				victim.loginFailed(cb, "token_exchange_failed")
			}),
		signInCase(LoginCSRF, "replayed-callback", "authn.state",
			"A callback and its state cookie captured from a finished login, replayed in another browser",
			func(w *signInWorld) {
				b := w.browser()
				cb := b.startLogin()
				saved := b.jar.Cookies(&url.URL{Scheme: "https", Host: w.host})
				if resp, _ := b.get(cb); resp.StatusCode != http.StatusFound {
					w.t.Fatal("the genuine callback failed")
				}
				replay := w.browser()
				replay.jar.SetCookies(&url.URL{Scheme: "https", Host: w.host}, saved)
				resp, page := replay.get(cb)
				if resp.StatusCode < 400 || !strings.Contains(page, "Sign-in failed") {
					w.t.Fatalf("replay: %d", resp.StatusCode)
				}
				w.expectLog("login_failed", "state_replayed")
			}),
		signInCase(LoginCSRF, "forged-logout", "authn.logout-csrf",
			"A page on another site posts to /logout with a made-up token to sign the victim out (and into the attacker's account next)",
			func(w *signInWorld) {
				b := w.browser()
				b.login()
				if resp, _ := b.post(w.public+"/logout", url.Values{"csrf": {"forged"}}, nil); resp.StatusCode != http.StatusForbidden {
					w.t.Fatalf("forged token: %d", resp.StatusCode)
				}
				if resp, _ := b.post(w.public+"/logout", url.Values{}, map[string]string{"Origin": "https://attacker.example"}); resp.StatusCode != http.StatusForbidden {
					w.t.Fatalf("cross-origin: %d", resp.StatusCode)
				}
				w.expectLog("logout_rejected", "csrf_token_invalid")
				if code := b.auth("/", nil); code != http.StatusOK {
					w.t.Fatalf("a refused sign-out ended the session: %d", code)
				}
			}),

		// Session hijack.
		signInCase(SessionHijack, "tampered-cookie", "authn.session-seal",
			"One bit of a real session cookie flipped, hoping to reach another session",
			func(w *signInWorld) {
				b := w.browser()
				b.login()
				c := []byte(b.cookie())
				c[len(c)/2] ^= 1
				if code := w.forwardAuth("/", string(c), nil); code != http.StatusUnauthorized {
					w.t.Fatalf("forward-auth %d", code)
				}
			}),
		signInCase(SessionHijack, "foreign-key-cookie", "authn.session-seal",
			"A cookie sealed with a key the attacker made, naming a session id they guessed",
			func(w *signInWorld) {
				foreign, _ := seal.New([][]byte{seal.RandomKey()})
				if code := w.forwardAuth("/", foreign.Seal("session", []byte("guessed")), nil); code != http.StatusUnauthorized {
					w.t.Fatalf("forward-auth %d", code)
				}
			}),
		signInCase(SessionHijack, "logout-token-as-session", "authn.session-seal",
			"A sign-out form's CSRF token, sealed by the gateway itself, presented as a session cookie",
			func(w *signInWorld) {
				b := w.browser()
				b.login()
				_, page := b.get(w.public + "/logout")
				_, form := formFields(page)
				if form.Get("csrf") == "" {
					w.t.Fatalf("no sign-out form: %s", page)
				}
				if code := w.forwardAuth("/", form.Get("csrf"), nil); code != http.StatusUnauthorized {
					w.t.Fatalf("forward-auth %d", code)
				}
			}),
		signInCase(SessionHijack, "cookie-after-logout", "authn.session-store",
			"A session cookie stolen before the victim signed out, replayed afterwards",
			func(w *signInWorld) {
				b := w.browser()
				b.login()
				stolen := b.cookie()
				_, page := b.get(w.public + "/logout")
				action, form := formFields(page)
				if resp, _ := b.post(action, form, nil); resp.StatusCode != http.StatusSeeOther {
					w.t.Fatalf("sign-out: %d", resp.StatusCode)
				}
				if code := w.forwardAuth("/", stolen, nil); code != http.StatusUnauthorized {
					w.t.Fatalf("forward-auth %d", code)
				}
			}),
		signInCase(SessionHijack, "fixation", "authn.session-rotate",
			"The attacker plants their own valid session cookie in the victim's browser before the victim signs in, to share the session",
			func(w *signInWorld) {
				attacker := w.browser()
				attacker.login()
				planted := attacker.cookie()
				victim := w.browser()
				victim.jar.SetCookies(&url.URL{Scheme: "https", Host: w.host}, []*http.Cookie{{Name: cookieName, Value: planted, Path: "/", Secure: true}})
				victim.login()
				if victim.cookie() == planted {
					w.t.Fatal("the planted cookie survived the sign-in")
				}
			}),

		// Token confusion.
		signInCase(TokenConfusion, "id-token-as-access-token", "authn.access-token",
			"An ID token, signed by the right provider for this client, presented as an API access token",
			func(w *signInWorld) {
				w.bearerRefused(w.accessToken("", func(c map[string]any) { c["aud"] = "gateway"; c["nonce"] = "n" }), "access_token_wrong_token_type")
			}),
		signInCase(TokenConfusion, "other-api-audience", "authn.access-token",
			"An access token the provider issued for another API, replayed against this one",
			func(w *signInWorld) {
				w.bearerRefused(w.accessToken("at+jwt", func(c map[string]any) { c["aud"] = "https://payroll.example.com" }), "access_token_wrong_audience")
			}),
		signInCase(TokenConfusion, "unknown-issuer", "authn.access-token",
			"An access token from an issuer the app does not trust, signed with that issuer's key",
			func(w *signInWorld) {
				w.bearerRefused(w.accessToken("at+jwt", func(c map[string]any) { c["iss"] = "https://idp.attacker.example" }), "access_token_unknown_issuer")
			}),
		signInCase(TokenConfusion, "access-token-alg-none", "authn.access-token",
			"An unsigned access token with alg none",
			func(w *signInWorld) {
				hb, _ := json.Marshal(map[string]string{"alg": "none", "typ": "at+jwt"})
				pb, _ := json.Marshal(map[string]any{"iss": w.idp.Issuer(), "sub": "alice", "aud": apiAudience, "client_id": "x",
					"iat": w.now().Unix(), "exp": w.now().Add(time.Minute).Unix(), "jti": "j"})
				w.bearerRefused(base64.RawURLEncoding.EncodeToString(hb)+"."+base64.RawURLEncoding.EncodeToString(pb)+".", "access_token_algorithm_not_allowed")
			}),
		signInCase(TokenConfusion, "agent-token-at-sign-on", "authn.access-token",
			"An MCP gateway agent token (HS256, its own issuer) presented to the sign-on gateway as an access token",
			func(w *signInWorld) {
				tok, err := jose.SignHMAC("k1", signingKey, map[string]any{"iss": w.idp.Issuer(), "aud": apiAudience, "sub": "alice",
					"iat": w.now().Unix(), "nbf": w.now().Unix(), "exp": w.now().Add(time.Minute).Unix()})
				if err != nil {
					w.t.Fatal(err)
				}
				w.bearerRefused(tok, "access_token_wrong_token_type")
			}),
		signInCase(TokenConfusion, "two-credentials", "authn.bearer-request",
			"Two Authorization values, a valid token and another, so a proxy and the gateway each read a different one",
			func(w *signInWorld) {
				w.bearerRefused(w.accessToken("at+jwt", nil)+" "+w.accessToken("at+jwt", nil), "bearer_request_invalid")
			}),

		// Path traversal and encoding in forward-auth paths.
		signInCase(PathTraversal, "public-prefix-dotdot", "authn.path-rules",
			"An anonymous request for /static/../admin, public by its prefix, protected once resolved",
			func(w *signInWorld) {
				for _, p := range []string{"/static/../admin", "/static/./../admin", "/static//../admin"} {
					if code := w.forwardAuth(p, "", nil); code != http.StatusUnauthorized {
						w.t.Fatalf("%s: %d", p, code)
					}
				}
			}),
		signInCase(Encoding, "public-prefix-encoded-dotdot", "authn.path-rules",
			"The same climb out of /static percent-encoded (%2e%2e, %2f), which some proxies decode after forward-auth decided",
			func(w *signInWorld) {
				for p, want := range map[string]int{"/static/%2e%2e/admin": 401, "/static/%2E%2E/admin": 401, "/static/.%2e/admin": 401,
					"/static%2f..%2fadmin": 403, "/static/..%2fadmin": 403} {
					if code := w.forwardAuth(p, "", nil); code != want {
						w.t.Fatalf("%s: %d", p, code)
					}
				}
			}),

		// Open redirects after sign-in.
		signInCase(OpenRedirect, "foreign-return", "authn.redirect",
			"A sign-in link whose return address is the attacker's site, to phish the freshly signed-in user",
			func(w *signInWorld) {
				for _, rd := range []string{"https://attacker.example/", "//attacker.example/", `https://app.example.com\@attacker.example/`,
					"https://app.example.com.attacker.example/", "https://app.example.com@attacker.example/", "javascript:alert(1)"} {
					resp, _ := w.browser().get(w.public + "/login?app=app&provider=corp&rd=" + url.QueryEscape(rd))
					if resp.StatusCode != http.StatusBadRequest {
						w.t.Fatalf("rd %s: %d %s", rd, resp.StatusCode, resp.Header.Get("Location"))
					}
				}
				w.expectLog("login_rejected", "return_url_not_allowed")
			}),
	)
}
