package fakeidp

import (
	"crypto/rand"
	"crypto/subtle"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Native and command-line clients: the device authorization grant (RFC
// 8628), loopback redirect URIs on any port (RFC 8252 section 7.3) and
// token revocation (RFC 7009). They are what "authz login" uses, and they
// are as strict as the rest of the IdP: a device code is single use, a
// client polling faster than the interval is told to slow down and must
// wait five seconds longer from then on, and an expired or denied request
// ends for good.

// Defaults of the device grant.
const (
	DeviceCodeTTL  = 10 * time.Minute
	DeviceInterval = 5 * time.Second
	// deviceUserCodeAlphabet is RFC 8628 section 6.1's: consonants only,
	// with no vowels to spell words and nothing easy to misread.
	deviceUserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	// DeviceCodeGrant is the grant_type of a device access token request.
	DeviceCodeGrant = "urn:ietf:params:oauth:grant-type:device_code"
)

type deviceGrant struct {
	client string
	scope  string
	// resources are the RFC 8707 resource indicators asked for.
	resources []string
	userCode  string
	expires   time.Time
	interval  time.Duration
	lastPoll  time.Time
	// One of pending, approved and denied.
	state    string
	user     *User
	authTime time.Time
}

// loopbackHosts are the redirect hosts RFC 8252 section 7.3 lets a native
// client pick any port on.
var loopbackHosts = map[string]bool{"127.0.0.1": true, "[::1]": true}

// redirectAllowed says whether a client may use redirect: it is one of
// its registered URIs, or a registered loopback URI without a port with a
// port added. The scheme, path and query must still match exactly.
func redirectAllowed(c *Client, redirect string) bool {
	if contains(c.RedirectURIs, redirect) {
		return true
	}
	u, err := url.Parse(redirect)
	if err != nil || u.Scheme != "http" || u.Port() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	bare := *u
	bare.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	if !loopbackHosts[bare.Host] {
		return false
	}
	return contains(c.RedirectURIs, bare.String())
}

// clientAuth authenticates the client of a request to the token,
// device authorization or revocation endpoint: HTTP Basic or the form,
// and a client registered without a secret (a public client) by its
// client_id alone.
func (i *IdP) clientAuth(r *http.Request) (string, bool) {
	if r.PostForm.Has("client_assertion") || r.PostForm.Has("client_assertion_type") {
		if _, _, basic := r.BasicAuth(); basic || r.PostForm.Has("client_secret") {
			return "", false // one method per request (RFC 6749 section 2.3)
		}
		id, err := i.assertionClient(r.Context(), r.PostForm.Get("client_id"),
			r.PostForm.Get("client_assertion_type"), r.PostForm.Get("client_assertion"))
		return id, err == nil
	}
	clientID, secret, basic := r.BasicAuth()
	if basic {
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	c := i.client(clientID)
	if c == nil || c.JWKSURI != "" || subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) != 1 {
		return "", false
	}
	return clientID, true
}

func newUserCode() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	out := make([]byte, 0, 9)
	for k, v := range b {
		if k == 4 {
			out = append(out, '-')
		}
		// 256 is not a multiple of 20, so this is very slightly biased;
		// the codes are for a test IdP and live ten minutes.
		out = append(out, deviceUserCodeAlphabet[int(v)%len(deviceUserCodeAlphabet)])
	}
	return string(out)
}

// normalizeUserCode accepts what a person types: any case, with or
// without the dash and spaces.
func normalizeUserCode(s string) string {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
	if len(s) != 8 {
		return ""
	}
	return s[:4] + "-" + s[4:]
}

func (i *IdP) deviceAuthorization(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "bad form")
		return
	}
	clientID, ok := i.clientAuth(r)
	if !ok {
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	scope := r.PostForm.Get("scope")
	if !contains(strings.Fields(scope), "openid") {
		tokenError(w, http.StatusBadRequest, "invalid_scope", "scope must include openid")
		return
	}
	resources, ok := checkResources(r.PostForm["resource"])
	if !ok {
		tokenError(w, http.StatusBadRequest, "invalid_target", "resource must be an absolute URI without a fragment")
		return
	}
	now := i.cfg.Now()
	interval := i.cfg.DeviceInterval
	if interval <= 0 {
		interval = DeviceInterval
	}
	g := &deviceGrant{client: clientID, scope: scope, resources: resources, userCode: newUserCode(), expires: now.Add(DeviceCodeTTL),
		interval: interval, state: "pending"}
	code := randomString()
	i.mu.Lock()
	if i.devices == nil {
		i.devices = map[string]*deviceGrant{}
	}
	i.devices[code] = g
	i.mu.Unlock()
	verify := i.cfg.Issuer + "/device"
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code": code, "user_code": g.userCode, "verification_uri": verify,
		"verification_uri_complete": verify + "?user_code=" + url.QueryEscape(g.userCode),
		"expires_in":                int(DeviceCodeTTL.Seconds()), "interval": int(interval.Seconds()),
	})
}

// deviceByUserCode finds the pending request a user code names. Callers
// hold i.mu.
func (i *IdP) deviceByUserCode(userCode string, now time.Time) *deviceGrant {
	for _, g := range i.devices {
		if g.state == "pending" && now.Before(g.expires) &&
			subtle.ConstantTimeCompare([]byte(g.userCode), []byte(userCode)) == 1 {
			return g
		}
	}
	return nil
}

var devicePage = template.Must(template.New("device").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>fakeidp device sign in</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;background:#f4f5f7;color:#1d2330;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px;box-sizing:border-box}
form,div{background:#fff;padding:28px;border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,.12);width:100%;max-width:340px;box-sizing:border-box}
h1{font-size:20px;margin:0 0 4px}p{color:#5b6475;margin:0 0 20px;font-size:14px}
label{display:block;font-size:14px;margin:12px 0 4px}input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #c5cad3;border-radius:6px;font:inherit}
button{margin-top:20px;width:100%;padding:11px;border:0;border-radius:6px;background:#2f5bd3;color:#fff;font:inherit;cursor:pointer}
button[value=deny]{background:#e4e7ec;color:#1d2330;margin-top:8px}
.err{color:#b42318}
</style></head><body>
{{if .Done}}<div><h1>{{.Done}}</h1><p>You can close this window and go back to your device.</p></div>
{{else}}<form method="post" action="{{.Action}}">
<h1>Sign in a device</h1><p>Enter the code your device shows. Demo users: alice, bob, carol.</p>
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<label for="c">Code</label><input id="c" name="user_code" value="{{.UserCode}}" autocomplete="off" required>
<label for="u">Username</label><input id="u" name="username" autocomplete="username" required>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<button type="submit" name="action" value="approve">Allow</button>
<button type="submit" name="action" value="deny">Deny</button>
</form>{{end}}</body></html>`))

type deviceView struct {
	Action   string
	UserCode string
	Error    string
	Done     string
}

func renderDevice(w http.ResponseWriter, status int, v deviceView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = devicePage.Execute(w, v)
}

func (i *IdP) deviceForm(w http.ResponseWriter, r *http.Request) {
	renderDevice(w, http.StatusOK, deviceView{Action: i.cfg.Issuer + "/device", UserCode: r.URL.Query().Get("user_code")})
}

// deviceSubmit approves or denies the request a user code names. The
// person signs in with their password either way, so a stranger who
// guesses a code can neither take nor spoil someone else's request.
func (i *IdP) deviceSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		httpError(w, http.StatusBadRequest, "bad form")
		return
	}
	f := r.PostForm
	view := deviceView{Action: i.cfg.Issuer + "/device", UserCode: f.Get("user_code")}
	u, ok := i.user(f.Get("username"), f.Get("password"))
	if !ok {
		view.Error = "Wrong username or password."
		renderDevice(w, http.StatusUnauthorized, view)
		return
	}
	now := i.cfg.Now()
	authTime := i.authenticated(u, now)
	i.mu.Lock()
	g := i.deviceByUserCode(normalizeUserCode(f.Get("user_code")), now)
	denied := false
	if g != nil {
		if f.Get("action") == "deny" {
			g.state, denied = "denied", true
		} else {
			g.state, g.user, g.authTime = "approved", u, authTime
		}
	}
	i.mu.Unlock()
	if g == nil {
		view.Error = "That code is wrong or has expired."
		renderDevice(w, http.StatusBadRequest, view)
		return
	}
	if denied {
		renderDevice(w, http.StatusOK, deviceView{Done: "Request denied"})
		return
	}
	renderDevice(w, http.StatusOK, deviceView{Done: "Device signed in"})
}

// deviceToken answers a device access token request (RFC 8628 section
// 3.4 and 3.5).
func (i *IdP) deviceToken(w http.ResponseWriter, clientID, code string) {
	now := i.cfg.Now()
	i.mu.Lock()
	g := i.devices[code]
	if g == nil || g.client != clientID {
		i.mu.Unlock()
		tokenError(w, http.StatusBadRequest, "invalid_grant", "device code is invalid, used, or for another client")
		return
	}
	if !now.Before(g.expires) {
		delete(i.devices, code)
		i.mu.Unlock()
		tokenError(w, http.StatusBadRequest, "expired_token", "the device code has expired")
		return
	}
	switch g.state {
	case "denied":
		delete(i.devices, code)
		i.mu.Unlock()
		tokenError(w, http.StatusBadRequest, "access_denied", "the user denied the request")
		return
	case "pending":
		early := !g.lastPoll.IsZero() && now.Sub(g.lastPoll) < g.interval
		g.lastPoll = now
		if early {
			g.interval += 5 * time.Second
			i.mu.Unlock()
			tokenError(w, http.StatusBadRequest, "slow_down", "polling too fast")
			return
		}
		i.mu.Unlock()
		tokenError(w, http.StatusBadRequest, "authorization_pending", "the user has not answered yet")
		return
	}
	delete(i.devices, code) // approved: single use
	issued := &grant{client: clientID, user: g.user, sid: randomString(), authTime: g.authTime, acr: ACRPassword,
		scope: g.scope, resources: g.resources}
	i.mu.Unlock()
	i.issueTokens(w, issued)
}

// DevicePolls returns the user codes of the device requests still open,
// so a test can approve one without reading the client's output.
func (i *IdP) DevicePolls() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	var out []string
	for _, g := range i.devices {
		if g.state == "pending" {
			out = append(out, g.userCode)
		}
	}
	return out
}

// revoke is RFC 7009's revocation endpoint: it ends a refresh or access
// token of the authenticated client. Like a real one it answers 200 for a
// token it does not know, so it reveals nothing about other clients'
// tokens.
func (i *IdP) revoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "bad form")
		return
	}
	clientID, ok := i.clientAuth(r)
	if !ok {
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	tok := r.PostForm.Get("token")
	if tok == "" {
		tokenError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	i.mu.Lock()
	if g := i.refreshes[tok]; g != nil && g.client == clientID {
		delete(i.refreshes, tok)
		i.revocations++
	}
	if g := i.tokens[tok]; g != nil && g.client == clientID {
		delete(i.tokens, tok)
		i.revocations++
	}
	i.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

// Revocations is the number of tokens the revocation endpoint has ended.
func (i *IdP) Revocations() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.revocations
}

// AccessTokenActive says whether an access token the IdP issued still
// works at its userinfo endpoint.
func (i *IdP) AccessTokenActive(tok string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	g := i.tokens[tok]
	return g != nil && i.cfg.Now().Before(g.expires)
}
