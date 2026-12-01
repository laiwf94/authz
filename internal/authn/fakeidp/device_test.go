package fakeidp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// newNativeFixture has a confidential client "app", a public client "cli"
// with a loopback redirect, and a clock the test moves.
func newNativeFixture(t *testing.T) (*fixture, *clock) {
	t.Helper()
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	srv := httptest.NewUnstartedServer(nil)
	iss := "http://" + srv.Listener.Addr().String()
	idp, err := New(Config{Issuer: iss, Now: clk.Now, Clients: []Client{
		{ID: "app", Secret: "pw", RedirectURIs: []string{"https://app/cb"}},
		{ID: "cli", RedirectURIs: []string{"http://127.0.0.1/callback", "http://[::1]/callback"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = idp
	srv.Start()
	t.Cleanup(srv.Close)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &fixture{idp: idp, srv: srv, c: c}, clk
}

func decode(t *testing.T, body string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return out
}

func TestDiscoveryAdvertisesNativeEndpoints(t *testing.T) {
	f, _ := newNativeFixture(t)
	_, body := f.get(t, "/.well-known/openid-configuration")
	m := decode(t, body)
	iss := f.idp.Issuer()
	if m["device_authorization_endpoint"] != iss+"/device_authorization" || m["revocation_endpoint"] != iss+"/revoke" {
		t.Fatalf("discovery: %s", body)
	}
	if !strings.Contains(body, DeviceCodeGrant) || !strings.Contains(body, `"none"`) {
		t.Fatalf("grant types or auth methods: %s", body)
	}
}

func TestLoopbackRedirectAnyPort(t *testing.T) {
	c := &Client{RedirectURIs: []string{"http://127.0.0.1/callback", "http://[::1]/callback", "https://app/cb"}}
	for uri, want := range map[string]bool{
		"http://127.0.0.1/callback":       true,
		"http://127.0.0.1:49152/callback": true,
		"http://[::1]:8080/callback":      true,
		"https://app/cb":                  true,
		"https://app:8443/cb":             false, // only loopback hosts get any port
		"https://127.0.0.1:1/callback":    false, // the scheme must match
		"http://127.0.0.1:1/other":        false,
		"http://127.0.0.1:1/callback?x=1": false,
		"http://localhost:1/callback":     false, // RFC 8252 8.3: not a name
		"http://u@127.0.0.1:1/callback":   false,
		"http://127.0.0.1:1/callback#f":   false,
		"http://127.0.0.2:1/callback":     false,
		"http://127.0.0.1:1/%zz":          false,
	} {
		if got := redirectAllowed(c, uri); got != want {
			t.Errorf("%s: %v, want %v", uri, got, want)
		}
	}

	// End to end: a public client signs in on a port it picked and
	// redeems the code with its client_id alone.
	f, _ := newNativeFixture(t)
	q := goodAuthorize()
	q.Set("client_id", "cli")
	q.Set("redirect_uri", "http://127.0.0.1:53682/callback")
	if resp, body := f.get(t, "/authorize?"+q.Encode()); resp.StatusCode != 200 {
		t.Fatalf("authorize: %d %s", resp.StatusCode, body)
	}
	q.Set("username", "bob")
	q.Set("password", "bob-pass")
	resp, _ := f.post(t, "/authorize", q, "", "")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Host != "127.0.0.1:53682" {
		t.Fatalf("redirected to %s", loc)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "client_id": {"cli"},
		"redirect_uri": {"http://127.0.0.1:53682/callback"}, "code_verifier": {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}}
	if resp, body := f.post(t, "/token", form, "", ""); resp.StatusCode != 200 {
		t.Fatalf("public client exchange: %d %s", resp.StatusCode, body)
	}
}

func (f *fixture) deviceStart(t *testing.T, client, secret string) map[string]any {
	t.Helper()
	form := url.Values{"scope": {"openid offline_access"}}
	user, pass := client, secret
	if secret == "" {
		form.Set("client_id", client)
		user = ""
	}
	resp, body := f.post(t, "/device_authorization", form, user, pass)
	if resp.StatusCode != 200 {
		t.Fatalf("device authorization: %d %s", resp.StatusCode, body)
	}
	return decode(t, body)
}

func (f *fixture) devicePoll(t *testing.T, client, code string) (int, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {DeviceCodeGrant}, "device_code": {code}, "client_id": {client}}
	resp, body := f.post(t, "/token", form, "", "")
	return resp.StatusCode, decode(t, body)
}

func (f *fixture) deviceAnswer(t *testing.T, userCode, user, pass, action string) (int, string) {
	t.Helper()
	resp, body := f.post(t, "/device", url.Values{"user_code": {userCode}, "username": {user}, "password": {pass}, "action": {action}}, "", "")
	return resp.StatusCode, body
}

func TestDeviceGrant(t *testing.T) {
	f, clk := newNativeFixture(t)
	d := f.deviceStart(t, "cli", "")
	code, userCode := d["device_code"].(string), d["user_code"].(string)
	if len(userCode) != 9 || userCode[4] != '-' || strings.ContainsAny(userCode, "AEIOUY0123456789") {
		t.Fatalf("user code %q", userCode)
	}
	if d["verification_uri"] != f.idp.Issuer()+"/device" || d["interval"] != 5.0 || d["expires_in"] != 600.0 ||
		d["verification_uri_complete"] != f.idp.Issuer()+"/device?user_code="+userCode {
		t.Fatalf("device response: %v", d)
	}
	if got := f.idp.DevicePolls(); len(got) != 1 || got[0] != userCode {
		t.Fatalf("open requests: %v", got)
	}

	// The verification page carries the code from the complete URI.
	if resp, body := f.get(t, "/device?user_code="+userCode); resp.StatusCode != 200 || !strings.Contains(body, `value="`+userCode+`"`) {
		t.Fatalf("device page: %d", resp.StatusCode)
	}

	// Pending, then too fast: slow_down, and the interval grows by five
	// seconds, so the old interval is too fast from then on.
	if status, out := f.devicePoll(t, "cli", code); status != 400 || out["error"] != "authorization_pending" {
		t.Fatalf("first poll: %d %v", status, out)
	}
	clk.Add(time.Second)
	if _, out := f.devicePoll(t, "cli", code); out["error"] != "slow_down" {
		t.Fatalf("early poll: %v", out)
	}
	clk.Add(5 * time.Second)
	if _, out := f.devicePoll(t, "cli", code); out["error"] != "slow_down" {
		t.Fatalf("poll at the old interval after slow_down: %v", out)
	}
	// Two slow_downs: the interval is now 15 seconds.
	clk.Add(15 * time.Second)
	if _, out := f.devicePoll(t, "cli", code); out["error"] != "authorization_pending" {
		t.Fatalf("poll at the new interval: %v", out)
	}

	// Another client can't redeem it.
	form := url.Values{"grant_type": {DeviceCodeGrant}, "device_code": {code}}
	if resp, body := f.post(t, "/token", form, "app", "pw"); resp.StatusCode != 400 || !strings.Contains(body, "invalid_grant") {
		t.Fatalf("other client: %d %s", resp.StatusCode, body)
	}

	// Wrong password, wrong code: refused, request still pending.
	if status, body := f.deviceAnswer(t, userCode, "alice", "nope", "approve"); status != 401 || !strings.Contains(body, "Wrong username") {
		t.Fatalf("wrong password: %d", status)
	}
	if status, body := f.deviceAnswer(t, "BBBB-BBBB", "alice", "alice-pass", "approve"); status != 400 || !strings.Contains(body, "wrong or has expired") {
		t.Fatalf("wrong code: %d", status)
	}
	// What a person types: lower case, no dash.
	typed := strings.ToLower(strings.ReplaceAll(userCode, "-", ""))
	if status, body := f.deviceAnswer(t, typed, "alice", "alice-pass", "approve"); status != 200 || !strings.Contains(body, "Device signed in") {
		t.Fatalf("approve: %d %s", status, body)
	}
	clk.Add(15 * time.Second)
	status, out := f.devicePoll(t, "cli", code)
	if status != 200 || out["access_token"] == "" || out["refresh_token"] == "" {
		t.Fatalf("approved poll: %d %v", status, out)
	}
	claims := decodeSegment(t, strings.Split(out["id_token"].(string), ".")[1])
	if strings.Contains(claims, `"nonce"`) || !strings.Contains(claims, `"sub":"alice"`) || !strings.Contains(claims, `"aud":"cli"`) {
		t.Fatalf("device ID token: %s", claims)
	}
	if !f.idp.AccessTokenActive(out["access_token"].(string)) {
		t.Fatal("issued access token is not active")
	}
	// Single use.
	clk.Add(time.Minute)
	if _, out := f.devicePoll(t, "cli", code); out["error"] != "invalid_grant" {
		t.Fatalf("second redemption: %v", out)
	}
	if len(f.idp.DevicePolls()) != 0 {
		t.Fatal("redeemed request still open")
	}
}

func TestDeviceGrantDeniedAndExpired(t *testing.T) {
	f, clk := newNativeFixture(t)
	d := f.deviceStart(t, "app", "pw")
	code := d["device_code"].(string)
	if status, body := f.deviceAnswer(t, d["user_code"].(string), "bob", "bob-pass", "deny"); status != 200 || !strings.Contains(body, "Request denied") {
		t.Fatalf("deny: %d %s", status, body)
	}
	form := url.Values{"grant_type": {DeviceCodeGrant}, "device_code": {code}}
	if resp, body := f.post(t, "/token", form, "app", "pw"); resp.StatusCode != 400 || !strings.Contains(body, "access_denied") {
		t.Fatalf("denied: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.post(t, "/token", form, "app", "pw"); !strings.Contains(body, "invalid_grant") {
		t.Fatalf("denied request is gone: %d %s", resp.StatusCode, body)
	}

	d = f.deviceStart(t, "cli", "")
	clk.Add(DeviceCodeTTL)
	// An expired code can't be approved, and polling it ends it.
	if status, _ := f.deviceAnswer(t, d["user_code"].(string), "bob", "bob-pass", "approve"); status != 400 {
		t.Fatalf("approving an expired code: %d", status)
	}
	if _, out := f.devicePoll(t, "cli", d["device_code"].(string)); out["error"] != "expired_token" {
		t.Fatalf("expired: %v", out)
	}
	if _, out := f.devicePoll(t, "cli", d["device_code"].(string)); out["error"] != "invalid_grant" {
		t.Fatalf("expired request is gone: %v", out)
	}
}

func TestDeviceAuthorizationRefusals(t *testing.T) {
	f, _ := newNativeFixture(t)
	if resp, body := f.post(t, "/device_authorization", url.Values{"scope": {"openid"}}, "app", "wrong"); resp.StatusCode != 401 || !strings.Contains(body, "invalid_client") {
		t.Fatalf("bad client: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.post(t, "/device_authorization", url.Values{"scope": {"email"}, "client_id": {"cli"}}, "", ""); resp.StatusCode != 400 || !strings.Contains(body, "invalid_scope") {
		t.Fatalf("no openid: %d %s", resp.StatusCode, body)
	}
	req, _ := http.NewRequest("POST", f.srv.URL+"/device_authorization", strings.NewReader("%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, err := f.c.Do(req); err != nil || resp.StatusCode != 400 {
		t.Fatalf("bad form: %v", err)
	}
	req, _ = http.NewRequest("POST", f.srv.URL+"/device", strings.NewReader("%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, err := f.c.Do(req); err != nil || resp.StatusCode != 400 {
		t.Fatalf("bad device form: %v", err)
	}
	if got := normalizeUserCode("abc"); got != "" {
		t.Fatalf("short code normalized to %q", got)
	}
}

func TestDeviceIntervalConfigured(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	idp, err := New(Config{Issuer: "http://" + srv.Listener.Addr().String(), DeviceInterval: time.Second,
		Clients: []Client{{ID: "cli"}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = idp
	srv.Start()
	t.Cleanup(srv.Close)
	f := &fixture{idp: idp, srv: srv, c: http.DefaultClient}
	if d := f.deviceStart(t, "cli", ""); d["interval"] != 1.0 {
		t.Fatalf("interval: %v", d["interval"])
	}
}

func TestRevoke(t *testing.T) {
	f, _ := newNativeFixture(t)
	out := f.codeTokens(t)
	refresh, access := out["refresh_token"].(string), out["access_token"].(string)

	// Another client's revocation is answered 200 and changes nothing.
	if resp, _ := f.post(t, "/revoke", url.Values{"token": {refresh}, "client_id": {"cli"}}, "", ""); resp.StatusCode != 200 {
		t.Fatalf("other client: %d", resp.StatusCode)
	}
	if f.idp.Revocations() != 0 || len(f.idp.RefreshTokens("alice")) != 1 {
		t.Fatal("another client revoked the token")
	}
	for _, tok := range []string{refresh, access, "unknown"} {
		if resp, body := f.post(t, "/revoke", url.Values{"token": {tok}}, "app", "pw"); resp.StatusCode != 200 {
			t.Fatalf("revoke: %d %s", resp.StatusCode, body)
		}
	}
	if f.idp.Revocations() != 2 || len(f.idp.RefreshTokens("alice")) != 0 || f.idp.AccessTokenActive(access) {
		t.Fatalf("revocations %d", f.idp.Revocations())
	}
	if resp, body := f.post(t, "/token", refreshForm(refresh), "app", "pw"); resp.StatusCode != 400 || !strings.Contains(body, "invalid_grant") {
		t.Fatalf("revoked refresh token used: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.post(t, "/revoke", url.Values{}, "app", "pw"); resp.StatusCode != 400 || !strings.Contains(body, "invalid_request") {
		t.Fatalf("no token: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.post(t, "/revoke", url.Values{"token": {"x"}}, "app", "wrong"); resp.StatusCode != 401 {
		t.Fatalf("bad client: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", f.srv.URL+"/revoke", strings.NewReader("%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, err := f.c.Do(req); err != nil || resp.StatusCode != 400 {
		t.Fatalf("bad form: %v", err)
	}
}
