package fakeidp

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func (f *fixture) push(t *testing.T, form url.Values, user, pass string) (int, map[string]any) {
	t.Helper()
	resp, body := f.post(t, "/par", form, user, pass)
	return resp.StatusCode, decode(t, body)
}

var hiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// formOf reads the hidden fields of a sign-in form.
func formOf(body string) url.Values {
	v := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(body, -1) {
		v.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	return v
}

// TestPARSignIn pushes a request, signs in through the request_uri it
// stands for, and redeems the code: the form carries only client_id and
// the request_uri, and the request_uri works for one sign-in.
func TestPARSignIn(t *testing.T) {
	f, _ := newNativeFixture(t)
	_, md := f.get(t, "/.well-known/openid-configuration")
	if m := decode(t, md); m["pushed_authorization_request_endpoint"] != f.srv.URL+"/par" || m["require_pushed_authorization_requests"] != false {
		t.Fatalf("discovery %v", m)
	}
	req := goodAuthorize()
	req.Set("acr_values", ACRMFA)
	status, out := f.push(t, req, "app", "pw")
	uri, _ := out["request_uri"].(string)
	if status != http.StatusCreated || !strings.HasPrefix(uri, RequestURIPrefix) || out["expires_in"] != float64(60) {
		t.Fatalf("push: %d %v", status, out)
	}
	if f.idp.PushedRequests() != 1 {
		t.Fatal("push not counted")
	}
	at := "/authorize?" + url.Values{"client_id": {"app"}, "request_uri": {uri}, "state": {"ignored"}}.Encode()
	resp, body := f.get(t, at)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `name="otp"`) {
		t.Fatalf("form: %d %s", resp.StatusCode, body)
	}
	form := formOf(body)
	if len(form) != 2 || form.Get("client_id") != "app" || form.Get("request_uri") != uri {
		t.Fatalf("form fields %v, want only client_id and request_uri", form)
	}
	// A failed sign-in keeps the request_uri.
	form.Set("username", "alice")
	form.Set("password", "alice-pass")
	if resp, body := f.post(t, "/authorize", form, "", ""); resp.StatusCode != http.StatusUnauthorized || formOf(body).Get("request_uri") != uri {
		t.Fatalf("without the code: %d %s", resp.StatusCode, body)
	}
	form.Set("otp", "246810")
	resp, _ = f.post(t, "/authorize", form, "", "")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc.Host != "app" || loc.Query().Get("state") != "s" {
		t.Fatalf("sign-in: %d %s", resp.StatusCode, loc)
	}
	tok := url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"https://app/cb"},
		"code_verifier": {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}}
	if resp, body := f.post(t, "/token", tok, "app", "pw"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "id_token") {
		t.Fatalf("token: %d %s", resp.StatusCode, body)
	}

	// Used: neither the form nor a second submission takes it again.
	if resp, body := f.get(t, at); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, ReasonRequestURIUnknown) {
		t.Fatalf("replayed form: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.post(t, "/authorize", form, "", ""); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, ReasonRequestURIUnknown) {
		t.Fatalf("replayed submission: %d %s", resp.StatusCode, body)
	}
}

// TestPARRefusals: what /par and /authorize refuse, with their reasons.
func TestPARRefusals(t *testing.T) {
	f, clk := newNativeFixture(t)
	for name, tc := range map[string]struct {
		form       func(url.Values)
		user, pass string
		status     int
		want       string
	}{
		"no client authentication": {nil, "", "", 401, "client authentication failed"},
		"wrong secret":             {nil, "app", "nope", 401, "client authentication failed"},
		"request_uri pushed":       {func(v url.Values) { v.Set("request_uri", RequestURIPrefix+"x") }, "app", "pw", 400, "request_uri must not be pushed"},
		"other client_id":          {func(v url.Values) { v.Set("client_id", "cli") }, "app", "pw", 400, "client_id does not match the authenticated client"},
		"bad redirect":             {func(v url.Values) { v.Set("redirect_uri", "https://evil/cb") }, "app", "pw", 400, "redirect_uri is not registered for this client"},
		"no PKCE":                  {func(v url.Values) { v.Del("code_challenge") }, "app", "pw", 400, "PKCE with S256 is required"},
	} {
		form := goodAuthorize()
		if tc.form != nil {
			tc.form(form)
		}
		status, out := f.push(t, form, tc.user, tc.pass)
		if status != tc.status || out["error_description"] != tc.want {
			t.Fatalf("%s: %d %v, want %d %q", name, status, out, tc.status, tc.want)
		}
	}
	f.idp.SetPAREndpointDown(true)
	if status, out := f.push(t, goodAuthorize(), "app", "pw"); status != 503 || out["error"] != "temporarily_unavailable" {
		t.Fatalf("down: %d %v", status, out)
	}
	f.idp.SetPAREndpointDown(false)
	if f.idp.PushedRequests() != 0 {
		t.Fatalf("%d refused pushes counted", f.idp.PushedRequests())
	}

	// A public client pushes with its client_id alone.
	cli := url.Values{"client_id": {"cli"}, "redirect_uri": {"http://127.0.0.1:5000/callback"}, "response_type": {"code"},
		"scope": {"openid"}, "state": {"s"}, "nonce": {"n"}, "code_challenge_method": {"S256"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}}
	status, out := f.push(t, cli, "", "")
	if status != http.StatusCreated {
		t.Fatalf("public client: %d %v", status, out)
	}
	cliURI := out["request_uri"].(string)

	// At /authorize: another client's request_uri, an unknown one, an
	// expired one.
	_, out = f.push(t, goodAuthorize(), "app", "pw")
	uri := out["request_uri"].(string)
	for name, tc := range map[string]struct {
		q    url.Values
		want string
	}{
		"other client": {url.Values{"client_id": {"cli"}, "request_uri": {uri}}, ReasonRequestURIClient},
		"unknown":      {url.Values{"client_id": {"app"}, "request_uri": {RequestURIPrefix + "nope"}}, ReasonRequestURIUnknown},
	} {
		if resp, body := f.get(t, "/authorize?"+tc.q.Encode()); resp.StatusCode != 400 || !strings.Contains(body, tc.want) {
			t.Fatalf("%s: %d %s", name, resp.StatusCode, body)
		}
	}
	if resp, _ := f.get(t, "/authorize?"+url.Values{"client_id": {"cli"}, "request_uri": {cliURI}}.Encode()); resp.StatusCode != 200 {
		t.Fatalf("public client's form: %d", resp.StatusCode)
	}
	clk.Add(PARLifetime)
	if resp, body := f.get(t, "/authorize?"+url.Values{"client_id": {"app"}, "request_uri": {uri}}.Encode()); resp.StatusCode != 400 || !strings.Contains(body, ReasonRequestURIUnknown) {
		t.Fatalf("expired: %d %s", resp.StatusCode, body)
	}
	// Expired requests are dropped at the next push.
	f.push(t, goodAuthorize(), "app", "pw")
	f.idp.mu.Lock()
	n := len(f.idp.pushed)
	f.idp.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d pushed requests kept, want 1", n)
	}
}

// TestPARRequired: with PAR required, discovery says so and /authorize
// refuses a request that was not pushed, on the form and on submission.
func TestPARRequired(t *testing.T) {
	f, _ := newNativeFixture(t)
	f.idp.SetRequirePAR(true)
	_, md := f.get(t, "/.well-known/openid-configuration")
	if m := decode(t, md); m["require_pushed_authorization_requests"] != true {
		t.Fatalf("discovery %v", m)
	}
	if resp, body := f.get(t, "/authorize?"+goodAuthorize().Encode()); resp.StatusCode != 400 || !strings.Contains(body, ReasonPARRequired) {
		t.Fatalf("form: %d %s", resp.StatusCode, body)
	}
	form := goodAuthorize()
	form.Set("username", "bob")
	form.Set("password", "bob-pass")
	if resp, body := f.post(t, "/authorize", form, "", ""); resp.StatusCode != 400 || !strings.Contains(body, ReasonPARRequired) {
		t.Fatalf("submission: %d %s", resp.StatusCode, body)
	}
	_, out := f.push(t, goodAuthorize(), "app", "pw")
	if resp, _ := f.get(t, "/authorize?"+url.Values{"client_id": {"app"}, "request_uri": {out["request_uri"].(string)}}.Encode()); resp.StatusCode != 200 {
		t.Fatalf("pushed: %d", resp.StatusCode)
	}

	idp, err := New(Config{Issuer: "https://idp.test", RequirePAR: true, Now: func() time.Time { return time.Unix(0, 0) }})
	if err != nil || !idp.parRequired() {
		t.Fatalf("Config.RequirePAR: %v", err)
	}
}
