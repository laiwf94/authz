package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/keys"
)

// setOIDCProvider changes the harness's OpenID provider "corp" in the
// configuration file and reloads.
func (h *harness) setOIDCProvider(change func(p map[string]any)) error {
	h.t.Helper()
	b, err := os.ReadFile(h.cfgPath)
	if err != nil {
		h.t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		h.t.Fatal(err)
	}
	change(cfg["providers"].([]any)[0].(map[string]any))
	h.writeConfig(cfg)
	return h.srv.Reload(context.Background())
}

// startLogin starts an OpenID Connect login and returns the gateway's
// answer and where it sends the browser.
func (b *browser) startLogin() (*http.Response, string, *url.URL) {
	b.h.t.Helper()
	resp, body := b.get(b.h.public + "/login?app=whoami&provider=corp")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	return resp, body, loc
}

// TestPARLogin signs in through a provider that requires pushed
// authorization requests: the gateway pushes the request with its client
// authentication and sends the browser only client_id and request_uri
// (#88).
func TestPARLogin(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	h.idp.SetRequirePAR(true)
	// The discovery document is cached for an hour.
	h.clk.Advance(2 * time.Hour)

	resp, _, loc := h.browser().startLogin()
	if resp.StatusCode != http.StatusFound || len(loc.Query()) != 2 || loc.Query().Get("client_id") != "wicket" ||
		!strings.HasPrefix(loc.Query().Get("request_uri"), "urn:ietf:params:oauth:request_uri:") {
		t.Fatalf("login: %d to %s", resp.StatusCode, loc)
	}
	if loc := h.browser().loginOIDC("alice", "alice-pass", h.public+"/x"); loc != h.public+"/x" {
		t.Fatalf("redirected to %s", loc)
	}
	if n := h.idp.PushedRequests(); n != 2 {
		t.Fatalf("%d pushed requests, want 2", n)
	}

	// With private_key_jwt the push carries a client assertion.
	ring, err := keys.NewRing(keys.ES256, keys.Policy{RotateEvery: 24 * time.Hour, Overlap: time.Hour}, h.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	h.usePrivateKeyJWT(ring, nil)
	if loc := h.browser().loginOIDC("bob", "bob-pass", h.public+"/y"); loc != h.public+"/y" {
		t.Fatalf("redirected to %s", loc)
	}
	// One assertion for the push, one for the token request.
	if a, n := h.idp.ClientAssertions(), h.idp.PushedRequests(); a != 2 || n != 3 {
		t.Fatalf("%d assertions, %d pushes; want 2 and 3", a, n)
	}
}

// TestPARModesAndFallback: par "always" pushes to a provider that only
// offers PAR; par "never" refuses a provider that requires it; a push
// that gets no answer fails the login with par_failed, or with
// par_fallback "redirect" goes through the browser, unless the provider
// requires PAR.
func TestPARModesAndFallback(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	b := h.browser()
	if resp, _, loc := b.startLogin(); resp.StatusCode != http.StatusFound || loc.Query().Has("request_uri") || h.idp.PushedRequests() != 0 {
		t.Fatalf("auto, PAR offered but not required: %d to %s", resp.StatusCode, loc)
	}
	if err := h.setOIDCProvider(func(p map[string]any) { p["par"] = "always" }); err != nil {
		t.Fatal(err)
	}
	if loc := b.loginOIDC("alice", "alice-pass", h.public+"/a"); loc != h.public+"/a" || h.idp.PushedRequests() != 1 {
		t.Fatalf("always: redirected to %s, %d pushes", loc, h.idp.PushedRequests())
	}

	// The PAR endpoint is down and par_fallback is refuse.
	h.idp.SetPAREndpointDown(true)
	resp, body, _ := h.browser().startLogin()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(h.logs.String(), `"reason":"par_failed"`) ||
		!strings.Contains(h.logs.String(), `status 503, error \"temporarily_unavailable\"`) {
		t.Fatalf("refuse: %d %s\nlogs:\n%s", resp.StatusCode, body, h.logs.String())
	}
	if m := h.metrics(); !strings.Contains(m, `wicket_logins_total{result="failure",reason="par_failed"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}

	// par_fallback redirect: the request goes through the browser.
	if err := h.setOIDCProvider(func(p map[string]any) { p["par_fallback"] = "redirect" }); err != nil {
		t.Fatal(err)
	}
	if loc := h.browser().loginOIDC("bob", "bob-pass", h.public+"/b"); loc != h.public+"/b" {
		t.Fatalf("redirect: redirected to %s", loc)
	}
	if !strings.Contains(h.logs.String(), "pushed authorization request failed; sending the request through the browser") {
		t.Fatalf("no fallback warning:\n%s", h.logs.String())
	}

	// A provider that requires PAR never gets the request in the browser.
	h.idp.SetRequirePAR(true)
	h.clk.Advance(2 * time.Hour)
	if resp, body, _ := h.browser().startLogin(); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("required and down: %d %s", resp.StatusCode, body)
	}
	if m := h.metrics(); !strings.Contains(m, `wicket_logins_total{result="failure",reason="par_failed"} 2`) {
		t.Fatalf("metrics:\n%s", m)
	}

	// par never, against a provider that requires PAR.
	h.idp.SetPAREndpointDown(false)
	if err := h.setOIDCProvider(func(p map[string]any) { delete(p, "par_fallback"); p["par"] = "never" }); err != nil {
		t.Fatal(err)
	}
	if resp, body, _ := h.browser().startLogin(); resp.StatusCode != http.StatusBadGateway ||
		!strings.Contains(h.logs.String(), `provider requires pushed authorization requests (require_pushed_authorization_requests) and par is \"never\"`) {
		t.Fatalf("never: %d %s\nlogs:\n%s", resp.StatusCode, body, h.logs.String())
	}

	// A configuration the gateway can't serve is refused at reload.
	if err := h.setOIDCProvider(func(p map[string]any) { p["par_fallback"] = "redirect" }); err == nil ||
		!strings.Contains(err.Error(), `par_fallback: only used when requests are pushed, not with par "never"`) {
		t.Fatalf("reload: %v", err)
	}
}
