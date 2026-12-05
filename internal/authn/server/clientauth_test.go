package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/keys"
)

// usePrivateKeyJWT switches the harness's OpenID provider "corp" to
// private_key_jwt with ring, at the gateway and at the IdP, which fetches
// the gateway's /jwks/client.
func (h *harness) usePrivateKeyJWT(ring *keys.Ring, change func(p map[string]any)) {
	h.t.Helper()
	b, err := os.ReadFile(h.cfgPath)
	if err != nil {
		h.t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		h.t.Fatal(err)
	}
	p := cfg["providers"].([]any)[0].(map[string]any)
	delete(p, "client_secret_env")
	p["client_auth"] = "private_key_jwt"
	if change != nil {
		change(p)
	}
	h.writeConfig(cfg)
	h.srv.opts.ClientKeys = func(alg keys.Alg) (*keys.Ring, error) {
		if ring == nil || alg != ring.Alg() {
			return nil, fmt.Errorf("no %s ring here", alg)
		}
		return ring, nil
	}
	if err := h.srv.Reload(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	h.idp.SetBackchannelClient(h.pub.Client())
	if !h.idp.SetClientJWKSURI("wicket", h.public+"/jwks/client") {
		h.t.Fatal("no client wicket at the IdP")
	}
}

func (h *harness) clientJWKS() *jose.KeySet {
	h.t.Helper()
	resp, err := h.pub.Client().Get(h.public + "/jwks/client")
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" ||
		resp.Header.Get("Cache-Control") != "public, max-age=300" {
		h.t.Fatalf("/jwks/client: %d %v %s", resp.StatusCode, resp.Header, b)
	}
	set, err := jose.ParseKeySet(b)
	if err != nil {
		h.t.Fatalf("/jwks/client %s: %v", b, err)
	}
	return set
}

func kids(set *jose.KeySet) []string {
	var out []string
	for _, k := range set.Keys {
		out = append(out, k.ID)
	}
	return out
}

// TestPrivateKeyJWTLogin signs in through a provider that authenticates
// the gateway with private_key_jwt against the keys it publishes at
// /jwks/client, before and after the client ring rotates (#88).
func TestPrivateKeyJWTLogin(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	if set := h.clientJWKS(); len(set.Keys) != 0 {
		t.Fatalf("keys published with no private_key_jwt provider: %v", kids(set))
	}
	ring, err := keys.NewRing(keys.ES256, keys.Policy{RotateEvery: 24 * time.Hour, Overlap: time.Hour}, h.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	h.usePrivateKeyJWT(ring, nil)
	first, next := ring.Current().ID(), ring.Next().ID()
	if got := kids(h.clientJWKS()); len(got) != 2 || got[0] != first || got[1] != next {
		t.Fatalf("/jwks/client lists %v, want the current key %s and the next %s", got, first, next)
	}

	b := h.browser()
	if loc := b.loginOIDC("alice", "alice-pass", h.public+"/x"); loc != h.public+"/x" {
		t.Fatalf("redirected to %s", loc)
	}
	if n := h.idp.ClientAssertions(); n != 1 {
		t.Fatalf("%d client assertions accepted, want 1", n)
	}
	if n := h.idp.ClientKeyFetches(); n != 1 {
		t.Fatalf("the IdP fetched the client keys %d times, want 1", n)
	}

	// The next key was published before it signs, so the IdP's cached
	// set already has it after the rotation.
	h.clk.Advance(24 * time.Hour)
	if err := ring.Rotate(h.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if loc := h.browser().loginOIDC("alice", "alice-pass", h.public+"/y"); loc != h.public+"/y" {
		t.Fatalf("redirected to %s", loc)
	}
	if a, f := h.idp.ClientAssertions(), h.idp.ClientKeyFetches(); a != 2 || f != 1 {
		t.Fatalf("after rotation: %d assertions, %d key fetches; want 2 and 1", a, f)
	}
	if got := kids(h.clientJWKS()); len(got) != 3 || got[0] != next || got[2] != first {
		t.Fatalf("/jwks/client after rotation lists %v, want %s current, a new next and %s retired", got, next, first)
	}

	// A second rotation before the IdP looked again signs with a key its
	// cached set lacks, so it fetches the set again.
	h.clk.Advance(time.Second)
	if err := ring.Rotate(h.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if loc := h.browser().loginOIDC("alice", "alice-pass", h.public+"/z"); loc != h.public+"/z" {
		t.Fatalf("redirected to %s", loc)
	}
	if f := h.idp.ClientKeyFetches(); f != 2 {
		t.Fatalf("%d key fetches, want 2", f)
	}
}

// TestPrivateKeyJWTIssuerAudience signs in with assertions addressed to
// the issuer, with an RS256 ring.
func TestPrivateKeyJWTIssuerAudience(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	ring, err := keys.NewRing(keys.RS256, keys.Policy{}, h.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	h.usePrivateKeyJWT(ring, func(p map[string]any) {
		p["client_key_alg"] = "RS256"
		p["client_assertion_audience"] = "issuer"
	})
	if loc := h.browser().loginOIDC("alice", "alice-pass", h.public+"/x"); loc != h.public+"/x" {
		t.Fatalf("redirected to %s", loc)
	}
	if n := h.idp.ClientAssertions(); n != 1 {
		t.Fatalf("%d client assertions accepted, want 1", n)
	}
}

// TestPrivateKeyJWTNeedsRing refuses a configuration with a private_key_jwt
// provider when the gateway has no client ring for its algorithm, and
// keeps the running one.
func TestPrivateKeyJWTNeedsRing(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	before := h.srv.rt.Load()
	b, _ := os.ReadFile(h.cfgPath)
	doc := strings.Replace(string(b), `"client_secret_env": "CORP_SECRET"`, `"client_auth": "private_key_jwt"`, 1)
	writeFile(t, h.dir, "wicket.json", []byte(doc))
	err := h.srv.Reload(context.Background())
	if err == nil || !strings.Contains(err.Error(), "provider corp: client_auth private_key_jwt needs a client key ring; set the gateway's keys_file") {
		t.Fatalf("reload without client keys: %v", err)
	}
	ring, _ := keys.NewRing(keys.ES256, keys.Policy{}, h.clk.Now())
	h.srv.opts.ClientKeys = func(alg keys.Alg) (*keys.Ring, error) { return ring, nil }
	doc = strings.Replace(doc, `"private_key_jwt"`, `"private_key_jwt", "client_key_alg": "RS256"`, 1)
	writeFile(t, h.dir, "wicket.json", []byte(doc))
	if err := h.srv.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "client key ring: no RS256 ring") {
		t.Fatalf("reload with the wrong ring: %v", err)
	}
	h.srv.opts.ClientKeys = func(alg keys.Alg) (*keys.Ring, error) { return nil, fmt.Errorf("keys file is read-only") }
	if err := h.srv.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "client key ring: keys file is read-only") {
		t.Fatalf("reload with a failing ring: %v", err)
	}
	if h.srv.rt.Load() != before {
		t.Fatal("a refused configuration replaced the running one")
	}
}
