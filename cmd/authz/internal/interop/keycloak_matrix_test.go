//go:build interop

package interop

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/keys"
)

// clientRotateEvery is how often the gateway's private_key_jwt key ring
// rotates in TestKeycloakMatrix, so that it rotates mid-run.
const clientRotateEvery = 20 * time.Second

// jwksRefetchAfter is how long after the gateway last fetched a provider's
// keys a token with an unknown kid makes it fetch them again
// (internal/authn/oidc jwksMinRefresh), with a margin.
const jwksRefetchAfter = time.Minute + 5*time.Second

// matrixClients are the Keycloak clients of TestKeycloakMatrix beyond the
// common two: "gateway-pkce" (a client secret, S256 PKCE required),
// "gateway-jwt" (private_key_jwt with keys fetched from the gateway's
// /jwks/client, PKCE required), "gateway-par" (the same, and pushed
// authorization requests required) and a SAML client that encrypts its
// assertions to the gateway's certificate.
func matrixClients(w *world) []any {
	jwtClient := func(id string, attrs map[string]string) map[string]any {
		a := map[string]string{"pkce.code.challenge.method": "S256"}
		for k, v := range attrs {
			a[k] = v
		}
		return map[string]any{
			"clientId": id, "protocol": "openid-connect", "enabled": true, "publicClient": false,
			"standardFlowEnabled": true, "directAccessGrantsEnabled": false, "implicitFlowEnabled": false,
			"redirectUris": []string{w.public + "/callback/" + id[len("gateway-"):]}, "attributes": a,
		}
	}
	pkce := jwtClient("gateway-pkce", nil)
	pkce["clientAuthenticatorType"], pkce["secret"] = "client-secret", clientSecret
	keyed := map[string]string{"use.jwks.url": "true", "jwks.url": w.public + "/jwks/client",
		"token.endpoint.auth.signing.alg": "ES256"}
	jwt := jwtClient("gateway-jwt", keyed)
	jwt["clientAuthenticatorType"] = "client-jwt"
	par := jwtClient("gateway-par", keyed)
	par["clientAuthenticatorType"] = "client-jwt"
	par["attributes"].(map[string]string)["require.pushed.authorization.requests"] = "true"

	sealed := map[string]any{
		"clientId": w.public + "/saml/sealed/metadata", "protocol": "saml", "enabled": true,
		"redirectUris": []string{w.public + "/*"}, "frontchannelLogout": false,
		"attributes": map[string]string{
			"saml_assertion_consumer_url_post":       w.public + "/saml/sealed/acs",
			"saml.server.signature":                  "true",
			"saml.assertion.signature":               "true",
			"saml.client.signature":                  "true",
			"saml.signing.certificate":               pemCert(w.spCert.Raw),
			"saml.encrypt":                           "true",
			"saml.encryption.certificate":            pemCert(w.spCert.Raw),
			"saml.signature.algorithm":               "RSA_SHA256",
			"saml_signature_canonicalization_method": "http://www.w3.org/2001/10/xml-exc-c14n#",
			"saml.authnstatement":                    "true",
			"saml_name_id_format":                    "username",
		},
		"protocolMappers": []any{map[string]any{
			"name": "email", "protocol": "saml", "protocolMapper": "saml-user-property-mapper",
			"config": map[string]string{"user.attribute": "email", "attribute.name": "email", "attribute.nameformat": "Basic"},
		}},
	}
	return []any{pkce, jwt, par, sealed}
}

// matrixProviders are the gateway's providers for those clients.
func matrixProviders(w *world) []any {
	oidc := func(id string, more map[string]any) map[string]any {
		p := map[string]any{"id": id, "type": "oidc", "issuer": w.kc + "/realms/" + w.realm,
			"client_id": "gateway-" + id, "ca_file": mustEnv(w.t, "INTEROP_CA")}
		for k, v := range more {
			p[k] = v
		}
		return p
	}
	w.saml["sealed"] = true
	return []any{
		oidc("pkce", map[string]any{"client_secret_env": "INTEROP_CLIENT_SECRET"}),
		oidc("jwt", map[string]any{"client_auth": "private_key_jwt"}),
		oidc("par", map[string]any{"client_auth": "private_key_jwt", "par": "always"}),
		map[string]any{"id": "sealed", "type": "saml", "idp_metadata_file": filepath.Join(w.dir, "idp.xml"),
			"sp_key_file": filepath.Join(w.dir, "sp-key.pem"), "sp_cert_file": filepath.Join(w.dir, "sp.pem"),
			"sign_requests": true, "email_attribute": "email"},
	}
}

// clientKid is the kid the gateway's ES256 client ring signs with now, as
// its keys file says.
func (w *world) clientKid() string {
	w.t.Helper()
	set, err := keys.Load(filepath.Join(w.dir, "keys.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	r := set.Ring("client-es256")
	if r == nil {
		w.t.Fatalf("the keys file has no client-es256 ring: %v", set.Names())
	}
	return r.Current().ID()
}

// realmKeys lists the realm's key providers and the kid it signs RS256
// tokens with.
func (w *world) realmKeys() (providers []map[string]any, active string) {
	w.t.Helper()
	code, body := w.admin(http.MethodGet, "/components?type=org.keycloak.keys.KeyProvider", nil)
	if code != http.StatusOK || json.Unmarshal(body, &providers) != nil {
		w.t.Fatalf("key providers: %d %s", code, body)
	}
	code, body = w.admin(http.MethodGet, "/keys", nil)
	var ks struct {
		Active map[string]string `json:"active"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &ks) != nil {
		w.t.Fatalf("realm keys: %d %s", code, body)
	}
	return providers, ks.Active["RS256"]
}

// rotateRealmKey gives the realm a new RS256 signing key and disables
// the old one, so that every token from now on is signed by a key the
// gateway has not seen, and returns the new kid.
func (w *world) rotateRealmKey() string {
	w.t.Helper()
	old, oldKid := w.realmKeys()
	code, body := w.admin(http.MethodGet, "", nil)
	var realm struct {
		ID string `json:"id"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &realm) != nil {
		w.t.Fatalf("realm: %d %s", code, body)
	}
	if code, body := w.admin(http.MethodPost, "/components", map[string]any{
		"name": "rotated", "providerId": "rsa-generated", "providerType": "org.keycloak.keys.KeyProvider", "parentId": realm.ID,
		"config": map[string][]string{"priority": {"200"}, "enabled": {"true"}, "active": {"true"}, "algorithm": {"RS256"}, "keySize": {"2048"}},
	}); code != http.StatusCreated {
		w.t.Fatalf("adding a realm key: %d %s", code, body)
	}
	disabled := 0
	for _, p := range old {
		cfg, _ := p["config"].(map[string]any)
		if p["providerId"] != "rsa-generated" || cfg == nil {
			continue
		}
		cfg["enabled"] = []string{"false"}
		if code, body := w.admin(http.MethodPut, "/components/"+p["id"].(string), p); code != http.StatusNoContent {
			w.t.Fatalf("disabling realm key %v: %d %s", p["name"], code, body)
		}
		disabled++
	}
	_, kid := w.realmKeys()
	if disabled == 0 || kid == "" || kid == oldKid {
		w.t.Fatalf("realm key rotation: disabled %d providers, RS256 key %q (was %q)", disabled, kid, oldKid)
	}
	return kid
}

// TestKeycloakMatrix is the Keycloak half of the interop matrix (#88):
// the authorization code flow with S256 PKCE and a client secret,
// private_key_jwt client authentication with Keycloak fetching the
// gateway's /jwks/client, a pushed authorization request that Keycloak
// requires, SAML responses with signed and with encrypted assertions, and
// then, mid-run, a new realm signing key with the old one disabled while
// the gateway's client key ring has rotated under Keycloak's cached keys:
// every OpenID Connect row signs in again without a restart.
func TestKeycloakMatrix(t *testing.T) {
	w := newWorldWith(t, "authz-interop-matrix", options{
		clients: matrixClients, providers: matrixProviders,
		env: func(w *world) map[string]string {
			return map[string]string{"WICKET_KEYS_FILE": filepath.Join(w.dir, "keys.json"),
				"WICKET_CLIENT_ROTATE_EVERY": clientRotateEvery.String(), "WICKET_CLIENT_OVERLAP": clientRotateEvery.String()}
		},
	})
	signIn := func(provider string) *browser {
		t.Helper()
		b := w.browser(provider)
		b.signIn(provider, "alice", alicePass)
		b.wantSignedIn()
		return b
	}
	var lastFetch time.Time // the last time the gateway fetched the realm's keys
	var firstKid string     // the client key of the first private_key_jwt sign-in

	t.Run("code flow with PKCE", func(t *testing.T) {
		signIn("pkce").wantPKCE()
		lastFetch = time.Now()
	})
	t.Run("private_key_jwt", func(t *testing.T) {
		firstKid = w.clientKid()
		signIn("jwt").wantPKCE()
		lastFetch = time.Now()
	})
	t.Run("pushed authorization request", func(t *testing.T) {
		signIn("par").wantPushed("gateway-par")
		lastFetch = time.Now()
	})
	t.Run("SAML signed assertion", func(t *testing.T) {
		signIn("partner").wantSignedResponse()
	})
	t.Run("SAML encrypted assertion", func(t *testing.T) {
		algs := signIn("sealed").wantEncryptedResponse()
		t.Logf("Keycloak encrypted the assertion with %v", algs)
	})
	t.Run("key rotation", func(t *testing.T) {
		if firstKid == "" {
			t.Skip("needs the private_key_jwt row")
		}
		kid := w.rotateRealmKey()
		t.Logf("Keycloak signs with %s now; the old key is disabled", kid)
		// The gateway fetches the realm's keys again for an unknown kid,
		// at most once a minute: wait out that minute, during which its
		// client ring rotates past the keys Keycloak cached.
		for time.Since(lastFetch) < jwksRefetchAfter || w.clientKid() == firstKid {
			if time.Since(lastFetch) > jwksRefetchAfter+3*clientRotateEvery {
				t.Fatalf("the client ring did not rotate from %s", firstKid)
			}
			time.Sleep(time.Second)
		}
		t.Logf("the gateway signs client assertions with %s now (first %s)", w.clientKid(), firstKid)
		signIn("pkce").wantPKCE()
		signIn("jwt").wantPKCE()
		signIn("par").wantPushed("gateway-par")
	})
}
