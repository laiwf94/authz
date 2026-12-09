package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/saml"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// TestProvidersDocConfigs keeps docs/PROVIDERS.md true to the gateway
// (#88): every gateway configuration it shows, whole or as one provider or
// app, is one the gateway loads; every refusal reason it names is one the
// gateway gives; and the fakeidp configuration it shows names only demo
// users.
func TestProvidersDocConfigs(t *testing.T) {
	doc, err := os.ReadFile("../../../../docs/PROVIDERS.md")
	if err != nil {
		t.Fatal(err)
	}
	// Files the snippets name exist here, with the right content.
	dir := t.TempDir()
	certPEM := writeSelfSignedPEM(t, dir)
	getenv := func(string) string { return "secret-value" }
	files := strings.NewReplacer(
		"/etc/authz/partner-metadata-signer.pem", certPEM,
		"/etc/authz/sp-key.pem", filepath.Join(dir, "key.pem"),
		"/etc/authz/sp.pem", certPEM,
	)
	entra := `{"id": "entra", "type": "oidc", "issuer": "https://login.example.com/organizations/v2.0",
	  "issuer_template": "https://login.example.com/{tenantid}/v2.0", "tenants": ["9188040d-6c67-4c5b-b112-36a304b66dad"],
	  "client_id": "gateway", "client_secret_env": "ENTRA_SECRET"}`
	blocks := regexp.MustCompile("(?s)```json\n(.*?)```").FindAllStringSubmatch(string(doc), -1)
	kinds := map[string]int{}
	for i, m := range blocks {
		snippet := files.Replace(m[1])
		var obj map[string]any
		if err := json.Unmarshal([]byte(snippet), &obj); err != nil {
			t.Errorf("block %d is not JSON: %v\n%s", i+1, err, m[1])
			continue
		}
		var whole string
		switch {
		case obj["hosts"] != nil:
			kinds["app"]++
			whole = fmt.Sprintf(`{"public_url": "https://auth.example.com", "providers": [%s], "apps": [%s]}`, entra, snippet)
		case obj["providers"] != nil:
			kinds["config"]++
			whole = snippet
		case obj["type"] != nil:
			kinds["provider"]++
			whole = fmt.Sprintf(`{"public_url": "https://auth.example.com", "providers": [%s],
			  "apps": [{"id": "app", "hosts": ["app.example.com"], "providers": [%q], "allow": {"any_user": true}}]}`, snippet, obj["id"])
		case obj["user_tenants"] != nil:
			kinds["fakeidp"]++
			for user := range obj["user_tenants"].(map[string]any) {
				if user != "alice" && user != "bob" && user != "carol" {
					t.Errorf("block %d puts %q, who is not a demo user, in a tenant", i+1, user)
				}
			}
			continue
		default:
			t.Errorf("block %d is not a configuration this test knows:\n%s", i+1, m[1])
			continue
		}
		if _, err := config.Parse([]byte(whole), getenv); err != nil {
			t.Errorf("block %d does not load: %v\n%s", i+1, err, m[1])
		}
	}
	if kinds["config"] < 1 || kinds["provider"] < 3 || kinds["app"] < 1 || kinds["fakeidp"] != 1 {
		t.Errorf("blocks by kind: %v", kinds)
	}

	reasons := []string{
		oidc.ReasonPAR, "refresh_refused",
		oidc.ReasonIDTokenPrefix + oidc.ReasonTenantNotAllowed,
		saml.ReasonMetadataFetch, saml.ReasonMetadataMalformed, saml.ReasonMetadataUnsigned, saml.ReasonMetadataSignature,
		saml.ReasonMetadataExpired, saml.ReasonMetadataStale, saml.ReasonMetadataEntity, saml.ReasonMetadataIncompatible,
	}
	for _, r := range reasons {
		if !strings.Contains(string(doc), "`"+r+"`") {
			t.Errorf("docs/PROVIDERS.md does not name the reason %s", r)
		}
	}
	for _, r := range []string{oidc.ReasonTenantMissing, oidc.ReasonTenantNotAllowed, jose.ReasonIssuer} {
		if !strings.Contains(string(doc), "`<token>_"+r+"`") {
			t.Errorf("docs/PROVIDERS.md does not name <token>_%s", r)
		}
	}
}

// writeSelfSignedPEM writes an RSA key (key.pem) and a self-signed
// certificate for it into dir, and returns the certificate's path.
func writeSelfSignedPEM(t *testing.T, dir string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := fakeidp.SelfSignedCert(k, "docs", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	certPath := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath
}
