//go:build interop

package interop

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sspEntityID is the SimpleSAMLphp IdP's entity ID in TestSimpleSAMLphp.
const sspEntityID = "urn:authz:interop:simplesamlphp"

// sspRefresh is the gateway's metadata refresh period, the shortest the
// configuration allows; a change is seen within it and one tick of the
// gateway's refresh loop (15 s).
const (
	sspRefresh       = time.Minute
	sspRefreshWithin = sspRefresh + 15*time.Second + 10*time.Second
)

// ssp is one SimpleSAMLphp IdP whose metadata directory the test writes,
// and the gateway in front of it.
type ssp struct {
	w    *world
	url  string // SimpleSAMLphp's base URL
	dir  string // the mounted metadata/ and cert/ directories
	ders map[string][]byte
}

// key writes an RSA key and its self-signed certificate into the IdP's
// cert directory as name.pem and name.crt, readable by Apache's user.
func (s *ssp) key(name string) {
	s.w.t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		s.w.t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "authz interop IdP " + name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		s.w.t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	s.file("cert/"+name+".pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	s.file("cert/"+name+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	s.ders[name] = der
}

func (s *ssp) file(name string, b []byte) {
	s.w.t.Helper()
	p := filepath.Join(s.dir, name)
	if err := os.WriteFile(p+".tmp", b, 0o644); err != nil {
		s.w.t.Fatal(err)
	}
	// Renamed into place, so Apache never reads half a file.
	if err := os.Chmod(p+".tmp", 0o644); err != nil {
		s.w.t.Fatal(err)
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		s.w.t.Fatal(err)
	}
}

// php quotes s as a single-quoted PHP string.
func php(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// writeIdP writes the hosted IdP: it signs with key, announces next first
// in its metadata when next is set, wants signed authentication requests
// and signs its metadata with the "meta" key.
func (s *ssp) writeIdP(key, next string) {
	s.w.t.Helper()
	var b strings.Builder
	b.WriteString("<?php\n$metadata[" + php(sspEntityID) + "] = [\n")
	b.WriteString("    'host' => '__DEFAULT__',\n    'auth' => 'example-userpass',\n")
	fmt.Fprintf(&b, "    'privatekey' => %s,\n    'certificate' => %s,\n", php(key+".pem"), php(key+".crt"))
	if next != "" {
		fmt.Fprintf(&b, "    'new_privatekey' => %s,\n    'new_certificate' => %s,\n", php(next+".pem"), php(next+".crt"))
	}
	b.WriteString("    'signature.algorithm' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',\n")
	b.WriteString("    'validate.authnrequest' => true,\n")
	b.WriteString("    'metadata.sign.enable' => true,\n    'metadata.sign.privatekey' => 'meta.pem',\n    'metadata.sign.certificate' => 'meta.crt',\n")
	b.WriteString("    'metadata.sign.algorithm' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',\n];\n")
	s.file("metadata/saml20-idp-hosted.php", []byte(b.String()))
}

// writeSPs registers the gateway's two SAML providers with the IdP:
// "ssp" gets a signed response around a signed assertion, "sealed" an
// assertion encrypted to the gateway's certificate. Both must sign their
// requests.
func (s *ssp) writeSPs() {
	s.w.t.Helper()
	var b strings.Builder
	b.WriteString("<?php\n")
	for _, sp := range []struct {
		id      string
		encrypt bool
	}{{"ssp", false}, {"sealed", true}} {
		base := s.w.public + "/saml/" + sp.id
		fmt.Fprintf(&b, "$metadata[%s] = [\n", php(base+"/metadata"))
		fmt.Fprintf(&b, "    'AssertionConsumerService' => %s,\n    'SingleLogoutService' => %s,\n", php(base+"/acs"), php(base+"/slo"))
		fmt.Fprintf(&b, "    'certData' => %s,\n", php(pemCert(s.w.spCert.Raw)))
		b.WriteString("    'validate.authnrequest' => true,\n    'saml20.sign.response' => true,\n    'saml20.sign.assertion' => true,\n")
		b.WriteString("    'signature.algorithm' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',\n")
		b.WriteString("    'NameIDFormat' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',\n    'simplesaml.nameidattribute' => 'email',\n")
		fmt.Fprintf(&b, "    'assertion.encryption' => %t,\n];\n", sp.encrypt)
	}
	s.file("metadata/saml20-sp-remote.php", []byte(b.String()))
}

// refreshed waits until the gateway has put new metadata in use for both
// providers n times.
func (s *ssp) refreshed(n int) {
	s.w.t.Helper()
	deadline := time.Now().Add(sspRefreshWithin)
	for {
		ssp := s.w.metric("wicket_saml_metadata_refreshes_total", `provider="ssp",result="updated"`)
		sealed := s.w.metric("wicket_saml_metadata_refreshes_total", `provider="sealed",result="updated"`)
		if ssp >= float64(n) && sealed >= float64(n) {
			return
		}
		if time.Now().After(deadline) {
			s.w.t.Fatalf("metadata updated %v and %v times, want %d, in %v\n%s", ssp, sealed, n, sspRefreshWithin, s.w.logs.String())
		}
		time.Sleep(time.Second)
	}
}

// signIn signs user1 in through provider and returns the browser.
func (s *ssp) signIn(provider string) *browser {
	s.w.t.Helper()
	b := s.w.browser(provider)
	b.signIn(provider, "user1", "password")
	b.wantSignedIn()
	return b
}

// wantSignedBy requires the response the browser posted to carry the
// certificate of key name in its signatures.
func (s *ssp) wantSignedBy(b *browser, name string) {
	s.w.t.Helper()
	resp := b.postedResponse()
	if !containsCert(resp, s.ders[name]) {
		s.w.t.Fatalf("the response is not signed by key %s:\n%s", name, resp)
	}
	for other, der := range s.ders {
		if other != name && containsCert(resp, der) {
			s.w.t.Fatalf("the response names key %s, want only %s:\n%s", other, name, resp)
		}
	}
}

// TestSimpleSAMLphp is the SimpleSAMLphp half of the interop matrix (#88):
// a signed response with a signed assertion, an encrypted assertion, the
// IdP's metadata fetched over https and signed by a key of its own, and,
// mid-run, the IdP's signing key rotated: its metadata announces the next
// certificate, the gateway takes the signed update on its schedule, the
// IdP switches keys, and both providers sign in again without a restart
// or a reload.
func TestSimpleSAMLphp(t *testing.T) {
	w := newGatewayWorld(t)
	s := &ssp{w: w, url: strings.TrimSuffix(mustEnv(t, "SIMPLESAMLPHP_URL"), "/"), dir: mustEnv(t, "SIMPLESAMLPHP_DIR"), ders: map[string][]byte{}}
	w.spCert = w.spKeys()
	for _, k := range []string{"first", "second", "meta"} {
		s.key(k)
	}
	signer := w.write("metadata-signer.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.ders["meta"]}))
	s.writeIdP("first", "")
	s.writeSPs()

	if code, body := w.get(s.url + "/simplesaml/saml2/idp/metadata.php"); code != http.StatusOK ||
		!strings.Contains(body, sspEntityID) || !containsCert(body, s.ders["meta"]) {
		t.Fatalf("SimpleSAMLphp's metadata: %d\n%s", code, body)
	}
	var providers []any
	for _, id := range []string{"ssp", "sealed"} {
		w.saml[id] = true
		providers = append(providers, map[string]any{"id": id, "type": "saml",
			"idp_metadata_url": s.url + "/simplesaml/saml2/idp/metadata.php", "ca_file": mustEnv(t, "INTEROP_CA"),
			"idp_metadata_signing_cert_file": signer, "idp_metadata_refresh": sspRefresh.String(),
			"sp_key_file": filepath.Join(w.dir, "sp-key.pem"), "sp_cert_file": filepath.Join(w.dir, "sp.pem"),
			"sign_requests": true, "name_id_format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
			"email_attribute": "email"})
	}
	w.runGateway(providers, nil)

	t.Run("SAML signed assertion", func(t *testing.T) {
		b := s.signIn("ssp")
		b.wantSignedResponse()
		s.wantSignedBy(b, "first")
	})
	t.Run("SAML encrypted assertion", func(t *testing.T) {
		b := s.signIn("sealed")
		t.Logf("SimpleSAMLphp encrypted the assertion with %v", b.wantEncryptedResponse())
		s.wantSignedBy(b, "first")
	})
	t.Run("signed metadata refresh and key rotation", func(t *testing.T) {
		s.writeIdP("first", "second")
		s.refreshed(1)
		t.Log("the gateway took signed metadata announcing the next key")
		// The IdP switches at once; nothing is reloaded at the gateway.
		s.writeIdP("second", "")
		b := s.signIn("ssp")
		b.wantSignedResponse()
		s.wantSignedBy(b, "second")
		b = s.signIn("sealed")
		b.wantEncryptedResponse()
		s.wantSignedBy(b, "second")
		// And the next refresh drops the retired key.
		s.refreshed(2)
		if n := w.metric("wicket_saml_metadata_refreshes_total", `provider="ssp",result="metadata_signature_invalid"`); n != 0 {
			t.Fatalf("%v refreshes refused a signature", n)
		}
	})
}
