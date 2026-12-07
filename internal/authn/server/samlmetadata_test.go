package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/fakeidp"
	"github.com/laiwf94/authz/internal/authn/saml"
)

// metadataHarness is the harness with its SAML provider "partner" reading
// signed metadata from the fake IdP's URL and refreshing it every six
// hours. The metadata is signed by a federation key of its own.
type metadataHarness struct {
	*harness
	fedKey  *rsa.PrivateKey
	fedCert *x509.Certificate
	signing *fakeidp.MetadataSigning
}

func newMetadataHarness(t *testing.T) *metadataHarness {
	t.Helper()
	h := &metadataHarness{harness: newHarness(t, harnessOpts{})}
	h.fedKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	fedCert, err := fakeidp.SelfSignedCert(h.fedKey, "federation", h.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	h.fedCert = fedCert
	writeFile(t, h.dir, "federation.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fedCert.Raw}))
	h.signing = &fakeidp.MetadataSigning{Key: h.fedKey, Cert: fedCert, ValidUntil: h.clk.Now().Add(10 * 24 * time.Hour), CacheDuration: "PT1H"}
	h.idp.SetMetadataSigning(h.signing)
	if err := h.setSAMLProvider(func(p map[string]any) {
		delete(p, "idp_metadata_file")
		p["idp_metadata_url"] = h.idpSrv.URL + "/saml/metadata"
		p["idp_metadata_signing_cert_file"] = filepath.Join(h.dir, "federation.pem")
		p["idp_metadata_refresh"] = "6h"
	}); err != nil {
		t.Fatal(err)
	}
	return h
}

// setSAMLProvider changes the harness's SAML provider "partner" in the
// configuration file and reloads.
func (h *harness) setSAMLProvider(change func(p map[string]any)) error {
	h.t.Helper()
	b, err := os.ReadFile(h.cfgPath)
	if err != nil {
		h.t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		h.t.Fatal(err)
	}
	change(cfg["providers"].([]any)[1].(map[string]any))
	h.writeConfig(cfg)
	return h.srv.Reload(context.Background())
}

func (h *metadataHarness) sign(change func(m *fakeidp.MetadataSigning)) {
	m := *h.signing
	change(&m)
	h.signing = &m
	h.idp.SetMetadataSigning(&m)
}

func (h *metadataHarness) partner() *saml.SP { return h.srv.rt.Load().providers["partner"].saml }

func (h *metadataHarness) wantLogin() {
	h.t.Helper()
	if resp := h.browser().loginSAML("carol", "carol-pass"); resp.StatusCode != http.StatusSeeOther {
		h.t.Fatalf("SAML login: %d\nlogs:\n%s", resp.StatusCode, h.logs.String())
	}
}

func TestSAMLMetadataRefresh(t *testing.T) {
	h := newMetadataHarness(t)
	h.wantLogin()
	if md := h.partner().IdP(); !md.Signed || !md.ValidUntil.Equal(h.signing.ValidUntil.UTC().Truncate(time.Second)) {
		t.Fatalf("metadata in use: %+v", md)
	}
	// Nothing is due before the cacheDuration has passed.
	fetches := h.idp.MetadataFetches()
	if res := h.srv.RefreshMetadata(context.Background()); res.Due != 0 || h.idp.MetadataFetches() != fetches {
		t.Fatalf("refresh before due: %+v", res)
	}
	h.clk.Advance(time.Hour)
	if res := h.srv.RefreshMetadata(context.Background()); res.Due != 1 || res.Same != 1 {
		t.Fatalf("same document: %+v", res)
	}

	// The provider announces its next key and extends validUntil; the
	// copy goes into use at the next refresh.
	nextKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	nextCert, _ := fakeidp.SelfSignedCert(nextKey, "next", h.clk.Now())
	h.sign(func(m *fakeidp.MetadataSigning) {
		m.ExtraCerts = []*x509.Certificate{nextCert}
		m.ValidUntil = m.ValidUntil.Add(24 * time.Hour)
	})
	h.clk.Advance(time.Hour)
	if res := h.srv.RefreshMetadata(context.Background()); res.Updated != 1 || len(h.partner().IdP().Certs) != 2 {
		t.Fatalf("new copy: %+v", res)
	}
	if !strings.Contains(h.logs.String(), `"msg":"saml metadata updated","provider":"partner","certificates":2`) {
		t.Fatalf("no update log:\n%s", h.logs.String())
	}
	inUse := h.partner().IdP()

	// Refused copies: each leaves the last good copy in use, logins keep
	// working, and the reason is logged and counted.
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherCert, _ := fakeidp.SelfSignedCert(otherKey, "other", h.clk.Now())
	for _, tc := range []struct {
		reason string
		set    func()
	}{
		{saml.ReasonMetadataUnsigned, func() { h.idp.SetMetadataSigning(nil) }},
		{saml.ReasonMetadataSignature, func() {
			h.sign(func(m *fakeidp.MetadataSigning) { m.Key, m.Cert = otherKey, otherCert })
		}},
		{saml.ReasonMetadataStale, func() {
			h.sign(func(m *fakeidp.MetadataSigning) {
				m.Key, m.Cert, m.ValidUntil = h.fedKey, h.fedCert, m.ValidUntil.Add(-time.Hour)
			})
		}},
		{saml.ReasonMetadataExpired, func() {
			h.sign(func(m *fakeidp.MetadataSigning) { m.ValidUntil = h.clk.Now().Add(-time.Second) })
		}},
	} {
		tc.set()
		h.clk.Advance(h.partner().NextMetadataRefresh().Sub(h.clk.Now()))
		res := h.srv.RefreshMetadata(context.Background())
		if res.Refused != 1 || len(res.Failures) != 1 || res.Failures[0] != "partner: "+tc.reason {
			t.Fatalf("%s: %+v", tc.reason, res)
		}
		if h.partner().IdP() != inUse {
			t.Fatalf("%s: the copy in use changed", tc.reason)
		}
		if !strings.Contains(h.logs.String(), `"msg":"saml metadata refresh refused; keeping the copy in use","provider":"partner","reason":"`+tc.reason+`"`) {
			t.Fatalf("%s: no log line:\n%s", tc.reason, h.logs.String())
		}
		h.wantLogin()
	}
	h.wantMetrics(`wicket_saml_metadata_refreshes_total{provider="partner",result="unchanged"} 1`,
		`wicket_saml_metadata_refreshes_total{provider="partner",result="updated"} 1`,
		`wicket_saml_metadata_refreshes_total{provider="partner",result="metadata_unsigned"} 1`,
		`wicket_saml_metadata_refreshes_total{provider="partner",result="metadata_signature_invalid"} 1`,
		`wicket_saml_metadata_refreshes_total{provider="partner",result="metadata_stale"} 1`,
		`wicket_saml_metadata_refreshes_total{provider="partner",result="metadata_expired"} 1`)

	// Once the last good copy expires, sign-ins stop with a 502 until a
	// current copy is fetched.
	h.clk.Advance(inUse.ValidUntil.Sub(h.clk.Now()))
	resp, _ := h.browser().get(h.public + "/login?app=whoami&provider=partner")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("login with expired metadata: %d", resp.StatusCode)
	}
	h.wantMetrics(`wicket_logins_total{result="failure",reason="metadata_expired"} 1`)
	h.sign(func(m *fakeidp.MetadataSigning) { m.ValidUntil = h.clk.Now().Add(24 * time.Hour) })
	h.clk.Advance(h.partner().NextMetadataRefresh().Sub(h.clk.Now()))
	if res := h.srv.RefreshMetadata(context.Background()); res.Updated != 1 {
		t.Fatalf("recovery: %+v\nlogs:\n%s", res, h.logs.String())
	}
	h.wantLogin()
}

func TestSAMLMetadataLoad(t *testing.T) {
	h := newMetadataHarness(t)
	// A reload takes only signed metadata once a signing certificate is
	// configured, from a URL or a file, and keeps the running
	// configuration otherwise.
	h.idp.SetMetadataSigning(nil)
	err := h.setSAMLProvider(func(map[string]any) {})
	if err == nil || !strings.Contains(err.Error(), saml.ReasonMetadataUnsigned) {
		t.Fatalf("unsigned metadata loaded: %v", err)
	}
	h.wantLogin()
	writeFile(t, h.dir, "unsigned.xml", h.idp.Metadata())
	h.idp.SetMetadataSigning(h.signing)
	writeFile(t, h.dir, "signed.xml", h.idp.Metadata())
	for file, want := range map[string]string{"unsigned.xml": saml.ReasonMetadataUnsigned, "signed.xml": ""} {
		err := h.setSAMLProvider(func(p map[string]any) {
			delete(p, "idp_metadata_url")
			delete(p, "idp_metadata_refresh")
			p["idp_metadata_file"] = filepath.Join(h.dir, file)
		})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("%s: %v", file, err)
		}
	}
	if h.partner().MetadataRefreshing() {
		t.Fatal("metadata from a file refreshes")
	}
	h.wantLogin()
	if err := h.setSAMLProvider(func(p map[string]any) { p["idp_metadata_signing_cert_file"] = filepath.Join(h.dir, "missing.pem") }); err == nil ||
		!strings.Contains(err.Error(), "idp_metadata_signing_cert_file") {
		t.Fatalf("missing signing certificate: %v", err)
	}
}

// TestRunMetadataRefresh runs the loop the gateway starts, on a short tick.
func TestRunMetadataRefresh(t *testing.T) {
	h := newMetadataHarness(t)
	fetches := h.idp.MetadataFetches()
	h.clk.Advance(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.srv.RunMetadataRefresh(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for h.idp.MetadataFetches() == fetches && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if h.idp.MetadataFetches() == fetches {
		t.Fatal("the loop did not refresh")
	}
}
