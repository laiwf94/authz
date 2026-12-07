package check

import (
	"net/http"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
)

// signedMetadata signs the fixture IdP's metadata with otherSP's key, as a
// federation would, and returns the file of the signing certificate.
func (f *fixture) signedMetadata(t *testing.T, validUntil time.Time) (signed, unsigned []byte, certFile string) {
	t.Helper()
	unsigned = f.idp.Metadata()
	fed := cert(t, otherSP, "federation", now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0))
	f.idp.SetMetadataSigning(&fakeidp.MetadataSigning{Key: otherSP, Cert: fed, ValidUntil: validUntil})
	defer f.idp.SetMetadataSigning(nil)
	return f.idp.Metadata(), unsigned, write(t, f.dir, "federation.pem", certPEM(fed))
}

func TestOfflineSignedMetadata(t *testing.T) {
	f := newFixture(t)
	signed, unsigned, fedFile := f.signedMetadata(t, now.Add(30*24*time.Hour))
	soon, _, _ := f.signedMetadata(t, now.Add(3*24*time.Hour))
	gone, _, _ := f.signedMetadata(t, now.Add(-time.Hour))
	expiredFed := write(t, f.dir, "expired-fed.pem", certPEM(cert(t, otherSP, "old federation", now.AddDate(-2, 0, 0), now.AddDate(-1, 0, 0))))
	files := map[string]string{
		"signed": write(t, f.dir, "signed.xml", signed), "unsigned": write(t, f.dir, "unsigned.xml", unsigned),
		"soon": write(t, f.dir, "soon.xml", soon), "gone": write(t, f.dir, "gone.xml", gone),
	}
	for _, tc := range []struct {
		name, file, certFile string
		wants                []want
	}{
		{"signed", "signed", fedFile, nil},
		{"unsigned refused", "unsigned", fedFile,
			[]want{{"$.providers[1].idp_metadata_file", config.SeverityError, "metadata_unsigned"}}},
		{"signed by another key", "signed", f.ca,
			[]want{{"$.providers[1].idp_metadata_file", config.SeverityError, "metadata_signature_invalid"}}},
		{"signing certificate expired", "signed", expiredFed, []want{ // in file order
			{"$.providers[1].idp_metadata_file", config.SeverityError, "metadata_signature_invalid"},
			{"$.providers[1].idp_metadata_signing_cert_file", config.SeverityError, `metadata signing certificate: "old federation" expired`}}},
		{"signing certificate missing", "signed", f.dir + "/none.pem",
			[]want{{"$.providers[1].idp_metadata_signing_cert_file", config.SeverityError, "no such file"}}},
		{"expiring and not refreshed", "soon", fedFile,
			[]want{{"$.providers[1].idp_metadata_file", config.SeverityWarning, "expires at 2026-11-05T09:00:00Z (validUntil) and is not refreshed"}}},
		{"expired", "gone", fedFile,
			[]want{{"$.providers[1].idp_metadata_file", config.SeverityError, "metadata_expired"}}},
		{"expired, unverified", "gone", "",
			[]want{{"$.providers[1].idp_metadata_file", config.SeverityError, "the metadata expired at 2026-11-02T08:00:00Z"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := f.config()
			p := provider(m, 1)
			p["idp_metadata_file"] = files[tc.file]
			if tc.certFile != "" {
				p["idp_metadata_signing_cert_file"] = tc.certFile
			}
			expect(t, run(t, m, offline(t)), tc.wants...)
		})
	}
}

func TestOnlineSignedMetadata(t *testing.T) {
	var serve []byte
	f, m, o := onlineIdP(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/saml/metadata" {
				w.Write(serve)
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	signed, unsigned, fedFile := f.signedMetadata(t, now.Add(3*24*time.Hour))
	p := provider(m, 1)
	p["idp_metadata_signing_cert_file"] = fedFile
	p["idp_metadata_refresh"] = "1h"
	serve = signed
	// Refreshed metadata that expires soon is not warned about.
	expect(t, run(t, m, o))
	serve = unsigned
	expect(t, run(t, m, o), want{"$.providers[1].idp_metadata_url", config.SeverityError, "metadata_unsigned"})
}
