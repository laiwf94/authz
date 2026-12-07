package config

import (
	"strings"
	"testing"
	"time"
)

// samlDoc is goodDoc with a saml provider "p" with these members, used by
// the app.
func samlDoc(members string) string {
	doc := strings.Replace(goodDoc, `"providers": [`, `"providers": [{"id": "p", "type": "saml", `+members+`},`, 1)
	return strings.Replace(doc, `"providers": ["corp"]`, `"providers": ["corp", "p"]`, 1)
}

func TestSAMLMetadataRefreshConfig(t *testing.T) {
	const url = `"idp_metadata_url": "https://idp.example.com/md"`
	r := Check([]byte(samlDoc(url+`, "idp_metadata_signing_cert_file": "fed.pem", "idp_metadata_refresh": "6h"`)), getenvSecret)
	if len(r.Problems) != 0 {
		t.Fatalf("problems:\n%s", dump(r.Problems))
	}
	if p := r.Config.Providers[0]; p.IdPMetadataSigningCertFile != "fed.pem" || time.Duration(p.IdPMetadataRefresh) != 6*time.Hour {
		t.Fatalf("%+v", p)
	}
	// A signing certificate alone, for a file or a URL fetched at load.
	for _, members := range []string{
		url + `, "idp_metadata_signing_cert_file": "fed.pem"`,
		`"idp_metadata_file": "md.xml", "idp_metadata_signing_cert_file": "fed.pem"`,
	} {
		expect(t, checkDoc(t, samlDoc(members)))
	}

	expect(t, checkDoc(t, samlDoc(url+`, "idp_metadata_refresh": "1h"`)),
		want{"$.providers[0].idp_metadata_refresh", SeverityError, "needs idp_metadata_signing_cert_file"})
	expect(t, checkDoc(t, samlDoc(`"idp_metadata_file": "md.xml", "idp_metadata_signing_cert_file": "fed.pem", "idp_metadata_refresh": "1h"`)),
		want{"$.providers[0].idp_metadata_refresh", SeverityError, "needs idp_metadata_url"})
	for _, d := range []string{"59s", "169h"} {
		expect(t, checkDoc(t, samlDoc(url+`, "idp_metadata_signing_cert_file": "fed.pem", "idp_metadata_refresh": "`+d+`"`)),
			want{"$.providers[0].idp_metadata_refresh", SeverityError, "between 1m0s and 168h0m0s"})
	}
	expect(t, checkDoc(t, docWith(`, "idp_metadata_signing_cert_file": "fed.pem", "idp_metadata_refresh": "1h"`)),
		want{"$.providers[0].idp_metadata_signing_cert_file", SeverityError, "SAML setting on an oidc provider"},
		want{"$.providers[0].idp_metadata_refresh", SeverityError, "SAML setting on an oidc provider"})
	expect(t, checkDoc(t, samlDoc(url+`, "idp_metadata_signing_cert_file": "fed.pem", "idp_metadata_refresh": "-1h"`)),
		want{"$.providers[0].idp_metadata_refresh", SeverityError, "invalid duration"})
}
