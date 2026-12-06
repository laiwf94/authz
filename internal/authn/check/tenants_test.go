package check

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/laiwf94/authz/internal/authn/config"
)

// TestOnlineMultiTenant checks a provider whose discovery document
// publishes its issuer template, as Entra ID's organizations endpoint
// does (#88): accepted with that issuer_template, refused without one.
func TestOnlineMultiTenant(t *testing.T) {
	templated := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/openid-configuration" {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			var doc map[string]any
			json.Unmarshal(rec.Body.Bytes(), &doc)
			doc["issuer"] = doc["issuer"].(string) + "/{tenantid}/v2.0"
			json.NewEncoder(w).Encode(doc)
		})
	}
	_, m, o := onlineIdP(t, templated)
	p := provider(m, 0)
	p["issuer_template"] = p["issuer"].(string) + "/{tenantid}/v2.0"
	p["tenants"] = []string{"9188040d-6c67-4c5b-b112-36a304b66dad"}
	expect(t, run(t, m, o))

	delete(p, "issuer_template")
	delete(p, "tenants")
	expect(t, run(t, m, o), want{"$.providers[0].issuer", config.SeverityError, "does not match configured issuer"})
}
