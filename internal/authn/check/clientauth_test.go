package check

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/laiwf94/authz/internal/authn/config"
)

// metaWith serves the fake provider's discovery document with set applied.
func metaWith(set map[string]any) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/openid-configuration" {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			var doc map[string]any
			json.Unmarshal(rec.Body.Bytes(), &doc)
			for k, v := range set {
				doc[k] = v
			}
			json.NewEncoder(w).Encode(doc)
		})
	}
}

// TestOnlinePrivateKeyJWT checks a private_key_jwt provider against what
// its discovery document says the token endpoint accepts (#88).
func TestOnlinePrivateKeyJWT(t *testing.T) {
	keyed := func(m map[string]any, alg string) {
		p := provider(m, 0)
		delete(p, "client_secret_env")
		p["client_auth"] = "private_key_jwt"
		if alg != "" {
			p["client_key_alg"] = alg
		}
	}
	_, m, o := onlineIdP(t, metaWith(map[string]any{
		"token_endpoint_auth_methods_supported":            []string{"client_secret_basic", "private_key_jwt"},
		"token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "ES256"},
	}))
	keyed(m, "")
	expect(t, run(t, m, o))
	keyed(m, "EdDSA")
	expect(t, run(t, m, o), want{"$.providers[0].issuer", config.SeverityError, "does not accept EdDSA client assertions"})

	_, m, o = onlineIdP(t, metaWith(map[string]any{
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
	}))
	keyed(m, "RS256")
	expect(t, run(t, m, o), want{"$.providers[0].issuer", config.SeverityError, "does not accept private_key_jwt"})
}
