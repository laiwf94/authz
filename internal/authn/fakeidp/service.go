package fakeidp

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
)

// Services: the client credentials grant (RFC 6749 section 4.4), with
// which a confidential client gets an access token for itself, as a
// backend service calling an API does. The token is an RFC 9068 JWT
// (typ at+jwt) for the resources the client names (RFC 8707), with the
// scopes it asks for out of those registered for it. It is sender-
// constrained when the client proves a key: a DPoP proof (RFC 9449
// section 5) binds it to that key (cnf.jkt, token_type DPoP), and a TLS
// client certificate on the connection (RFC 8705 section 3, the
// self-signed method) binds it to that certificate (cnf.x5t#S256).

// ClientCredentialsGrant is the grant_type of a client credentials
// request.
const ClientCredentialsGrant = "client_credentials"

// dpopSkew is how far in the future a DPoP proof's iat may be.
const dpopSkew = 5 * time.Second

// checkResources checks RFC 8707 resource indicators: each an absolute
// URI without a fragment. It returns them, nil when there are none.
func checkResources(rs []string) ([]string, bool) {
	for _, r := range rs {
		u, err := url.Parse(r)
		if err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" || strings.Contains(r, "#") {
			return nil, false
		}
	}
	if len(rs) == 0 {
		return nil, true
	}
	return append([]string(nil), rs...), true
}

// clientCredentials answers a client credentials request of clientID,
// which the token endpoint has authenticated.
func (i *IdP) clientCredentials(w http.ResponseWriter, r *http.Request, clientID string) {
	c := i.client(clientID)
	if c.Secret == "" && c.JWKSURI == "" {
		tokenError(w, http.StatusBadRequest, "unauthorized_client", "a public client cannot use the client credentials grant")
		return
	}
	f := r.PostForm
	resources, ok := checkResources(f["resource"])
	if !ok || len(resources) == 0 {
		tokenError(w, http.StatusBadRequest, "invalid_target", "name the API with resource, an absolute URI without a fragment")
		return
	}
	scopes := strings.Fields(f.Get("scope"))
	for _, s := range scopes {
		if !contains(c.Scopes, s) {
			tokenError(w, http.StatusBadRequest, "invalid_scope", "scope "+s+" is not registered for this client")
			return
		}
	}
	now := i.cfg.Now()
	cnf := map[string]string{}
	tokenType := "Bearer"
	if proofs := r.Header.Values("DPoP"); len(proofs) > 0 {
		if len(proofs) != 1 {
			tokenError(w, http.StatusBadRequest, "invalid_dpop_proof", "one DPoP proof per request")
			return
		}
		p, err := jose.VerifyDPoPProof(proofs[0], jose.DPoPExpect{Method: http.MethodPost, URL: i.cfg.Issuer + "/token",
			Now: now, Skew: dpopSkew})
		if err != nil {
			tokenError(w, http.StatusBadRequest, "invalid_dpop_proof", "the DPoP proof was refused: "+jose.DPoPReason(err))
			return
		}
		if !i.firstUse(p, now) {
			tokenError(w, http.StatusBadRequest, "invalid_dpop_proof", "the DPoP proof was refused: dpop_replay")
			return
		}
		cnf["jkt"] = p.JKT
		tokenType = "DPoP"
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if tokenType == "DPoP" {
			tokenError(w, http.StatusBadRequest, "invalid_request", "a token is bound to a DPoP key or a client certificate, not both")
			return
		}
		cnf["x5t#S256"] = jose.CertificateThumbprint(r.TLS.PeerCertificates[0].Raw)
	}
	var aud any = resources[0]
	if len(resources) > 1 {
		aud = resources
	}
	claims := map[string]any{"iss": i.cfg.Issuer, "sub": clientID, "client_id": clientID, "aud": aud,
		"iat": now.Unix(), "exp": now.Add(tokenTTL).Unix(), "jti": randomString()}
	if len(scopes) > 0 {
		claims["scope"] = strings.Join(scopes, " ")
	}
	if len(cnf) > 0 {
		claims["cnf"] = cnf
	}
	tok, err := i.SignJWTType("at+jwt", claims)
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error", "signing failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	answer := map[string]any{"access_token": tok, "token_type": tokenType, "expires_in": int(tokenTTL.Seconds())}
	if len(scopes) > 0 {
		answer["scope"] = claims["scope"]
	}
	writeJSON(w, http.StatusOK, answer)
}

// firstUse records a DPoP proof's jti until the proof expires and
// reports whether it was new: a proof is good for one token request.
func (i *IdP) firstUse(p *jose.DPoPProof, now time.Time) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.dpopJTIs == nil {
		i.dpopJTIs = map[string]time.Time{}
	}
	for jti, exp := range i.dpopJTIs {
		if now.After(exp) {
			delete(i.dpopJTIs, jti)
		}
	}
	if _, seen := i.dpopJTIs[p.JTI]; seen {
		return false
	}
	i.dpopJTIs[p.JTI] = p.Expires
	return true
}
