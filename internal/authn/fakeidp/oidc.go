package fakeidp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	codeTTL  = time.Minute
	tokenTTL = 5 * time.Minute
)

type grant struct {
	client      string
	redirectURI string
	challenge   string
	nonce       string
	user        *User
	expires     time.Time
	sid         string // the provider session the grant belongs to
	authTime    time.Time
	acr         string
	// scope is the scope the user granted, and resources the RFC 8707
	// resource indicators the client asked for: an access token issued
	// for the grant is for those APIs, and its introspection says so.
	scope     string
	resources []string
}

func randomString() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (i *IdP) discovery(w http.ResponseWriter, _ *http.Request) {
	iss := i.cfg.Issuer
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                           i.discoveryIssuer(),
		"authorization_endpoint":                           iss + "/authorize",
		"token_endpoint":                                   iss + "/token",
		"jwks_uri":                                         iss + "/jwks",
		"userinfo_endpoint":                                iss + "/userinfo",
		"end_session_endpoint":                             iss + "/logout",
		"device_authorization_endpoint":                    iss + "/device_authorization",
		"revocation_endpoint":                              iss + "/revoke",
		"pushed_authorization_request_endpoint":            iss + "/par",
		"require_pushed_authorization_requests":            i.parRequired(),
		"response_types_supported":                         []string{"code"},
		"subject_types_supported":                          []string{"public"},
		"id_token_signing_alg_values_supported":            []string{"RS256"},
		"code_challenge_methods_supported":                 []string{"S256"},
		"token_endpoint_auth_methods_supported":            []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"},
		"token_endpoint_auth_signing_alg_values_supported": assertionAlgs,
		"grant_types_supported":                            []string{"authorization_code", "refresh_token", DeviceCodeGrant},
		"scopes_supported":                                 []string{"openid", "email", "profile", "groups"},
		"acr_values_supported":                             []string{ACRPassword, ACRMFA},
		"backchannel_logout_supported":                     true,
		"backchannel_logout_session_supported":             true,
	})
}

// KeyID is the kid of the IdP's RSA signing key.
const KeyID = "fakeidp-rsa-1"

func (i *IdP) jwks(w http.ResponseWriter, _ *http.Request) {
	pub := i.rsaKey.PublicKey
	w.Header().Set("Cache-Control", "max-age=600")
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": KeyID,
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

func (i *IdP) client(id string) *Client {
	for k := range i.cfg.Clients {
		if i.cfg.Clients[k].ID == id {
			return &i.cfg.Clients[k]
		}
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// checkAuthorize validates an authorization request. Errors that make the
// redirect URI untrustworthy are shown to the user instead of redirected.
func (i *IdP) checkAuthorize(q url.Values) (string, int) {
	c := i.client(q.Get("client_id"))
	if c == nil {
		return "unknown client_id", http.StatusBadRequest
	}
	if !redirectAllowed(c, q.Get("redirect_uri")) {
		return "redirect_uri is not registered for this client", http.StatusBadRequest
	}
	if q.Get("response_type") != "code" {
		return "only response_type=code is supported", http.StatusBadRequest
	}
	if q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 {
		return "PKCE with S256 is required", http.StatusBadRequest
	}
	if !contains(strings.Fields(q.Get("scope")), "openid") {
		return "scope must include openid", http.StatusBadRequest
	}
	if q.Get("nonce") == "" || q.Get("state") == "" {
		return "state and nonce are required", http.StatusBadRequest
	}
	if v := q.Get("max_age"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err != nil || n < 0 {
			return "max_age must be a non-negative integer", http.StatusBadRequest
		}
	}
	// The form carries one resource through the sign-in; a client that
	// needs a token for several APIs asks with the device grant.
	if len(q["resource"]) > 1 {
		return "at most one resource at the authorization endpoint", http.StatusBadRequest
	}
	if _, ok := checkResources(q["resource"]); !ok {
		return "resource must be an absolute URI without a fragment", http.StatusBadRequest
	}
	return "", 0
}

var authorizeParams = []string{"client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "max_age", "acr_values", "resource"}

// optionalAuthorizeParams are left out of the form when the request does
// not have them.
var optionalAuthorizeParams = map[string]bool{"max_age": true, "acr_values": true, "resource": true}

// authorizeHidden carries the request's parameters through the form,
// leaving out the optional ones it does not have.
func authorizeHidden(q url.Values) map[string]string {
	hidden := map[string]string{}
	for _, k := range authorizeParams {
		if _, ok := q[k]; ok || !optionalAuthorizeParams[k] {
			hidden[k] = q.Get(k)
		}
	}
	return hidden
}

func (i *IdP) authorizeForm(w http.ResponseWriter, r *http.Request) {
	q, pushed, msg := i.authorizeRequest(r.URL.Query())
	if msg != "" {
		httpError(w, http.StatusBadRequest, msg)
		return
	}
	if msg, status := i.checkAuthorize(q); status != 0 {
		httpError(w, status, msg)
		return
	}
	renderLogin(w, http.StatusOK, loginView{Action: i.cfg.Issuer + "/authorize", Protocol: "OpenID Connect",
		Hidden: formHidden(r.URL.Query(), q, pushed), OTP: i.wantsMFA(strings.Fields(q.Get("acr_values")))})
}

// formHidden is what the sign-in form carries: the request_uri of a
// pushed request, which is resolved again when the form comes back, or
// the request's own parameters.
func formHidden(sent, q url.Values, pushed bool) map[string]string {
	if pushed {
		return map[string]string{"client_id": sent.Get("client_id"), "request_uri": sent.Get("request_uri")}
	}
	return authorizeHidden(q)
}

func (i *IdP) authorizeSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		httpError(w, http.StatusBadRequest, "bad form")
		return
	}
	form := r.PostForm
	q, pushed, msg := i.authorizeRequest(form)
	if msg != "" {
		httpError(w, http.StatusBadRequest, msg)
		return
	}
	if msg, status := i.checkAuthorize(q); status != 0 {
		httpError(w, status, msg)
		return
	}
	mfa := i.wantsMFA(strings.Fields(q.Get("acr_values")))
	u, ok := i.user(form.Get("username"), form.Get("password"))
	if !ok || !checkOTP(u, mfa, form.Get("otp")) {
		msg := "Wrong username or password."
		if ok {
			msg = "Wrong or missing one-time code."
		}
		renderLogin(w, http.StatusUnauthorized, loginView{Action: i.cfg.Issuer + "/authorize", Protocol: "OpenID Connect",
			Error: msg, Hidden: formHidden(form, q, pushed), OTP: mfa})
		return
	}
	// A request_uri is good for one sign-in (RFC 9126 section 4).
	if pushed && !i.usePushed(form.Get("request_uri")) {
		httpError(w, http.StatusBadRequest, ReasonRequestURIUnknown)
		return
	}
	acr := ACRPassword
	if mfa {
		acr = ACRMFA
	}
	now := i.cfg.Now()
	authTime := i.authenticated(u, now)
	code := randomString()
	i.mu.Lock()
	i.codes[code] = &grant{client: q.Get("client_id"), redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"),
		nonce: q.Get("nonce"), user: u, expires: now.Add(codeTTL), sid: randomString(), authTime: authTime, acr: acr,
		scope: q.Get("scope"), resources: q["resource"]}
	i.mu.Unlock()
	target, _ := url.Parse(q.Get("redirect_uri"))
	tq := target.Query()
	tq.Set("code", code)
	tq.Set("state", q.Get("state"))
	target.RawQuery = tq.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func tokenError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

func (i *IdP) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "bad form")
		return
	}
	f := r.PostForm
	clientID, ok := i.clientAuth(r)
	if !ok {
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	if i.tokenDown() {
		tokenError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the token endpoint is down")
		return
	}
	switch f.Get("grant_type") {
	case "authorization_code":
	case "refresh_token":
		i.refreshGrant(w, clientID, f.Get("refresh_token"))
		return
	case DeviceCodeGrant:
		i.deviceToken(w, clientID, f.Get("device_code"))
		return
	case ClientCredentialsGrant:
		i.clientCredentials(w, r, clientID)
		return
	default:
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type",
			"only authorization_code, refresh_token, device_code and client_credentials")
		return
	}
	i.mu.Lock()
	g := i.codes[f.Get("code")]
	delete(i.codes, f.Get("code")) // single use, even when the rest fails
	i.mu.Unlock()
	if g == nil || !i.cfg.Now().Before(g.expires) || g.client != clientID || g.redirectURI != f.Get("redirect_uri") {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "code is invalid, expired, used, or for another client")
		return
	}
	sum := sha256.Sum256([]byte(f.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}
	i.issueTokens(w, g)
}

// issueTokens answers a grant with an access token, an ID token and a
// refresh token for g's user in g's provider session. g's nonce is left
// out of the ID token when empty (a device grant has none). The access
// token is opaque; introspection answers for it with g's scope and
// resources.
func (i *IdP) issueTokens(w http.ResponseWriter, g *grant) {
	u := g.user
	access := randomString()
	now := i.cfg.Now()
	i.mu.Lock()
	i.tokens[access] = &grant{client: g.client, user: u, expires: now.Add(tokenTTL), sid: g.sid, authTime: g.authTime,
		acr: g.acr, scope: g.scope, resources: g.resources}
	i.sessions[g.sid] = &grant{client: g.client, user: u, sid: g.sid}
	i.mu.Unlock()
	atHash := sha256.Sum256([]byte(access))
	claims := map[string]any{
		"sub": u.Username, "aud": g.client, "exp": now.Add(tokenTTL).Unix(),
		"iat": now.Unix(), "sid": g.sid, "email": u.Email, "email_verified": true,
		"name": u.Name, "groups": u.Groups, "auth_time": g.authTime.Unix(), "acr": g.acr,
		"at_hash": base64.RawURLEncoding.EncodeToString(atHash[:16]),
	}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	i.setIssuer(claims, u)
	addClaims(claims, u.Claims)
	i.rewriteIDToken(*u, claims)
	idToken, err := i.SignJWT(claims)
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error", "signing failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": access, "token_type": "Bearer",
		"expires_in": int(tokenTTL.Seconds()), "id_token": idToken, "refresh_token": i.issueRefresh(g)})
}

// SetIDTokenClaims has f rewrite the claims of every ID token the token
// endpoint issues from now on, at sign-in and on refresh, before it is
// signed with the IdP's own key; nil stops it. A test gives a provider's
// genuine tokens the claims a misbehaving or multi-tenant provider would
// put in them: a tenant's issuer and tid, or another tenant's.
func (i *IdP) SetIDTokenClaims(f func(u User, claims map[string]any)) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.idTokenHook = f
}

func (i *IdP) rewriteIDToken(u User, claims map[string]any) {
	i.mu.Lock()
	f := i.idTokenHook
	i.mu.Unlock()
	if f != nil {
		f(u, claims)
	}
}

// SignJWT signs claims with the IdP's RSA key (RS256).
func (i *IdP) SignJWT(claims map[string]any) (string, error) {
	return i.SignJWTType("JWT", claims)
}

// SignJWTType is SignJWT with another typ header ("" leaves it out).
func (i *IdP) SignJWTType(typ string, claims map[string]any) (string, error) {
	h := map[string]string{"alg": "RS256", "kid": KeyID}
	if typ != "" {
		h["typ"] = typ
	}
	hb, _ := json.Marshal(h)
	pb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (i *IdP) userinfo(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	i.mu.Lock()
	g := i.tokens[tok]
	i.mu.Unlock()
	if !ok || g == nil || !i.cfg.Now().Before(g.expires) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		tokenError(w, http.StatusUnauthorized, "invalid_token", "unknown or expired access token")
		return
	}
	info := map[string]any{"sub": g.user.Username, "email": g.user.Email,
		"email_verified": true, "name": g.user.Name, "groups": g.user.Groups}
	addClaims(info, g.user.UserinfoClaims)
	writeJSON(w, http.StatusOK, info)
}

func (i *IdP) endSession(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c := i.client(q.Get("client_id"))
	if target := q.Get("post_logout_redirect_uri"); target != "" {
		if c == nil || !contains(c.PostLogoutRedirectURIs, target) {
			httpError(w, http.StatusBadRequest, "post_logout_redirect_uri is not registered")
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("Signed out of fakeidp.\n"))
}
