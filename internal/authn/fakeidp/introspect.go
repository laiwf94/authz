package fakeidp

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Token introspection (RFC 7662) for opaque access tokens: those the test
// or demo issues with IssueOpaque, and those the authorization code,
// device and refresh grants issue, which are for the resources the client
// asked for (or the client itself when it named none). The endpoint is POST /introspect; it is
// not in the discovery document, so the recorded transcripts of older
// releases still match, and a relying party names it in its provider's
// introspection.endpoint.

// opaque is an opaque access token's introspection answer.
type opaque struct {
	claims  map[string]any
	expires time.Time
}

// IssueOpaque registers claims under a new opaque access token and
// returns it. The token is active until its exp claim (a Unix time), or
// forever when there is none, unless revoked.
func (i *IdP) IssueOpaque(claims map[string]any) string {
	tok := randomString()
	o := &opaque{claims: claims}
	switch exp := claims["exp"].(type) {
	case int64:
		o.expires = time.Unix(exp, 0)
	case int:
		o.expires = time.Unix(int64(exp), 0)
	case float64:
		o.expires = time.Unix(int64(exp), 0)
	}
	i.mu.Lock()
	if i.opaque == nil {
		i.opaque = map[string]*opaque{}
	}
	i.opaque[tok] = o
	i.mu.Unlock()
	return tok
}

// RevokeOpaque makes an opaque token inactive.
func (i *IdP) RevokeOpaque(tok string) {
	i.mu.Lock()
	delete(i.opaque, tok)
	i.mu.Unlock()
}

// Introspections is the number of introspection requests answered.
func (i *IdP) Introspections() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.introspections
}

// SetIntrospectionDown makes the introspection endpoint answer 503.
func (i *IdP) SetIntrospectionDown(down bool) {
	i.mu.Lock()
	i.introDown = down
	i.mu.Unlock()
}

func (i *IdP) introspect(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "bad form")
		return
	}
	clientID, secret, basic := r.BasicAuth()
	if basic {
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	c := i.client(clientID)
	if c == nil || subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) != 1 {
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	i.mu.Lock()
	i.introspections++
	down := i.introDown
	tok := r.PostForm.Get("token")
	o := i.opaque[tok]
	if g := i.tokens[tok]; o == nil && g != nil {
		o = &opaque{claims: i.grantClaims(g), expires: g.expires}
	}
	i.mu.Unlock()
	if down {
		tokenError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the introspection endpoint is down")
		return
	}
	if o == nil || (!o.expires.IsZero() && !i.cfg.Now().Before(o.expires)) {
		writeJSON(w, http.StatusOK, map[string]bool{"active": false})
		return
	}
	answer := map[string]any{"active": true, "token_type": "Bearer"}
	for k, v := range o.claims {
		answer[k] = v
	}
	b, err := json.Marshal(answer)
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error", "encoding failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}

// grantClaims are the introspection answer for an access token a grant
// issued: who signed in, how and when, through which client, for which
// APIs and with which scope. Callers hold i.mu.
func (i *IdP) grantClaims(g *grant) map[string]any {
	var aud any = g.client
	switch len(g.resources) {
	case 0:
	case 1:
		aud = g.resources[0]
	default:
		aud = g.resources
	}
	c := map[string]any{"iss": i.cfg.Issuer, "sub": g.user.Username, "username": g.user.Username, "client_id": g.client,
		"aud": aud, "exp": g.expires.Unix(), "iat": g.expires.Add(-tokenTTL).Unix(), "email": g.user.Email,
		"groups": g.user.Groups}
	if g.scope != "" {
		c["scope"] = strings.Join(strings.Fields(g.scope), " ")
	}
	if !g.authTime.IsZero() {
		c["auth_time"] = g.authTime.Unix()
	}
	if g.acr != "" {
		c["acr"] = g.acr
	}
	if g.sid != "" {
		c["sid"] = g.sid
	}
	addClaims(c, g.user.Claims)
	return c
}
