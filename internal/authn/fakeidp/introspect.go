package fakeidp

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// Token introspection (RFC 7662) for opaque access tokens the test or
// demo issues with IssueOpaque. The endpoint is POST /introspect; it is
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
	o := i.opaque[r.PostForm.Get("token")]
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
