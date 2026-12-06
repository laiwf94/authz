package fakeidp

import (
	"net/http"
	"net/url"
	"time"
)

// Pushed authorization requests (RFC 9126). A client posts its
// authorization request to /par with its client authentication and gets a
// request_uri that stands for it at /authorize for a minute. The request
// is checked when pushed and again when used; a request_uri works for one
// sign-in and only for the client that pushed it. With RequirePAR (or
// SetRequirePAR) the discovery document says
// require_pushed_authorization_requests and /authorize refuses any request
// that was not pushed.

// PARLifetime is how long a request_uri stands for its request.
const PARLifetime = time.Minute

// RequestURIPrefix starts every request_uri the IdP issues (RFC 9126
// section 2.2).
const RequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

// Reasons /authorize gives for a request_uri it does not take.
const (
	ReasonRequestURIUnknown = "request_uri is invalid, expired or used"
	ReasonRequestURIClient  = "request_uri was pushed by another client"
	ReasonPARRequired       = "pushed authorization requests are required"
)

type pushedRequest struct {
	client  string
	params  url.Values
	expires time.Time
}

// clientAuthParams are the client authentication parameters of a pushed
// request, which are not part of the authorization request it stands for.
var clientAuthParams = []string{"client_secret", "client_assertion", "client_assertion_type"}

// SetRequirePAR makes the IdP require pushed authorization requests (true)
// or take requests in the browser's URL as well (false).
func (i *IdP) SetRequirePAR(require bool) {
	i.mu.Lock()
	i.requirePAR = require
	i.mu.Unlock()
}

// SetPAREndpointDown makes /par answer 503 (down true) or work again.
func (i *IdP) SetPAREndpointDown(down bool) {
	i.mu.Lock()
	i.parDown = down
	i.mu.Unlock()
}

// PushedRequests is how many requests /par accepted.
func (i *IdP) PushedRequests() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.pushes
}

func (i *IdP) parRequired() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.requirePAR
}

func (i *IdP) par(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "bad form")
		return
	}
	clientID, ok := i.clientAuth(r)
	if !ok {
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	i.mu.Lock()
	down := i.parDown
	i.mu.Unlock()
	if down {
		tokenError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the pushed authorization request endpoint is down")
		return
	}
	f := r.PostForm
	// Section 2.1: a pushed request can't name another pushed request,
	// and its client_id is the client that authenticated.
	if f.Has("request_uri") {
		tokenError(w, http.StatusBadRequest, "invalid_request", "request_uri must not be pushed")
		return
	}
	if f.Get("client_id") != clientID {
		tokenError(w, http.StatusBadRequest, "invalid_request", "client_id does not match the authenticated client")
		return
	}
	params := make(url.Values, len(f))
	for k, v := range f {
		params[k] = append([]string(nil), v...)
	}
	for _, k := range clientAuthParams {
		delete(params, k)
	}
	if msg, status := i.checkAuthorize(params); status != 0 {
		tokenError(w, http.StatusBadRequest, "invalid_request", msg)
		return
	}
	uri := RequestURIPrefix + randomString()
	now := i.cfg.Now()
	i.mu.Lock()
	for k, p := range i.pushed {
		if !now.Before(p.expires) {
			delete(i.pushed, k)
		}
	}
	i.pushed[uri] = &pushedRequest{client: clientID, params: params, expires: now.Add(PARLifetime)}
	i.pushes++
	i.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"request_uri": uri, "expires_in": int(PARLifetime.Seconds())})
}

// authorizeRequest resolves the request at /authorize: the pushed request
// a request_uri stands for, or the parameters themselves when the IdP
// takes requests that were not pushed. pushed says it was a request_uri.
// Parameters sent beside a request_uri are ignored (section 4).
func (i *IdP) authorizeRequest(q url.Values) (params url.Values, pushed bool, msg string) {
	if !q.Has("request_uri") {
		if i.parRequired() {
			return nil, false, ReasonPARRequired
		}
		return q, false, ""
	}
	now := i.cfg.Now()
	i.mu.Lock()
	p := i.pushed[q.Get("request_uri")]
	i.mu.Unlock()
	switch {
	case p == nil || !now.Before(p.expires):
		return nil, true, ReasonRequestURIUnknown
	case p.client != q.Get("client_id"):
		return nil, true, ReasonRequestURIClient
	}
	return p.params, true, ""
}

// usePushed ends a request_uri at the sign-in it was used for. It says
// false when another sign-in used it first.
func (i *IdP) usePushed(uri string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.pushed[uri] == nil {
		return false
	}
	delete(i.pushed, uri)
	return true
}
