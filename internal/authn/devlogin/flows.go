package devlogin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/authn/oidc"
)

// LoopbackOptions configure LoginLoopback.
type LoopbackOptions struct {
	// Port is the loopback port to listen on; 0 picks a free one. Use a
	// fixed port only for a provider that cannot allow any port.
	Port int
	// Show is given the authorization URL before the browser is opened,
	// so the person can open it by hand if the browser doesn't start.
	Show func(authURL string)
	// Open opens the URL in the system browser; nil opens nothing. Its
	// failure is not fatal: the URL has been shown.
	Open func(authURL string) error
}

// callbackPath is the redirect URI's path: register
// http://127.0.0.1/callback (any port) at the provider.
const callbackPath = "/callback"

var resultPage = template.Must(template.New("result").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>authz login</title>
<style>body{font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px;box-sizing:border-box}
div{max-width:420px}h1{font-size:20px;margin:0 0 8px}p{margin:0;color:#5b6475}</style></head>
<body><div><h1>{{.Title}}</h1><p>{{.Text}}</p></div></body></html>`))

type callback struct {
	code string
	err  error
}

// LoginLoopback signs in through the browser with the authorization code
// flow and PKCE, receiving the code on a loopback listener (RFC 8252
// sections 7.3 and 8.3: 127.0.0.1, never "localhost", which can resolve
// elsewhere). It returns when the provider redirects back, or ctx ends.
func (c *Client) LoginLoopback(ctx context.Context, o LoopbackOptions) (*Token, error) {
	if !c.SupportsLoopback() {
		return nil, errors.New("devlogin: the provider has no authorization endpoint; use the device flow")
	}
	if len(c.meta.CodeChallengeMethods) > 0 && !contains(c.meta.CodeChallengeMethods, "S256") {
		return nil, errors.New("devlogin: the provider does not support PKCE with S256")
	}
	if o.Port < 0 || o.Port > 65535 {
		return nil, fmt.Errorf("devlogin: port %d is out of range", o.Port)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(o.Port)))
	if err != nil {
		return nil, fmt.Errorf("devlogin: loopback listener: %w", err)
	}
	redirect := "http://" + ln.Addr().String() + callbackPath
	state, nonce, verifier := oidc.RandomToken(), oidc.RandomToken(), oidc.RandomToken()

	u, _ := url.Parse(c.meta.AuthorizationEndpoint) // New parsed it
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", redirect)
	q.Set("scope", strings.Join(c.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", oidc.Challenge(verifier))
	q.Set("code_challenge_method", "S256")
	for _, r := range c.cfg.Resources {
		q.Add("resource", r)
	}
	u.RawQuery = q.Encode()
	authURL := u.String()

	results := make(chan callback, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: c.callbackHandler(state, results)}
	go srv.Serve(ln)
	defer srv.Close()

	if o.Show != nil {
		o.Show(authURL)
	}
	if o.Open != nil {
		_ = o.Open(authURL)
	}
	var cb callback
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("devlogin: waiting for the browser: %w", ctx.Err())
	case cb = <-results:
	}
	if cb.err != nil {
		return nil, cb.err
	}
	tr, err := c.tokenRequest(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {cb.code},
		"redirect_uri": {redirect}, "code_verifier": {verifier}})
	if err != nil {
		return nil, err
	}
	return c.token(ctx, tr, nonce, true)
}

// callbackHandler takes the first authorization response that carries the
// login's state. A response with another state (a forged or stale
// redirect) is refused and the login keeps waiting for the real one.
func (c *Client) callbackHandler(state string, results chan<- callback) http.Handler {
	var (
		mu        sync.Mutex
		delivered bool
	)
	page := func(w http.ResponseWriter, status int, title, text string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(status)
		_ = resultPage.Execute(w, map[string]string{"Title": title, "Text": text})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != callbackPath || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			page(w, http.StatusBadRequest, "Sign-in not accepted", "This response is not for the sign-in in progress.")
			return
		}
		// RFC 9207: the response names the provider that sent it, so a
		// code from another provider can't be passed off as this one's.
		iss, hasIss := q["iss"]
		if (hasIss && (len(iss) != 1 || iss[0] != c.cfg.Issuer)) || (!hasIss && c.meta.AuthorizationResponseIssParameterSupported) {
			page(w, http.StatusBadRequest, "Sign-in not accepted", "This response is from another provider.")
			return
		}
		var cb callback
		switch {
		case q.Get("error") != "":
			cb.err = &Error{Code: clip(q.Get("error"), 64), Description: clip(q.Get("error_description"), 200)}
		case q.Get("code") == "" || len(q.Get("code")) > 4096:
			cb.err = errors.New("devlogin: the authorization response has no usable code")
		default:
			cb.code = q.Get("code")
		}
		mu.Lock()
		first := !delivered
		delivered = true
		mu.Unlock()
		if !first {
			page(w, http.StatusConflict, "Already answered", "This sign-in has already been answered.")
			return
		}
		results <- cb
		if cb.err != nil {
			page(w, http.StatusOK, "Sign-in failed", "Go back to your terminal for the reason.")
			return
		}
		page(w, http.StatusOK, "Signed in", "You can close this window and go back to your terminal.")
	})
}

// DeviceCode is what the person must see to approve a device login.
type DeviceCode struct {
	UserCode        string
	VerificationURI string
	// VerificationURIComplete carries the code, when the provider
	// gives one, for a link or a QR code.
	VerificationURIComplete string
	ExpiresIn               time.Duration
}

type deviceResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURL         string `json:"verification_url"` // an older draft's name, still sent by some
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
	Error                   string `json:"error"`
	ErrorDesc               string `json:"error_description"`
}

// Device flow polling (RFC 8628 section 3.5).
const (
	defaultInterval = 5 * time.Second
	slowDownStep    = 5 * time.Second
	maxInterval     = time.Minute
)

// LoginDevice signs in with the device authorization grant: show is given
// the code to enter, then the token endpoint is polled at the provider's
// interval until the person approves, denies, or the code expires.
func (c *Client) LoginDevice(ctx context.Context, show func(DeviceCode)) (*Token, error) {
	if !c.SupportsDevice() {
		return nil, errors.New("devlogin: the provider has no device authorization endpoint; use the loopback flow")
	}
	form := url.Values{"scope": {strings.Join(c.cfg.Scopes, " ")}}
	for _, r := range c.cfg.Resources {
		form.Add("resource", r)
	}
	body, status, err := c.do(ctx, http.MethodPost, c.meta.DeviceAuthorizationEndpoint, form)
	if err != nil {
		return nil, fmt.Errorf("devlogin: device authorization: %w", err)
	}
	var dr deviceResponse
	if err := json.Unmarshal(body, &dr); err != nil {
		return nil, fmt.Errorf("devlogin: device authorization: status %d, undecodable answer", status)
	}
	if status != http.StatusOK || dr.Error != "" {
		if dr.Error == "" {
			return nil, fmt.Errorf("devlogin: device authorization: status %d", status)
		}
		return nil, &Error{Code: clip(dr.Error, 64), Description: clip(dr.ErrorDesc, 200), Status: status}
	}
	if dr.VerificationURI == "" {
		dr.VerificationURI = dr.VerificationURL
	}
	if dr.DeviceCode == "" || !printable(dr.DeviceCode) || dr.UserCode == "" || len(dr.UserCode) > 64 || !printable(dr.UserCode) {
		return nil, errors.New("devlogin: device authorization: no usable device_code or user_code")
	}
	// The person opens these, so they must be the provider's https pages.
	if err := requireHTTPS("verification_uri", dr.VerificationURI); err != nil {
		return nil, err
	}
	if dr.VerificationURIComplete != "" {
		if err := requireHTTPS("verification_uri_complete", dr.VerificationURIComplete); err != nil {
			return nil, err
		}
	}
	if dr.ExpiresIn <= 0 {
		return nil, errors.New("devlogin: device authorization: expires_in must be positive")
	}
	interval := defaultInterval
	if dr.Interval > 0 {
		interval = min(time.Duration(dr.Interval)*time.Second, maxInterval)
	}
	lifetime := time.Duration(dr.ExpiresIn) * time.Second
	deadline := c.cfg.Now().Add(lifetime)
	if show != nil {
		show(DeviceCode{UserCode: dr.UserCode, VerificationURI: dr.VerificationURI,
			VerificationURIComplete: dr.VerificationURIComplete, ExpiresIn: lifetime})
	}
	for {
		if err := c.cfg.Sleep(ctx, interval); err != nil {
			return nil, fmt.Errorf("devlogin: waiting for approval: %w", err)
		}
		if !c.cfg.Now().Before(deadline) {
			return nil, errors.New("devlogin: the code expired before it was approved; run authz login again")
		}
		tr, err := c.tokenRequest(ctx, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {dr.DeviceCode}})
		var oe *Error
		switch {
		case err == nil:
			return c.token(ctx, tr, "", true)
		case errors.As(err, &oe):
			switch oe.Code {
			case "authorization_pending":
				continue
			case "slow_down":
				// From now on, for every request (section 3.5).
				interval = min(interval+slowDownStep, maxInterval)
				continue
			case "access_denied":
				return nil, errors.New("devlogin: the sign-in was denied")
			case "expired_token":
				return nil, errors.New("devlogin: the code expired before it was approved; run authz login again")
			}
			return nil, err
		case ctx.Err() != nil:
			return nil, err
		}
		// No answer at all (a network error or an unreadable one): back
		// off, as section 3.5 asks, and try again until the code expires.
		interval = min(interval*2, maxInterval)
	}
}
