package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Pushed authorization requests (RFC 9126): instead of putting the
// authorization request in the browser's URL, the relying party posts it
// to the provider's pushed_authorization_request_endpoint with its client
// authentication, and sends the browser only the client id and the
// request_uri the provider answered with. The request can't be read or
// changed in the browser, and the provider knows which client made it
// before it shows a sign-in page.
//
// Config.PAR says when a request is pushed:
//
//   - auto (the default): when the discovery document says
//     require_pushed_authorization_requests;
//   - always: for every login, and discovery fails when the provider
//     publishes no pushed_authorization_request_endpoint (for a provider
//     that requires PAR of this client alone, which discovery can't show);
//   - never: no login is pushed, and discovery fails when the provider
//     requires it.
//
// Config.PARFallback says what a login does when a push gets no answer
// (the endpoint is unreachable, or answers 429 or 5xx): refuse (the
// default) fails the login with ReasonPAR; redirect sends the request
// through the browser instead, which is only possible while the provider
// does not require PAR. A push the provider refuses (400, 401) is never
// retried through the browser: it would be refused there too, or get past
// a check it should not.

// Values of Config.PAR.
const (
	PARAuto   = "auto"
	PARAlways = "always"
	PARNever  = "never"
)

// Values of Config.PARFallback.
const (
	PARFallbackRefuse   = "refuse"
	PARFallbackRedirect = "redirect"
)

// ReasonPAR is a pushed authorization request that failed.
const ReasonPAR = "par_failed"

// MaxRequestURIBytes bounds the request_uri a provider may answer with; it
// goes back to the provider in the browser's URL. Real ones are a URN with
// a random part of a few dozen bytes.
const MaxRequestURIBytes = 1024

// checkPAR validates the PAR settings of cfg.
func checkPAR(cfg *Config) error {
	switch cfg.PAR {
	case "":
		cfg.PAR = PARAuto
	case PARAuto, PARAlways, PARNever:
	default:
		return fmt.Errorf("par %q is not one of auto, always, never", cfg.PAR)
	}
	switch cfg.PARFallback {
	case "":
		cfg.PARFallback = PARFallbackRefuse
	case PARFallbackRefuse, PARFallbackRedirect:
	default:
		return fmt.Errorf("par_fallback %q is not one of refuse, redirect", cfg.PARFallback)
	}
	if cfg.PAR == PARNever && cfg.PARFallback != PARFallbackRefuse {
		return errors.New("par_fallback is only used when requests are pushed, not with par \"never\"")
	}
	return nil
}

// checkPARMetadata refuses a discovery document that can't serve the PAR
// settings: a provider that requires PAR without an endpoint, a provider
// that requires it of a relying party set never to push, or a relying
// party set always to push to a provider without the endpoint.
func checkPARMetadata(cfg *Config, m *Metadata) error {
	if m.PAREndpoint != "" {
		if err := requireHTTPS("pushed_authorization_request_endpoint", m.PAREndpoint); err != nil {
			return err
		}
	}
	switch {
	case m.RequirePAR && m.PAREndpoint == "":
		return errors.New("provider requires pushed authorization requests but publishes no pushed_authorization_request_endpoint")
	case m.RequirePAR && cfg.PAR == PARNever:
		return errors.New(`provider requires pushed authorization requests (require_pushed_authorization_requests) and par is "never"`)
	case cfg.PAR == PARAlways && m.PAREndpoint == "":
		return errors.New(`par is "always" but the provider publishes no pushed_authorization_request_endpoint`)
	}
	return nil
}

// AuthRequest is an authorization request ready for the browser.
type AuthRequest struct {
	// URL is where the browser goes: the authorization endpoint with the
	// whole request, or, when Pushed, only client_id and request_uri.
	URL    string
	Pushed bool
	// Fallback is the push failure a login went past with par_fallback
	// "redirect"; nil when there was none. Callers log it.
	Fallback error
}

// parError is a push that failed; unavailable says the provider gave no
// answer (transport error, 429, 5xx) rather than a refusal.
type parError struct {
	unavailable bool
	err         error
}

func (e *parError) Error() string { return e.err.Error() }
func (e *parError) Unwrap() error { return e.err }

// AuthorizationRequest builds the authorization request for a login and,
// when the provider requires it or Config.PAR says so, pushes it first
// (RFC 9126). Every failure is an *Error with ReasonDiscovery or ReasonPAR,
// except an AuthOptions.RedirectURL that is not an absolute https URL.
func (p *Provider) AuthorizationRequest(ctx context.Context, state, nonce, verifier string, o AuthOptions) (*AuthRequest, error) {
	if o.RedirectURL != "" {
		if err := requireHTTPS("redirect URL", o.RedirectURL); err != nil {
			return nil, err
		}
	}
	m, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(m.AuthorizationEndpoint)
	if err != nil {
		return nil, fail(ReasonDiscovery, "authorization_endpoint: %v", err)
	}
	params := p.authParams(state, nonce, verifier, o)
	out := &AuthRequest{}
	if m.RequirePAR || p.cfg.PAR == PARAlways {
		uri, err := p.pushAuthorization(ctx, m, params)
		if err == nil {
			q := u.Query()
			q.Set("client_id", p.cfg.ClientID)
			q.Set("request_uri", uri)
			u.RawQuery = q.Encode()
			out.URL, out.Pushed = u.String(), true
			return out, nil
		}
		var pe *parError
		if m.RequirePAR || p.cfg.PARFallback != PARFallbackRedirect || !errors.As(err, &pe) || !pe.unavailable {
			return nil, fail(ReasonPAR, "%v", err)
		}
		out.Fallback = fail(ReasonPAR, "%v", err)
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	out.URL = u.String()
	return out, nil
}

// authParams are the parameters of an authorization request.
func (p *Provider) authParams(state, nonce, verifier string, o AuthOptions) url.Values {
	redirectURL := p.cfg.RedirectURL
	if o.RedirectURL != "" {
		redirectURL = o.RedirectURL
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {redirectURL},
		"scope":                 {strings.Join(p.cfg.Scopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {Challenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	if o.MaxAge >= 0 {
		q.Set("max_age", strconv.FormatInt(o.MaxAge, 10))
	}
	if len(o.ACRValues) > 0 {
		q.Set("acr_values", strings.Join(o.ACRValues, " "))
	}
	return q
}

type parResponse struct {
	RequestURI string          `json:"request_uri"`
	ExpiresIn  json.RawMessage `json:"expires_in"`
	Error      string          `json:"error"`
}

// pushAuthorization posts params to the pushed authorization request
// endpoint with the client's authentication (RFC 9126 section 2) and
// returns the request_uri of its answer.
func (p *Provider) pushAuthorization(ctx context.Context, m *Metadata, params url.Values) (string, error) {
	form := make(url.Values, len(params)+3)
	for k, v := range params {
		form[k] = append([]string(nil), v...)
	}
	body, status, err := p.clientPost(ctx, m.PAREndpoint, form)
	if err != nil {
		var oe *Error
		if errors.As(err, &oe) {
			return "", err // the client assertion could not be made
		}
		return "", &parError{unavailable: true, err: fmt.Errorf("POST %s: %v", redact(m.PAREndpoint), err)}
	}
	var pr parResponse
	decodeErr := json.Unmarshal(body, &pr)
	// Section 2.2: 201 Created. Some providers answer 200, which says the
	// same thing.
	if status != http.StatusCreated && status != http.StatusOK {
		unavailable := status == http.StatusTooManyRequests || status >= 500
		if decodeErr != nil || pr.Error == "" {
			return "", &parError{unavailable: unavailable, err: fmt.Errorf("status %d", status)}
		}
		return "", &parError{unavailable: unavailable, err: fmt.Errorf("status %d, error %q", status, printable(pr.Error, 64))}
	}
	if decodeErr != nil {
		return "", fmt.Errorf("status %d, undecodable body", status)
	}
	if pr.RequestURI == "" || len(pr.RequestURI) > MaxRequestURIBytes || !isPrintableASCII(pr.RequestURI) {
		return "", fmt.Errorf("request_uri must be 1-%d printable ASCII characters", MaxRequestURIBytes)
	}
	// expires_in is required: a positive number of seconds.
	n, err := strconv.ParseInt(string(pr.ExpiresIn), 10, 64)
	if err != nil || n <= 0 {
		return "", errors.New("expires_in must be a positive integer")
	}
	return pr.RequestURI, nil
}
