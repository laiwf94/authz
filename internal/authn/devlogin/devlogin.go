// Package devlogin signs a developer in from the command line and keeps the
// tokens for later commands: "authz login". It is an OAuth 2.0 public (or
// confidential) native client following RFC 8252, with two flows:
//
//   - the loopback flow: the authorization code flow with PKCE (RFC 7636)
//     through the system browser, redirected to http://127.0.0.1:PORT on a
//     port the client picks (RFC 8252 section 7.3), with state, nonce and
//     the RFC 9207 iss parameter checked;
//   - the device flow (RFC 8628): the person enters a short code on another
//     device while the client polls, slowing down when told to.
//
// Either way the ID token is verified against the provider's keys (iss,
// aud, azp, exp, iat, nonce, at_hash), the access token can be renewed with
// the refresh token (Refresh), and logging out revokes both at the
// provider (RFC 7009) when it has a revocation endpoint. Tokens are kept in
// the operating system's keychain where there is one and in a file only the
// user can read otherwise (store.go, keychain.go).
package devlogin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/platform/jose"
)

// Limits and defaults.
const (
	maxResponseBytes = 1 << 20
	requestTimeout   = 10 * time.Second
	skew             = 2 * time.Minute
	// DefaultScope asks for an ID token and a refresh token.
	DefaultScope = "openid offline_access"
)

// Config describes the provider and the client registered there.
type Config struct {
	// Issuer is the provider's issuer URL; discovery is at
	// {Issuer}/.well-known/openid-configuration.
	Issuer   string
	ClientID string
	// ClientSecret is empty for a public client, which native clients
	// usually are (RFC 8252 section 8.4); otherwise it is sent with HTTP
	// Basic authentication.
	ClientSecret string
	// Scopes default to DefaultScope; "openid" is required.
	Scopes []string
	// Resources are RFC 8707 resource indicators: the APIs the access
	// token is for.
	Resources  []string
	HTTPClient *http.Client
	Now        func() time.Time
	// Sleep waits between device flow polls; nil waits on a timer.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Metadata is what the client reads from the discovery document.
type Metadata struct {
	Issuer                      string   `json:"issuer"`
	AuthorizationEndpoint       string   `json:"authorization_endpoint"`
	TokenEndpoint               string   `json:"token_endpoint"`
	JWKSURI                     string   `json:"jwks_uri"`
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint"`
	RevocationEndpoint          string   `json:"revocation_endpoint"`
	CodeChallengeMethods        []string `json:"code_challenge_methods_supported"`
	// AuthorizationResponseIssParameterSupported is RFC 9207's: the
	// provider names itself in every authorization response, and a
	// response without iss is then refused.
	AuthorizationResponseIssParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
}

// Client talks to one provider.
type Client struct {
	cfg  Config
	meta *Metadata

	mu   sync.Mutex
	keys *jose.KeySet
}

// Token is a login as stored: the tokens, and what is needed to renew them
// without asking for the provider again.
type Token struct {
	Issuer    string   `json:"issuer"`
	ClientID  string   `json:"client_id"`
	Scopes    []string `json:"scopes,omitempty"`
	Resources []string `json:"resources,omitempty"`
	// ClientSecretEnv names the environment variable holding a
	// confidential client's secret; the secret itself is never stored.
	ClientSecretEnv string `json:"client_secret_env,omitempty"`
	// CAFile is a PEM file of extra roots to trust for the provider.
	CAFile string `json:"ca_file,omitempty"`

	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	Expiry       time.Time `json:"expiry,omitzero"`
	// Scope is the scope granted, when the provider said.
	Scope string `json:"scope,omitempty"`
	// Subject and Email are from the verified ID token.
	Subject string `json:"subject,omitempty"`
	Email   string `json:"email,omitempty"`
}

// Valid says whether the access token is still good for at least margin.
// A token without an expiry is taken as valid.
func (t *Token) Valid(now time.Time, margin time.Duration) bool {
	return t.AccessToken != "" && (t.Expiry.IsZero() || now.Add(margin).Before(t.Expiry))
}

// Error is an OAuth error answer (RFC 6749 section 5.2, RFC 8628 section
// 3.5) or an error redirected back from the authorization endpoint.
type Error struct {
	Code        string
	Description string
	Status      int
}

func (e *Error) Error() string {
	s := "devlogin: provider answered " + e.Code
	if e.Description != "" {
		s += ": " + e.Description
	}
	return s
}

// ErrRefreshRefused is a refresh the provider answered with invalid_grant:
// the login has ended there (revoked, expired, or the token was rotated by
// another process) and the user must sign in again.
var ErrRefreshRefused = errors.New("devlogin: the provider refused the refresh token; run authz login again")

// New checks cfg and reads the provider's discovery document.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if err := requireHTTPS("issuer", cfg.Issuer); err != nil {
		return nil, err
	}
	if cfg.ClientID == "" {
		return nil, errors.New("devlogin: a client id is required")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = strings.Fields(DefaultScope)
	}
	if !contains(cfg.Scopes, "openid") {
		return nil, errors.New(`devlogin: scopes must include "openid"`)
	}
	for _, s := range cfg.Scopes {
		if strings.ContainsAny(s, " \"\\") || !printable(s) {
			return nil, fmt.Errorf("devlogin: invalid scope %q", s)
		}
	}
	for _, r := range cfg.Resources {
		// RFC 8707 section 2: an absolute URI without a fragment.
		u, err := url.Parse(r)
		if err != nil || !u.IsAbs() || u.Fragment != "" {
			return nil, fmt.Errorf("devlogin: resource %q must be an absolute URI without a fragment", r)
		}
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = oidc.NewHTTPClient(nil)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleep
	}
	c := &Client{cfg: cfg}
	body, status, err := c.do(ctx, http.MethodGet, strings.TrimSuffix(cfg.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, fmt.Errorf("devlogin: discovery: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("devlogin: discovery: status %d", status)
	}
	var m Metadata
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("devlogin: discovery: %v", err)
	}
	// Discovery section 4.3: the document must name the issuer asked for.
	if m.Issuer != cfg.Issuer {
		return nil, fmt.Errorf("devlogin: discovery: issuer %q does not match %q", m.Issuer, cfg.Issuer)
	}
	for field, v := range map[string]string{"token_endpoint": m.TokenEndpoint, "jwks_uri": m.JWKSURI} {
		if err := requireHTTPS(field, v); err != nil {
			return nil, err
		}
	}
	for field, v := range map[string]string{"authorization_endpoint": m.AuthorizationEndpoint,
		"device_authorization_endpoint": m.DeviceAuthorizationEndpoint, "revocation_endpoint": m.RevocationEndpoint} {
		if v != "" {
			if err := requireHTTPS(field, v); err != nil {
				return nil, err
			}
		}
	}
	if m.AuthorizationEndpoint == "" && m.DeviceAuthorizationEndpoint == "" {
		return nil, errors.New("devlogin: the provider has neither an authorization nor a device authorization endpoint")
	}
	c.meta = &m
	return c, nil
}

// Metadata returns the provider's discovery document.
func (c *Client) Metadata() Metadata { return *c.meta }

// SupportsDevice says whether the provider offers the device flow.
func (c *Client) SupportsDevice() bool { return c.meta.DeviceAuthorizationEndpoint != "" }

// SupportsLoopback says whether the provider offers the loopback flow.
func (c *Client) SupportsLoopback() bool { return c.meta.AuthorizationEndpoint != "" }

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// do sends one request with a time limit and returns the bounded body.
func (c *Client) do(ctx context.Context, method, endpoint string, form url.Values) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var body io.Reader
	if form != nil {
		if c.cfg.ClientSecret == "" {
			// A public client identifies itself in the body.
			form.Set("client_id", c.cfg.ClientID)
		}
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if c.cfg.ClientSecret != "" {
			// RFC 6749 section 2.3.1: form-encode both parts first.
			req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))
		}
	}
	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(b) > maxResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("response larger than %d bytes", maxResponseBytes)
	}
	return b, resp.StatusCode, nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// tokenRequest posts a grant to the token endpoint. An OAuth error answer
// is returned as *Error.
func (c *Client) tokenRequest(ctx context.Context, form url.Values) (*tokenResponse, error) {
	for _, r := range c.cfg.Resources {
		form.Add("resource", r)
	}
	body, status, err := c.do(ctx, http.MethodPost, c.meta.TokenEndpoint, form)
	if err != nil {
		return nil, fmt.Errorf("devlogin: token endpoint: %w", err)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("devlogin: token endpoint: status %d, undecodable answer", status)
	}
	if status != http.StatusOK || tr.Error != "" {
		if tr.Error == "" {
			return nil, fmt.Errorf("devlogin: token endpoint: status %d", status)
		}
		return nil, &Error{Code: clip(tr.Error, 64), Description: clip(tr.ErrorDesc, 200), Status: status}
	}
	if tr.AccessToken == "" || !printable(tr.AccessToken) {
		return nil, errors.New("devlogin: token endpoint: no usable access_token")
	}
	if !strings.EqualFold(tr.TokenType, "Bearer") {
		return nil, fmt.Errorf("devlogin: token endpoint: token_type %q is not Bearer", clip(tr.TokenType, 32))
	}
	if tr.ExpiresIn < 0 {
		return nil, errors.New("devlogin: token endpoint: negative expires_in")
	}
	if tr.RefreshToken != "" && !printable(tr.RefreshToken) {
		return nil, errors.New("devlogin: token endpoint: unusable refresh_token")
	}
	return &tr, nil
}

// token turns a token response into a Token, verifying its ID token. A
// login (nonce set, or a device grant) must carry an ID token; a refresh
// may leave it out.
func (c *Client) token(ctx context.Context, tr *tokenResponse, nonce string, needID bool) (*Token, error) {
	t := &Token{Issuer: c.cfg.Issuer, ClientID: c.cfg.ClientID, Scopes: c.cfg.Scopes, Resources: c.cfg.Resources,
		AccessToken: tr.AccessToken, TokenType: "Bearer", RefreshToken: tr.RefreshToken, IDToken: tr.IDToken, Scope: tr.Scope}
	if tr.ExpiresIn > 0 {
		t.Expiry = c.cfg.Now().Add(time.Duration(tr.ExpiresIn) * time.Second)
	}
	if tr.IDToken == "" {
		if needID {
			return nil, errors.New("devlogin: the token response has no id_token")
		}
		return t, nil
	}
	claims, err := c.verifyIDToken(ctx, tr.IDToken, nonce, tr.AccessToken)
	if err != nil {
		return nil, err
	}
	t.Subject, t.Email = claims.Subject, claims.String("email")
	return t, nil
}

// verifyIDToken checks an ID token the token endpoint returned (Core
// section 3.1.3.7): its signature with the provider's keys, its claims,
// the nonce of the login (none for a device grant or a refresh) and
// at_hash when present.
func (c *Client) verifyIDToken(ctx context.Context, raw, nonce, accessToken string) (*jose.Claims, error) {
	tok, err := jose.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("devlogin: id_token: %w", err)
	}
	key, err := c.key(ctx, tok.Header.Kid, tok.Header.Alg)
	if err != nil {
		return nil, err
	}
	if err := tok.Verify(key, jose.SupportedAlgorithms); err != nil {
		return nil, fmt.Errorf("devlogin: id_token: %w", err)
	}
	claims, err := jose.ParseClaims(tok.Payload)
	if err != nil {
		return nil, fmt.Errorf("devlogin: id_token: %w", err)
	}
	if err := claims.Validate(jose.Expect{Issuer: c.cfg.Issuer, Audience: c.cfg.ClientID, Now: c.cfg.Now(), Skew: skew}); err != nil {
		return nil, fmt.Errorf("devlogin: id_token: %w", err)
	}
	if claims.Subject == "" {
		return nil, errors.New("devlogin: id_token: no sub")
	}
	if nonce != "" && claims.Nonce != nonce {
		return nil, errors.New("devlogin: id_token: nonce does not match the login")
	}
	if claims.AccessTokenHash != "" && claims.AccessTokenHash != oidc.AccessTokenHash(tok.Header.Alg, accessToken) {
		return nil, errors.New("devlogin: id_token: at_hash does not match the access token")
	}
	return claims, nil
}

// key finds the signing key for kid, fetching the key set once more when
// kid is unknown (the provider may have rotated).
func (c *Client) key(ctx context.Context, kid, alg string) (jose.Key, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		if c.keys == nil || attempt == 1 {
			body, status, err := c.do(ctx, http.MethodGet, c.meta.JWKSURI, nil)
			if err == nil && status != http.StatusOK {
				err = fmt.Errorf("status %d", status)
			}
			if err != nil {
				return jose.Key{}, fmt.Errorf("devlogin: jwks: %w", err)
			}
			set, err := jose.ParseKeySet(body)
			if err != nil {
				return jose.Key{}, fmt.Errorf("devlogin: jwks: %w", err)
			}
			c.keys = set
		}
		var fits []jose.Key
		for _, k := range c.keys.Keys {
			if (kid == "" || k.ID == kid) && k.Fits(alg) {
				fits = append(fits, k)
			}
		}
		// Without a kid, only an unambiguous key will do.
		if len(fits) == 1 || (kid != "" && len(fits) > 0) {
			return fits[0], nil
		}
	}
	return jose.Key{}, fmt.Errorf("devlogin: id_token: no key %q for %s", clip(kid, 64), clip(alg, 16))
}

// Refresh renews t with its refresh token. A provider that sends no new
// refresh token leaves the old one in use (RFC 6749 section 6); a new ID
// token must be for the same subject (Core section 12.2).
func (c *Client) Refresh(ctx context.Context, t *Token) (*Token, error) {
	if t.RefreshToken == "" {
		return nil, errors.New("devlogin: the login has no refresh token; run authz login again")
	}
	tr, err := c.tokenRequest(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {t.RefreshToken}})
	var oe *Error
	if errors.As(err, &oe) && oe.Code == "invalid_grant" {
		return nil, ErrRefreshRefused
	}
	if err != nil {
		return nil, err
	}
	nt, err := c.token(ctx, tr, "", false)
	if err != nil {
		return nil, err
	}
	if nt.IDToken != "" && t.Subject != "" && nt.Subject != t.Subject {
		return nil, errors.New("devlogin: the refreshed id_token is for another subject")
	}
	if nt.IDToken == "" {
		nt.IDToken, nt.Subject, nt.Email = t.IDToken, t.Subject, t.Email
	}
	if nt.RefreshToken == "" {
		nt.RefreshToken = t.RefreshToken
	}
	if nt.Scope == "" {
		nt.Scope = t.Scope
	}
	nt.ClientSecretEnv, nt.CAFile = t.ClientSecretEnv, t.CAFile
	return nt, nil
}

// Revoke ends t's refresh and access tokens at the provider (RFC 7009),
// refresh token first since it is the one that lasts. It reports false
// when the provider has no revocation endpoint.
func (c *Client) Revoke(ctx context.Context, t *Token) (bool, error) {
	if c.meta.RevocationEndpoint == "" {
		return false, nil
	}
	for _, tok := range []struct{ value, hint string }{{t.RefreshToken, "refresh_token"}, {t.AccessToken, "access_token"}} {
		if tok.value == "" {
			continue
		}
		body, status, err := c.do(ctx, http.MethodPost, c.meta.RevocationEndpoint,
			url.Values{"token": {tok.value}, "token_type_hint": {tok.hint}})
		if err != nil {
			return false, fmt.Errorf("devlogin: revocation: %w", err)
		}
		if status != http.StatusOK {
			var tr tokenResponse
			_ = json.Unmarshal(body, &tr)
			return false, fmt.Errorf("devlogin: revocation of the %s: status %d %s", strings.ReplaceAll(tok.hint, "_", " "), status, clip(tr.Error, 64))
		}
	}
	return true, nil
}

func requireHTTPS(field, u string) error {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.Fragment != "" {
		return fmt.Errorf("devlogin: %s %q must be an absolute https URL without user info or fragment", field, clip(u, 200))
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

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// clip makes a provider's string safe to print: printable ASCII, bounded.
func clip(s string, n int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < n; i++ {
		if s[i] >= 0x20 && s[i] <= 0x7e {
			b.WriteByte(s[i])
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}
