package challenge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// A Provider is a siteverify challenge's provider: its script, the class
// of the element the script fills in, the form field its token comes
// back in, where tokens are verified, and what its page needs allowed.
type Provider struct {
	Name          string
	ScriptURL     string
	WidgetClass   string
	ResponseField string
	VerifyURL     string
	Sources       Sources
}

// The providers SiteVerify knows, by name.
var Providers = map[string]Provider{
	"turnstile": {
		Name:          "turnstile",
		ScriptURL:     "https://challenges.cloudflare.com/turnstile/v0/api.js",
		WidgetClass:   "cf-turnstile",
		ResponseField: "cf-turnstile-response",
		VerifyURL:     "https://challenges.cloudflare.com/turnstile/v0/siteverify",
		Sources: Sources{Script: []string{"https://challenges.cloudflare.com"},
			Frame: []string{"https://challenges.cloudflare.com"}},
	},
	"hcaptcha": {
		Name:          "hcaptcha",
		ScriptURL:     "https://js.hcaptcha.com/1/api.js",
		WidgetClass:   "h-captcha",
		ResponseField: "h-captcha-response",
		VerifyURL:     "https://api.hcaptcha.com/siteverify",
		Sources: Sources{Script: []string{"https://hcaptcha.com", "https://*.hcaptcha.com"},
			Frame:   []string{"https://hcaptcha.com", "https://*.hcaptcha.com"},
			Style:   []string{"https://hcaptcha.com", "https://*.hcaptcha.com"},
			Connect: []string{"https://hcaptcha.com", "https://*.hcaptcha.com"}},
	},
	"recaptcha": {
		Name:          "recaptcha",
		ScriptURL:     "https://www.google.com/recaptcha/api.js",
		WidgetClass:   "g-recaptcha",
		ResponseField: "g-recaptcha-response",
		VerifyURL:     "https://www.google.com/recaptcha/api/siteverify",
		Sources: Sources{Script: []string{"https://www.google.com/recaptcha/", "https://www.gstatic.com/recaptcha/"},
			Frame: []string{"https://www.google.com/recaptcha/", "https://recaptcha.google.com/recaptcha/"}},
	},
}

// Limits of siteverify.
const (
	// DefaultTimeout bounds one verification when Timeout is zero.
	DefaultTimeout = 5 * time.Second
	// MaxTimeout bounds a configured timeout.
	MaxTimeout = 30 * time.Second
	// MaxTokenLen is the longest token passed on; the providers'
	// tokens are at most 2,048 characters.
	MaxTokenLen = 4096
	// maxAnswer bounds the provider's answer.
	maxAnswer = 64 << 10
)

// SiteVerify is a third-party challenge verified with the siteverify
// protocol.
type SiteVerify struct {
	Provider Provider
	SiteKey  string
	Secret   string
	// VerifyURL, when set, replaces the provider's.
	VerifyURL string
	// Client makes the verification calls; nil is a client with the
	// timeout and no redirects.
	Client  *http.Client
	Timeout time.Duration
}

// NewSiteVerify is a SiteVerify of the provider named name, or an error
// naming the providers there are.
func NewSiteVerify(name, siteKey, secret string) (*SiteVerify, error) {
	p, ok := Providers[name]
	if !ok {
		return nil, fmt.Errorf("challenge: unknown provider %q (turnstile, hcaptcha or recaptcha)", name)
	}
	if siteKey == "" || secret == "" {
		return nil, errors.New("challenge: a site key and a secret are required")
	}
	return &SiteVerify{Provider: p, SiteKey: siteKey, Secret: secret}, nil
}

// Kind is the provider's name.
func (s *SiteVerify) Kind() string { return s.Provider.Name }

// Widget loads the provider's script and leaves the element it fills in.
func (s *SiteVerify) Widget() template.HTML {
	esc := template.HTMLEscapeString
	return template.HTML(`<script src="` + esc(s.Provider.ScriptURL) + `" async defer></script><div class="` +
		esc(s.Provider.WidgetClass) + `" data-sitekey="` + esc(s.SiteKey) + `"></div>`)
}

// Sources are the provider's.
func (s *SiteVerify) Sources() Sources { return s.Provider.Sources }

// answer is a siteverify answer: the fields the providers share.
type answer struct {
	Success    bool     `json:"success"`
	Hostname   string   `json:"hostname"`
	ErrorCodes []string `json:"error-codes"`
}

// Verify asks the provider about the form's token. A missing or
// oversized token is ReasonMissing, a token the provider refuses or one
// it issued for another host ReasonRejected, and a provider that cannot
// be asked, or answers anything but a siteverify answer,
// ReasonUnavailable.
func (s *SiteVerify) Verify(ctx context.Context, in Input) error {
	tok := in.Form.Get(s.Provider.ResponseField)
	if tok == "" || len(tok) > MaxTokenLen {
		return &Error{Reason: ReasonMissing}
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	form := url.Values{"secret": {s.Secret}, "response": {tok}, "sitekey": {s.SiteKey}}
	if in.RemoteIP != "" {
		form.Set("remoteip", in.RemoteIP)
	}
	target := s.VerifyURL
	if target == "" {
		target = s.Provider.VerifyURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return &Error{Reason: ReasonUnavailable, Err: err}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	c := s.Client
	if c == nil {
		c = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := c.Do(req)
	if err != nil {
		return &Error{Reason: ReasonUnavailable, Err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return &Error{Reason: ReasonUnavailable, Err: err}
	}
	if resp.StatusCode != http.StatusOK {
		return &Error{Reason: ReasonUnavailable, Err: fmt.Errorf("siteverify answered %s", resp.Status)}
	}
	if len(body) > maxAnswer {
		return &Error{Reason: ReasonUnavailable, Err: errors.New("siteverify answer too large")}
	}
	var a answer
	if err := json.Unmarshal(body, &a); err != nil {
		return &Error{Reason: ReasonUnavailable, Err: fmt.Errorf("siteverify answer: %w", err)}
	}
	if !a.Success {
		return &Error{Reason: ReasonRejected, Err: fmt.Errorf("error codes %q", a.ErrorCodes)}
	}
	if a.Hostname != "" && in.Host != "" && !strings.EqualFold(a.Hostname, hostOnly(in.Host)) {
		return &Error{Reason: ReasonRejected, Err: fmt.Errorf("token issued for %q, not %q", a.Hostname, hostOnly(in.Host))}
	}
	return nil
}

// hostOnly is host without its port.
func hostOnly(host string) string {
	if u, err := url.Parse("//" + host); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return host
}
