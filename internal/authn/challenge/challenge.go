// Package challenge tells people from bots on hosted forms that anyone
// can post, such as registration. A Challenge puts a widget on the form
// and checks what the form posts back. Two kinds come with it:
//
//   - Honeypot, which needs no script and no third party: the form
//     carries a field people never see and so leave empty, and a form
//     posted sooner after it was shown than a person could fill it in is
//     refused. Every registration form carries it.
//   - SiteVerify, a third-party challenge that answers through the
//     siteverify protocol Cloudflare Turnstile, hCaptcha and Google
//     reCAPTCHA share: the page loads the provider's script, which puts
//     a token in the form, and the server asks the provider whether the
//     token is good with its secret key.
//
// Anything else that implements Challenge plugs in the same way.
package challenge

import (
	"context"
	"errors"
	"html/template"
	"net/url"
	"time"
)

// Reasons a challenge refuses a form, in Error.Reason.
const (
	// ReasonHoneypot is a form whose hidden field was filled in.
	ReasonHoneypot = "challenge_honeypot"
	// ReasonTooFast is a form posted sooner after it was shown than
	// the challenge's least fill time.
	ReasonTooFast = "challenge_too_fast"
	// ReasonMissing is a form without the challenge's answer.
	ReasonMissing = "challenge_missing"
	// ReasonRejected is an answer the challenge's provider refused.
	ReasonRejected = "challenge_rejected"
	// ReasonUnavailable is a provider that could not be asked: the
	// form is refused, since a check that cannot run must not pass.
	ReasonUnavailable = "challenge_unavailable"
)

// Error is a form a challenge refused; Reason is one of the Reason
// constants, and Err, when set, says more for the log.
type Error struct {
	Reason string
	Err    error
}

func (e *Error) Error() string {
	if e.Err == nil {
		return "challenge: " + e.Reason
	}
	return "challenge: " + e.Reason + ": " + e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

// ReasonOf is the Reason of err when it is an *Error, and "" otherwise.
func ReasonOf(err error) string {
	var ce *Error
	if errors.As(err, &ce) {
		return ce.Reason
	}
	return ""
}

// Sources are the origins a page that carries a challenge's widget must
// let the browser load from, by Content-Security-Policy directive.
type Sources struct {
	Script, Frame, Style, Connect []string
}

// Input is what a challenge checks: the posted form, when the form was
// shown (from state the server sealed when it showed it), the time now,
// the client's address and the host the form was served on.
type Input struct {
	Form     url.Values
	Shown    time.Time
	Now      time.Time
	RemoteIP string
	Host     string
}

// Challenge is one check on a hosted form.
type Challenge interface {
	// Kind names the challenge in configuration, logs and audit records.
	Kind() string
	// Widget is the HTML the form carries for the challenge.
	Widget() template.HTML
	// Sources are what the page must allow for the widget.
	Sources() Sources
	// Verify checks a posted form, returning an *Error when the
	// challenge refuses it.
	Verify(ctx context.Context, in Input) error
}
