package challenge

import (
	"context"
	"html/template"
	"time"
)

// HoneypotField is the hidden field of the honeypot. Its name is one
// form fillers like to fill in.
const HoneypotField = "website"

// HoneypotClass is the class of the element that holds the field, which
// the page's stylesheet must place out of sight (not display:none, which
// some bots look for).
const HoneypotClass = "hp"

// DefaultMinFillTime is the honeypot's least fill time when none is set.
const DefaultMinFillTime = 2 * time.Second

// MaxMinFillTime bounds a configured least fill time.
const MaxMinFillTime = time.Minute

// Honeypot refuses a form whose hidden field is filled in, or that was
// posted less than MinFillTime after it was shown.
type Honeypot struct {
	// MinFillTime is the least time between showing the form and
	// posting it; zero is DefaultMinFillTime.
	MinFillTime time.Duration
}

// Kind is "honeypot".
func (Honeypot) Kind() string { return "honeypot" }

// Widget is the hidden field, out of sight and out of the tab order,
// with a label a screen reader user would read as "leave this empty".
func (Honeypot) Widget() template.HTML {
	return template.HTML(`<div class="` + HoneypotClass + `" aria-hidden="true"><label>Leave this field empty<input name="` +
		HoneypotField + `" tabindex="-1" autocomplete="off"></label></div>`)
}

// Sources are none: the honeypot needs no script.
func (Honeypot) Sources() Sources { return Sources{} }

// Verify refuses a filled-in hidden field, then a form posted too soon.
func (h Honeypot) Verify(_ context.Context, in Input) error {
	if in.Form.Get(HoneypotField) != "" {
		return &Error{Reason: ReasonHoneypot}
	}
	min := h.MinFillTime
	if min <= 0 {
		min = DefaultMinFillTime
	}
	if in.Now.Sub(in.Shown) < min {
		return &Error{Reason: ReasonTooFast}
	}
	return nil
}
