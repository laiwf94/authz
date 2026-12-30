package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/challenge"
	"github.com/laiwf94/authz/internal/authn/directory"
)

// Registration lets people make their own account in the directory on
// the hosted pages, from a password provider's sign-in form
// (docs/DIRECTORY.md, "Registration"). Its presence turns it on.
type Registration struct {
	// Email and DisplayName say whether the form asks for an email
	// address and a full name: "required", "optional" or "off". Email
	// is "required" by default and DisplayName "optional".
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	// Fields are the custom attributes the form asks for, each a user
	// attribute of the tenant's schema (or a free-form string attribute
	// where the tenant has no schema).
	Fields []RegistrationField `json:"fields"`
	// Consents are the documents a new user is asked to accept, such as
	// terms of service; each acceptance is recorded with its version.
	Consents []ConsentTerm `json:"consents"`
	// MinFillTime is the least time between showing the form and posting
	// it, the honeypot's (challenge.DefaultMinFillTime when zero).
	MinFillTime Duration `json:"min_fill_time"`
	// Challenge, when set, adds a third-party bot check to the form.
	Challenge *Challenge `json:"challenge"`
}

// RegistrationField is one custom attribute on the registration form.
type RegistrationField struct {
	// Attribute is the user attribute the field sets.
	Attribute string `json:"attribute"`
	// Label is what the form shows; the attribute's name by default.
	Label string `json:"label"`
	// Required fields must be filled in, whether or not the schema
	// requires the attribute.
	Required bool `json:"required"`
}

// ConsentTerm is a document a new user accepts at registration.
type ConsentTerm struct {
	// ID names the document ("terms") and Version the version shown
	// ("2026-12"); the user's record keeps both.
	ID      string `json:"id"`
	Version string `json:"version"`
	// Label is the checkbox's text, such as "I accept the terms of
	// service"; URL, when set, is where the document is.
	Label string `json:"label"`
	URL   string `json:"url"`
	// Required terms must be accepted to register; others are offered.
	Required bool `json:"required"`
}

// Challenge is a third-party bot check: Type is "turnstile", "hcaptcha"
// or "recaptcha", with the site key, the secret from an environment
// variable or a file, and optionally another verify URL and timeout.
type Challenge struct {
	Type       string   `json:"type"`
	SiteKey    string   `json:"site_key"`
	SecretEnv  string   `json:"secret_env"`
	SecretFile string   `json:"secret_file"`
	VerifyURL  string   `json:"verify_url"`
	Timeout    Duration `json:"timeout"`

	// Secret is filled in by Load.
	Secret string `json:"-"`
}

// Field settings of a registration.
const (
	FieldRequired = "required"
	FieldOptional = "optional"
	FieldOff      = "off"
)

// Limits on a registration.
const (
	MaxRegistrationFields = 32
	MaxConsentTerms       = 8
	maxLabelLen           = 200
)

var consentIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// EmailField is Email resolved: "required" when unset.
func (r *Registration) EmailField() string {
	if r.Email == "" {
		return FieldRequired
	}
	return r.Email
}

// DisplayNameField is DisplayName resolved: "optional" when unset.
func (r *Registration) DisplayNameField() string {
	if r.DisplayName == "" {
		return FieldOptional
	}
	return r.DisplayName
}

func validField(v string) bool {
	return v == "" || v == FieldRequired || v == FieldOptional || v == FieldOff
}

func (r *Registration) validate(path string, getenv func(string) string, pc *Result) {
	if !validField(r.Email) {
		pc.Errorf(path+".email", "must be %q, %q or %q", FieldRequired, FieldOptional, FieldOff)
	}
	if !validField(r.DisplayName) {
		pc.Errorf(path+".display_name", "must be %q, %q or %q", FieldRequired, FieldOptional, FieldOff)
	}
	if len(r.Fields) > MaxRegistrationFields {
		pc.Errorf(path+".fields", "at most %d fields", MaxRegistrationFields)
	}
	seen := map[string]bool{}
	for i, f := range r.Fields {
		fp := indexPath(path+".fields", i)
		if err := directory.ValidAttributeName(f.Attribute); err != nil {
			pc.Errorf(fp+".attribute", "%q is not an attribute name: letters, digits and '_', starting with a letter", f.Attribute)
		} else if seen[f.Attribute] {
			pc.Errorf(fp+".attribute", "%q is asked for twice", f.Attribute)
		}
		seen[f.Attribute] = true
		if len(f.Label) > maxLabelLen {
			pc.Errorf(fp+".label", "longer than %d characters", maxLabelLen)
		}
	}
	if len(r.Consents) > MaxConsentTerms {
		pc.Errorf(path+".consents", "at most %d consents", MaxConsentTerms)
	}
	ids := map[string]bool{}
	for i, c := range r.Consents {
		cp := indexPath(path+".consents", i)
		if !consentIDRe.MatchString(c.ID) {
			pc.Errorf(cp+".id", "%q must be 1-64 lower-case letters, digits, '_', '.' or '-'", c.ID)
		} else if ids[c.ID] {
			pc.Errorf(cp+".id", "duplicate consent id %q", c.ID)
		}
		ids[c.ID] = true
		if c.Version == "" || len(c.Version) > directory.MaxConsentLen || strings.ContainsFunc(c.Version, func(r rune) bool { return r < 0x21 || r == 0x7f }) {
			pc.Errorf(cp+".version", "is required: 1 to %d printable characters without spaces", directory.MaxConsentLen)
		}
		if c.Label == "" || len(c.Label) > maxLabelLen {
			pc.Errorf(cp+".label", "is required, at most %d characters", maxLabelLen)
		}
		if c.URL != "" {
			requireHTTPS(pc, cp+".url", c.URL)
		}
	}
	if d := time.Duration(r.MinFillTime); d < 0 || d > challenge.MaxMinFillTime {
		pc.Errorf(path+".min_fill_time", "must be between 0 and %s", challenge.MaxMinFillTime)
	}
	if r.Challenge != nil {
		r.Challenge.validate(path+".challenge", getenv, pc)
	}
}

func (c *Challenge) validate(path string, getenv func(string) string, pc *Result) {
	if _, ok := challenge.Providers[c.Type]; !ok {
		pc.Errorf(path+".type", "must be \"turnstile\", \"hcaptcha\" or \"recaptcha\"")
	}
	if c.SiteKey == "" || len(c.SiteKey) > 256 {
		pc.Errorf(path+".site_key", "is required, at most 256 characters")
	}
	switch {
	case c.SecretEnv != "" && c.SecretFile != "":
		pc.Errorf(path+".secret_file", "set secret_env or secret_file, not both")
	case c.SecretEnv != "":
		if c.Secret = getenv(c.SecretEnv); c.Secret == "" {
			pc.Errorf(path+".secret_env", "environment variable %s is empty", c.SecretEnv)
		}
	case c.SecretFile != "":
		b, err := os.ReadFile(c.SecretFile)
		if err != nil {
			pc.Errorf(path+".secret_file", "%v", err)
		} else if c.Secret = strings.TrimSpace(string(b)); c.Secret == "" {
			pc.Errorf(path+".secret_file", "%s is empty", c.SecretFile)
		}
	default:
		pc.Errorf(path, "a secret is required: set secret_env or secret_file")
	}
	if c.VerifyURL != "" {
		requireHTTPS(pc, path+".verify_url", c.VerifyURL)
	}
	if d := time.Duration(c.Timeout); d < 0 || d > challenge.MaxTimeout {
		pc.Errorf(path+".timeout", "must be between 0 and %s", challenge.MaxTimeout)
	}
}

// String names the challenge for logs, without its secret.
func (c *Challenge) String() string { return fmt.Sprintf("%s (site key %s)", c.Type, c.SiteKey) }
