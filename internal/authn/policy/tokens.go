package policy

import (
	"errors"
	"fmt"
	"slices"

	"github.com/laiwf94/authz/internal/platform/jose"
)

// Token conditions: what a rule asks of an OAuth access token presented
// as a bearer credential (RFC 9068). A rule's Scopes are scopes the token
// must carry, every one of them; its Audiences are resources the token
// must be for, at least one of them.
//
// They limit what a client was delegated, so they apply to token
// identities only (Identity.Token). A browser session is the user
// themself, not a delegation, and is decided by the rest of the rule as
// before. A rule with token conditions and no allow lists lets through
// every token of the app's providers that meets them, and no session;
// with claim conditions and no lists it lets through the sessions that
// meet the claims and the tokens that meet both.

// Reason codes for tokens a rule's token conditions refuse. They are the
// OAuth error codes a resource server answers with (RFC 6750 section 3.1
// for the first).
const (
	DeniedScope    = "insufficient_scope"
	DeniedAudience = "wrong_audience"
)

// Limits on token conditions, checked when a policy is compiled.
const (
	MaxRuleScopes     = 32 // per rule
	MaxRuleAudiences  = 16 // per rule
	maxAudienceLength = 512
)

// compileTokenConds checks a rule's scopes and audiences, reporting each
// problem as a *claimError naming the entry ("scopes[1]").
func compileTokenConds(scopes, audiences []string) error {
	var errs []error
	if len(scopes) > MaxRuleScopes {
		errs = append(errs, &claimError{Field: "scopes", Msg: fmt.Sprintf("at most %d scopes, not %d", MaxRuleScopes, len(scopes))})
	}
	for i, s := range scopes {
		if !jose.IsScopeToken(s) {
			errs = append(errs, &claimError{Field: fmt.Sprintf("scopes[%d]", i),
				Msg: fmt.Sprintf("%q is not a scope: visible ASCII without spaces, '\"' or '\\'", s)})
		} else if slices.Index(scopes, s) < i {
			errs = append(errs, &claimError{Field: fmt.Sprintf("scopes[%d]", i), Msg: fmt.Sprintf("scope %q is listed twice", s)})
		}
	}
	if len(audiences) > MaxRuleAudiences {
		errs = append(errs, &claimError{Field: "audiences", Msg: fmt.Sprintf("at most %d audiences, not %d", MaxRuleAudiences, len(audiences))})
	}
	for i, a := range audiences {
		if a == "" || len(a) > maxAudienceLength {
			errs = append(errs, &claimError{Field: fmt.Sprintf("audiences[%d]", i), Msg: fmt.Sprintf("an audience is 1 to %d bytes", maxAudienceLength)})
		}
	}
	return errors.Join(errs...)
}

// tokenHolds reports whether a token identity meets the rule's token
// conditions, and the reason when it does not.
func (c *Compiled) tokenHolds(id *Identity) (bool, string) {
	for _, s := range c.scopes {
		if !slices.Contains(id.Scopes, s) {
			return false, DeniedScope
		}
	}
	if len(c.audiences) > 0 && !slices.ContainsFunc(id.Audiences, func(a string) bool { return c.audiences[a] }) {
		return false, DeniedAudience
	}
	return true, ""
}

// Scopes are the scopes the rule asks a token for, as written; a 403
// for DeniedScope names them in its challenge (RFC 6750 section 3).
func (c *Compiled) Scopes() []string { return c.scopes }

// RuleScopes returns the scopes the matched rule asks a token for: the
// path rule's, or the app-wide rule's when none matched.
func (p *Policy) RuleScopes(m *Match) []string {
	if m.Rule >= 0 {
		if a := p.rules[m.Rule].allow; a != nil {
			return a.scopes
		}
		return nil
	}
	return p.app.scopes
}
