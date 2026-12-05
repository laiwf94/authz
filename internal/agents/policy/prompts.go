package policy

import (
	"fmt"
	"strings"
	"time"
)

// Prompt rules govern prompts/list and prompts/get. A rule that names
// "prompts" instead of "tools" matches prompt names, as the upstream lists
// them (without the upstream's namespace), exactly or by a prefix ending in
// "*", on the upstreams it names; it never matches a tool call or a
// resource, and a tool or resource rule never matches a prompt. Evaluation
// is the same as for tools: default deny, and a matching deny rule wins
// over any allow. A prompt rule may have time windows and, when it allows,
// an output block whose patterns and max_bytes apply to the messages the
// prompt returns. The fields that belong to tool calls are refused, as in a
// resource rule.

func countIf(b bool) int {
	if b {
		return 1
	}
	return 0
}

func compilePrompts(r *Rule, fr fileRule) error {
	if len(fr.Prompts) > MaxSelectorItems {
		return fmt.Errorf("prompts must have 1 to %d entries", MaxSelectorItems)
	}
	if err := compileNonTool(r, fr, "prompts"); err != nil {
		return err
	}
	for _, m := range fr.Prompts {
		base, prefix := strings.CutSuffix(m, Wildcard)
		if base == "" && !prefix || base != "" && !ValidTool(base) || strings.Contains(base, Wildcard) {
			return fmt.Errorf("prompt %q must be a prompt name, a prefix ending in \"*\", or \"*\"", m)
		}
		r.prompts = append(r.prompts, toolPattern{name: base, prefix: prefix})
	}
	return nil
}

func (r *Rule) matchesPrompt(name string) bool {
	for _, t := range r.prompts {
		if t.prefix && strings.HasPrefix(name, t.name) || !t.prefix && name == t.name {
			return true
		}
	}
	return false
}

// DecidePrompt decides a prompts/get of the prompt name on upstream at now
// (the zero time is unknown, which fails windows closed). An allowing
// decision carries the rule's output guard for the messages.
func (p *Policy) DecidePrompt(now time.Time, s Subject, upstream, name string) Decision {
	in := condInput{now: now, s: s, up: upstream}
	cands := p.candidates(upstream)
	for _, i := range cands {
		r := p.Rules[i]
		if r.Effect != Deny || !r.matchesSubject(s) || !r.matchesPrompt(name) {
			continue
		}
		if r.conditional() {
			out, why := r.conditions(&in)
			if out == condFalse {
				continue
			}
			if out == condUnknown {
				return Decision{RuleID: r.ID, Reason: "rule " + r.ID + " forbids this prompt: " + why}
			}
		}
		return Decision{RuleID: r.ID, Reason: "rule " + r.ID + " forbids this prompt"}
	}
	var constraint *Rule
	var constraintWhy string
	for _, i := range cands {
		r := p.Rules[i]
		if r.Effect != Allow || !r.matchesSubject(s) || !r.matchesPrompt(name) {
			continue
		}
		if r.conditional() {
			if out, why := r.conditions(&in); out != condTrue {
				if constraint == nil {
					constraint, constraintWhy = r, why
				}
				continue
			}
		}
		return Decision{Allowed: true, RuleID: r.ID, Reason: "allowed by rule " + r.ID, Output: r.Output}
	}
	if constraint != nil {
		return Decision{RuleID: DefaultDenyID, ConstraintRuleID: constraint.ID, Reason: constraintWhy, constraint: byCondition}
	}
	return Decision{RuleID: DefaultDenyID, Reason: "no rule allows this prompt"}
}

// PromptVisible reports whether a prompt should appear in the subject's
// prompts/list: some allow rule could permit getting it, and no deny rule
// without time windows forbids it.
func (p *Policy) PromptVisible(s Subject, upstream, name string) bool {
	visible := false
	for _, i := range p.candidates(upstream) {
		r := p.Rules[i]
		if r.prompts == nil || !r.matchesSubject(s) || !r.matchesPrompt(name) {
			continue
		}
		if r.Effect == Deny && !r.conditional() {
			return false
		}
		if r.Effect == Allow {
			visible = true
		}
	}
	return visible
}
