package policy

import (
	"errors"
	"fmt"
	"slices"
)

// OrgCondition makes a rule require membership of the request's
// organization: the organization the gateway resolved the request to
// (its host, path or login hint), whose members it keeps. A request
// outside every organization, at a tenant's own address or without
// tenancy, never meets it.
//
// Roles are roles the member must hold, every one of them; AnyRoles, when
// listed, are roles of which the member must hold at least one. With
// neither, membership alone is enough. Role names are 1 to MaxRoleBytes
// letters, digits and '-', '_', '.' or ':', compared exactly, as the
// organization's member records keep them.
//
// Like claim conditions, an organization condition is a prerequisite: a
// rule that also lists who may (AnyUser, Emails, EmailDomains, Groups)
// lets in those of them who are members; a rule with no lists lets in
// every member who meets it.
type OrgCondition struct {
	Roles    []string
	AnyRoles []string
}

// Membership is an identity's membership of the request's organization,
// which the gateway looks up when a rule has an OrgCondition. It is not
// part of a session: it is read for each decision, so a removed member
// or a revoked role is refused at once.
type Membership struct {
	// Org is the organization the request is in, "tenant/org", or ""
	// when it is in none.
	Org string `json:"org,omitempty"`
	// Member says the identity is one of its members, and Roles are the
	// roles they hold, sorted.
	Member bool     `json:"member"`
	Roles  []string `json:"roles,omitempty"`
}

// Limits on organization conditions, checked when a policy is compiled.
const (
	MaxOrgRoles  = 32 // in Roles and in AnyRoles
	MaxRoleBytes = 64
)

// Reason codes of organization conditions.
const (
	// DeniedNoOrg: the rule requires an organization's membership and
	// the request is not in an organization.
	DeniedNoOrg = "org_required"
	// DeniedNotMember: the identity is not a member of the request's
	// organization.
	DeniedNotMember = "org_not_member"
	// DeniedOrgRole: the member lacks a role the rule requires.
	DeniedOrgRole = "org_role_missing"
	// OrgUnavailable: the organization's members could not be read. The
	// request is refused, but as an outage rather than a denial.
	OrgUnavailable = "org_unavailable"
)

// Unavailable reports whether a reason code is an outage (the engine or
// the organization's members could not be read) rather than a denial.
func Unavailable(reason string) bool {
	return reason == CheckUnavailable || reason == OrgUnavailable
}

type compiledOrg struct {
	roles    []string // sorted, without repeats
	anyRoles []string // sorted, without repeats
	source   OrgCondition
}

// compileOrg checks an organization condition; nil compiles to nil.
func compileOrg(o *OrgCondition) (*compiledOrg, error) {
	if o == nil {
		return nil, nil
	}
	var errs []error
	norm := func(field string, list []string) []string {
		if len(list) > MaxOrgRoles {
			errs = append(errs, &claimError{Field: "org." + field, Msg: fmt.Sprintf("more than %d roles", MaxOrgRoles)})
			return nil
		}
		out := make([]string, 0, len(list))
		for i, r := range list {
			if !ValidRole(r) {
				errs = append(errs, &claimError{Field: fmt.Sprintf("org.%s[%d]", field, i),
					Msg: fmt.Sprintf("role %q: use 1 to %d letters, digits, '-', '_', '.' and ':'", r, MaxRoleBytes)})
				continue
			}
			out = append(out, r)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	c := &compiledOrg{roles: norm("roles", o.Roles), anyRoles: norm("any_roles", o.AnyRoles), source: *o}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

// ValidRole reports whether r is a role name: 1 to MaxRoleBytes letters,
// digits and '-', '_', '.' or ':'.
func ValidRole(r string) bool {
	if r == "" || len(r) > MaxRoleBytes {
		return false
	}
	for i := 0; i < len(r); i++ {
		c := r[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// holds decides the condition for a membership; m is nil when none was
// looked up, which is treated as a request outside every organization.
func (c *compiledOrg) holds(m *Membership) (bool, string) {
	switch {
	case m == nil || m.Org == "":
		return false, DeniedNoOrg
	case !m.Member:
		return false, DeniedNotMember
	}
	for _, r := range c.roles {
		if !hasRole(m.Roles, r) {
			return false, DeniedOrgRole
		}
	}
	if len(c.anyRoles) > 0 && !slices.ContainsFunc(c.anyRoles, func(r string) bool { return hasRole(m.Roles, r) }) {
		return false, DeniedOrgRole
	}
	return true, Allowed
}

// hasRole looks role up in roles, which are sorted when they come from a
// member record; an unsorted list is searched in full.
func hasRole(roles []string, role string) bool {
	if _, ok := slices.BinarySearch(roles, role); ok {
		return true
	}
	return !slices.IsSorted(roles) && slices.Contains(roles, role)
}

// OrgResult is a rule's organization condition in an explanation, as
// written, and whether it holds for the identity explained.
type OrgResult struct {
	Roles    []string `json:"roles,omitempty"`
	AnyRoles []string `json:"any_roles,omitempty"`
	// Holds is absent when no identity is explained; Reason says why it
	// does not hold.
	Holds  *bool  `json:"holds,omitempty"`
	Reason string `json:"reason,omitempty"`
}

func orgResult(c *Compiled, id *Identity) *OrgResult {
	if c == nil || c.org == nil {
		return nil
	}
	out := &OrgResult{Roles: c.org.source.Roles, AnyRoles: c.org.source.AnyRoles}
	if id != nil {
		h, why := c.org.holds(id.Org)
		out.Holds = &h
		if !h {
			out.Reason = why
		}
	}
	return out
}

// NeedsOrg says whether the rule a request matched has an organization
// condition, so the identity's membership must be looked up to decide
// it. Public and deny rules have none.
func (p *Policy) NeedsOrg(m *Match) bool {
	if m.Bad {
		return false
	}
	if m.Rule < 0 {
		return p.app.org != nil
	}
	r := &p.rules[m.Rule]
	return r.allow != nil && r.allow.org != nil
}

// HasOrgRules says whether any rule of the policy, the app-wide rule
// included, has an organization condition.
func (p *Policy) HasOrgRules() bool {
	if p.app.org != nil {
		return true
	}
	for i := range p.rules {
		if a := p.rules[i].allow; a != nil && a.org != nil {
			return true
		}
	}
	return false
}
