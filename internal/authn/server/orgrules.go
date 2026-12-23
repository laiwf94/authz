package server

import (
	"context"
	"errors"

	"github.com/laiwf94/authz/internal/authn/orgs"
	"github.com/laiwf94/authz/internal/authn/policy"
)

// membership looks up id's membership of the organization the request
// ctx belongs to, for a rule with an organization condition. A request
// outside every organization (a tenant's own address, a gateway without
// tenancy or without an organization store) has an empty membership,
// which no condition accepts. It is read for every decision, so removing
// a member or a role takes effect on their next request; an error is a
// failure to read the store, not a refusal.
func (s *Server) membership(ctx context.Context, id *policy.Identity) (*policy.Membership, error) {
	ss, _ := ctx.Value(siteKey{}).(*scopeSite)
	t := s.opts.Tenancy
	if ss == nil || !ss.res.Scope.IsOrg() || t == nil || t.Orgs == nil {
		return &policy.Membership{}, nil
	}
	sc := ss.res.Scope
	m, err := t.Orgs.Member(sc, id.Provider, id.Subject)
	switch {
	case err == nil:
		return &policy.Membership{Org: sc.String(), Member: true, Roles: m.Roles}, nil
	case errors.Is(err, orgs.ErrNotFound), errors.Is(err, orgs.ErrInvalid):
		// ErrInvalid: a provider or subject no member record can have.
		return &policy.Membership{Org: sc.String()}, nil
	}
	s.m.Counter("wicket_org_membership_errors_total", "", "Organization memberships a path rule needed that could not be read.").Inc()
	return nil, err
}

// withMembership is a copy of id with its membership: the session's or
// token's own identity is never changed.
func withMembership(id *policy.Identity, m *policy.Membership) *policy.Identity {
	c := *id
	c.Org = m
	return &c
}
