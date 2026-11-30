package policy

import (
	"errors"
	"fmt"
	"slices"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/authz/store"
)

// A rule that requires approval may say who can give it. Without
// approvers, any administrator with the approver role decides; with them,
// only the people they name:
//
//	{"id": "deploy", "effect": "allow", "agents": ["*"], "upstreams": ["ops"],
//	 "tools": ["deploy"], "requires_approval": true,
//	 "approvers": {"users": ["carol"],
//	               "relationship": {"resource": "repository:{args.repo}", "permission": "owner"}}}
//
// users are administrator IDs from the gateway's admins. relationship is a
// permission in the authorization engine (internal/authz/engine): an
// administrator whose ID, as a subject of subject_type (default "user"),
// holds the permission on the resource may decide. The resource is
// "type:id" with the {owner}, {agent} and {args...} variables of a check
// (check.go), so "repository:{args.repo}" with "owner" is the owner of the
// repository the call deploys, and "group:oncall" with "member" is the
// on-call group. Either or both may be given; an administrator who
// matches either may decide.
//
// approvals_required asks for more than one approval, each from a different
// approver (the two-person rule):
//
//	{"id": "deploy", ..., "requires_approval": true, "approvals_required": 2,
//	 "approvers": {"relationship": {"resource": "group:oncall", "permission": "member"}}}
//
// It is 1 to approval.MaxRequired and needs requires_approval. When the
// approvers are only named users, there must be at least as many of them.
// One denial, before the last approval, denies the call.
//
// The approvers are resolved when the call opens its request and are kept
// with it, so a later policy change does not move a request already
// waiting to other people. A call whose values do not make a valid
// resource opens no request.
type fileApprovers struct {
	Users        []string                  `json:"users"`
	Relationship *fileApproverRelationship `json:"relationship"`
}

type fileApproverRelationship struct {
	Resource    string `json:"resource"`
	Permission  string `json:"permission"`
	SubjectType string `json:"subject_type"`
}

// MaxApproverUsers bounds a rule's named approvers.
const MaxApproverUsers = 64

// DefaultApproverSubjectType is the subject type approvers are checked as.
const DefaultApproverSubjectType = "user"

// ValidApproverID reports whether id is usable as an administrator ID: it
// is an object ID, so the engine can be asked about it as a subject.
func ValidApproverID(id string) bool { return store.ValidID(id) }

// Approvers are a rule's compiled approvers.
type Approvers struct {
	users      []string
	resType    string
	resID      idTemplate
	permission string
	subType    string
}

func compileApprovers(fa *fileApprovers) (*Approvers, error) {
	if len(fa.Users) == 0 && fa.Relationship == nil {
		return nil, errors.New("approvers needs users, a relationship or both")
	}
	if len(fa.Users) > MaxApproverUsers {
		return nil, fmt.Errorf("approvers.users has more than %d entries", MaxApproverUsers)
	}
	a := &Approvers{}
	for _, u := range fa.Users {
		if !ValidApproverID(u) {
			return nil, fmt.Errorf("approvers.users entry %q is not an administrator ID (1 to 128 of A-Z a-z 0-9 _ - = . + / |)", u)
		}
		if slices.Contains(a.users, u) {
			return nil, fmt.Errorf("approvers.users names %q twice", u)
		}
		a.users = append(a.users, u)
	}
	if fr := fa.Relationship; fr != nil {
		if fr.Resource == "" {
			return nil, errors.New("approvers.relationship.resource is required, as type:id")
		}
		var err error
		if a.resType, a.resID, _, err = compileObject("approvers.relationship.resource", fr.Resource, false); err != nil {
			return nil, err
		}
		if !validName(fr.Permission) {
			return nil, fmt.Errorf("approvers.relationship.permission %q must be a relation or permission name", fr.Permission)
		}
		a.permission = fr.Permission
		a.subType = fr.SubjectType
		if a.subType == "" {
			a.subType = DefaultApproverSubjectType
		}
		if !validName(a.subType) {
			return nil, fmt.Errorf("approvers.relationship.subject_type %q must be a type name", fr.SubjectType)
		}
	}
	return a, nil
}

// HasRelationship reports whether deciding needs the engine.
func (a *Approvers) HasRelationship() bool { return a != nil && a.resType != "" }

// Resolve fills the approvers in for one call. Nil approvers resolve to
// nil: anyone with the approver role.
func (a *Approvers) Resolve(s Subject, args any) (*approval.Approvers, error) {
	if a == nil {
		return nil, nil
	}
	out := &approval.Approvers{Users: slices.Clone(a.users)}
	if a.resType != "" {
		id, err := a.resID.fill(s, args)
		if err != nil {
			return nil, fmt.Errorf("approvers: resource: %w", err)
		}
		if !store.ValidID(id) {
			return nil, fmt.Errorf("approvers: resource id %q is not a valid object id", id)
		}
		out.Relationship = &approval.Relationship{ResourceType: a.resType, ResourceID: id,
			Permission: a.permission, SubjectType: a.subType}
	}
	return out, nil
}

// compileApprovalsRequired checks a rule's approvals_required and returns
// how many approvals its calls need.
func compileApprovalsRequired(fr fileRule, a *Approvers) (int, error) {
	n := fr.ApprovalsRequired
	switch {
	case n == 0:
		return 1, nil
	case !fr.RequiresApproval:
		return 0, errors.New("approvals_required applies only to rules with requires_approval")
	case n < 1 || n > approval.MaxRequired:
		return 0, fmt.Errorf("approvals_required must be from 1 to %d", approval.MaxRequired)
	case a != nil && a.resType == "" && n > len(a.users):
		return 0, fmt.Errorf("approvals_required is %d but approvers.users names only %d, so no call could be approved", n, len(a.users))
	}
	return n, nil
}
