package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/httpx"
	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/store"
)

// Administrators of the admin API. Each has its own credential and roles:
//
//	"admins": [
//	  {"id": "carol", "token_sha256": "<hex SHA-256 of carol's token>", "roles": ["approver"]},
//	  {"id": "ops-bot", "token_sha256": "...", "roles": ["operator"]},
//	  {"id": "audit", "token_sha256": "...", "roles": ["auditor"]}
//	]
//
// The roles are:
//
//   - approver: lists and reads approval requests and the tools, and
//     approves or denies requests it is an approver of;
//   - operator: runs the gateway: trusts reviewed tool definitions, reloads
//     the policy, explains calls, reads limits, and issues, rotates and
//     revokes static keys;
//   - auditor: reads: metrics, approval requests, tools, policy, limits,
//     keys, the audit log's head, checkpoints, proofs and exports;
//   - admin: everything.
//
// The admin token given on the command line (TOOLGATE_ADMIN_TOKEN) is the
// administrator "admin" with the admin role, the break-glass credential.
// Every route names the roles that may use it (adminRoutes); a credential
// whose roles do not include one is refused with 403 before the handler
// runs.
type AdminConfig struct {
	ID          string   `json:"id"`
	TokenSHA256 string   `json:"token_sha256"` // hex SHA-256 of the administrator's token
	Roles       []string `json:"roles"`
}

// Role is an administrator role.
type Role string

// Roles.
const (
	RoleAdmin    Role = "admin"
	RoleApprover Role = "approver"
	RoleOperator Role = "operator"
	RoleAuditor  Role = "auditor"
)

// Roles are every role, in the order they are documented.
var Roles = []Role{RoleApprover, RoleOperator, RoleAuditor, RoleAdmin}

// BootstrapAdminID is the administrator ID of the command-line admin token.
const BootstrapAdminID = "admin"

// MaxAdmins bounds the configured administrators.
const MaxAdmins = 1024

func checkAdmins(admins []AdminConfig, agents []AgentConfig) error {
	if len(admins) > MaxAdmins {
		return fmt.Errorf("at most %d admins", MaxAdmins)
	}
	agentKeys := map[string]bool{}
	for _, a := range agents {
		agentKeys[strings.ToLower(a.TokenSHA256)] = true
	}
	ids, tokens := map[string]bool{}, map[string]bool{}
	for i, a := range admins {
		switch {
		case !policy.ValidApproverID(a.ID):
			return fmt.Errorf("admins[%d]: id %q must be 1 to 128 of A-Z a-z 0-9 _ - = . + / |", i, a.ID)
		case a.ID == BootstrapAdminID:
			return fmt.Errorf("admins[%d]: id %q is the command-line admin token's", i, a.ID)
		case ids[a.ID]:
			return fmt.Errorf("admins[%d]: id %q is configured twice", i, a.ID)
		}
		ids[a.ID] = true
		if h, err := hex.DecodeString(a.TokenSHA256); err != nil || len(h) != 32 {
			return fmt.Errorf("admin %q: token_sha256 must be 64 hex characters", a.ID)
		}
		h := strings.ToLower(a.TokenSHA256)
		if agentKeys[h] {
			return fmt.Errorf("admin %q: token_sha256 is an agent's key; an administrator needs a credential of its own", a.ID)
		}
		if tokens[h] {
			return fmt.Errorf("admin %q: token_sha256 is another administrator's", a.ID)
		}
		tokens[h] = true
		if len(a.Roles) == 0 {
			return fmt.Errorf("admin %q: roles must name at least one of approver, operator, auditor, admin", a.ID)
		}
		for _, r := range a.Roles {
			if !slices.Contains(Roles, Role(r)) {
				return fmt.Errorf("admin %q: unknown role %q (approver, operator, auditor or admin)", a.ID, r)
			}
		}
	}
	return nil
}

// principal is an authenticated administrator.
type principal struct {
	id    string
	roles []Role
}

func (p *principal) has(want []Role) bool {
	for _, r := range p.roles {
		if r == RoleAdmin || slices.Contains(want, r) {
			return true
		}
	}
	return false
}

// adminSet holds the administrators by the SHA-256 of their tokens.
type adminSet map[[32]byte]*principal

func newAdminSet(c *Config) adminSet {
	s := make(adminSet, len(c.Admins))
	for _, a := range c.Admins {
		var h [32]byte
		b, _ := hex.DecodeString(a.TokenSHA256)
		copy(h[:], b)
		p := &principal{id: a.ID}
		for _, r := range a.Roles {
			if !slices.Contains(p.roles, Role(r)) {
				p.roles = append(p.roles, Role(r))
			}
		}
		s[h] = p
	}
	return s
}

// authenticateAdmin returns the administrator presenting r's bearer token,
// or nil. The command-line token is compared in constant time; configured
// tokens are looked up by their SHA-256, so the time a lookup takes says
// nothing about the token.
func (g *Gateway) authenticateAdmin(r *http.Request, bootstrap string) *principal {
	tok := httpx.Bearer(r)
	if tok == "" {
		return nil
	}
	if httpx.TokenMatches(tok, bootstrap) {
		return &principal{id: BootstrapAdminID, roles: []Role{RoleAdmin}}
	}
	sum := sha256.Sum256([]byte(tok))
	return g.agents.Load().admins[sum]
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p *principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalOf(ctx context.Context) *principal {
	p, _ := ctx.Value(principalKey{}).(*principal)
	return p
}

// errNotApprover is an administrator deciding a request it is not an
// approver of.
var errNotApprover = errors.New("not an approver of this request")

// mayDecide reports whether p is one of the request's approvers: any
// administrator with the approver role when it names none, otherwise one
// it names or one holding its relationship, asked of the engine. An
// engine that cannot answer is an error, not a refusal.
func (g *Gateway) mayDecide(ctx context.Context, p *principal, req approval.Request) error {
	a := req.Approvers
	if a == nil || a.Named(p.id) {
		return nil
	}
	if a.Relationship == nil {
		return errNotApprover
	}
	eng, err := g.engine(ctx)
	if err != nil {
		return err
	}
	rel := a.Relationship
	res, err := eng.Check(ctx, engine.CheckRequest{ResourceType: rel.ResourceType, ResourceID: rel.ResourceID,
		Permission: rel.Permission, Subject: store.Subject{Type: rel.SubjectType, ID: p.id}})
	if err != nil {
		return err
	}
	if !res.Allowed {
		return errNotApprover
	}
	return nil
}

// approversText describes who may decide a request, for a refusal.
func approversText(a *approval.Approvers) string {
	var parts []string
	if len(a.Users) > 0 {
		parts = append(parts, "the administrators "+strings.Join(a.Users, ", "))
	}
	if a.Relationship != nil {
		parts = append(parts, "holders of "+a.Relationship.String())
	}
	return strings.Join(parts, " or ")
}
