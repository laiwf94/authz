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
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/httpx"
	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/platform/metrics"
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
//
// A token is rotated with an overlap: the new token's digest goes in
// token_sha256, the old one's in previous_token_sha256, and previous_until
// says when the old one stops working:
//
//	{"id": "carol", "token_sha256": "<new>", "roles": ["approver"],
//	 "previous_token_sha256": "<old>", "previous_until": "2027-01-08T00:00:00Z"}
//
// Until then either token authenticates carol, and each request made with
// the old one is counted in toolgate_admin_previous_token_total and
// logged, so the operator sees who has still to switch. From then on the
// old token is refused with 401 like any unknown one, without a reload.
// The break-glass token rotates the same way (AdminTokens).
type AdminConfig struct {
	ID          string   `json:"id"`
	TokenSHA256 string   `json:"token_sha256"` // hex SHA-256 of the administrator's token
	Roles       []string `json:"roles"`
	// PreviousTokenSHA256 is the hex SHA-256 of the token the
	// administrator had before token_sha256, accepted until
	// PreviousUntil. Both or neither are set.
	PreviousTokenSHA256 string    `json:"previous_token_sha256,omitempty"`
	PreviousUntil       time.Time `json:"previous_until,omitzero"`
}

// AdminTokens are the break-glass administrator's credentials: Token, and
// during a rotation Previous, the token it replaced, accepted until
// PreviousUntil. Previous is ignored when PreviousUntil is zero.
type AdminTokens struct {
	Token         string
	Previous      string
	PreviousUntil time.Time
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
		switch {
		case a.PreviousTokenSHA256 == "" && a.PreviousUntil.IsZero():
		case a.PreviousTokenSHA256 == "":
			return fmt.Errorf("admin %q: previous_until needs previous_token_sha256", a.ID)
		case a.PreviousUntil.IsZero():
			return fmt.Errorf("admin %q: previous_token_sha256 needs previous_until, the time the previous token stops working", a.ID)
		default:
			if h, err := hex.DecodeString(a.PreviousTokenSHA256); err != nil || len(h) != 32 {
				return fmt.Errorf("admin %q: previous_token_sha256 must be 64 hex characters", a.ID)
			}
			ph := strings.ToLower(a.PreviousTokenSHA256)
			switch {
			case ph == h:
				return fmt.Errorf("admin %q: previous_token_sha256 is token_sha256; a rotation needs a new token", a.ID)
			case agentKeys[ph]:
				return fmt.Errorf("admin %q: previous_token_sha256 is an agent's key", a.ID)
			case tokens[ph]:
				return fmt.Errorf("admin %q: previous_token_sha256 is another administrator's", a.ID)
			}
			tokens[ph] = true
		}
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

// adminSet holds the administrators by the SHA-256 of their tokens: the
// current ones, and the previous ones with the end of their overlap.
type adminSet struct {
	current  map[[32]byte]*principal
	previous map[[32]byte]previousToken
}

// previousToken is an administrator's previous token, accepted before
// until.
type previousToken struct {
	p     *principal
	until time.Time
}

func digest(s string) [32]byte {
	var h [32]byte
	b, _ := hex.DecodeString(s)
	copy(h[:], b)
	return h
}

func newAdminSet(c *Config) adminSet {
	s := adminSet{current: make(map[[32]byte]*principal, len(c.Admins))}
	for _, a := range c.Admins {
		p := &principal{id: a.ID}
		for _, r := range a.Roles {
			if !slices.Contains(p.roles, Role(r)) {
				p.roles = append(p.roles, Role(r))
			}
		}
		s.current[digest(a.TokenSHA256)] = p
		if a.PreviousTokenSHA256 != "" {
			if s.previous == nil {
				s.previous = map[[32]byte]previousToken{}
			}
			s.previous[digest(a.PreviousTokenSHA256)] = previousToken{p: p, until: a.PreviousUntil}
		}
	}
	return s
}

// bootstrapPrincipal is the break-glass administrator.
var bootstrapPrincipal = &principal{id: BootstrapAdminID, roles: []Role{RoleAdmin}}

// authenticateAdmin returns the administrator presenting r's bearer token,
// or nil. The break-glass tokens are compared in constant time; configured
// tokens are looked up by their SHA-256, so the time a lookup takes says
// nothing about the token. A previous token is accepted only before its
// overlap ends, at the gateway's clock.
func (g *Gateway) authenticateAdmin(r *http.Request, t AdminTokens) *principal {
	tok := httpx.Bearer(r)
	if tok == "" {
		return nil
	}
	if httpx.TokenMatches(tok, t.Token) {
		return bootstrapPrincipal
	}
	now := g.now()
	if t.Previous != "" && !t.PreviousUntil.IsZero() && httpx.TokenMatches(tok, t.Previous) {
		if !now.Before(t.PreviousUntil) {
			g.previousExpired(BootstrapAdminID, t.PreviousUntil)
			return nil
		}
		g.previousUsed(BootstrapAdminID, t.PreviousUntil)
		return bootstrapPrincipal
	}
	sum := sha256.Sum256([]byte(tok))
	set := g.agents.Load().admins
	if p := set.current[sum]; p != nil {
		return p
	}
	pt, ok := set.previous[sum]
	if !ok {
		return nil
	}
	if !now.Before(pt.until) {
		g.previousExpired(pt.p.id, pt.until)
		return nil
	}
	g.previousUsed(pt.p.id, pt.until)
	return pt.p
}

// previousUsed counts and logs a request authenticated by an
// administrator's previous token, so the operator can see who has still to
// switch before the overlap ends.
func (g *Gateway) previousUsed(id string, until time.Time) {
	g.count("toolgate_admin_previous_token_total", metrics.Labels("admin", id),
		"Admin API requests authenticated by an administrator's previous token during its rotation overlap.")
	g.log.Warn("admin request made with the administrator's previous token; switch to the new one before the overlap ends",
		"admin", id, "previous_until", until.UTC().Format(time.RFC3339))
}

// previousExpired logs a previous token presented after its overlap: the
// request is refused as unauthenticated, and the log says why.
func (g *Gateway) previousExpired(id string, until time.Time) {
	g.count("toolgate_admin_expired_token_total", metrics.Labels("admin", id),
		"Admin API requests refused because they carried an administrator's previous token after its overlap ended.")
	g.log.Warn("admin request refused: the administrator's previous token stopped working when its overlap ended",
		"admin", id, "previous_until", until.UTC().Format(time.RFC3339))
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
