package gateway

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/httpx"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// AdminHandler returns the administrator API. Every route except /healthz
// needs "Authorization: Bearer <token>": adminToken, the break-glass
// administrator "admin" with every role, or a configured administrator's
// token (admins.go). Each route names the roles that may use it, and a
// credential without one of them is refused with 403. Administrator
// credentials are separate from any agent's, so an agent cannot approve
// its own calls.
func (g *Gateway) AdminHandler(adminToken string) http.Handler {
	return g.AdminHandlerTokens(AdminTokens{Token: adminToken})
}

// AdminHandlerTokens is AdminHandler with the break-glass token's previous
// value accepted until its overlap ends (AdminTokens).
func (g *Gateway) AdminHandlerTokens(tokens AdminTokens) http.Handler {
	hs := &httpx.Server{Name: "admin", Prefix: "toolgate", Log: g.log, Metrics: g.m}
	mux := http.NewServeMux()
	for _, rt := range g.adminRoutes() {
		path := rt.pattern[strings.IndexByte(rt.pattern, ' ')+1:]
		mux.Handle(rt.pattern, hs.Wrap(path, func(w http.ResponseWriter, r *http.Request) {
			p := g.authenticateAdmin(r, tokens)
			if p == nil {
				w.Header().Set("WWW-Authenticate", `Bearer realm="toolgate-admin"`)
				httpx.WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "missing or invalid admin token")
				return
			}
			if !p.has(rt.roles) {
				g.count("toolgate_admin_refusals_total", metrics.Labels("route", path), "Admin API requests refused for a missing role.")
				g.log.Warn("admin request refused for a missing role", "admin", p.id, "route", rt.pattern)
				httpx.WriteError(w, r, http.StatusForbidden, "permission_denied",
					"this endpoint needs the role "+roleList(rt.roles)+" or admin")
				return
			}
			if err := rt.h(w, r.WithContext(withPrincipal(r.Context(), p))); err != nil {
				httpx.Fail(w, r, g.log, err)
			}
		}))
	}
	mux.Handle("GET /healthz", hs.Wrap("/healthz", g.healthz))
	mux.Handle("/", hs.Wrap("other", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "no such endpoint")
	}))
	return mux
}

// adminRoute is one admin endpoint and the roles, besides admin, that may
// use it.
type adminRoute struct {
	pattern string
	roles   []Role
	h       func(http.ResponseWriter, *http.Request) error
}

// adminRoutes is every authenticated admin endpoint with its roles.
// Reading approvals is for approvers and those who watch them; deciding is
// for approvers alone; changing what the gateway trusts or runs is for
// operators; the audit log is for auditors.
func (g *Gateway) adminRoutes() []adminRoute {
	var (
		watch    = []Role{RoleApprover, RoleOperator, RoleAuditor}
		approve  = []Role{RoleApprover}
		operate  = []Role{RoleOperator}
		read     = []Role{RoleOperator, RoleAuditor}
		auditors = []Role{RoleAuditor}
	)
	return []adminRoute{
		{"GET /metrics", read, g.metrics},
		{"GET /admin/approvals", watch, g.listApprovals},
		{"GET /admin/approvals/{id}", watch, g.getApproval},
		{"POST /admin/approvals/{id}/approve", approve, g.decide(true)},
		{"POST /admin/approvals/{id}/deny", approve, g.decide(false)},
		{"GET /admin/tools", watch, g.listTools},
		{"POST /admin/tools/{name}/approve", operate, g.approveTool},
		{"GET /admin/prompts", watch, g.listPrompts},
		{"POST /admin/prompts/{name}/approve", operate, g.approvePrompt},
		{"GET /admin/policy", read, g.getPolicy},
		{"POST /admin/policy/reload", operate, g.reloadPolicy},
		{"POST /admin/explain", read, g.explainCall},
		{"GET /admin/limits", read, g.listLimits},
		{"GET /admin/audit/head", auditors, g.auditHead},
		{"GET /admin/audit/checkpoint", auditors, g.auditCheckpoint},
		{"POST /admin/audit/export", auditors, g.auditExport},
		{"GET /admin/audit/proof", auditors, g.auditProof},
		{"GET /admin/keys", read, g.listStaticKeys},
		{"POST /admin/keys", operate, g.createStaticKey},
		{"POST /admin/keys/{id}/rotate", operate, g.rotateStaticKey},
		{"POST /admin/keys/{id}/revoke", operate, g.revokeStaticKey},
	}
}

func roleList(roles []Role) string {
	s := make([]string, len(roles))
	for i, r := range roles {
		s[i] = string(r)
	}
	return strings.Join(s, ", ")
}

const adminBodyLimit = 64 << 10

func (g *Gateway) metrics(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Content-Type", metrics.ContentType)
	return g.m.Write(w)
}

func (g *Gateway) listApprovals(w http.ResponseWriter, r *http.Request) error {
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"approvals": g.approvals.List()})
	return nil
}

func (g *Gateway) getApproval(w http.ResponseWriter, r *http.Request) error {
	req, ok := g.approvals.Get(r.PathValue("id"))
	if !ok {
		return &httpx.Error{Status: http.StatusNotFound, Code: "not_found", Msg: "no such approval request"}
	}
	httpx.WriteJSON(w, http.StatusOK, req)
	return nil
}

func (g *Gateway) decide(approve bool) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		var body struct {
			TTLSeconds int    `json:"ttl_seconds"`
			Note       string `json:"note"`
		}
		if err := httpx.DecodeJSON(w, r, adminBodyLimit, &body); err != nil {
			return err
		}
		maxTTL := int(g.approvals.MaxGrantTTL() / time.Second)
		if approve && (body.TTLSeconds < 0 || body.TTLSeconds > maxTTL) {
			return httpx.BadRequest("ttl_seconds must be from 0 to %d (0 means 300)", maxTTL)
		}
		if !approve && body.TTLSeconds != 0 {
			return httpx.BadRequest("ttl_seconds applies only to approvals")
		}
		if len(body.Note) > 1024 {
			return httpx.BadRequest("note is longer than 1024 bytes")
		}
		ttl := time.Duration(body.TTLSeconds) * time.Second
		if ttl == 0 {
			ttl = 5 * time.Minute
		}
		p := principalOf(r.Context())
		id := r.PathValue("id")
		if cur, ok := g.approvals.Get(id); ok {
			switch err := g.mayDecide(r.Context(), p, cur); {
			case errors.Is(err, errNotApprover):
				g.count("toolgate_admin_refusals_total", metrics.Labels("route", decideRoute(approve)), "Admin API requests refused for a missing role.")
				g.log.Warn("approval decision refused: not an approver", "admin", p.id, "approval_id", id)
				return &httpx.Error{Status: http.StatusForbidden, Code: "permission_denied",
					Msg: "only " + approversText(cur.Approvers) + " may decide this request"}
			case err != nil:
				g.log.Error("the approvers of a request could not be checked", "approval_id", id, "error", err.Error())
				return &httpx.Error{Status: http.StatusServiceUnavailable, Code: "unavailable",
					Msg: "the approvers of this request could not be checked; try again"}
			}
		}
		req, err := g.approvals.DecideAs(id, p.id, approve, ttl, body.Note)
		switch {
		case errors.Is(err, approval.ErrNotFound):
			return &httpx.Error{Status: http.StatusNotFound, Code: "not_found", Msg: "no such approval request (it may have expired)"}
		case errors.Is(err, approval.ErrNotPending):
			return &httpx.Error{Status: http.StatusConflict, Code: "failed_precondition", Msg: "the request was already decided"}
		case errors.Is(err, approval.ErrAlreadyApproved):
			return &httpx.Error{Status: http.StatusConflict, Code: "failed_precondition",
				Msg: "you have already approved this request; the other approvals must come from different approvers"}
		case err != nil:
			return err
		}
		decision := "denied"
		switch {
		case !approve:
		case req.Status == approval.Pending:
			// One of several approvals; the request waits for the rest.
			decision = "partially_approved"
		default:
			decision = "approved"
		}
		// The decision stands whether or not it is audited, so it is
		// announced either way.
		g.notify(approval.DecisionEvent(req), req, p.id)
		if err := g.audit(r.Context(), "approval_decided", decidedRecord(req, decision, p)); err != nil {
			return err
		}
		httpx.WriteJSON(w, http.StatusOK, req)
		return nil
	}
}

// decidedRecord is the approval_decided audit record. It names the
// administrator who decided in "by", except the break-glass admin token's
// decisions, which are recorded as they were before administrators had
// identities, so a log written by the single-token gateway reads the same.
func decidedRecord(req approval.Request, decision string, p *principal) map[string]any {
	rec := map[string]any{"approval_id": req.ID, "decision": decision,
		"agent": req.AgentID, "tool": req.Tool, "args_sha256": req.ArgsHash, "note": req.Note,
		"expires_at": req.ExpiresAt.UTC().Format(time.RFC3339)}
	if p.id != BootstrapAdminID {
		rec["by"] = p.id
	}
	if req.ApprovalsRequired > 1 {
		rec["approvals"], rec["approvals_required"] = len(req.Approvals), req.ApprovalsRequired
	}
	return rec
}

func decideRoute(approve bool) string {
	if approve {
		return "/admin/approvals/{id}/approve"
	}
	return "/admin/approvals/{id}/deny"
}

type toolView struct {
	pins.Pin
	Status string `json:"status"`
}

func (g *Gateway) listTools(w http.ResponseWriter, r *http.Request) error {
	list := g.opt.Pins.List()
	out := make([]toolView, len(list))
	for i, p := range list {
		out[i] = toolView{Pin: p, Status: "trusted"}
		if p.Quarantined() {
			out[i].Status = "quarantined"
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"tools": out})
	return nil
}

func (g *Gateway) approveTool(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Hash string `json:"hash"`
	}
	if err := httpx.DecodeJSON(w, r, adminBodyLimit, &body); err != nil {
		return err
	}
	if len(body.Hash) != 64 {
		return httpx.BadRequest("hash must be the 64-character pending_hash you reviewed")
	}
	name := r.PathValue("name")
	p, err := g.opt.Pins.Approve(name, body.Hash)
	switch {
	case errors.Is(err, pins.ErrNotFound):
		return &httpx.Error{Status: http.StatusNotFound, Code: "not_found", Msg: "no such tool"}
	case errors.Is(err, pins.ErrNoChange):
		return &httpx.Error{Status: http.StatusConflict, Code: "failed_precondition", Msg: "the tool is not quarantined"}
	case errors.Is(err, pins.ErrHashChanged):
		return &httpx.Error{Status: http.StatusConflict, Code: "failed_precondition", Msg: err.Error()}
	case err != nil:
		return err
	}
	if err := g.audit(r.Context(), "tool_approved", map[string]any{"tool": name, "hash": p.Hash}); err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, toolView{Pin: p, Status: "trusted"})
	return nil
}

func (g *Gateway) getPolicy(w http.ResponseWriter, r *http.Request) error {
	p := g.opt.Policy.Current()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"hash": p.Hash, "rules": len(p.Rules)})
	return nil
}

func (g *Gateway) reloadPolicy(w http.ResponseWriter, r *http.Request) error {
	res := g.opt.Policy.Reload()
	if res.Err != nil {
		return &httpx.Error{Status: http.StatusUnprocessableEntity, Code: "invalid_policy",
			Msg: "the policy file was rejected and the previous policy stays in force: " + res.Err.Error()}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"changed": res.Changed, "hash": res.Hash})
	return nil
}

func (g *Gateway) auditHead(w http.ResponseWriter, r *http.Request) error {
	n, head := g.opt.Audit.Head()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"records": n, "head": head})
	return nil
}

// auditCheckpoint serves the audit log's newest checkpoint, a signed note
// covering every record written so far (signed now if records were added
// since the last one), for an auditor to keep and later check the log
// against with only the public key: "authz audit verify -key".
func (g *Gateway) auditCheckpoint(w http.ResponseWriter, r *http.Request) error {
	msg, _, err := g.opt.Audit.Checkpoint()
	if errors.Is(err, audit.ErrNoSigner) {
		return &httpx.Error{Status: http.StatusNotFound, Code: "not_found",
			Msg: "the audit log signs no checkpoints; set AUTHZ_AUDIT_SIGNING_KEY"}
	}
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, err = w.Write(msg)
	return err
}

// auditExport serves the newest checkpoint as auditCheckpoint does and
// records it as exported: the caller keeps it outside the log's hands, so
// audit retention may then remove the segments it covers (see
// internal/platform/audit/retain.go).
func (g *Gateway) auditExport(w http.ResponseWriter, r *http.Request) error {
	msg, _, err := g.opt.Audit.Export()
	if errors.Is(err, audit.ErrNoSigner) {
		return &httpx.Error{Status: http.StatusNotFound, Code: "not_found",
			Msg: "the audit log signs no checkpoints; set AUTHZ_AUDIT_SIGNING_KEY"}
	}
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, err = w.Write(msg)
	return err
}

// Refresh lists every upstream's tools and prompts now, so that definition
// changes are noticed without waiting for an agent request.
func (g *Gateway) Refresh(ctx context.Context) {
	g.eachUpstreamOf(g.upstreams(), func(_ int, u *upstream) {
		_, _ = g.toolsOf(ctx, u)
		_, _ = g.promptsOf(ctx, u)
	})
}

// auditProof serves an RFC 6962 proof over the audit log's records, as
// JSON (audit.Proof): with ?record=N that record N is in the log, with
// ?from=M that the log extends its first M records, an auditor's earlier
// checkpoint. Either is against the newest checkpoint, which the proof
// carries, or with &size=S against the first S records, a checkpoint the
// auditor kept. "authz audit prove -check" checks one with only the public
// key.
func (g *Gateway) auditProof(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	num := func(name string) (uint64, error) {
		v := q.Get(name)
		if v == "" {
			return 0, nil
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != v {
			return 0, httpx.BadRequest("%s must be a record count from 1", name)
		}
		return n, nil
	}
	for name := range q {
		if name != "record" && name != "from" && name != "size" || len(q[name]) != 1 {
			return httpx.BadRequest("the parameters are record or from, and size, each at most once")
		}
	}
	record, err := num("record")
	if err != nil {
		return err
	}
	from, err := num("from")
	if err != nil {
		return err
	}
	size, err := num("size")
	if err != nil {
		return err
	}
	var p audit.Proof
	switch {
	case (record == 0) == (from == 0):
		return httpx.BadRequest("give record=N for an inclusion proof or from=M for a consistency proof")
	case record != 0:
		p, err = g.opt.Audit.InclusionProof(record, size)
	default:
		p, err = g.opt.Audit.ConsistencyProof(from, size)
	}
	switch {
	case errors.Is(err, audit.ErrNoSigner):
		return &httpx.Error{Status: http.StatusNotFound, Code: "not_found",
			Msg: "the audit log signs no checkpoints, so it has no tree to prove against; set AUTHZ_AUDIT_SIGNING_KEY"}
	case errors.Is(err, audit.ErrProofRange):
		return &httpx.Error{Status: http.StatusNotFound, Code: "not_found", Msg: strings.TrimPrefix(err.Error(), "audit: ")}
	case err != nil:
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, p)
	return nil
}
