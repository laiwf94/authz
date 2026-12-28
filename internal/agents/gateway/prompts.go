package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/httpx"
	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/platform/metrics"
	platformlimit "github.com/laiwf94/authz/internal/platform/ratelimit"
)

// Prompts pass through the gateway under prompt rules (see
// internal/agents/policy/prompts.go). A prompt's messages are text an
// agent's model takes as instructions, so prompts are treated as tools
// are: namespaced by upstream ("docs.review"), pinned by the SHA-256 of
// their canonical definition on first use, and quarantined, hidden and
// refused, when the upstream later serves a different definition, until
// an operator approves the new one by its hash (POST
// /admin/prompts/{name}/approve).
//
// A prompts/get passes, in order: the name and its upstream; the pin;
// the arguments against the pinned definition (no unknown names, every
// required one present); policy (default deny, a deny rule wins); the
// agent's prompt rate limit and daily quota; a fsynced audit record; the
// upstream's concurrency limit; the get with the upstream's timeout and
// response size limit; then the allowing rule's output block, which
// refuses, redacts and caps the messages.

// MaxPromptsPerUpstream bounds the prompts kept from one upstream.
const MaxPromptsPerUpstream = 1000

type upPrompt struct {
	def  mcp.Prompt // as the upstream named it
	hash string
}

// promptCache is an upstream's prompts/list, refreshed as tools are.
type promptCache struct {
	refreshMu sync.Mutex // one refresh at a time
	mu        sync.Mutex // guards the fields below
	prompts   map[string]*upPrompt
	failedAt  time.Time
	lastErr   error
	stamp     listStamp
}

// promptsOf returns an upstream's prompts by name, with the refresh rules
// of toolsOf: the last good list while another caller refreshes or shortly
// after a failure, and only a caller with no list at all waits.
func (g *Gateway) promptsOf(ctx context.Context, u *upstream) (map[string]*upPrompt, error) {
	return g.loadPrompts(ctx, u, false)
}

// loadPrompts is promptsOf; wait is as for loadTools.
func (g *Gateway) loadPrompts(ctx context.Context, u *upstream, wait bool) (map[string]*upPrompt, error) {
	c := &u.prompts
	ttl := time.Duration(u.cfg.ToolsTTLSeconds) * time.Second
	c.mu.Lock()
	list, fresh := c.prompts, c.stamp.fresh(g.now(), ttl)
	c.mu.Unlock()
	if list != nil && fresh {
		return list, nil
	}
	if list != nil && !wait {
		if !c.refreshMu.TryLock() {
			return list, nil
		}
	} else {
		c.refreshMu.Lock()
	}
	defer c.refreshMu.Unlock()
	c.mu.Lock()
	list, fresh = c.prompts, c.stamp.fresh(g.now(), ttl)
	failedAt, lastErr, gen := c.failedAt, c.lastErr, c.stamp.gen
	c.mu.Unlock()
	if list != nil && fresh {
		return list, nil
	}
	if !failedAt.IsZero() && g.now().Sub(failedAt) < refreshBackoff {
		if list != nil {
			return list, nil
		}
		return nil, lastErr
	}
	bt, ok, _ := u.br.allow()
	if !ok {
		if list != nil {
			return list, nil
		}
		return nil, errBreakerOpen{u.cfg.Name}
	}
	cctx, cancel := context.WithTimeout(ctx, u.cfg.Timeout())
	defer cancel()
	defs, err := u.client.ListPrompts(cctx)
	u.br.done(bt, resultOf(ctx, err))
	if err != nil {
		g.count("toolgate_upstream_errors_total", metrics.Labels("upstream", u.cfg.Name, "op", "prompts/list"), "Failed upstream requests.")
		g.log.Error("listing upstream prompts failed", "upstream", u.cfg.Name, "error", err.Error())
		c.mu.Lock()
		c.failedAt, c.lastErr = g.now(), err
		c.mu.Unlock()
		if list != nil {
			return list, nil
		}
		return nil, err
	}
	built := g.buildPrompts(ctx, u.cfg.Name, defs)
	c.mu.Lock()
	c.prompts, c.failedAt, c.lastErr = built, time.Time{}, nil
	c.stamp.fetchedAt(g.now(), gen)
	c.mu.Unlock()
	return built, nil
}

// buildPrompts validates upstream prompt definitions and records each with
// the pin store, which quarantines changed definitions. A name listed twice
// is left out and not pinned, since the gateway could not tell which
// definition an agent would get.
func (g *Gateway) buildPrompts(ctx context.Context, up string, defs []mcp.Prompt) map[string]*upPrompt {
	if len(defs) > MaxPromptsPerUpstream {
		g.log.Warn("upstream lists too many prompts; the rest are ignored", "upstream", up, "limit", MaxPromptsPerUpstream)
		defs = defs[:MaxPromptsPerUpstream]
	}
	count := make(map[string]int, len(defs))
	for _, d := range defs {
		count[d.Name]++
	}
	out := map[string]*upPrompt{}
	for _, d := range defs {
		ns := up + "." + d.Name
		if !mcp.ValidToolName(d.Name) || !mcp.ValidToolName(ns) {
			g.log.Warn("ignoring prompt with an invalid name", "upstream", up, "prompt", fmt.Sprintf("%.80q", d.Name))
			continue
		}
		if n := count[d.Name]; n != 1 {
			if n > 1 {
				g.log.Warn("ignoring prompt listed twice", "upstream", up, "prompt", d.Name)
				count[d.Name] = -1 // warn once
			}
			continue
		}
		canon, err := d.Canonical()
		if err != nil {
			g.log.Warn("ignoring invalid prompt definition", "upstream", up, "prompt", d.Name, "error", err.Error())
			continue
		}
		_, newly, err := g.opt.Pins.Prompts().Observe(ns, canon)
		if err != nil {
			g.log.Error("saving prompt pin failed", "prompt", ns, "error", err.Error())
		}
		if newly {
			p, _ := g.opt.Pins.Prompts().Get(ns)
			g.log.Warn("prompt definition changed; quarantined until approved", "prompt", ns, "trusted_hash", p.Hash, "new_hash", p.PendingHash)
			g.count("toolgate_prompts_quarantined_total", "", "Prompt definitions quarantined after a change.")
			g.audit(ctx, "prompt_quarantined", map[string]any{"prompt": ns, "trusted_hash": p.Hash, "new_hash": p.PendingHash})
		}
		out[d.Name] = &upPrompt{def: d, hash: pins.Hash(canon)}
	}
	return out
}

// ListPrompts implements mcp.PromptHandler: the prompts this agent may
// get, from every reachable upstream, namespaced and in a stable order.
// Quarantined prompts and prompts no rule could allow are left out.
func (g *Gateway) ListPrompts(ctx context.Context, c *mcp.Caller) ([]mcp.Prompt, error) {
	id := c.Principal.(*identity.Identity)
	p := g.opt.Policy.Current()
	subj := subjectOf(id)
	set := g.upstreams()
	lists := make([]map[string]*upPrompt, len(set.names))
	names := g.eachUpstreamOf(set, func(i int, u *upstream) {
		if l, err := g.promptsOf(ctx, u); err == nil {
			lists[i] = l
		}
	})
	var out []mcp.Prompt
	for i, name := range names {
		names := make([]string, 0, len(lists[i]))
		for n := range lists[i] {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			pr := lists[i][n]
			ns := name + "." + n
			if !g.opt.Pins.Prompts().Trusted(ns, pr.hash) || !p.PromptVisible(subj, name, n) {
				continue
			}
			d := pr.def
			d.Name = ns
			out = append(out, d)
		}
	}
	return out, nil
}

// GetPrompt implements mcp.PromptHandler.
func (g *Gateway) GetPrompt(ctx context.Context, c *mcp.Caller, name string, args map[string]string) (map[string]any, error) {
	start := g.now()
	id := c.Principal.(*identity.Identity)
	p := g.opt.Policy.Current()
	rec := newRecord(strField("agent", id.AgentID), strField("owner", id.Owner), strField("auth", id.Method),
		strField("policy", p.Hash), strField("protocol", c.Version))
	defer rec.release()
	if id.KeyID != "" {
		rec.str("key_id", id.KeyID)
	}
	upName, promptName := "", ""
	refuse := func(outcome string, e *mcp.Error) (map[string]any, error) {
		if !rec.has("decision") {
			rec.str("decision", "deny")
		}
		rec.str("stage", "refused")
		rec.str("outcome", outcome)
		_ = g.auditRecord(ctx, "prompt_get", rec)
		g.count("toolgate_prompt_gets_total", metrics.Labels("upstream", upName, "prompt", promptName, "outcome", outcome), "Prompt gets by outcome.")
		return nil, e
	}
	unknown := func() (map[string]any, error) {
		// The name came from the agent: cut short in the record and
		// kept out of metric labels.
		rec.str("requested_prompt", truncate(name, 128))
		upName, promptName = "", ""
		return refuse("unknown_prompt", rpcErr(http.StatusOK, jsonrpc.CodeInvalidParams, map[string]any{"prompt": truncate(name, 128)},
			"unknown prompt: %s", truncate(name, 128)))
	}
	up, pn, ok := strings.Cut(name, ".")
	if !ok {
		return unknown()
	}
	u, release := g.acquire(up)
	defer release()
	if u == nil {
		return unknown()
	}
	prompts, err := g.promptsOf(ctx, u)
	if err != nil {
		rec.str("requested_prompt", truncate(name, 128))
		return refuse("upstream_unavailable", rpcErr(http.StatusBadGateway, mcp.CodeUpstreamError, nil, "upstream %s is unavailable", up))
	}
	pr, ok := prompts[pn]
	if !ok {
		return unknown()
	}
	upName, promptName = up, pn
	rec.str("upstream", upName)
	rec.str("prompt", promptName)
	subj := subjectOf(id)
	if !g.opt.Pins.Prompts().Trusted(name, pr.hash) {
		rec.str("rule_id", "prompt-quarantine")
		return refuse("quarantined", rpcErr(http.StatusOK, mcp.CodeToolQuarantined, map[string]any{"prompt": name},
			"prompt %s changed its definition and is quarantined until an administrator reviews it", name))
	}
	if err := checkPromptArgs(pr.def, args); err != nil {
		rec.str("rule_id", "prompt-arguments")
		return refuse("invalid_arguments", rpcErr(http.StatusOK, jsonrpc.CodeInvalidParams, nil, "%v", err))
	}
	if len(args) > 0 {
		canon, _ := jsonrpc.Canonical(args) // a map of strings always encodes
		rec.str("args_hmac", g.argsHMAC(canon))
		if g.opt.AuditKeyID != "" {
			rec.str("args_key", g.opt.AuditKeyID)
		}
	}
	d := p.DecidePrompt(start, subj, upName, promptName)
	rec.str("rule_id", d.RuleID)
	if d.ConstraintRuleID != "" {
		rec.str("constraint_rule_id", d.ConstraintRuleID)
	}
	if !d.Allowed {
		rec.str("reason", d.Reason)
		return refuse("denied", rpcErr(http.StatusOK, mcp.CodePolicyDenied,
			map[string]any{"rule_id": d.RuleID, "reason": d.Reason}, "denied by policy: %s", d.Reason))
	}
	rec.str("decision", "allow")
	lim := g.limitsFor(id.AgentID)
	if refused, wait := g.take(ctx, Take{Kind: TakeRate, Key: platformlimit.Key("prompt", id.AgentID, upName), Rate: lim.tool()}); refused >= 0 {
		g.count("toolgate_rate_limited_total", `scope="prompt"`, "Requests refused by a rate limit.")
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeRateLimited, map[string]any{"scope": "prompt", "retry_after_ms": wait.Milliseconds()},
			"rate limit exceeded for prompts of %s", upName)
		e.RetryAfter = wait
		return refuse("rate_limited", e)
	}
	quota := Take{Kind: TakeQuota, Key: id.AgentID, Limit: lim.DailyQuota}
	if refused, wait := g.take(ctx, quota); refused >= 0 {
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeQuotaExceeded, map[string]any{"limit": lim.DailyQuota},
			"daily quota of %d calls is used up", lim.DailyQuota)
		e.RetryAfter = wait
		return refuse("quota_exceeded", e)
	}
	rec.str("stage", "started")
	if err := g.auditRecord(ctx, "prompt_get", rec); err != nil {
		g.refund(context.WithoutCancel(ctx), quota)
		return nil, rpcErr(http.StatusServiceUnavailable, mcp.CodeAuditUnavailable, nil,
			"the audit log is unavailable, so prompts are refused")
	}
	finish := func(outcome string, extra ...field) {
		rec.str("stage", "completed")
		rec.str("outcome", outcome)
		rec.set(intField("latency_ms", g.now().Sub(start).Milliseconds()))
		for _, f := range extra {
			rec.set(f)
		}
		_ = g.auditRecord(ctx, "prompt_get", rec)
		g.count("toolgate_prompt_gets_total", metrics.Labels("upstream", upName, "prompt", promptName, "outcome", outcome), "Prompt gets by outcome.")
	}
	if !u.sem.Acquire(ctx, slotWait) {
		g.refund(context.WithoutCancel(ctx), quota)
		finish("upstream_busy")
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeUpstreamBusy, nil, "upstream %s is at its concurrency limit", upName)
		e.RetryAfter = time.Second
		return nil, e
	}
	defer u.sem.Release()
	bt, ok, retry := u.br.allow()
	if !ok {
		g.refund(context.WithoutCancel(ctx), quota)
		finish("upstream_open")
		return nil, breakerOpenErr(upName, retry)
	}
	cctx, cancel := context.WithTimeout(ctx, u.cfg.Timeout())
	defer cancel()
	res, err := u.client.GetPrompt(cctx, promptName, args)
	u.br.done(bt, resultOf(ctx, err))
	if err != nil {
		return nil, g.upstreamFailure(upName, "prompts/get", d.RuleID, err, d.Output, finish)
	}
	out := map[string]any{"messages": res["messages"]}
	if desc, ok := res["description"]; ok {
		out["description"] = desc
	}
	rep := d.Output.ApplyMessages(out)
	if rep.Refused != "" {
		finish("result_refused", strField("result", rep.Decision()), strField("result_pattern", rep.Refused),
			intField("response_bytes", int64(rep.BytesBefore)))
		return nil, rpcErr(http.StatusOK, mcp.CodeResultRefused,
			map[string]any{"rule_id": d.RuleID, "pattern": rep.Refused},
			"the prompt's messages were refused by rule %s: they matched %s", d.RuleID, rep.Refused)
	}
	rec.set(intField("response_bytes", int64(rep.BytesAfter)))
	rec.set(intField("redactions", int64(rep.Redactions)))
	rec.set(boolField("truncated", rep.Truncated))
	if d.Output.Denies() {
		rec.str("result", rep.Decision())
	}
	finish("ok")
	if rep.Redactions > 0 {
		g.m.Counter("toolgate_redactions_total", "", "Secrets redacted from tool results.").Add(uint64(rep.Redactions))
	}
	return out, nil
}

// checkPromptArgs checks arguments against the pinned definition: only
// the names it declares, and every required one, so an agent cannot hand
// the upstream an argument the reviewed definition does not have.
func checkPromptArgs(def mcp.Prompt, args map[string]string) error {
	declared := make(map[string]bool, len(def.Arguments))
	for _, a := range def.Arguments {
		declared[a.Name] = true
		if _, ok := args[a.Name]; a.Required && !ok {
			return fmt.Errorf("prompt %s needs argument %q", def.Name, a.Name)
		}
	}
	names := make([]string, 0, len(args))
	for k := range args {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if !declared[k] {
			return fmt.Errorf("prompt %s has no argument %.64q", def.Name, k)
		}
	}
	return nil
}

type promptView struct {
	Prompt string `json:"prompt"`
	Status string `json:"status"`
	pinFields
}

// pinFields is a pin without its kind and name, which a view names.
type pinFields struct {
	Hash              string    `json:"hash"`
	Definition        any       `json:"definition"`
	FirstSeen         time.Time `json:"first_seen"`
	ApprovedAt        time.Time `json:"approved_at"`
	ApprovedBy        string    `json:"approved_by"`
	PendingHash       string    `json:"pending_hash,omitempty"`
	PendingDefinition any       `json:"pending_definition,omitempty"`
	ChangedAt         time.Time `json:"changed_at,omitzero"`
}

func viewPrompt(p pins.Pin) promptView {
	v := promptView{Prompt: p.Tool, Status: "trusted", pinFields: pinFields{Hash: p.Hash, Definition: p.Definition,
		FirstSeen: p.FirstSeen, ApprovedAt: p.ApprovedAt, ApprovedBy: p.ApprovedBy, PendingHash: p.PendingHash, ChangedAt: p.ChangedAt}}
	if p.Quarantined() {
		v.Status = "quarantined"
		v.PendingDefinition = p.PendingDefinition
	}
	return v
}

func (g *Gateway) listPrompts(w http.ResponseWriter, r *http.Request) error {
	list := g.opt.Pins.Prompts().List()
	out := make([]promptView, len(list))
	for i, p := range list {
		out[i] = viewPrompt(p)
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"prompts": out})
	return nil
}

func (g *Gateway) approvePrompt(w http.ResponseWriter, r *http.Request) error {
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
	p, err := g.opt.Pins.Prompts().Approve(name, body.Hash)
	switch {
	case errors.Is(err, pins.ErrNotFound):
		return &httpx.Error{Status: http.StatusNotFound, Code: "not_found", Msg: "no such prompt"}
	case errors.Is(err, pins.ErrNoChange):
		return &httpx.Error{Status: http.StatusConflict, Code: "failed_precondition", Msg: "the prompt is not quarantined"}
	case errors.Is(err, pins.ErrHashChanged):
		return &httpx.Error{Status: http.StatusConflict, Code: "failed_precondition", Msg: err.Error()}
	case err != nil:
		return err
	}
	if err := g.audit(r.Context(), "prompt_approved", map[string]any{"prompt": name, "hash": p.Hash}); err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, viewPrompt(p))
	return nil
}
