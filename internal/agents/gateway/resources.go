package gateway

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/platform/metrics"
	platformlimit "github.com/laiwf94/authz/internal/platform/ratelimit"
)

// Resources pass through the gateway under resource rules (see
// internal/agents/policy/resources.go). Unlike tool names, resource URIs
// are not namespaced, since clients and tool results refer to them as the
// upstream wrote them; a resources/read goes to the one upstream whose
// resources/list has the URI. Only listed URIs can be read: templates are
// not offered, and a URI listed by more than one upstream is left out of
// every list and cannot be read, because the gateway could not tell which
// upstream the agent means.
//
// A read passes, in order: the URI's form; the upstream that lists it;
// policy (default deny, a deny rule wins); the agent's resource rate limit
// and daily quota; a fsynced audit record; the upstream's concurrency
// limit; the read with the upstream's timeout and response size limit;
// then the contents: items for other URIs the agent may not read are
// withheld, and the allowing rule's output block refuses, redacts and caps
// the rest.

// MaxResourcesPerUpstream bounds the resources kept from one upstream.
const MaxResourcesPerUpstream = 1000

// MaxAuditURIBytes is how much of a URI an audit record keeps.
const MaxAuditURIBytes = 512

// resourceCache is an upstream's resources/list, refreshed as tools are.
type resourceCache struct {
	refreshMu sync.Mutex // one refresh at a time
	mu        sync.Mutex // guards the fields below
	list      []mcp.ResourceInfo
	byURI     map[string]bool // nil until the first good list
	failedAt  time.Time
	lastErr   error
	stamp     listStamp
}

// resourcesOf returns an upstream's resources and the set of their URIs,
// with the refresh rules of toolsOf: the last good list while another
// caller refreshes or shortly after a failure, and only a caller with no
// list at all waits.
func (g *Gateway) resourcesOf(ctx context.Context, u *upstream) ([]mcp.ResourceInfo, map[string]bool, error) {
	return g.loadResources(ctx, u, false)
}

// loadResources is resourcesOf; wait is as for loadTools.
func (g *Gateway) loadResources(ctx context.Context, u *upstream, wait bool) ([]mcp.ResourceInfo, map[string]bool, error) {
	c := &u.res
	ttl := time.Duration(u.cfg.ToolsTTLSeconds) * time.Second
	c.mu.Lock()
	list, set, fresh := c.list, c.byURI, c.stamp.fresh(g.now(), ttl)
	c.mu.Unlock()
	if set != nil && fresh {
		return list, set, nil
	}
	if set != nil && !wait {
		if !c.refreshMu.TryLock() {
			return list, set, nil
		}
	} else {
		c.refreshMu.Lock()
	}
	defer c.refreshMu.Unlock()
	c.mu.Lock()
	list, set, fresh = c.list, c.byURI, c.stamp.fresh(g.now(), ttl)
	failedAt, lastErr, gen := c.failedAt, c.lastErr, c.stamp.gen
	c.mu.Unlock()
	if set != nil && fresh {
		return list, set, nil
	}
	if !failedAt.IsZero() && g.now().Sub(failedAt) < refreshBackoff {
		if set != nil {
			return list, set, nil
		}
		return nil, nil, lastErr
	}
	bt, ok, _ := u.br.allow()
	if !ok {
		if set != nil {
			return list, set, nil
		}
		return nil, nil, errBreakerOpen{u.cfg.Name}
	}
	cctx, cancel := context.WithTimeout(ctx, u.cfg.Timeout())
	defer cancel()
	defs, err := u.client.ListResources(cctx)
	u.br.done(bt, resultOf(ctx, err))
	if err != nil {
		g.count("toolgate_upstream_errors_total", metrics.Labels("upstream", u.cfg.Name, "op", "resources/list"), "Failed upstream requests.")
		g.log.Error("listing upstream resources failed", "upstream", u.cfg.Name, "error", err.Error())
		c.mu.Lock()
		c.failedAt, c.lastErr = g.now(), err
		c.mu.Unlock()
		if set != nil {
			return list, set, nil
		}
		return nil, nil, err
	}
	list, set = g.buildResources(u.cfg.Name, defs)
	c.mu.Lock()
	c.list, c.byURI, c.failedAt, c.lastErr = list, set, time.Time{}, nil
	c.stamp.fetchedAt(g.now(), gen)
	c.mu.Unlock()
	return list, set, nil
}

// buildResources keeps the listed resources whose URI a rule can match
// safely (policy.ValidResourceURI) and that are listed once, sorted by URI.
func (g *Gateway) buildResources(up string, defs []mcp.ResourceInfo) ([]mcp.ResourceInfo, map[string]bool) {
	seen := map[string]int{}
	for i, d := range defs {
		if i >= MaxResourcesPerUpstream {
			g.log.Warn("upstream lists too many resources; the rest are ignored", "upstream", up, "limit", MaxResourcesPerUpstream)
			break
		}
		seen[d.URI]++
	}
	out := make([]mcp.ResourceInfo, 0, len(seen))
	set := make(map[string]bool, len(seen))
	for i, d := range defs {
		if i >= MaxResourcesPerUpstream {
			break
		}
		switch {
		case policy.ValidResourceURI(d.URI) != nil:
			g.log.Warn("ignoring resource with a URI rules cannot match safely", "upstream", up, "uri", truncate(d.URI, 120))
			continue
		case seen[d.URI] > 1:
			if seen[d.URI] != -1 {
				g.log.Warn("ignoring resource listed twice", "upstream", up, "uri", truncate(d.URI, 120))
				seen[d.URI] = -1
			}
			continue
		case seen[d.URI] < 0:
			continue
		case d.Annotations != nil:
			if v, err := jsonrpc.DecodeValue(d.Annotations); err != nil {
				d.Annotations = nil
			} else if _, ok := v.(map[string]any); !ok {
				d.Annotations = nil
			}
		}
		if d.Name == "" {
			d.Name = d.URI
		}
		out = append(out, d)
		set[d.URI] = true
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URI < out[j].URI })
	return out, set
}

// allResources lists every upstream's resources in parallel; an upstream
// that cannot list them has none for now.
// names are the upstreams, in the order of lists and sets.
func (g *Gateway) allResources(ctx context.Context) (names []string, lists [][]mcp.ResourceInfo, sets []map[string]bool) {
	set := g.upstreams()
	lists = make([][]mcp.ResourceInfo, len(set.names))
	sets = make([]map[string]bool, len(set.names))
	names = g.eachUpstreamOf(set, func(i int, u *upstream) {
		if l, s, err := g.resourcesOf(ctx, u); err == nil {
			lists[i], sets[i] = l, s
		}
	})
	return names, lists, sets
}

// ListResources implements mcp.ResourceHandler: the resources this agent
// may read, by upstream and then URI.
func (g *Gateway) ListResources(ctx context.Context, c *mcp.Caller) ([]mcp.ResourceInfo, error) {
	id := c.Principal.(*identity.Identity)
	p := g.opt.Policy.Current()
	subj := subjectOf(id)
	names, lists, sets := g.allResources(ctx)
	var out []mcp.ResourceInfo
	for i, name := range names {
		for _, r := range lists[i] {
			if owners(sets, r.URI) == 1 && p.ResourceVisible(subj, name, r.URI) {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

// owners counts the upstreams whose list has uri.
func owners(sets []map[string]bool, uri string) int {
	n := 0
	for _, s := range sets {
		if s[uri] {
			n++
		}
	}
	return n
}

// ReadResource implements mcp.ResourceHandler.
func (g *Gateway) ReadResource(ctx context.Context, c *mcp.Caller, uri string) (map[string]any, error) {
	start := g.now()
	id := c.Principal.(*identity.Identity)
	p := g.opt.Policy.Current()
	rec := newRecord(strField("agent", id.AgentID), strField("owner", id.Owner), strField("auth", id.Method),
		strField("uri", truncate(uri, MaxAuditURIBytes)), strField("policy", p.Hash), strField("protocol", c.Version))
	defer rec.release()
	if id.KeyID != "" {
		rec.str("key_id", id.KeyID)
	}
	upName := ""
	refuse := func(outcome string, e *mcp.Error) (map[string]any, error) {
		if !rec.has("decision") {
			rec.str("decision", "deny")
		}
		rec.str("stage", "refused")
		rec.str("outcome", outcome)
		_ = g.auditRecord(ctx, "resource_read", rec)
		g.count("toolgate_resource_reads_total", metrics.Labels("upstream", upName, "outcome", outcome), "Resource reads by outcome.")
		return nil, e
	}
	if err := policy.ValidResourceURI(uri); err != nil {
		return refuse("invalid_uri", rpcErr(http.StatusBadRequest, jsonrpc.CodeInvalidParams, nil, "invalid resource URI: %v", err))
	}
	names, _, sets := g.allResources(ctx)
	for i, name := range names {
		if sets[i][uri] {
			if upName != "" {
				upName = "" // listed by two upstreams: not readable
				break
			}
			upName = name
		}
	}
	var u *upstream
	if upName != "" {
		var release func()
		u, release = g.acquire(upName)
		defer release()
	}
	if u == nil {
		upName = ""
		return refuse("unknown_resource", mcp.ResourceNotFound(uri))
	}
	rec.str("upstream", upName)
	subj := subjectOf(id)
	d := p.DecideResource(start, subj, upName, uri)
	rec.str("rule_id", d.RuleID)
	if d.ConstraintRuleID != "" {
		rec.str("constraint_rule_id", d.ConstraintRuleID)
	}
	if !d.Allowed {
		rec.str("reason", d.Reason)
		if d.RuleID == policy.DefaultDenyID && d.ConstraintRuleID == "" && !p.ResourceVisible(subj, upName, uri) {
			// Do not confirm that a resource the agent cannot see exists.
			return refuse("denied", mcp.ResourceNotFound(uri))
		}
		return refuse("denied", rpcErr(http.StatusOK, mcp.CodePolicyDenied,
			map[string]any{"rule_id": d.RuleID, "reason": d.Reason}, "denied by policy: %s", d.Reason))
	}
	rec.str("decision", "allow")
	lim := g.limitsFor(id.AgentID)
	if refused, wait := g.take(ctx, Take{Kind: TakeRate, Key: platformlimit.Key("resource", id.AgentID, upName), Rate: lim.tool()}); refused >= 0 {
		g.count("toolgate_rate_limited_total", `scope="resource"`, "Requests refused by a rate limit.")
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeRateLimited, map[string]any{"scope": "resource", "retry_after_ms": wait.Milliseconds()},
			"rate limit exceeded for resources of %s", upName)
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
	if err := g.auditRecord(ctx, "resource_read", rec); err != nil {
		g.refund(context.WithoutCancel(ctx), quota)
		return nil, rpcErr(http.StatusServiceUnavailable, mcp.CodeAuditUnavailable, nil,
			"the audit log is unavailable, so reads are refused")
	}
	finish := func(outcome string, extra ...field) {
		rec.str("stage", "completed")
		rec.str("outcome", outcome)
		rec.set(intField("latency_ms", g.now().Sub(start).Milliseconds()))
		for _, f := range extra {
			rec.set(f)
		}
		_ = g.auditRecord(ctx, "resource_read", rec)
		g.count("toolgate_resource_reads_total", metrics.Labels("upstream", upName, "outcome", outcome), "Resource reads by outcome.")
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
	res, err := u.client.ReadResource(cctx, uri)
	u.br.done(bt, resultOf(ctx, err))
	if err != nil {
		var re *mcp.RPCError
		if errors.As(err, &re) && re.Err.Code == mcp.CodeResourceNotFound {
			finish("not_found", intField("upstream_code", int64(re.Err.Code)))
			return nil, mcp.ResourceNotFound(uri)
		}
		return nil, g.upstreamFailure(upName, "resources/read", d.RuleID, err, d.Output, finish)
	}
	items, _ := res["contents"].([]any)
	kept := make([]any, 0, len(items))
	withheld := 0
	for _, it := range items {
		m := it.(map[string]any) // mcp.CheckContents checked the shape
		cu := m["uri"].(string)
		if cu != uri && !p.DecideResource(start, subj, upName, cu).Allowed {
			withheld++
			continue
		}
		kept = append(kept, m)
	}
	out := map[string]any{"contents": kept}
	rep := d.Output.ApplyContents(out)
	if rep.Refused != "" {
		finish("result_refused", strField("result", rep.Decision()), strField("result_pattern", rep.Refused),
			intField("response_bytes", int64(rep.BytesBefore)), intField("withheld", int64(withheld)))
		return nil, rpcErr(http.StatusOK, mcp.CodeResultRefused,
			map[string]any{"rule_id": d.RuleID, "pattern": rep.Refused},
			"the contents of the resource were refused by rule %s: they matched %s", d.RuleID, rep.Refused)
	}
	rec.set(intField("response_bytes", int64(rep.BytesAfter)))
	rec.set(intField("redactions", int64(rep.Redactions)))
	rec.set(boolField("truncated", rep.Truncated))
	if withheld > 0 {
		rec.set(intField("withheld", int64(withheld)))
	}
	if d.Output.Denies() {
		rec.str("result", rep.Decision())
	}
	finish("ok")
	if rep.Redactions > 0 {
		g.m.Counter("toolgate_redactions_total", "", "Secrets redacted from tool results.").Add(uint64(rep.Redactions))
	}
	return out, nil
}
