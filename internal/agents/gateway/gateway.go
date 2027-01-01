// Package gateway is the policy enforcement point between agents and the MCP
// servers they call.
//
// Every tools/call passes these checks, in order, and each outcome is
// written to the audit log:
//
//  1. authentication (static key or signed token) and the agent's request rate;
//  2. the tool exists upstream, its definition is the trusted one (not
//     quarantined), and any Mcp-Param-* headers match the arguments;
//  3. policy: default deny, explicit deny wins, argument constraints, time
//     windows and conditions at the gateway's clock, relationship checks;
//  4. the agent+tool rate limit, then the allowing rule's rate limit;
//  5. human approval, for rules that require it;
//  6. the agent's daily quota, then the allowing rule's daily quota;
//  7. an audit record of the decision, fsynced before anything is sent (if
//     the audit log cannot be written, the call is refused);
//  8. the upstream's concurrency limit; only then is an approval used up;
//  9. the call itself with the gateway's credential, a timeout and a
//     response size limit;
//  10. output guarding (redaction, truncation) and a final audit record.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/argmac"
	"github.com/laiwf94/authz/internal/agents/guard"
	"github.com/laiwf94/authz/internal/agents/httpx"
	"github.com/laiwf94/authz/internal/agents/identity"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/agents/ratelimit"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/keys"
	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/metrics"
	platformlimit "github.com/laiwf94/authz/internal/platform/ratelimit"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// Version is reported as serverInfo.version.
const Version = "1.0.0"

// Limits that are not configurable.
const (
	MaxBodyBytes        = 1 << 20
	MaxToolsPerUpstream = 1000
	PreviewChars        = 256
	slotWait            = time.Second
)

// Options are the gateway's dependencies.
type Options struct {
	Config *Config
	Auth   *identity.Authenticator
	Policy *policy.Store
	Audit  *audit.Log
	Pins   *pins.Store
	// ApprovalLog is the file approval requests, decisions and grant uses
	// are kept in; empty keeps them in memory, lost on restart.
	ApprovalLog string
	// Approvals, when set, is the store approval requests, decisions and
	// grant uses are kept in, in place of ApprovalLog: one tenant's or
	// organization's (approval.OpenStorage), so that the gateway and its
	// admin API read and decide that scope's requests and no other's. Open
	// it with Config.ApprovalStoreConfig to apply the configured approval
	// settings. The caller owns it and closes it after the gateway.
	Approvals *approval.Store
	AuditKey  []byte // HMAC key for argument digests in the audit log
	// AuditKeyID names AuditKey. When set, every record with an args_hmac
	// also carries it as args_key, so a log written across a rotation of
	// the key says which key each digest is under (argmac.Ring.Verify).
	AuditKeyID     string
	AllowedOrigins []string
	Log            *slog.Logger
	Metrics        *metrics.Registry
	Now            func() time.Time
	// Transport carries upstream requests; nil uses a fresh http.Transport.
	Transport http.RoundTripper
	// StaticKeys is the static key set the admin API issues, rotates and
	// revokes keys in, merged with the configured agents' keys; nil keeps
	// one in memory, lost on restart.
	StaticKeys *keys.StaticStore
	// Counters, when set, is given the gateway's own counts in memory and
	// returns the Counters its rate buckets and daily quotas are counted
	// in: a follower of an mcp leader counts through the leader, falling
	// back to the counts given. nil counts in memory.
	Counters func(local Counters) Counters
	// DeferResultSync answers a tool call before the record that ends it
	// is fsynced: the record is written to the audit log, in chain order,
	// before the answer, and the log's flusher fsyncs it just after
	// (audit.Log.AppendDeferred). The started record is still durable
	// before the upstream is contacted. A process crash loses nothing; a
	// power loss or kernel crash can lose the result records of the last
	// fsync's worth of calls, whose started records remain.
	DeferResultSync bool
	// Engine returns the authorization engine that rules with a
	// relationship check ask, in process (part.Host.Engine under authz
	// run). It is called during a call that reaches such a rule; nil, or
	// an error, refuses calls that depend on a check with 503 -31012.
	Engine func(ctx context.Context) (engine.Engine, error)
}

// Gateway serves agents over MCP and administrators over the admin API.
type Gateway struct {
	opt    Options
	cfg    *Config
	log    *slog.Logger
	m      *metrics.Registry
	stages gatewayStages
	now    func() time.Time
	agents atomic.Pointer[agentSet]
	// local holds the rate buckets, the agents' daily quotas and the tool
	// rules' daily quotas counted in this process; counters is where
	// calls are counted, local itself unless Options.Counters replaced it.
	local    *LocalCounters
	counters Counters
	// macs holds keyed hashes for args_hmac under AuditKey.
	macs      *sync.Pool
	approvals *approval.Store
	// ownApprovals is set when the gateway opened approvals itself and
	// so closes it; a store given in Options.Approvals is the caller's.
	ownApprovals bool
	notifiers    []*approval.Notifier // approval webhooks
	server       *mcp.Server

	// cfgMu serializes SetAgents and Apply. applied is the agents config
	// in force; cfg, the one the gateway was built with, still holds the
	// approval settings. upset is the upstreams in force (upstreams.go).
	cfgMu   sync.Mutex
	applied *Config
	upset   atomic.Pointer[upstreamSet]
	static  *keys.StaticStore

	// waits ends when the gateway is stopping (EndWaits): calls waiting
	// for an approval answer "pending" at once instead of holding up the
	// drain, and calls that arrive after it do not wait.
	waits    context.Context
	endWaits context.CancelFunc

	// Background refreshes after list changes (listchanged.go), ended by
	// Close.
	bgCtx     context.Context
	bgCancel  context.CancelFunc
	bg        sync.WaitGroup
	bgMu      sync.Mutex
	bgClosed  bool
	listDelay time.Duration
	listGap   time.Duration
}

type upstream struct {
	cfg    UpstreamConfig
	client *mcp.Client
	sem    *ratelimit.Semaphore
	br     *breaker // its circuit breaker (breaker.go)

	// Requests using the upstream, and the channel closed when none is
	// left after Apply replaced or removed it (upstreams.go).
	useMu   sync.Mutex
	active  int
	retired chan struct{}

	refreshMu sync.Mutex // one refresh at a time
	mu        sync.Mutex // guards the fields below
	tools     map[string]*upTool
	failedAt  time.Time // last failed refresh
	lastErr   error
	stamp     listStamp // list changes seen and fetched (listchanged.go)

	res     resourceCache // its resources/list (resources.go)
	prompts promptCache   // its prompts/list (prompts.go)
	watch   listWatch     // refreshes after list changes (listchanged.go)
}

type upTool struct {
	def    mcp.Tool
	hash   string
	params []mcp.HeaderParam
}

// New builds a gateway.
func New(opt Options) (*Gateway, error) {
	if opt.Config == nil || opt.Auth == nil || opt.Policy == nil || opt.Audit == nil || opt.Pins == nil {
		return nil, errors.New("gateway: config, authenticator, policy, audit log and pin store are required")
	}
	if len(opt.AuditKey) < 32 {
		return nil, errors.New("gateway: the audit key must be at least 32 bytes")
	}
	if opt.AuditKeyID != "" {
		if err := argmac.CheckID(opt.AuditKeyID); err != nil {
			return nil, fmt.Errorf("gateway: audit %v", err)
		}
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if opt.Metrics == nil {
		opt.Metrics = metrics.New()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Transport == nil {
		opt.Transport = &http.Transport{
			Proxy:                  nil, // upstream URLs come from config; never route them via the environment
			DialContext:            (&net.Dialer{Timeout: mcp.DefaultDialTimeout, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConnsPerHost:    64,
			IdleConnTimeout:        90 * time.Second,
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  2 * time.Minute,
			MaxResponseHeaderBytes: 64 << 10,
		}
	}
	c := opt.Config
	if opt.Approvals != nil && opt.ApprovalLog != "" {
		return nil, errors.New("gateway: give an approval store or an approval log, not both")
	}
	acfg := c.ApprovalStoreConfig(opt.Now)
	approvals, ownApprovals := opt.Approvals, opt.Approvals == nil
	switch {
	case opt.Approvals != nil:
	case opt.ApprovalLog != "":
		var err error
		if approvals, err = approval.Open(opt.ApprovalLog, acfg); err != nil {
			return nil, err
		}
	default:
		approvals = approval.New(acfg)
	}
	if opt.StaticKeys == nil {
		opt.StaticKeys, _ = keys.OpenStatic("") // in memory: can't fail
	}
	g := &Gateway{opt: opt, cfg: c, log: opt.Log, m: opt.Metrics, now: opt.Now, static: opt.StaticKeys,
		local:     NewLocalCounters(opt.Now),
		approvals: approvals, ownApprovals: ownApprovals, macs: newMACPool(opt.AuditKey),
	}
	g.stages = gatewayStages{listTools: g.m.Stage("mcp.list_tools"), callTool: g.m.Stage("mcp.call_tool"),
		policy: g.m.Stage("mcp.policy"), approval: g.m.Stage("mcp.approval"), upstream: g.m.Stage("mcp.upstream"),
		authenticate: g.m.Stage("mcp.authenticate"), auditStarted: g.m.Stage("mcp.audit_started"),
		auditResult: g.m.Stage("mcp.audit_result")}
	if opt.Counters != nil {
		g.counters = opt.Counters(g.local)
	}
	g.waits, g.endWaits = context.WithCancel(context.Background())
	g.bgCtx, g.bgCancel = context.WithCancel(context.Background())
	g.listDelay, g.listGap = listChangeDelay, listChangeGap
	res, err := c.NewResource()
	if err != nil {
		return nil, err
	}
	g.agents.Store(g.newAgentSet(c, opt.Auth))
	set := &upstreamSet{byName: make(map[string]*upstream, len(c.Upstreams))}
	for _, uc := range c.Upstreams {
		set.byName[uc.Name] = g.newUpstream(uc)
		set.names = append(set.names, uc.Name)
	}
	sort.Strings(set.names)
	g.upset.Store(set)
	g.applied = c
	g.server = mcp.NewServer(mcp.ServerConfig{
		Info:           mcp.Implementation{Name: "toolgate", Version: Version},
		Instructions:   "Tools are named <upstream>.<tool>. Calls are checked against policy, rate limited and audited.",
		Handler:        g,
		AllowedOrigins: opt.AllowedOrigins,
		MaxBodyBytes:   MaxBodyBytes,
		Log:            opt.Log,
		Now:            opt.Now,
		Resource:       res,
	})
	g.m.Gauge("toolgate_approvals_pending", "Approval requests awaiting a decision.", func() float64 { return float64(g.approvals.PendingCount()) })
	g.m.Gauge("toolgate_tools_quarantined", "Tools whose definition changed and awaits review.", func() float64 { return float64(opt.Pins.QuarantinedCount()) })
	g.m.Gauge("toolgate_prompts_quarantined", "Prompts whose definition changed and awaits review.", func() float64 {
		return float64(opt.Pins.Prompts().QuarantinedCount())
	})
	g.m.Gauge("toolgate_sessions_open", "Open legacy MCP sessions.", func() float64 { return float64(g.server.SessionCount()) })
	g.m.Gauge("toolgate_audit_records", "Records in the audit log.", func() float64 { n, _ := opt.Audit.Head(); return float64(n) })
	if err := g.startWebhooks(); err != nil {
		_ = g.stopWebhooks()
		_ = g.closeApprovals()
		return nil, err
	}
	g.collectRuleLimits()
	g.collectBreakers()
	opt.Policy.SetOnReload(g.policyReloaded)
	return g, nil
}

// EndWaits is called when the gateway begins to stop, before its
// listeners drain. Calls waiting for an approval decision (wait_seconds)
// return at once with the pending answer, which tells the agent to call
// again; the request and its approvals so far stay in the approval log
// for the gateway that answers next. Calls that arrive later do not wait.
// Without it, one waiting call holds the drain up for its whole wait.
func (g *Gateway) EndWaits() { g.endWaits() }

// Close delivers the approval events still queued, for up to five
// seconds, ends the background list refreshes and the upstreams'
// notification streams, stops the stdio upstreams' processes and closes
// the approval log it opened (a store given in Options.Approvals stays
// open). The gateway must not serve calls after it.
func (g *Gateway) Close() error {
	g.endWaits()
	errs := []error{g.stopWebhooks()}
	g.stopRefreshes()
	var wg sync.WaitGroup
	g.cfgMu.Lock() // no Apply replaces the set while it closes
	defer g.cfgMu.Unlock()
	for _, u := range g.upstreams().byName {
		wg.Go(func() { _ = u.client.Close() })
	}
	wg.Wait()
	return errors.Join(append(errs, g.closeApprovals())...)
}

// closeApprovals closes the approval store if the gateway opened it.
func (g *Gateway) closeApprovals() error {
	if !g.ownApprovals {
		return nil
	}
	return g.approvals.Close()
}

// Handler returns the agent-facing HTTP handler (/mcp and /healthz).
func (g *Gateway) Handler() http.Handler {
	hs := &httpx.Server{Name: "gateway", Prefix: "toolgate", Log: g.log, Metrics: g.m}
	mux := http.NewServeMux()
	mux.Handle("/mcp", hs.Wrap("/mcp", g.server.ServeHTTP))
	// Protected resource metadata (RFC 9728), at the root and at the
	// path the resource URL inserts it in; 404 without a resource section.
	meta := hs.Wrap("/.well-known/oauth-protected-resource", g.server.MetadataHandler())
	mux.Handle(mcp.MetadataWellKnown, meta)
	mux.Handle(mcp.MetadataWellKnown+"/", meta)
	mux.Handle("GET /healthz", hs.Wrap("/healthz", g.healthz))
	mux.Handle("/", hs.Wrap("other", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "no such endpoint")
	}))
	return mux
}

func (g *Gateway) healthz(w http.ResponseWriter, r *http.Request) {
	if !g.opt.Audit.Healthy() {
		httpx.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "audit log unavailable"})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// agentSet is the part of the configuration that can change while the
// gateway runs: who the agents are, how they authenticate and their limits.
// Each request reads it once.
type agentSet struct {
	auth       *identity.Authenticator
	limits     map[string]Limits
	defaults   Limits
	configKeys []keys.ConfigKey
	admins     adminSet
}

// newAgentSet is the agent set of c. Its authenticator also checks static
// keys against the gateway's static key set, so keys issued and revoked
// on the admin API apply under every configuration.
func (g *Gateway) newAgentSet(c *Config, auth *identity.Authenticator) *agentSet {
	s := &agentSet{auth: auth.WithStatic(staticAt{g.static, g.now}), limits: map[string]Limits{}, defaults: c.Limits, configKeys: configKeys(c),
		admins: newAdminSet(c)}
	for _, a := range c.Agents {
		if a.Limits != nil {
			s.limits[a.ID] = *a.Limits
		}
	}
	return s
}

func (s *agentSet) limitsFor(agent string) Limits {
	if l, ok := s.limits[agent]; ok {
		return l
	}
	return s.defaults
}

// SetAgents puts the agents, the token settings, the limits and the
// administrators of c in force, with auth the authenticator built from c (and the signing keys).
// Requests that have already authenticated finish under the set they
// started with; rate-limit buckets and daily quotas are kept per agent, so
// an agent that stays keeps what it has used. The upstreams and approval
// settings of c are not used: they are fixed when the gateway is built.
// Its resource section is put in force with the agents, since the
// audiences it binds belong to them.
func (g *Gateway) SetAgents(c *Config, auth *identity.Authenticator) error {
	if c == nil || auth == nil {
		return errors.New("gateway: SetAgents needs a config and an authenticator")
	}
	res, err := c.NewResource()
	if err != nil {
		return err
	}
	g.cfgMu.Lock()
	defer g.cfgMu.Unlock()
	g.agents.Store(g.newAgentSet(c, auth))
	g.server.SetResource(res)
	applied := *c
	applied.Upstreams, applied.Approvals = g.applied.Upstreams, g.applied.Approvals
	g.applied = &applied
	return nil
}

func (g *Gateway) limitsFor(agent string) Limits { return g.agents.Load().limitsFor(agent) }

func (g *Gateway) count(name, labels, help string) { g.m.Counter(name, labels, help).Inc() }

// take counts takes where the gateway counts calls (Counters.Take).
// Counters other than the gateway's own are given a copy, so the caller's
// takes stay on its stack and counting in memory allocates nothing.
func (g *Gateway) take(ctx context.Context, takes ...Take) (int, time.Duration) {
	if g.counters != nil {
		return g.counters.Take(ctx, slices.Clone(takes)...)
	}
	return g.local.Take(ctx, takes...)
}

// refund gives back daily takes where the gateway counts calls.
func (g *Gateway) refund(ctx context.Context, takes ...Take) {
	if g.counters != nil {
		g.counters.Refund(ctx, slices.Clone(takes)...)
		return
	}
	g.local.Refund(ctx, takes...)
}

// LocalCounters returns the counts this gateway keeps in memory. A
// leader counts its followers' calls in them, so its limits hold for
// every gateway.
func (g *Gateway) LocalCounters() *LocalCounters { return g.local }

// Authenticate implements mcp.Handler: it checks the credential and the
// agent's overall request rate.
func (g *Gateway) Authenticate(r *http.Request) (any, string, error) {
	defer g.stages.authenticate.Since(time.Now(), false)
	set := g.agents.Load()
	cred := httpx.Bearer(r)
	id, err := set.auth.Authenticate(cred)
	if err != nil {
		g.count("toolgate_auth_failures_total", "", "Requests with a missing or invalid credential.")
		g.log.Warn("authentication failed", "request_id", httpx.RequestID(r.Context()), "reason", err.Error())
		e := mcp.NewError(http.StatusUnauthorized, mcp.CodeUnauthenticated, "missing or invalid credential")
		// RFC 6750 §3.1: a request without credentials gets a challenge
		// without an error code, one with another scheme invalid_request,
		// and a bad credential invalid_token, without saying what was
		// wrong with it.
		switch {
		case cred != "":
			e.Challenge = &mcp.Challenge{Error: mcp.ChallengeInvalidToken,
				Description: "the access token is malformed, expired, revoked or not for this resource"}
		case r.Header.Get("Authorization") != "":
			e.Challenge = &mcp.Challenge{Error: mcp.ChallengeInvalidRequest,
				Description: "send the access token as Authorization: Bearer"}
		default:
			e.Challenge = &mcp.Challenge{}
		}
		return nil, "", e
	}
	if refused, wait := g.take(r.Context(), Take{Kind: TakeRate, Key: platformlimit.Key("agent", id.AgentID),
		Rate: set.limitsFor(id.AgentID).agent()}); refused >= 0 {
		g.count("toolgate_rate_limited_total", `scope="agent"`, "Requests refused by a rate limit.")
		return nil, "", &mcp.Error{RPC: jsonrpc.NewError(mcp.CodeRateLimited, "rate limit exceeded for agent %s", id.AgentID).
			WithData(map[string]any{"scope": "agent", "retry_after_ms": wait.Milliseconds()}),
			Status: http.StatusTooManyRequests, RetryAfter: wait}
	}
	return &id, "agent:" + id.AgentID, nil
}

func subjectOf(id *identity.Identity) policy.Subject {
	return policy.Subject{AgentID: id.AgentID, Owner: id.Owner, Scopes: id.Scopes}
}

// refreshBackoff is how long a failed tool-list refresh is remembered before
// the upstream is asked again, so that callers do not queue up behind
// repeated timeouts.
const refreshBackoff = 5 * time.Second

// toolsOf returns an upstream's tools, refreshing them when older than the
// upstream's TTL or announced changed. While a refresh is running, or
// shortly after one failed, callers get the last good list instead of
// waiting; only a caller with no list at all waits for the refresh.
func (g *Gateway) toolsOf(ctx context.Context, u *upstream) (map[string]*upTool, error) {
	return g.loadTools(ctx, u, false)
}

// loadTools is toolsOf; with wait, a caller that has a list waits for a
// running refresh too and then refreshes unless the list is current, so
// a refresh started before a change was announced is not taken for one
// after it.
func (g *Gateway) loadTools(ctx context.Context, u *upstream, wait bool) (map[string]*upTool, error) {
	ttl := time.Duration(u.cfg.ToolsTTLSeconds) * time.Second
	u.mu.Lock()
	tools, fresh := u.tools, u.stamp.fresh(g.now(), ttl)
	u.mu.Unlock()
	if tools != nil && fresh {
		return tools, nil
	}
	if tools != nil && !wait {
		if !u.refreshMu.TryLock() {
			return tools, nil // another caller is refreshing
		}
	} else {
		u.refreshMu.Lock()
	}
	defer u.refreshMu.Unlock()
	u.mu.Lock()
	tools, fresh = u.tools, u.stamp.fresh(g.now(), ttl)
	failedAt, lastErr, gen := u.failedAt, u.lastErr, u.stamp.gen
	u.mu.Unlock()
	if tools != nil && fresh {
		return tools, nil // refreshed by another caller while we waited
	}
	if !failedAt.IsZero() && g.now().Sub(failedAt) < refreshBackoff {
		if tools != nil {
			return tools, nil
		}
		return nil, lastErr
	}
	bt, ok, _ := u.br.allow()
	if !ok {
		if tools != nil {
			return tools, nil
		}
		return nil, errBreakerOpen{u.cfg.Name}
	}
	cctx, cancel := context.WithTimeout(ctx, u.cfg.Timeout())
	defer cancel()
	cctx, sp := trace.Start(cctx, "mcp.list_tools")
	sp.SetString("mcp.upstream", u.cfg.Name)
	listStart := time.Now()
	defs, err := u.client.ListTools(cctx)
	u.br.done(bt, resultOf(ctx, err))
	g.stages.listTools.Since(listStart, err != nil)
	if err != nil {
		sp.Fail(err.Error())
	}
	sp.End()
	if err != nil {
		g.count("toolgate_upstream_errors_total", metrics.Labels("upstream", u.cfg.Name, "op", "tools/list"), "Failed upstream requests.")
		g.log.Error("listing upstream tools failed", "upstream", u.cfg.Name, "error", err.Error())
		u.mu.Lock()
		u.failedAt, u.lastErr = g.now(), err
		u.mu.Unlock()
		if tools != nil {
			return tools, nil
		}
		return nil, err
	}
	list := g.buildTools(ctx, u.cfg.Name, defs)
	u.mu.Lock()
	u.tools, u.failedAt, u.lastErr = list, time.Time{}, nil
	u.stamp.fetchedAt(g.now(), gen)
	u.mu.Unlock()
	return list, nil
}

// buildTools validates upstream definitions and records each one with the
// pin store, which quarantines changed definitions.
func (g *Gateway) buildTools(ctx context.Context, up string, defs []mcp.Tool) map[string]*upTool {
	out := map[string]*upTool{}
	dup := map[string]bool{}
	for i, d := range defs {
		if i >= MaxToolsPerUpstream {
			g.log.Warn("upstream lists too many tools; the rest are ignored", "upstream", up, "limit", MaxToolsPerUpstream)
			break
		}
		ns := up + "." + d.Name
		if !mcp.ValidToolName(d.Name) || !mcp.ValidToolName(ns) {
			g.log.Warn("ignoring tool with an invalid name", "upstream", up, "tool", fmt.Sprintf("%.80q", d.Name))
			continue
		}
		if _, seen := out[d.Name]; seen || dup[d.Name] {
			delete(out, d.Name)
			dup[d.Name] = true
			g.log.Warn("ignoring tool listed twice", "upstream", up, "tool", d.Name)
			continue
		}
		canon, err := d.Canonical()
		if err != nil {
			g.log.Warn("ignoring invalid tool definition", "upstream", up, "tool", d.Name, "error", err.Error())
			continue
		}
		params, err := mcp.HeaderParams(d.InputSchema)
		if err != nil {
			g.log.Warn("ignoring tool with invalid x-mcp-header annotations", "upstream", up, "tool", d.Name, "error", err.Error())
			continue
		}
		ut := &upTool{def: d, hash: pins.Hash(canon), params: params}
		_, newly, err := g.opt.Pins.Observe(ns, canon)
		if err != nil {
			g.log.Error("saving tool pin failed", "tool", ns, "error", err.Error())
		}
		if newly {
			p, _ := g.opt.Pins.Get(ns)
			g.log.Warn("tool definition changed; quarantined until approved", "tool", ns, "trusted_hash", p.Hash, "new_hash", p.PendingHash)
			g.count("toolgate_tools_quarantined_total", "", "Tool definitions quarantined after a change.")
			g.audit(ctx, "tool_quarantined", map[string]any{"tool": ns, "trusted_hash": p.Hash, "new_hash": p.PendingHash})
		}
		out[d.Name] = ut
	}
	return out
}

// ListTools implements mcp.Handler: the tools this agent may call, from
// every reachable upstream, namespaced and in a stable order. Quarantined
// tools and tools no policy rule could allow are left out.
func (g *Gateway) ListTools(ctx context.Context, c *mcp.Caller) ([]mcp.Tool, error) {
	id := c.Principal.(*identity.Identity)
	p := g.opt.Policy.Current()
	subj := subjectOf(id)
	// Upstreams are asked in parallel, so one slow upstream delays the list
	// by its own timeout at most, not by the sum of all of them.
	set := g.upstreams()
	lists := make([]map[string]*upTool, len(set.names))
	names := g.eachUpstreamOf(set, func(i int, u *upstream) {
		if tools, err := g.toolsOf(ctx, u); err == nil {
			lists[i] = tools
		}
	})
	var out []mcp.Tool
	for i, name := range names {
		tools := lists[i] // nil when the upstream is down; list the others
		names := make([]string, 0, len(tools))
		for n := range tools {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			t := tools[n]
			ns := name + "." + n
			if !g.opt.Pins.Trusted(ns, t.hash) || !p.Visible(subj, name, n) {
				continue
			}
			d := t.def
			d.Name = ns
			out = append(out, d)
		}
	}
	return out, nil
}

func (g *Gateway) audit(ctx context.Context, event string, data map[string]any) error {
	return g.auditMap(ctx, event, data, false)
}

// appendAudit writes one record, durable before it returns unless the
// record ends a call and Options.DeferResultSync is set.
func (g *Gateway) appendAudit(ctx context.Context, event string, data any, ends bool) error {
	// The envelope carries only the correlation ID, so the data is
	// toolgate's record as it was and recorded decisions do not change.
	env := audit.Envelope{CorrelationID: logging.CorrelationID(ctx)}
	if ends && g.opt.DeferResultSync {
		return g.opt.Audit.AppendDeferred(event, env, data)
	}
	return g.opt.Audit.AppendWith(event, env, data)
}

// auditMap is audit for a record that may end a call (ends).
func (g *Gateway) auditMap(ctx context.Context, event string, data map[string]any, ends bool) error {
	if rid := httpx.RequestID(ctx); rid != "" {
		data["request_id"] = rid
	}
	err := g.appendAudit(ctx, event, data, ends)
	if err != nil {
		g.count("toolgate_audit_failures_total", "", "Audit records that could not be written.")
		g.log.ErrorContext(ctx, "audit append failed", "event", event, "error", err.Error())
	} else {
		g.count("toolgate_audit_records_total", metrics.Labels("event", event), "Audit records written.")
	}
	return err
}

// truncate cuts s to at most n bytes on a character boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func rpcErr(status, code int, data map[string]any, format string, args ...any) *mcp.Error {
	e := jsonrpc.NewError(code, format, args...)
	if data != nil {
		e = e.WithData(data)
	}
	return &mcp.Error{RPC: e, Status: status}
}

func unknownTool(name string) *mcp.Error {
	return rpcErr(http.StatusOK, jsonrpc.CodeInvalidParams, nil, "Unknown tool: %.200s", name)
}

// CallTool implements mcp.Handler.
func (g *Gateway) CallTool(ctx context.Context, c *mcp.Caller, name string, args map[string]any) (_ map[string]any, err error) {
	start := g.now()
	defer func(t time.Time) { g.stages.callTool.Since(t, outage(err)) }(time.Now())
	id := c.Principal.(*identity.Identity)
	// The call's span, with a child for each stage that can take time: the
	// policy decision (and the relationship checks it makes), waiting for
	// approval, and the upstream request.
	ctx, sp := trace.Start(ctx, "mcp.call_tool")
	defer sp.End()
	if sp != nil {
		sp.SetAttr(trace.String("mcp.agent", id.AgentID), trace.String("mcp.tool", truncate(name, 128)),
			trace.String("mcp.protocol", c.Version))
	}
	// early records refusals that happen before the tool is known. The name
	// came from the agent, so it is cut short and kept out of metric labels.
	early := func(outcome string, e *mcp.Error) (map[string]any, error) {
		sp.SetString("mcp.outcome", outcome)
		auditStart := time.Now()
		aerr := g.auditMap(ctx, "tool_call", map[string]any{"agent": id.AgentID, "owner": id.Owner, "auth": id.Method,
			"requested_tool": truncate(name, 128), "decision": "deny", "stage": "refused", "outcome": outcome}, true)
		g.stages.auditResult.Since(auditStart, aerr != nil)
		g.count("toolgate_tool_calls_total", metrics.Labels("upstream", "", "tool", "", "outcome", outcome), "Tool calls by outcome.")
		return nil, e
	}
	upName, toolName, ok := strings.Cut(name, ".")
	if !ok {
		return early("unknown_tool", unknownTool(name))
	}
	u, release := g.acquire(upName)
	defer release()
	if u == nil {
		return early("unknown_tool", unknownTool(name))
	}
	tools, err := g.toolsOf(ctx, u)
	if err != nil {
		return early("upstream_unavailable", rpcErr(http.StatusBadGateway, mcp.CodeUpstreamError, nil, "upstream %s is unavailable", upName))
	}
	t, ok := tools[toolName]
	if !ok {
		return early("unknown_tool", unknownTool(name))
	}
	// The canonical arguments are encoded into a pooled buffer and hashed
	// there; approve copies them if it keeps them.
	rec := newRecord()
	defer rec.release()
	cb := canonBuffers.Get().(*[]byte)
	defer putCanonBuffer(cb)
	canonArgs, err := jsonrpc.AppendCanonical((*cb)[:0], args)
	if err != nil {
		return nil, rpcErr(http.StatusBadRequest, jsonrpc.CodeInvalidParams, nil, "arguments cannot be encoded")
	}
	*cb = canonArgs
	p := g.opt.Policy.Current()
	rec.str("agent", id.AgentID)
	rec.str("owner", id.Owner)
	rec.str("auth", id.Method)
	rec.str("upstream", upName)
	rec.str("tool", toolName)
	rec.str("args_hmac", g.argsHMAC(canonArgs))
	rec.str("args_preview", guard.Preview(args, PreviewChars))
	rec.str("policy", p.Hash)
	rec.str("protocol", c.Version)
	if g.opt.AuditKeyID != "" {
		rec.str("args_key", g.opt.AuditKeyID)
	}
	if id.KeyID != "" {
		rec.str("key_id", id.KeyID)
	}
	refuse := func(outcome string, e *mcp.Error) (map[string]any, error) {
		rec.str("stage", "refused")
		rec.str("outcome", outcome)
		sp.SetString("mcp.outcome", outcome)
		if d, ok := rec.getStr("decision"); ok {
			sp.SetString("mcp.decision", d)
		}
		g.auditResultRecord(ctx, rec)
		g.count("toolgate_tool_calls_total", metrics.Labels("upstream", upName, "tool", toolName, "outcome", outcome), "Tool calls by outcome.")
		return nil, e
	}

	if !g.opt.Pins.Trusted(name, t.hash) {
		rec.str("decision", "deny")
		rec.str("rule_id", "tool-quarantine")
		return refuse("quarantined", rpcErr(http.StatusOK, mcp.CodeToolQuarantined, map[string]any{"tool": name},
			"tool %s changed its definition and is quarantined until an administrator reviews it", name))
	}
	if !c.Legacy {
		if err := mcp.CheckParamHeaders(c.Header, t.params, args); err != nil {
			rec.str("decision", "deny")
			rec.str("rule_id", "header-mismatch")
			return refuse("header_mismatch", rpcErr(http.StatusBadRequest, mcp.CodeHeaderMismatch, nil, "Header mismatch: %v", err))
		}
	}

	subj := subjectOf(id)
	subj.Session = policy.Session{Auth: id.Method, Issuer: id.Issuer, KeyID: id.KeyID, Protocol: c.Version}
	pctx, psp := trace.Start(ctx, "mcp.policy")
	policyStart := time.Now()
	d := p.DecideAt(pctx, start, subj, upName, toolName, args, g.engine)
	g.stages.policy.Since(policyStart, d.Unavailable)
	if psp != nil {
		psp.SetAttr(trace.String("mcp.rule_id", d.RuleID), trace.Bool("mcp.allowed", d.Allowed),
			trace.Int("mcp.checks", int64(len(d.Checks))))
		if d.Unavailable {
			psp.Fail(d.Reason)
		}
		psp.End()
	}
	sp.SetString("mcp.rule_id", d.RuleID)
	rec.str("rule_id", d.RuleID)
	if d.ConstraintRuleID != "" {
		rec.str("constraint_rule_id", d.ConstraintRuleID)
	}
	if len(d.Checks) > 0 {
		checks := make([]string, len(d.Checks))
		for i, t := range d.Checks {
			checks[i] = t.String()
			if !t.Cached {
				g.count("toolgate_relationship_checks_total", `result="`+t.Outcome+`"`, "Relationship checks made by tool rules, by result.")
			}
		}
		rec.set(anyField("checks", checks))
	}
	if !d.Allowed {
		rec.str("decision", "deny")
		rec.str("reason", d.Reason)
		if d.Unavailable {
			// An outage, not a denial: the engine could not answer.
			g.log.Error("relationship check failed", "agent", id.AgentID, "tool", name, "rule", orDefault(d.ConstraintRuleID, d.RuleID), "reason", d.Reason)
			return refuse("check_unavailable", rpcErr(http.StatusServiceUnavailable, mcp.CodeCheckUnavailable,
				map[string]any{"rule_id": orDefault(d.ConstraintRuleID, d.RuleID)}, "the access check could not be made; try again"))
		}
		if d.RuleID == policy.DefaultDenyID && d.ConstraintRuleID == "" && !p.Visible(subjectOf(id), upName, toolName) {
			// Do not confirm that a tool the agent cannot see exists.
			return refuse("denied", unknownTool(name))
		}
		return refuse("denied", rpcErr(http.StatusOK, mcp.CodePolicyDenied,
			map[string]any{"rule_id": d.RuleID, "reason": d.Reason}, "denied by policy: %s", d.Reason))
	}
	rec.str("decision", "allow")
	lim := g.limitsFor(id.AgentID)
	headers, err := mcp.ParamHeaders(t.params, args)
	if err != nil {
		return refuse("invalid_arguments", rpcErr(http.StatusBadRequest, jsonrpc.CodeInvalidParams, nil, "%v", err))
	}

	// The tool's bucket, then the allowing rule's own limits, counted per
	// agent and rule. The key names the limits, so a reload that keeps
	// them keeps the counts.
	ruleKey := ""
	rates := []Take{{Kind: TakeRate, Key: platformlimit.Key("tool", id.AgentID, name), Rate: lim.tool()}}
	if d.Limits != nil {
		ruleKey = d.Limits.Key(id.AgentID)
		rates = append(rates, Take{Kind: TakeRate, Key: ruleKey, Rate: d.Limits.Rate})
	}
	switch refused, wait := g.take(ctx, rates...); refused {
	case 0:
		g.count("toolgate_rate_limited_total", `scope="tool"`, "Requests refused by a rate limit.")
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeRateLimited, map[string]any{"scope": "tool", "retry_after_ms": wait.Milliseconds()},
			"rate limit exceeded for %s", name)
		e.RetryAfter = wait
		return refuse("rate_limited", e)
	case 1:
		g.count("toolgate_rate_limited_total", `scope="rule"`, "Requests refused by a rate limit.")
		g.count("toolgate_rule_limit_refusals_total", metrics.Labels("rule_id", d.RuleID, "limit", "rate"), ruleRefusalsHelp)
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeRateLimited,
			map[string]any{"scope": "rule", "rule_id": d.RuleID, "retry_after_ms": wait.Milliseconds()},
			"rate limit of rule %s exceeded for %s", d.RuleID, name)
		e.RetryAfter = wait
		return refuse("rate_limited", e)
	}

	approvalID := ""
	if d.RequiresApproval {
		approvers, err := d.Approvers.Resolve(subj, args)
		if err != nil {
			return refuse("invalid_arguments", rpcErr(http.StatusBadRequest, jsonrpc.CodeInvalidParams,
				map[string]any{"rule_id": d.RuleID}, "rule %s cannot name the approvers of this call: %v", d.RuleID, err))
		}
		var e *mcp.Error
		actx, asp := trace.Start(ctx, "mcp.approval")
		approvalStart := time.Now()
		argsSum := sha256.Sum256(canonArgs)
		approvalID, e = g.approve(actx, id, name, d.RuleID, approvers, d.ApprovalsRequired, canonArgs, hex.EncodeToString(argsSum[:]), rec)
		g.stages.approval.Since(approvalStart, e != nil && e.Status >= http.StatusInternalServerError)
		if asp != nil {
			asp.SetInt("mcp.approvals_required", int64(d.ApprovalsRequired))
			if e != nil {
				outcome, _ := rec.getStr("outcome")
				asp.SetString("mcp.outcome", outcome)
			}
			asp.End()
		}
		if e != nil {
			outcome, _ := rec.getStr("outcome")
			return refuse(outcome, e)
		}
	}

	// The agent's daily quota and the rule's: a call the rule's quota
	// refuses is given back to the agent's.
	quotas := []Take{{Kind: TakeQuota, Key: id.AgentID, Limit: lim.DailyQuota}}
	if d.Limits != nil && d.Limits.Daily > 0 {
		quotas = append(quotas, Take{Kind: TakeDaily, Key: ruleKey, Limit: d.Limits.Daily, Zone: d.Limits.Zone})
	}
	switch refused, wait := g.take(ctx, quotas...); refused {
	case 0:
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeQuotaExceeded, map[string]any{"limit": lim.DailyQuota},
			"daily quota of %d calls is used up", lim.DailyQuota)
		e.RetryAfter = wait
		return refuse("quota_exceeded", e)
	case 1:
		g.count("toolgate_rule_limit_refusals_total", metrics.Labels("rule_id", d.RuleID, "limit", "daily"), ruleRefusalsHelp)
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeQuotaExceeded,
			map[string]any{"limit": d.Limits.Daily, "rule_id": d.RuleID},
			"daily quota of %d calls under rule %s is used up", d.Limits.Daily, d.RuleID)
		e.RetryAfter = wait
		return refuse("quota_exceeded", e)
	}
	// refund gives back the quotas of a call that was counted and not
	// made. It outlives the request's context, which may be what ended
	// the call.
	refund := func() { g.refund(context.WithoutCancel(ctx), quotas...) }

	rec.str("stage", "started")
	auditStart := time.Now()
	err = g.auditRecord(ctx, "tool_call", rec)
	g.stages.auditStarted.Since(auditStart, err != nil)
	if err != nil {
		refund()
		return nil, rpcErr(http.StatusServiceUnavailable, mcp.CodeAuditUnavailable, nil,
			"the audit log is unavailable, so calls are refused")
	}
	finish := func(outcome string, extra ...field) {
		rec.str("stage", "completed")
		rec.str("outcome", outcome)
		sp.SetString("mcp.outcome", outcome)
		sp.SetString("mcp.decision", "allow")
		rec.set(intField("latency_ms", g.now().Sub(start).Milliseconds()))
		for _, f := range extra {
			rec.set(f)
		}
		g.auditResultRecord(ctx, rec)
		g.count("toolgate_tool_calls_total", metrics.Labels("upstream", upName, "tool", toolName, "outcome", outcome), "Tool calls by outcome.")
	}

	if !u.sem.Acquire(ctx, slotWait) {
		refund()
		finish("upstream_busy")
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeUpstreamBusy, nil, "upstream %s is at its concurrency limit", upName)
		e.RetryAfter = time.Second
		return nil, e
	}
	defer u.sem.Release()
	// The breaker is asked before the approval is used, so a call it
	// refuses keeps its grant for the retry.
	bt, ok, retry := u.br.allow()
	if !ok {
		refund()
		finish("upstream_open")
		return nil, breakerOpenErr(upName, retry)
	}
	// Use the approval only now, when nothing but the upstream itself can stop
	// the call. Another identical call may have used it in the meantime.
	if approvalID != "" && !g.approvals.Consume(approvalID) {
		u.br.done(bt, resultNeutral)
		refund()
		finish("approval_pending")
		return nil, rpcErr(http.StatusOK, mcp.CodeApprovalPending, map[string]any{"approval_id": approvalID, "status": "used"},
			"the approval was used by another identical call; this call needs a new approval")
	}
	cctx, cancel := context.WithTimeout(ctx, u.cfg.Timeout())
	defer cancel()
	cctx, usp := trace.Start(cctx, "mcp.upstream")
	usp.SetString("mcp.upstream", upName)
	upstreamStart := time.Now()
	res, err := u.client.CallTool(cctx, toolName, args, headers)
	u.br.done(bt, resultOf(ctx, err))
	g.stages.upstream.Since(upstreamStart, err != nil)
	if err != nil {
		usp.Fail(err.Error())
	}
	usp.End()
	if err != nil {
		return nil, g.upstreamFailure(upName, "tools/call", d.RuleID, err, d.Output, finish)
	}
	delete(res, "_meta")
	delete(res, "resultType")
	rep := d.Output.Apply(res)
	if rep.Refused != "" {
		// The upstream ran the call, so this is not refunded; the result
		// is withheld whole, since what matched may be anywhere in it.
		finish("result_refused", strField("result", rep.Decision()), strField("result_pattern", rep.Refused),
			intField("response_bytes", int64(rep.BytesBefore)))
		return nil, rpcErr(http.StatusOK, mcp.CodeResultRefused,
			map[string]any{"rule_id": d.RuleID, "pattern": rep.Refused},
			"the result of %s was refused by rule %s: it matched %s", name, d.RuleID, rep.Refused)
	}
	outcome := "ok"
	if isErr, _ := res["isError"].(bool); isErr {
		outcome = "tool_error"
	}
	rec.set(intField("response_bytes", int64(rep.BytesAfter)))
	rec.set(intField("redactions", int64(rep.Redactions)))
	rec.set(boolField("truncated", rep.Truncated))
	if d.Output.Denies() {
		// A rule with result rules records what they decided. Records under
		// other rules keep the fields they always had.
		rec.str("result", rep.Decision())
	}
	finish(outcome)
	if rep.Redactions > 0 {
		g.m.Counter("toolgate_redactions_total", "", "Secrets redacted from tool results.").Add(uint64(rep.Redactions))
	}
	return res, nil
}

// upstreamFailure maps an upstream error to what the agent sees. Upstream
// error text is passed on only in short form, through the rule's redaction
// patterns and the built-in ones, and not at all when one of the rule's
// deny patterns matches it.
func (g *Gateway) upstreamFailure(up, op, ruleID string, err error, out *guard.Guard, finish func(string, ...field)) *mcp.Error {
	g.count("toolgate_upstream_errors_total", metrics.Labels("upstream", up, "op", op), "Failed upstream requests.")
	var re *mcp.RPCError
	switch {
	case mcp.IsTimeout(err):
		finish("upstream_timeout")
		return rpcErr(http.StatusGatewayTimeout, mcp.CodeUpstreamTimeout, nil, "upstream %s did not answer in time", up)
	case errors.As(err, &re):
		if pat := out.DeniedText(re.Err.Message); pat != "" {
			finish("upstream_error", intField("upstream_code", int64(re.Err.Code)), strField("result", "refuse"), strField("result_pattern", pat))
			return rpcErr(http.StatusBadGateway, mcp.CodeUpstreamError,
				map[string]any{"upstream_code": re.Err.Code, "rule_id": ruleID, "pattern": pat},
				"upstream %s rejected the call; its message was withheld by rule %s: it matched %s", up, ruleID, pat)
		}
		msg := out.RedactText(truncate(re.Err.Message, 200))
		finish("upstream_error", intField("upstream_code", int64(re.Err.Code)))
		return rpcErr(http.StatusBadGateway, mcp.CodeUpstreamError, map[string]any{"upstream_code": re.Err.Code},
			"upstream %s rejected the call: %s", up, msg)
	case errors.Is(err, mcp.ErrResponseTooLarge):
		finish("upstream_error", strField("error", "response too large"))
		return rpcErr(http.StatusBadGateway, mcp.CodeUpstreamError, nil, "upstream %s sent a response larger than the limit", up)
	case errors.Is(err, mcp.ErrInputRequired):
		finish("upstream_error", strField("error", "input required"))
		return rpcErr(http.StatusBadGateway, mcp.CodeUpstreamError, nil, "upstream %s asked for interactive input, which toolgate does not relay", up)
	default:
		g.log.Error("upstream call failed", "upstream", up, "error", err.Error())
		finish("upstream_error", strField("error", "unavailable"))
		return rpcErr(http.StatusBadGateway, mcp.CodeUpstreamError, nil, "upstream %s is unavailable", up)
	}
}

// approve runs the approval step. It returns the approval to consume when
// the call may proceed, and sets the record's outcome otherwise.
func (g *Gateway) approve(ctx context.Context, id *identity.Identity, tool, ruleID string, approvers *approval.Approvers,
	required int, canonArgs []byte, argsHash string, rec *callRecord) (string, *mcp.Error) {
	b := approval.Binding{AgentID: id.AgentID, Owner: id.Owner, Tool: tool, ArgsHash: argsHash,
		Arguments: json.RawMessage(slices.Clone(canonArgs)), RuleID: ruleID, Approvers: approvers, Required: required}
	req, out, err := g.approvals.Begin(b)
	if err != nil && !errors.Is(err, approval.ErrTooMany) {
		g.log.Error("opening an approval request failed", "agent", id.AgentID, "tool", tool, "error", err.Error())
		rec.str("outcome", "approval_unavailable")
		e := rpcErr(http.StatusServiceUnavailable, mcp.CodeApprovalPending, map[string]any{"status": "unavailable"},
			"the approval request could not be recorded; try again later")
		e.RetryAfter = 10 * time.Second
		return "", e
	}
	if err != nil {
		rec.str("outcome", "approval_limit")
		e := rpcErr(http.StatusTooManyRequests, mcp.CodeRateLimited, map[string]any{"scope": "approvals"},
			"too many open approval requests; wait for a decision")
		e.RetryAfter = 10 * time.Second
		return "", e
	}
	rec.str("approval_id", req.ID)
	if out == approval.OutcomeOpened {
		g.log.Info("approval requested", "approval_id", req.ID, "agent", id.AgentID, "tool", tool)
		argsHMAC, _ := rec.getStr("args_hmac")
		argsPreview, _ := rec.getStr("args_preview")
		data := map[string]any{"approval_id": req.ID, "agent": id.AgentID,
			"tool": tool, "rule_id": ruleID, "args_hmac": argsHMAC, "args_preview": argsPreview}
		if k, ok := rec.getStr("args_key"); ok {
			data["args_key"] = k
		}
		if req.ApprovalsRequired > 1 {
			data["approvals_required"] = req.ApprovalsRequired
		}
		_ = g.audit(ctx, "approval_requested", data)
		g.notify(approval.EventRequested, req, "")
	}
	if out == approval.OutcomeOpened || out == approval.OutcomePending {
		if wait := time.Duration(g.cfg.Approvals.WaitSeconds) * time.Second; wait > 0 && g.waits.Err() == nil {
			wctx, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(g.waits, cancel)
			out = g.approvals.Wait(wctx, req.ID, wait)
			stop()
			cancel()
		}
	}
	switch out {
	case approval.OutcomeProceed:
		return req.ID, nil
	case approval.OutcomeDenied:
		rec.str("outcome", "approval_denied")
		return "", rpcErr(http.StatusOK, mcp.CodeApprovalDenied, map[string]any{"approval_id": req.ID}, "a human denied this call")
	default:
		rec.str("outcome", "approval_pending")
		data := map[string]any{
			"approval_id": req.ID, "status": "pending", "expires_at": req.ExpiresAt.UTC().Format(time.RFC3339),
			"retry": "call the tool again with the same arguments once approved",
		}
		if req.ApprovalsRequired > 1 {
			// req is the snapshot from Begin; approvals given while this
			// call waited are not counted.
			if cur, ok := g.approvals.Get(req.ID); ok {
				req = cur
			}
			data["approvals_required"], data["approvals"] = req.ApprovalsRequired, len(req.Approvals)
			return "", rpcErr(http.StatusOK, mcp.CodeApprovalPending, data,
				"this call needs approval by %d people (request %s, %d so far)", req.ApprovalsRequired, req.ID, len(req.Approvals))
		}
		return "", rpcErr(http.StatusOK, mcp.CodeApprovalPending, data, "this call needs human approval (request %s)", req.ID)
	}
}

func (g *Gateway) policyReloaded(r policy.ReloadResult) {
	data := map[string]any{"previous": r.PrevHash, "current": r.Hash}
	if r.Err != nil {
		data["error"] = r.Err.Error()
		g.count("toolgate_policy_reloads_total", `result="rejected"`, "Policy reload attempts.")
		g.log.Error("policy reload rejected; the previous policy stays in force", "error", r.Err.Error())
		_ = g.audit(context.Background(), "policy_rejected", data)
		return
	}
	g.count("toolgate_policy_reloads_total", `result="applied"`, "Policy reload attempts.")
	g.log.Info("policy reloaded", "hash", r.Hash)
	_ = g.audit(context.Background(), "policy_applied", data)
}

// engine is the CheckEngine policy decisions ask.
func (g *Gateway) engine(ctx context.Context) (policy.Checker, error) {
	if g.opt.Engine == nil {
		return nil, errors.New("no authorization engine in this process: run authz run with its serve part")
	}
	e, err := g.opt.Engine(ctx)
	if err != nil {
		return nil, err
	}
	return e, nil
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// gatewayStages time a tool call's stages into authz_stage_duration_seconds:
// the whole call (an error when it ended in an outage, see outage), the
// policy decision with its relationship checks (an error when a check could
// not be made), waiting for approval (an error when the approval store
// failed), the upstream request and an upstream's tools/list (an error when
// the upstream failed). Around them, authenticating every MCP request
// (never an error: a refused credential is an answer), and the call's two
// audit records, each written and fsynced while the call waits: the
// started record before the upstream is contacted, and the record that
// ends the call, completed or refused (an error when the log could not
// take it). Together they break a call's added latency down by stage
// (bench/pgo reads them over a fixed-rate run).
type gatewayStages struct {
	listTools, callTool, policy, approval, upstream *metrics.Stage
	authenticate, auditStarted, auditResult         *metrics.Stage
}

// auditResultRecord writes the tool_call record that ends a call, timed
// as the mcp.audit_result stage: with Options.DeferResultSync its write
// only, the fsync following the answer.
func (g *Gateway) auditResultRecord(ctx context.Context, rec *callRecord) {
	start := time.Now()
	err := g.auditRecordEnds(ctx, "tool_call", rec, true)
	g.stages.auditResult.Since(start, err != nil)
}

// outage reports whether a call's error is the platform's or an upstream's
// failure (a 5xx answer) rather than a refusal or a bad request. CallTool
// returns its errors as *mcp.Error itself, never wrapped.
func outage(err error) bool {
	e, ok := err.(*mcp.Error)
	return ok && e != nil && e.Status >= http.StatusInternalServerError
}
