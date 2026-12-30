package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/gateway"
	"github.com/laiwf94/authz/internal/agents/httpx"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Followers. A follower, "authz mcp" with follow (AUTHZ_MCP_FOLLOW) set to
// its leader's agent base URL and the first of replication_keys, streams
// the leader's disk store (ReplicationPath) into a copy, in memory or, with
// data_dir, on disk (promote.go says how such a copy is promoted), opens
// the pins and approvals in it as a follower's (pins.OpenFollower,
// approval.OpenFollower), and serves agents from them:
//
//   - A tool or prompt definition the copy trusts, or has quarantined
//     already, is answered from the copy. Any other definition is sent to
//     the leader (PinsObservePath), which pins it on first use or
//     quarantines the change for every gateway.
//   - A call that needs approval opens its request on the leader
//     (ApprovalsBeginPath) and waits on the follower: the leader's
//     decision reaches the copy through the stream and wakes it. The grant
//     is used on the leader (ApprovalsConsumePath), so the leader's lock
//     decides which call runs, whichever gateway took it.
//   - Deciding requests and approving definitions are the leader's: on a
//     follower's admin API they are refused with 409 and code "follower".
//
// The leader answers each write with its head once the write committed,
// and the follower waits, up to a bound, until its copy has applied it, so
// the request it opened or the pin it wrote is there for the next read.
// Each endpoint takes POST with one of the replication keys as the bearer
// token.
//
// Rate limits and daily quotas are counted on the leader for every
// gateway (LimitsTakePath, limits.go). Agent keys issued on the admin API
// (static-keys.json in state_dir) are each gateway's own.

// Where a leader takes its followers' writes.
const (
	ApprovalsBeginPath   = ReplicationPath + "/approvals/begin"
	ApprovalsConsumePath = ReplicationPath + "/approvals/consume"
	PinsObservePath      = ReplicationPath + "/pins/observe"
)

// maxWriteBody bounds the body of a follower's write: a request's
// arguments or a definition, which the gateway caps far below this.
const maxWriteBody = 8 << 20

// beginRequest is the body of a request to ApprovalsBeginPath: the
// approval.Binding of the call. Arguments are sent as base64, so the bytes
// shown to approvers are the follower's exactly.
type beginRequest struct {
	AgentID   string              `json:"agent_id"`
	Owner     string              `json:"owner,omitempty"`
	Tool      string              `json:"tool"`
	ArgsHash  string              `json:"arguments_sha256"`
	Arguments []byte              `json:"arguments"`
	RuleID    string              `json:"rule_id"`
	Approvers *approval.Approvers `json:"approvers,omitempty"`
	Required  int                 `json:"required,omitempty"`
}

type beginResponse struct {
	Request  approval.Request `json:"request"`
	Outcome  string           `json:"outcome"`
	Revision uint64           `json:"revision"`
}

type consumeRequest struct {
	ID string `json:"id"`
}

type consumeResponse struct {
	Consumed bool   `json:"consumed"`
	Revision uint64 `json:"revision"`
}

// observeRequest is the body of a request to PinsObservePath. The
// definition is sent as base64, so its hash is of the follower's bytes.
type observeRequest struct {
	Kind       pins.Kind `json:"kind"`
	Name       string    `json:"name"`
	Definition []byte    `json:"definition"`
}

type observeResponse struct {
	Trusted     bool   `json:"trusted"`
	Quarantined bool   `json:"newly_quarantined"`
	Revision    uint64 `json:"revision"`
}

// outcomes names approval.Outcome on the wire.
var outcomes = map[approval.Outcome]string{
	approval.OutcomePending: "pending", approval.OutcomeOpened: "opened",
	approval.OutcomeProceed: "proceed", approval.OutcomeDenied: "denied",
}

func outcomeNamed(name string) (approval.Outcome, bool) {
	for o, n := range outcomes {
		if n == name {
			return o, true
		}
	}
	return 0, false
}

// codeTooMany is the leader's answer to a request over its approval
// limits.
const codeTooMany = "too_many"

// leaderHandler serves the replication stream and the followers' writes
// in front of the agent handler. The stream sets its own deadline for
// every write, so the listener's write timeout does not cut it. Once a
// newer epoch has fenced the leader, the followers' writes and limits are
// refused with 503 "fenced": the new leader holds the pins and approvals,
// and a follower counts its limits on its own until it follows the new
// leader.
func leaderHandler(agent http.Handler, repl *replication.Server, ds *dataStore, counters gateway.Counters, log *slog.Logger) http.Handler {
	z := &zones{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case ReplicationPath:
			repl.ServeHTTP(w, r)
		case ApprovalsBeginPath, ApprovalsConsumePath, PinsObservePath, LimitsTakePath, LimitsRefundPath:
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				replError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
				return
			}
			if !repl.Authorized(r) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="replication"`)
				replError(w, http.StatusUnauthorized, "unauthorized", "missing or unknown replication key")
				return
			}
			if by, fenced := ds.fence.Fenced(); fenced {
				replError(w, http.StatusServiceUnavailable, codeFenced, fencedMessage(ds.fence.Epoch().Epoch, by))
				return
			}
			if r.URL.Path == LimitsTakePath || r.URL.Path == LimitsRefundPath {
				leaderLimits(w, r, counters, z)
				return
			}
			leaderWrite(w, r, ds, log)
		default:
			agent.ServeHTTP(w, r)
		}
	})
}

// leaderWrite makes one follower's write on the leader's stores and
// answers with the head of the leader's store after it.
func leaderWrite(w http.ResponseWriter, r *http.Request, ds *dataStore, log *slog.Logger) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWriteBody))
	dec.DisallowUnknownFields()
	var out any
	switch r.URL.Path {
	case ApprovalsBeginPath:
		var req beginRequest
		if err := dec.Decode(&req); err != nil || dec.More() || req.AgentID == "" || req.Tool == "" || req.ArgsHash == "" {
			replError(w, http.StatusBadRequest, "invalid", "the body must be a binding with agent_id, tool and arguments_sha256")
			return
		}
		q, o, err := ds.approvals.Begin(approval.Binding{AgentID: req.AgentID, Owner: req.Owner, Tool: req.Tool, ArgsHash: req.ArgsHash,
			Arguments: json.RawMessage(req.Arguments), RuleID: req.RuleID, Approvers: req.Approvers, Required: req.Required})
		switch {
		case errors.Is(err, approval.ErrTooMany):
			replError(w, http.StatusTooManyRequests, codeTooMany, err.Error())
			return
		case errors.Is(err, approval.ErrUnavailable):
			log.Error("opening a follower's approval request failed", "agent", req.AgentID, "tool", req.Tool, "error", err.Error())
			replError(w, http.StatusServiceUnavailable, "unavailable", "the approval request could not be recorded")
			return
		case err != nil:
			replError(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		out = beginResponse{Request: q, Outcome: outcomes[o], Revision: uint64(ds.m.Head())}
	case ApprovalsConsumePath:
		var req consumeRequest
		if err := dec.Decode(&req); err != nil || dec.More() || req.ID == "" {
			replError(w, http.StatusBadRequest, "invalid", `the body must be {"id": ...}`)
			return
		}
		ok := ds.approvals.Consume(req.ID)
		out = consumeResponse{Consumed: ok, Revision: uint64(ds.m.Head())}
	case PinsObservePath:
		var req observeRequest
		if err := dec.Decode(&req); err != nil || dec.More() || req.Name == "" || !pins.ValidKind(req.Kind) {
			replError(w, http.StatusBadRequest, "invalid", "the body must be a kind, a name and a definition")
			return
		}
		trusted, newly, err := ds.pins.Of(req.Kind).Observe(req.Name, req.Definition)
		if errors.Is(err, replication.ErrFenced) {
			by, _ := ds.fence.Fenced()
			replError(w, http.StatusServiceUnavailable, codeFenced, fencedMessage(ds.fence.Epoch().Epoch, by))
			return
		}
		if err != nil {
			log.Error("pinning a follower's definition failed", "kind", req.Kind.String(), "name", req.Name, "error", err.Error())
			replError(w, http.StatusServiceUnavailable, "unavailable", "the pin could not be written")
			return
		}
		out = observeResponse{Trusted: trusted, Quarantined: newly, Revision: uint64(ds.m.Head())}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

func replError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

// leaderClient sends a follower's writes to its leader; it is the
// approval.Leader and the pins.Leader of the follower's stores.
type leaderClient struct {
	base   string
	key    string
	client *http.Client
}

// errLeaderTooMany is the leader refusing a request over its limits.
var errLeaderTooMany = errors.New("the leader refused the request: too many open requests")

func (c *leaderClient) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxWriteBody))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if resp.StatusCode == http.StatusTooManyRequests && e.Error.Code == codeTooMany {
			return errLeaderTooMany
		}
		return fmt.Errorf("the leader answered %d %s", resp.StatusCode, e.Error.Code)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("the leader's answer: %w", err)
	}
	return nil
}

// Begin implements approval.Leader.
func (c *leaderClient) Begin(ctx context.Context, b approval.Binding) (approval.Request, approval.Outcome, storage.Revision, error) {
	var resp beginResponse
	err := c.post(ctx, ApprovalsBeginPath, beginRequest{AgentID: b.AgentID, Owner: b.Owner, Tool: b.Tool, ArgsHash: b.ArgsHash,
		Arguments: b.Arguments, RuleID: b.RuleID, Approvers: b.Approvers, Required: b.Required}, &resp)
	if errors.Is(err, errLeaderTooMany) {
		return approval.Request{}, 0, 0, fmt.Errorf("%w: %v", approval.ErrTooMany, err)
	}
	if err != nil {
		return approval.Request{}, 0, 0, err
	}
	o, ok := outcomeNamed(resp.Outcome)
	if !ok {
		return approval.Request{}, 0, 0, fmt.Errorf("the leader answered the unknown outcome %q", resp.Outcome)
	}
	return resp.Request, o, storage.Revision(resp.Revision), nil
}

// Consume implements approval.Leader.
func (c *leaderClient) Consume(ctx context.Context, id string) (bool, storage.Revision, error) {
	var resp consumeResponse
	if err := c.post(ctx, ApprovalsConsumePath, consumeRequest{ID: id}, &resp); err != nil {
		return false, 0, err
	}
	return resp.Consumed, storage.Revision(resp.Revision), nil
}

// Observe implements pins.Leader.
func (c *leaderClient) Observe(ctx context.Context, kind pins.Kind, name string, canonical []byte) (bool, bool, storage.Revision, error) {
	var resp observeResponse
	if err := c.post(ctx, PinsObservePath, observeRequest{Kind: kind, Name: name, Definition: canonical}, &resp); err != nil {
		return false, false, 0, err
	}
	return resp.Trusted, resp.Quarantined, storage.Revision(resp.Revision), nil
}

// followed is a gateway's running follower of its leader's pins and
// approvals.
type followed struct {
	leader string
	// replica is the directory of the copy on disk; nil in memory.
	replica   *diskstore.Replica
	client    *leaderClient // the follower's writes and limits, sent to the leader
	run       *replication.Running
	pins      *pins.Store
	approvals *approval.Store
}

// followerStores are the stores Applied takes the stream's batches into.
type followerStores struct {
	pins      *pins.Store
	approvals *approval.Store
}

// startFollower streams the leader's store into a copy, in memory, or on
// disk in dataDir when it is set, waits until it has caught up with the
// leader's head as the first heartbeat gave it, and opens the default
// tenant's pins and approvals over it as a follower's. The stream runs
// until ctx ends or close is called, or stops with an error retrying
// cannot fix, which done reports.
func startFollower(ctx context.Context, follow, key, dataDir string, acfg approval.Config, log *slog.Logger) (*followed, error) {
	fl := &followed{leader: leaderURL(follow)}
	client := &replication.Client{URL: fl.leader + ReplicationPath, Token: key,
		OnRetry: func(err error, wait time.Duration) {
			log.Warn("replication stream interrupted; reconnecting", "leader", fl.leader, "error", err.Error(), "retry_in", wait.String())
		}}
	first, replica, restore, err := openCopy(dataDir, log)
	if err != nil {
		return nil, fmt.Errorf("opening the follower's copy: %w", err)
	}
	fl.replica = replica
	f := replication.NewFollower(client, first, restore)
	var stores atomic.Pointer[followerStores]
	takeIn := func() {
		st := stores.Load()
		if st == nil {
			return
		}
		if _, err := st.pins.Sync(); err != nil {
			log.Error("taking in replicated pins failed", "error", err.Error())
		}
		if _, err := st.approvals.Sync(); err != nil {
			log.Error("taking in replicated approvals failed", "error", err.Error())
		}
	}
	f.OnCheckpoint = func(rev storage.Revision, took time.Duration) {
		log.Info("restored a checkpoint from the leader", "leader", fl.leader, "revision", uint64(rev), "seconds", took.Seconds())
	}
	start := time.Now()
	run, err := f.Start(ctx, replication.StartOptions{Applied: takeIn, Waiting: func(rev storage.Revision, waited time.Duration) {
		log.Info("waiting to catch up with the leader", "leader", fl.leader, "revision", uint64(rev), "seconds", waited.Seconds())
	}})
	if err != nil {
		f.Store().Close()
		fl.closeReplica()
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil, err
		}
		return nil, fmt.Errorf("following %s: %w", fl.leader, err)
	}
	fl.run = run
	fail := func(err error) (*followed, error) {
		run.Stop()
		f.Store().Close()
		fl.closeReplica()
		return nil, fmt.Errorf("opening the follower's pins and approvals: %w", err)
	}
	ts, err := tenant.New(f.View(), tenant.Options{Spaces: []storage.Space{storage.SpacePins, storage.SpaceApprovals}})
	if err != nil {
		if errors.Is(err, replication.ErrReadOnly) {
			err = fmt.Errorf("the leader's store has not been opened by authz mcp with data_dir: %w", err)
		}
		return fail(err)
	}
	scope := tenant.In(tenant.Default)
	if err := ts.Usable(scope); err != nil {
		return fail(fmt.Errorf("the leader's store has not been opened by authz mcp with data_dir: %w", err))
	}
	lc := &leaderClient{base: fl.leader, key: key, client: &http.Client{Timeout: approval.DefaultLeaderTimeout}}
	fl.client = lc
	if fl.pins, err = pins.OpenFollower(ts, scope, pins.FollowerOptions{Leader: lc}); err != nil {
		return fail(err)
	}
	if fl.approvals, err = approval.OpenFollower(ts, scope, acfg, approval.FollowerOptions{Leader: lc}); err != nil {
		return fail(err)
	}
	stores.Store(&followerStores{pins: fl.pins, approvals: fl.approvals})
	// What the stream applied between opening the stores and storing
	// them is taken in now; Sync is idempotent.
	if _, err := fl.pins.Sync(); err != nil {
		return fail(err)
	}
	if _, err := fl.approvals.Sync(); err != nil {
		return fail(err)
	}
	log.Info("caught up with the leader", "leader", fl.leader, "revision", uint64(f.Store().Head()),
		"pins", len(fl.pins.List())+len(fl.pins.Prompts().List()), "approvals", len(fl.approvals.List()), "seconds", time.Since(start).Seconds())
	return fl, nil
}

// close stops the stream, closes the copy and lets go of its directory.
func (fl *followed) close() error {
	fl.run.Stop()
	err := fl.run.Follower().Store().Close()
	if rerr := fl.closeReplica(); err == nil {
		err = rerr
	}
	return err
}

// replicaOptions are the disk options of a follower's copy. Its log is
// synced in the background: what a power cut loses of the copy's last
// moment is in the leader's stream, which the follower asks for again
// from the revision the copy kept.
var replicaOptions = diskstore.Options{Sync: wal.SyncInterval}

// openCopy opens a follower's copy of its leader's store: a new memory
// store when dataDir is empty, or the replica in dataDir, kept across
// restarts, so a follower started again streams on from the revision its
// copy holds; its restore function puts a checkpoint in a new copy.
func openCopy(dataDir string, log *slog.Logger) (storage.MVCC, *diskstore.Replica, func(storage.Revision, iter.Seq2[storage.Item, error]) (storage.MVCC, error), error) {
	if dataDir == "" {
		restore := func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
			m, err := memstore.Restore(rev, items)
			if err != nil {
				return nil, err
			}
			return m, nil
		}
		return memstore.New(), nil, restore, nil
	}
	if err := promotion.CheckLayout(dataDir, true, PromoteCommand); err != nil {
		return nil, nil, nil, err
	}
	r, m, err := diskstore.OpenReplica(dataDir, replicaOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	log.Info("copy of the leader's pins and approvals on disk", "data_dir", dataDir, "copy", r.Dir(), "revision", uint64(m.Head()))
	return m, r, r.Restore, nil
}

// closeReplica lets go of the copy's directory, once the copy is closed.
func (fl *followed) closeReplica() error {
	if fl.replica == nil {
		return nil
	}
	err := fl.replica.Close()
	fl.replica = nil
	return err
}

// done is closed when the stream stops; err says why.
func (fl *followed) done() <-chan struct{} { return fl.run.Done() }
func (fl *followed) err() error            { return fl.run.Err() }

// revision is the revision of the leader's store the copy has applied.
func (fl *followed) revision() storage.Revision { return fl.run.Follower().Store().Head() }

// ready is the follower's readiness probe: the gateway's own (inner),
// with the follower's role, its leader, the revision it has applied, the
// leader's newest head it has heard of, and how far behind the leader it
// is (lag_revisions, lag_seconds) added. With maxLag above 0 the probe
// answers 503 with status "replication lag" while the follower is further
// behind than that, so a load balancer sends agents to another replica
// until it catches up.
func (fl *followed) ready(inner http.Handler, maxLag time.Duration) http.Handler {
	lag := fl.run.Follower().Lag()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The gateway's body is read as a GET, so a HEAD gets the same
		// status.
		get := r.Clone(r.Context())
		get.Method = http.MethodGet
		rec := &bufferedResponse{header: http.Header{}, code: http.StatusOK}
		inner.ServeHTTP(rec, get)
		// The gateway's probe answers a JSON object (gateway.ReadyHandler).
		body := map[string]any{}
		_ = json.Unmarshal(rec.body.Bytes(), &body)
		extra, err := lag.Readiness(maxLag)
		maps.Copy(body, extra)
		body["role"], body["leader"] = "follower", fl.leader
		body["revision"] = uint64(fl.revision())
		body["leader_head"] = uint64(lag.Status().LeaderHead)
		code := rec.code
		if err != nil {
			body["status"], body["error"] = "replication lag", err.Error()
			code = http.StatusServiceUnavailable
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			w.WriteHeader(code)
			return
		}
		httpx.WriteJSON(w, code, body)
	})
}

// bufferedResponse keeps what a handler writes, for ready to add to.
type bufferedResponse struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header         { return b.header }
func (b *bufferedResponse) Write(p []byte) (int, error) { return b.body.Write(p) }
func (b *bufferedResponse) WriteHeader(code int)        { b.code = code }

// followerAdmin refuses the admin API's decisions and approvals, which
// are the leader's, and answers everything else with h.
func followerAdmin(h http.Handler, leader string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if leaderOnly(r) {
			httpx.WriteError(w, r, http.StatusConflict, "follower",
				"this gateway is a follower of "+leader+"; decide approvals and approve definitions on the leader's admin API")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// leaderOnly reports whether r is an admin write only the leader makes:
// a decision on an approval request, or the approval of a quarantined
// tool or prompt definition.
func leaderOnly(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	p := r.URL.Path
	for _, prefix := range []string{"/admin/approvals/", "/admin/tools/", "/admin/prompts/"} {
		rest, ok := strings.CutPrefix(p, prefix)
		if !ok {
			continue
		}
		_, action, ok := strings.Cut(rest, "/")
		return ok && (action == "approve" || action == "deny" && prefix == "/admin/approvals/")
	}
	return false
}

// replicationProblems applies the rules of the replication settings, for
// the environment and the section alike: each problem is the setting's
// section member name and why.
func replicationProblems(follow string, keys []string, dataDir string, maxLag time.Duration) [][2]string {
	var out [][2]string
	for i, k := range keys {
		if len(k) < minReplicationKey {
			out = append(out, [2]string{"replication_keys", fmt.Sprintf("key %d is %d characters; each key must be at least %d", i+1, len(k), minReplicationKey)})
		}
	}
	if maxLag != 0 && maxLag < replication.MinMaxLag {
		out = append(out, [2]string{"follow_max_lag", fmt.Sprintf("must be 0s (no limit) or at least %v, twice the leader's heartbeat", replication.MinMaxLag)})
	}
	if follow == "" {
		if maxLag != 0 {
			out = append(out, [2]string{"follow_max_lag", "only a follower lags behind a leader; it needs follow"})
		}
		if len(keys) > 0 && dataDir == "" {
			out = append(out, [2]string{"replication_keys", "a leader serves the disk store holding its pins and approvals to followers; it needs data_dir"})
		}
		return out
	}
	if err := checkLeaderURL(follow); err != nil {
		out = append(out, [2]string{"follow", err.Error()})
	}
	if len(keys) == 0 {
		out = append(out, [2]string{"replication_keys", "is required with follow: the follower presents the first key to the leader"})
	}
	return out
}

// checkLeaderURL accepts an http or https base URL with a host and no
// credentials, query or fragment.
func checkLeaderURL(v string) error {
	u, err := url.Parse(v)
	switch {
	case err != nil:
		return fmt.Errorf("%q is not a URL", v)
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Errorf("%q must be an http or https URL", v)
	case u.Host == "":
		return fmt.Errorf("%q has no host", v)
	case u.User != nil:
		return fmt.Errorf("%q must not carry credentials; the follower presents replication_keys", v)
	case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return fmt.Errorf("%q must not have a query or fragment", v)
	}
	return nil
}

// leaderURL is the leader's base URL without a trailing slash.
func leaderURL(follow string) string { return strings.TrimRight(follow, "/") }
