package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	"github.com/laiwf94/authz/internal/agents/httpx"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/replication"
)

// Promotion. A follower given data_dir keeps its copy of the leader's
// store on disk (diskstore.OpenReplica), so a restart streams on from the
// revision the copy holds. "authz mcp promote" makes a stopped follower's
// copy the leader's successor: it commits a new epoch to the copy, writes
// data_dir/PROMOTED and sends the epoch to the old leader with a fence
// request (cmd/authz/internal/promotion). "authz mcp" started on that
// data_dir without follow then leads from the copy in place, with every
// pin, quarantine, approval request and unused grant the copy had applied.
//
// A leader with data_dir writes its pins and approvals through a
// replication.Fence. Once a newer epoch has fenced it, from a fence
// request (POST ReplicationPath?fence=<epoch> with a replication key) or a
// follower of the new epoch opening a stream:
//
//   - agents' MCP requests get 503 with code "fenced": a pin, an approval
//     request or a grant used there would be lost, and its counts of the
//     rate limits are no longer the ones the other gateways share;
//   - calls waiting for an approval answer "pending" at once, so the agent
//     retries on another gateway;
//   - followers' writes and limits get 503 "fenced", and streams and
//     checkpoints 409 "stale_leader";
//   - the admin API's decisions and approvals of definitions get 503
//     "fenced"; its reads, explain, policy reload, audit export and
//     static keys, which are each gateway's own, are answered;
//   - the admin /readyz answers 503 with status "fenced", so load
//     balancers send agents to the new leader.
//
// The fence is kept in the store, so a restart comes back fenced.

// PromoteCommand is the command that promotes an mcp follower's copy.
const PromoteCommand = "authz mcp promote"

// codeFenced is the error code of what a fenced leader refuses.
const codeFenced = "fenced"

// fenceWatchInterval is how often a leader looks for its fence, to end the
// approval waits it holds.
const fenceWatchInterval = 250 * time.Millisecond

const promoteUsageText = `usage: %[1]s promote [-config file] [-leader url]

Promotes a stopped follower's copy of its leader's pins and approvals, kept
on disk in its data directory, and fences the old leader.

Stop the follower first, then run promote with the same configuration: the
mcp section of -config (default $AUTHZ_CONFIG), or the TOOLGATE_ and
AUTHZ_MCP_ variables. It needs follow (AUTHZ_MCP_FOLLOW), data_dir
(AUTHZ_MCP_DATA_DIR) and replication_keys (AUTHZ_MCP_REPLICATION_KEYS).
Promote commits a new epoch to the copy and writes data_dir/PROMOTED, then
sends the epoch to the old leader at follow (or -leader) with the first
replication key. From then on the old leader refuses agents' MCP requests,
approval decisions, definition approvals and its followers' writes (503
"fenced"), streams and checkpoints, also after a restart, and its admin
/readyz answers 503 with status "fenced".

Then start "%[1]s" on the same data directory without follow: it leads
from the promoted copy. Point the other followers' follow at it; one that
took a batch from the old leader after the promotion replaces its copy
with a checkpoint. Run promote again to repeat the fence request: a
promoted copy is not promoted twice.

It prints the epoch as JSON on standard output. The exit code is 0 when the
copy is promoted and the old leader fenced, 1 when nothing was promoted, 2
for a usage error, and 3 when the copy is promoted but the old leader could
not be told: it is fenced when the first follower of the new epoch reaches
it, or by running promote again.

  -config file  the follower's platform configuration file
  -leader url   the old leader's agent base URL, instead of follow
`

// promoteCmd is "authz mcp promote". getenv is the process's environment,
// before the TOOLGATE_ names are merged with their AUTHZ_MCP_ ones: a
// configuration file replaces the TOOLGATE_ variables, as for serve.
func promoteCmd(ctx context.Context, prog string, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	name := prog + " promote"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintf(fs.Output(), promoteUsageText, prog) }
	file := fs.String("config", "", "the follower's platform configuration file (default $"+ConfigEnv+")")
	leader := fs.String("leader", "", "the old leader's agent base URL (default: follow)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return promotion.OK
		}
		return promotion.Usage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q\n", name, fs.Arg(0))
		return promotion.Usage
	}
	if *file == "" {
		*file = getenv(ConfigEnv)
	}
	cfg, err := promoteConfig(*file, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return promotion.Usage
	}
	if *leader != "" {
		if err := checkLeaderURL(*leader); err != nil {
			fmt.Fprintf(stderr, "%s: -leader: %v\n", name, err)
			return promotion.Usage
		}
		cfg.follow = *leader
	}
	switch {
	case cfg.follow == "":
		err = errors.New("follow is not set: promote runs with the stopped follower's configuration, which names its leader (or give -leader)")
	case cfg.dataDir == "":
		err = errors.New("data_dir is not set: only a follower that keeps its copy on disk can be promoted")
	case len(cfg.replKeys) == 0:
		err = errors.New("replication_keys is not set: the fence request presents the first key to the old leader")
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return promotion.Usage
	}
	res, err := promotion.Promote(cfg.dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return promotion.Fail
	}
	return promotion.Finish(ctx, name, res, leaderURL(cfg.follow), ReplicationPath, cfg.replKeys[0], stdout, stderr)
}

// promoteConfig loads the follower's configuration: the mcp section of the
// file at path, or the TOOLGATE_ and AUTHZ_MCP_ variables when path is
// empty.
func promoteConfig(path string, getenv func(string) string) (config, error) {
	if path == "" {
		env, err := compatEnv(getenv, gatewayEnv)
		if err != nil {
			return config{}, err
		}
		return loadConfig(env)
	}
	sc := Schema(getenv)
	c, err := sc.Load(path, sc.Environ(getenv))
	if err != nil {
		return config{}, err
	}
	if err := validateFile(c); err != nil {
		return config{}, err
	}
	return sectionConfig(pcfg.Get[Settings](c, SectionName))
}

func fencedMessage(epoch, by uint64) string {
	return fmt.Sprintf("this gateway led epoch %d and was fenced by epoch %d, promoted elsewhere; send agents and writes to the new leader", epoch, by)
}

// fencedAgent refuses agents' MCP requests with 503 "fenced" once the
// leader is fenced; the replication paths, which answer for themselves,
// the health check and the protected-resource metadata are answered.
func fencedAgent(h http.Handler, fence *replication.Fence) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		by, fenced := fence.Fenced()
		if !fenced || (r.URL.Path != "/mcp" && !strings.HasPrefix(r.URL.Path, "/mcp/")) {
			h.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		httpx.WriteError(w, r, http.StatusServiceUnavailable, codeFenced, fencedMessage(fence.Epoch().Epoch, by))
	})
}

// fencedAdmin refuses the admin API's writes to the store, deciding
// requests and approving definitions, with 503 "fenced" once the leader
// is fenced; the rest is each gateway's own and is answered.
func fencedAdmin(h http.Handler, fence *replication.Fence) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		by, fenced := fence.Fenced()
		if !fenced || !leaderOnly(r) {
			h.ServeHTTP(w, r)
			return
		}
		httpx.WriteError(w, r, http.StatusServiceUnavailable, codeFenced, fencedMessage(fence.Epoch().Epoch, by))
	})
}

// leaderReady is a leader's readiness probe on disk: the gateway's own
// (inner), with its role, its epoch and the revision its store holds
// added, and 503 with status "fenced" and fenced_by once a newer epoch
// has fenced it.
func leaderReady(inner http.Handler, ds *dataStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		get := r.Clone(r.Context())
		get.Method = http.MethodGet
		rec := &bufferedResponse{header: http.Header{}, code: http.StatusOK}
		inner.ServeHTTP(rec, get)
		body := map[string]any{}
		_ = json.Unmarshal(rec.body.Bytes(), &body)
		body["role"], body["epoch"], body["revision"] = "leader", ds.fence.Epoch().Epoch, uint64(ds.m.Head())
		code := rec.code
		if by, fenced := ds.fence.Fenced(); fenced {
			body["status"], body["fenced_by"] = codeFenced, by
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

// watchFence calls fenced once, when the leader is fenced, or never if ctx
// ends first.
func watchFence(ctx context.Context, fence *replication.Fence, fenced func(by uint64)) {
	t := time.NewTicker(fenceWatchInterval)
	defer t.Stop()
	for {
		if by, ok := fence.Fenced(); ok {
			fenced(by)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
