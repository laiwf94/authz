package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Promotion. A follower given data_dir keeps its copy of the leader's
// store on disk (diskstore.OpenReplica), so a restart streams on from the
// revision the copy holds. "authz gateway promote" makes a stopped
// follower's copy the leader's successor: it commits a new epoch to the
// copy, writes data_dir/PROMOTED and sends the epoch to the old leader
// with a fence request (cmd/authz/internal/promotion). "authz
// gateway" started on that data_dir without follow then leads from the
// copy in place.
//
// A leader with data_dir writes its sessions through a
// replication.Fence. Once a newer epoch has fenced it, from a fence
// request (POST ReplicationPath?fence=<epoch> with a replication key) or
// a follower of the new epoch opening a stream, it refuses every write:
// it answers what a follower answers (forward-auth, the key sets, the
// sessions page) from the sessions it holds, refuses the rest of its
// public routes, the touches of followers and the admin API's writes with
// 503 and code "fenced", and its admin /readyz answers 503 with status
// "fenced", so load balancers send traffic to the new leader. The fence
// is kept in the store, so a restart comes back fenced.

// PromoteCommand is the command that promotes a gateway follower's copy.
const PromoteCommand = "authz gateway promote"

// codeFenced is the error code of what a fenced leader refuses.
const codeFenced = "fenced"

const promoteUsageText = `usage: %[1]s promote [-config file] [-leader url]

Promotes a stopped follower's copy of its leader's sessions, kept on disk in
its data directory, and fences the old leader.

Stop the follower first, then run promote with the same configuration: the
gateway section of -config (default $AUTHZ_CONFIG), or the WICKET_
variables. It needs follow (WICKET_FOLLOW), data_dir (WICKET_DATA_DIR) and
replication_keys (WICKET_REPLICATION_KEYS). Promote commits a new epoch to
the copy and writes data_dir/PROMOTED, then sends the epoch to the old
leader at follow (or -leader) with the first replication key. From then on
the old leader refuses sign-ins and every other write (503 "fenced"),
streams and checkpoints, also after a restart, and its admin /readyz
answers 503 with status "fenced".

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
  -leader url   the old leader's public base URL, instead of follow
`

// promoteCmd is "authz gateway promote".
func promoteCmd(ctx context.Context, prog string, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	name := prog + " promote"
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintf(fs.Output(), promoteUsageText, prog) }
	file := fs.String("config", "", "the follower's platform configuration file (default $"+ConfigEnv+")")
	leader := fs.String("leader", "", "the old leader's public base URL (default: follow)")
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
	st, err := promoteSettings(*file, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return promotion.Usage
	}
	if *leader != "" {
		if err := checkLeaderURL(*leader); err != nil {
			fmt.Fprintf(stderr, "%s: -leader: %v\n", name, err)
			return promotion.Usage
		}
		st.follow = *leader
	}
	switch {
	case st.follow == "":
		err = errors.New("follow is not set: promote runs with the stopped follower's configuration, which names its leader (or give -leader)")
	case st.dataDir == "":
		err = errors.New("data_dir is not set: only a follower that keeps its copy on disk can be promoted")
	case len(st.replKeys) == 0:
		err = errors.New("replication_keys is not set: the fence request presents the first key to the old leader")
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return promotion.Usage
	}
	res, err := promotion.Promote(st.dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return promotion.Fail
	}
	return promotion.Finish(ctx, name, res, leaderURL(st.follow), ReplicationPath, st.replKeys[0], stdout, stderr)
}

// promoteSettings loads the follower's settings: the gateway section of
// the file at path, or the WICKET_ variables when path is empty.
func promoteSettings(path string, getenv func(string) string) (settings, error) {
	if path == "" {
		return loadSettings(getenv)
	}
	sc := Schema(getenv)
	c, err := sc.Load(path, sc.Environ(getenv))
	if err != nil {
		return settings{}, err
	}
	if err := validateFile(c); err != nil {
		return settings{}, err
	}
	return sectionSettings(pcfg.Get[Settings](c, SectionName))
}

// fencedPublic answers what a follower answers with h while the leader
// is not fenced, and refuses the rest with 503 "fenced" once it is: a
// sign-in or logout there would be lost, as the new leader holds the
// sessions now. rv resolves a request's scope as followerPublic does.
func fencedPublic(h http.Handler, fence *replication.Fence, rv *tenant.Resolver) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, fenced := fence.Fenced(); !fenced || r.URL.Path == ReplicationPath || r.URL.Path == TouchesPath {
			// The replication server and the touches answer for
			// themselves.
			h.ServeHTTP(w, r)
			return
		}
		if p, ok := scopedPath(r, rv); !ok || servedByFollower(r, p) {
			h.ServeHTTP(w, r)
			return
		}
		fencedError(w, fence)
	})
}

// fencedAdmin refuses the admin API's writes with 503 "fenced" once the
// leader is fenced; its reads, explain and reload are answered.
func fencedAdmin(h http.Handler, fence *replication.Fence) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, fenced := fence.Fenced()
		switch {
		case !fenced,
			r.Method == http.MethodGet || r.Method == http.MethodHead,
			r.Method == http.MethodPost && (r.URL.Path == "/admin/explain" || r.URL.Path == "/admin/reload"):
			h.ServeHTTP(w, r)
		default:
			fencedError(w, fence)
		}
	})
}

func fencedError(w http.ResponseWriter, fence *replication.Fence) {
	by, _ := fence.Fenced()
	replError(w, http.StatusServiceUnavailable, codeFenced,
		fmt.Sprintf("this gateway led epoch %d and was fenced by epoch %d, promoted elsewhere; send writes to the new leader", fence.Epoch().Epoch, by))
}

// leaderReady is a leader's readiness probe: its role, its epoch and the
// revision its store holds, 200 while it leads and 503 with status
// "fenced" and fenced_by once a newer epoch has fenced it.
func leaderReady(stored *sessionStorage) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]any{"status": "ready", "role": "leader", "epoch": stored.fence.Epoch().Epoch,
			"revision": uint64(stored.mvcc.Head())}
		code := http.StatusOK
		if by, fenced := stored.fence.Fenced(); fenced {
			body["status"], body["fenced_by"] = codeFenced, by
			code = http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	})
}
