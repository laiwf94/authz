package disk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/bench/hdr"
)

// ReplicasOptions configure Replicas.
type ReplicasOptions struct {
	// Binary is the authz executable to run "authz serve" from.
	Binary string
	// Writers are the concurrent clients writing to the leader; 0 is 8.
	Writers int
	// Readers are the concurrent clients reading from each follower; 0
	// is 4.
	Readers int
	// Preload is how many relationships the leader holds before the
	// followers start; 0 is 20,000, negative is none.
	Preload int
	// Duration is how long the load on the first leader lasts; one
	// follower is down for its middle third. The load on the promoted
	// leader lasts a third of it. 0 is thirty seconds.
	Duration time.Duration
	// FollowWait is the followers' GRANTD_FOLLOW_WAIT: how long a read
	// for a revision they have not applied is held before it is
	// redirected. 0 keeps the server's default, 500ms.
	FollowWait time.Duration
	// Ready is how long a server may take to listen; 0 is a minute.
	Ready time.Duration
	// Log, when set, receives the servers' standard error.
	Log io.Writer
}

// ReplicasResult is one run of Replicas.
type ReplicasResult struct {
	Writers           int     `json:"writers"`
	Readers           int     `json:"readers_per_follower"`
	Preload           int     `json:"preload_relationships"`
	LoadSeconds       float64 `json:"load_seconds"`
	FollowWaitSeconds float64 `json:"follow_wait_seconds"`
	// Start is each follower's first catch-up, from an empty copy.
	Start []CatchUp `json:"start"`
	// Load is the first leader under load with both followers reading
	// at the tokens of its newest writes; Outage is the follower that was
	// stopped in the middle of it, catching up on its restart.
	Load   ReplicaLoad `json:"load"`
	Outage CatchUp     `json:"outage"`
	// DrainSeconds is from the end of the load until both followers had
	// applied the leader's head.
	DrainSeconds float64   `json:"drain_seconds"`
	Promotion    Promotion `json:"promotion"`
	// NewLeaderLoad is the promoted leader under load, with the other
	// follower reading from it.
	NewLeaderLoad ReplicaLoad `json:"new_leader_load"`
	StaleLeader   StaleLeader `json:"stale_leader"`
	Go            string      `json:"go"`
	CPUs          int         `json:"cpus"`
}

// CatchUp is a follower catching up with its leader as it starts: the
// copy it opened, the revision it caught up to, and how long that took
// by its own log ("caught up with the leader"), and from starting the
// process to its listening line, which a follower writes once it has
// caught up.
type CatchUp struct {
	Follower     string  `json:"follower"`
	From         uint64  `json:"from_revision"`
	To           uint64  `json:"to_revision"`
	Revisions    uint64  `json:"revisions"`
	Checkpoint   bool    `json:"checkpoint"`
	Seconds      float64 `json:"seconds"`
	ReadySeconds float64 `json:"ready_seconds"`
	PerSecond    float64 `json:"revisions_per_second"`
}

// ReplicaLoad is one load phase: closed-loop writers on the leader, and
// closed-loop readers on the followers, each checking the newest
// acknowledged write at the consistency token its write returned.
type ReplicaLoad struct {
	Writes          int64     `json:"writes"`
	WritesPerSecond float64   `json:"writes_per_second"`
	WriteLatency    Quantiles `json:"write_latency"`
	// Reads were answered by a follower, every one of them seeing the
	// write its token named; Redirected were sent on to the leader with
	// 307 because the follower had not applied the token's revision
	// within the follow wait.
	Reads       int64     `json:"follower_reads"`
	Redirected  int64     `json:"redirected_reads"`
	ReadLatency Quantiles `json:"read_latency"`
	// The followers' lag as their /readyz reported it, sampled every
	// 50ms while they ran.
	LagRevisions LagQuantiles `json:"lag_revisions"`
	LagSeconds   LagQuantiles `json:"lag_seconds"`
	Head         uint64       `json:"head"`
	// Verified is how many acknowledged writes, sampled, every follower
	// answered as allowed at the last write's token after the phase.
	Verified int `json:"verified"`
}

// LagQuantiles summarise lag samples.
type LagQuantiles struct {
	Samples int     `json:"samples"`
	P50     float64 `json:"p50"`
	P99     float64 `json:"p99"`
	Max     float64 `json:"max"`
}

// Promotion is the follower with its copy on disk stopped and promoted
// while the old leader took writes only the other follower saw.
type Promotion struct {
	// StaleWrites were acknowledged by the old leader after the promoted
	// follower stopped: the new leader must not have them.
	StaleWrites    int     `json:"stale_writes"`
	PromoteSeconds float64 `json:"promote_seconds"`
	Epoch          uint64  `json:"epoch"`
	// OldLeaderFenced is promote's report, and FencedStatus what the old
	// leader then answered a write with.
	OldLeaderFenced bool    `json:"old_leader_fenced"`
	FencedStatus    int     `json:"fenced_write_status"`
	LeaderReady     float64 `json:"leader_ready_seconds"`
	// Follower is the other follower, pointed at the new leader: it held
	// the stale writes, so it starts again from a checkpoint.
	Follower CatchUp `json:"follower"`
	// Verified is how many writes from before the promotion, sampled,
	// the new leader and its follower answered as allowed, with every
	// stale write answered as not.
	Verified int `json:"verified"`
}

// StaleLeader is the old leader restarted after the promotion.
type StaleLeader struct {
	ReadySeconds float64 `json:"ready_seconds"`
	FencedBy     uint64  `json:"fenced_by"`
	ReadyStatus  int     `json:"readyz_status"`
	WriteStatus  int     `json:"write_status"`
	// ReadsAnswered: it still answers checks from what it holds.
	ReadsAnswered bool `json:"reads_answered"`
}

const replicaSchema = "definition user {}\ndefinition doc {\n  relation viewer: user\n}"

// Replicas runs a leader and two followers of it as "authz serve"
// processes from opts.Binary, with data directories under dir, and
// checks replication end to end while measuring how long followers take
// to catch up:
//
//  1. The leader, on a disk store with replication keys, takes Preload
//     relationships. Followers a and b, each keeping its copy on disk,
//     start from empty copies and catch up.
//  2. Writers write to the leader for Duration while readers on each
//     follower check the newest acknowledged write at its token: a
//     follower must answer allowed, or redirect to the leader with 307
//     when it has not applied the token's revision within the follow
//     wait. Follower b is stopped for the middle third and restarted, so
//     it catches up on what it missed while the writes go on.
//  3. Once both followers have applied the leader's head, sampled writes
//     are checked on both. Follower a is stopped, the leader takes stale
//     writes that b applies, and "authz serve promote" promotes a's copy
//     and fences the old leader, which then refuses writes with 503.
//  4. a leads from its copy: it has the sampled writes and none of the
//     stale ones. b, pointed at it, replaces its diverged copy with a
//     checkpoint, and the load runs again against the new leader for a
//     third of Duration.
//  5. The old leader is restarted: it comes back fenced, refusing writes
//     and failing readiness, and still answering reads.
//
// Every server must exit 0 on SIGTERM.
func Replicas(ctx context.Context, dir string, opts ReplicasOptions) (ReplicasResult, error) {
	if opts.Binary == "" {
		return ReplicasResult{}, errors.New("no authz binary")
	}
	if opts.Writers < 0 || opts.Readers < 0 || opts.Duration < 0 || opts.FollowWait < 0 {
		return ReplicasResult{}, errors.New("writers, readers, duration and follow wait must not be negative")
	}
	if opts.Writers == 0 {
		opts.Writers = 8
	}
	if opts.Readers == 0 {
		opts.Readers = 4
	}
	switch {
	case opts.Preload == 0:
		opts.Preload = 20_000
	case opts.Preload < 0:
		opts.Preload = 0
	}
	if opts.Duration == 0 {
		opts.Duration = 30 * time.Second
	}
	if opts.Ready <= 0 {
		opts.Ready = time.Minute
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ReplicasResult{}, err
	}
	root, err := os.MkdirTemp(dir, "replicas-")
	if err != nil {
		return ReplicasResult{}, err
	}
	defer os.RemoveAll(root)
	r := &replicaRun{opts: opts, root: root, procs: map[string]*server{}}
	defer r.killAll()
	res, err := r.run(ctx)
	if err != nil {
		return ReplicasResult{}, err
	}
	return res, nil
}

// replicaRun is one run of Replicas.
type replicaRun struct {
	opts  ReplicasOptions
	root  string
	base  []string // the leader's environment
	mu    sync.Mutex
	procs map[string]*server
}

func (r *replicaRun) dir(name string) string { return filepath.Join(r.root, name) }

// env is a server's environment: the leader's, with storage on disk in
// its own directory, following leader when that is not "".
func (r *replicaRun) env(name, leader string) []string {
	env := slices.DeleteFunc(slices.Clone(r.base), func(kv string) bool {
		return strings.HasPrefix(kv, "GRANTD_DATA_DIR=") || strings.HasPrefix(kv, "GRANTD_FOLLOW")
	})
	env = append(env, "GRANTD_DATA_DIR="+r.dir(name))
	if leader != "" {
		env = append(env, "GRANTD_FOLLOW=http://"+leader)
		if r.opts.FollowWait > 0 {
			env = append(env, "GRANTD_FOLLOW_WAIT="+r.opts.FollowWait.String())
		}
	}
	return env
}

func (r *replicaRun) start(ctx context.Context, name, leader string) (*server, error) {
	srv, err := startServer(ctx, r.opts.Binary, r.env(name, leader), r.opts.Log, r.opts.Ready)
	if err != nil {
		return nil, fmt.Errorf("starting %s: %w", name, err)
	}
	r.mu.Lock()
	r.procs[name] = srv
	r.mu.Unlock()
	return srv, nil
}

func (r *replicaRun) stop(name string) error {
	r.mu.Lock()
	srv := r.procs[name]
	delete(r.procs, name)
	r.mu.Unlock()
	if err := srv.stop(); err != nil {
		return fmt.Errorf("stopping %s: %w", name, err)
	}
	return nil
}

func (r *replicaRun) killAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, srv := range r.procs {
		srv.kill()
	}
}

func (r *replicaRun) client(srv *server, workers int) *client {
	return newClient(srv.addr, r.base, workers)
}

func (r *replicaRun) run(ctx context.Context) (ReplicasResult, error) {
	opts := r.opts
	res := ReplicasResult{Writers: opts.Writers, Readers: opts.Readers, Preload: opts.Preload,
		LoadSeconds: opts.Duration.Seconds(), FollowWaitSeconds: (500 * time.Millisecond).Seconds(), Go: runtime.Version(), CPUs: runtime.NumCPU()}
	if opts.FollowWait > 0 {
		res.FollowWaitSeconds = opts.FollowWait.Seconds()
	}
	env, err := serveEnv("")
	if err != nil {
		return res, err
	}
	var k [16]byte
	if _, err := rand.Read(k[:]); err != nil {
		return res, err
	}
	r.base = append(env, "GRANTD_REPLICATION_KEYS=authzrepl-"+hex.EncodeToString(k[:]))

	// 1. The leader, preloaded, and two followers from empty copies.
	leader, err := r.start(ctx, "leader", "")
	if err != nil {
		return res, err
	}
	lc := r.client(leader, opts.Writers+2)
	body, _ := json.Marshal(map[string]string{"schema": replicaSchema})
	var put map[string]any
	if err := lc.do(ctx, "PUT", "/v1/schema", body, &put); err != nil {
		return res, err
	}
	if err := preload(ctx, lc, opts.Preload); err != nil {
		return res, err
	}
	fa, err := r.start(ctx, "a", leader.addr)
	if err != nil {
		return res, err
	}
	fb, err := r.start(ctx, "b", leader.addr)
	if err != nil {
		return res, err
	}
	for _, f := range []struct {
		name string
		srv  *server
	}{{"a", fa}, {"b", fb}} {
		cu, err := catchUp(f.name, f.srv)
		if err != nil {
			return res, err
		}
		res.Start = append(res.Start, cu)
	}

	// 2. Load, with b down for its middle third.
	followers := []*followerSlot{newSlot("a", fa, r.base), newSlot("b", fb, r.base)}
	load := newLoad(lc, leader.addr, "p1", followers, opts)
	load.start(ctx)
	third := opts.Duration / 3
	outage := func() error {
		if err := sleepCtx(ctx, third); err != nil {
			return err
		}
		followers[1].down()
		if err := r.stop("b"); err != nil {
			return err
		}
		if err := sleepCtx(ctx, third); err != nil {
			return err
		}
		srv, err := r.start(ctx, "b", leader.addr)
		if err != nil {
			return err
		}
		fb = srv
		followers[1].up(srv, r.base)
		if res.Outage, err = catchUp("b", srv); err != nil {
			return err
		}
		return sleepCtx(ctx, opts.Duration-2*third)
	}
	oerr := outage()
	if res.Load, err = load.finish(ctx); err != nil {
		return res, err
	}
	if oerr != nil {
		return res, oerr
	}

	// 3. Both followers drain; then promotion.
	t0 := time.Now()
	for _, f := range followers {
		if err := waitApplied(ctx, f.client(), res.Load.Head); err != nil {
			return res, fmt.Errorf("follower %s draining: %w", f.name, err)
		}
	}
	res.DrainSeconds = round(time.Since(t0).Seconds(), 3)
	sample := load.sample(1000)
	last := load.lastToken()
	for _, f := range followers {
		if err := checkAll(ctx, f.client(), sample, last, true); err != nil {
			return res, fmt.Errorf("follower %s after the load: %w", f.name, err)
		}
	}
	res.Load.Verified = len(sample)

	if err := r.stop("a"); err != nil {
		return res, err
	}
	stale := make([]string, 10)
	var staleTok string
	for i := range stale {
		stale[i] = fmt.Sprintf("doc:stale%d#viewer@user:u", i)
		if staleTok, err = lc.write(ctx, stale[i]); err != nil {
			return res, fmt.Errorf("a stale write: %w", err)
		}
	}
	res.Promotion.StaleWrites = len(stale)
	head, err := lc.revision(ctx)
	if err != nil {
		return res, err
	}
	if err := waitApplied(ctx, followers[1].client(), head); err != nil {
		return res, fmt.Errorf("follower b taking the stale writes: %w", err)
	}
	if err := checkAll(ctx, followers[1].client(), stale, staleTok, true); err != nil {
		return res, fmt.Errorf("follower b before the promotion: %w", err)
	}
	if err := r.promote(ctx, &res.Promotion, leader.addr); err != nil {
		return res, err
	}
	code, out, err := lc.raw(ctx, "POST", "/v1/relationships/write", writeBody("doc:late#viewer@user:u"))
	if err != nil {
		return res, err
	}
	res.Promotion.FencedStatus = code
	if code != http.StatusServiceUnavailable || errorCode(out) != "fenced" {
		return res, fmt.Errorf("the old leader answered a write after the promotion with %d %s", code, out)
	}

	// 4. The promoted copy leads; b follows it from a checkpoint.
	followers[1].down()
	if err := r.stop("b"); err != nil {
		return res, err
	}
	newLeader, err := r.start(ctx, "a", "")
	if err != nil {
		return res, err
	}
	res.Promotion.LeaderReady = round(newLeader.ready.Seconds(), 3)
	nc := r.client(newLeader, opts.Writers+2)
	var h struct {
		Epoch    uint64 `json:"epoch"`
		FencedBy uint64 `json:"fenced_by"`
	}
	if err := nc.do(ctx, "GET", "/readyz", nil, &h); err != nil {
		return res, fmt.Errorf("the new leader: %w", err)
	}
	if h.Epoch != res.Promotion.Epoch || h.FencedBy != 0 {
		return res, fmt.Errorf("the new leader reports epoch %d, fenced by %d; promote committed epoch %d", h.Epoch, h.FencedBy, res.Promotion.Epoch)
	}
	if fb, err = r.start(ctx, "b", newLeader.addr); err != nil {
		return res, err
	}
	if res.Promotion.Follower, err = catchUp("b", fb); err != nil {
		return res, err
	}
	if !res.Promotion.Follower.Checkpoint {
		return res, errors.New("follower b held writes the new leader never had, but did not restore a checkpoint from it")
	}
	newTok, err := nc.write(ctx, "doc:promoted#viewer@user:u")
	if err != nil {
		return res, fmt.Errorf("a write to the new leader: %w", err)
	}
	bc := newClient(fb.addr, r.base, opts.Readers+1)
	for _, c := range []*client{nc, bc} {
		if err := checkAll(ctx, c, append(slices.Clone(sample), "doc:promoted#viewer@user:u"), newTok, true); err != nil {
			return res, fmt.Errorf("after the promotion: %w", err)
		}
		if err := checkAll(ctx, c, stale, newTok, false); err != nil {
			return res, fmt.Errorf("after the promotion: %w", err)
		}
	}
	res.Promotion.Verified = len(sample) + 1

	nfollowers := []*followerSlot{newSlot("b", fb, r.base)}
	nload := newLoad(nc, newLeader.addr, "p2", nfollowers, opts)
	nload.start(ctx)
	serr := sleepCtx(ctx, third)
	if res.NewLeaderLoad, err = nload.finish(ctx); err != nil {
		return res, err
	}
	if serr != nil {
		return res, serr
	}
	if err := waitApplied(ctx, bc, res.NewLeaderLoad.Head); err != nil {
		return res, fmt.Errorf("follower b draining from the new leader: %w", err)
	}
	nsample := nload.sample(1000)
	if err := checkAll(ctx, bc, nsample, nload.lastToken(), true); err != nil {
		return res, fmt.Errorf("follower b after the new leader's load: %w", err)
	}
	res.NewLeaderLoad.Verified = len(nsample)

	// 5. The old leader comes back fenced.
	if err := r.stop("leader"); err != nil {
		return res, err
	}
	old, err := r.start(ctx, "leader", "")
	if err != nil {
		return res, err
	}
	res.StaleLeader.ReadySeconds = round(old.ready.Seconds(), 3)
	oc := r.client(old, 2)
	code, out, err = oc.raw(ctx, "GET", "/readyz", nil)
	if err != nil {
		return res, err
	}
	var oh struct {
		Status   string `json:"status"`
		FencedBy uint64 `json:"fenced_by"`
	}
	_ = json.Unmarshal(out, &oh)
	res.StaleLeader.ReadyStatus, res.StaleLeader.FencedBy = code, oh.FencedBy
	if code != http.StatusServiceUnavailable || oh.Status != "fenced" || oh.FencedBy != res.Promotion.Epoch {
		return res, fmt.Errorf("the restarted old leader's /readyz: %d %s", code, out)
	}
	code, out, err = oc.raw(ctx, "POST", "/v1/relationships/write", writeBody("doc:late#viewer@user:u"))
	if err != nil {
		return res, err
	}
	res.StaleLeader.WriteStatus = code
	if code != http.StatusServiceUnavailable || errorCode(out) != "fenced" {
		return res, fmt.Errorf("the restarted old leader answered a write with %d %s", code, out)
	}
	if err := checkAll(ctx, oc, sample[:min(len(sample), 100)], "", true); err != nil {
		return res, fmt.Errorf("reads on the restarted old leader: %w", err)
	}
	res.StaleLeader.ReadsAnswered = true

	for _, name := range []string{"leader", "a", "b"} {
		if err := r.stop(name); err != nil {
			return res, err
		}
	}
	return res, nil
}

// promote runs "authz serve promote" with the stopped follower a's
// environment.
func (r *replicaRun) promote(ctx context.Context, p *Promotion, leader string) error {
	cmd := exec.CommandContext(ctx, r.opts.Binary, "serve", "promote")
	cmd.Env = r.env("a", leader)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	t0 := time.Now()
	err := cmd.Run()
	p.PromoteSeconds = round(time.Since(t0).Seconds(), 3)
	if err != nil {
		return fmt.Errorf("authz serve promote: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	var out struct {
		Epoch   uint64 `json:"epoch"`
		Fenced  bool   `json:"old_leader_fenced"`
		Already bool   `json:"already_promoted"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return fmt.Errorf("authz serve promote printed %q: %v", stdout.String(), err)
	}
	if out.Epoch == 0 || !out.Fenced || out.Already {
		return fmt.Errorf("authz serve promote: %s", strings.TrimSpace(stdout.String()))
	}
	p.Epoch, p.OldLeaderFenced = out.Epoch, out.Fenced
	return nil
}

// preload writes n relationships to the leader, 500 to a write.
func preload(ctx context.Context, c *client, n int) error {
	const batch = 500
	for i := 0; i < n; i += batch {
		var ups []map[string]string
		for j := i; j < min(n, i+batch); j++ {
			ups = append(ups, map[string]string{"op": "touch", "relationship": fmt.Sprintf("doc:pre%d#viewer@user:u%d", j, j%1000)})
		}
		body, _ := json.Marshal(map[string]any{"updates": ups})
		var out map[string]any
		if err := c.do(ctx, "POST", "/v1/relationships/write", body, &out); err != nil {
			return fmt.Errorf("preloading: %w", err)
		}
	}
	return nil
}

// catchUp reads a follower's catch-up from its log.
func catchUp(name string, srv *server) (CatchUp, error) {
	cu := CatchUp{Follower: name, ReadySeconds: round(srv.ready.Seconds(), 3)}
	copied, caught := srv.logged("copy of the leader's store on disk"), srv.logged("caught up with the leader")
	if copied == nil || caught == nil {
		return cu, fmt.Errorf("follower %s did not log its copy and its catch-up: %s", name, srv.stderr)
	}
	from, _ := copied["revision"].(float64)
	to, _ := caught["revision"].(float64)
	secs, _ := caught["seconds"].(float64)
	if cp := srv.logged("restored a checkpoint from the leader"); cp != nil {
		cu.Checkpoint = true
		from = 0
	}
	cu.From, cu.To, cu.Seconds = uint64(from), uint64(to), round(secs, 3)
	if cu.To > cu.From {
		cu.Revisions = cu.To - cu.From
	}
	if secs > 0 {
		cu.PerSecond = round(float64(cu.Revisions)/secs, 0)
	}
	return cu, nil
}

// waitApplied waits up to a minute for the server c asks to have
// applied rev.
func waitApplied(ctx context.Context, c *client, rev uint64) error {
	deadline := time.Now().Add(time.Minute)
	for {
		var h struct {
			Revision string `json:"revision"`
		}
		err := c.do(ctx, "GET", "/readyz", nil, &h)
		if err == nil {
			if got, _ := strconv.ParseUint(h.Revision, 10, 64); got >= rev {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("revision %s after a minute, want %d (%v)", h.Revision, rev, err)
		}
		if err := sleepCtx(ctx, 10*time.Millisecond); err != nil {
			return err
		}
	}
}

// checkAll checks that each relationship's resource grants viewer to its
// subject (or, with want false, does not), at least as fresh as tok, or
// fully consistent when tok is "".
func checkAll(ctx context.Context, c *client, rels []string, tok string, want bool) error {
	for _, rel := range rels {
		code, out, err := c.raw(ctx, "POST", "/v1/check", relCheck(rel, tok))
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("check %s: %d %s", rel, code, out)
		}
		var ans struct {
			Allowed bool `json:"allowed"`
		}
		if err := json.Unmarshal(out, &ans); err != nil {
			return fmt.Errorf("check %s: %v", rel, err)
		}
		if ans.Allowed != want {
			return fmt.Errorf("check %s answered %v, want %v", rel, ans.Allowed, want)
		}
	}
	return nil
}

// relCheck is a check of relationship rel ("doc:x#viewer@user:y").
func relCheck(rel, tok string) []byte {
	res, rest, _ := strings.Cut(rel, "#")
	perm, subj, _ := strings.Cut(rest, "@")
	b := fmt.Appendf(nil, `{"resource":%q,"permission":%q,"subject":%q`, res, perm, subj)
	if tok != "" {
		b = fmt.Appendf(b, `,"consistency":{"mode":"at_least_as_fresh","token":%q}`, tok)
	}
	return append(b, '}')
}

func writeBody(rel string) []byte {
	b, _ := json.Marshal(map[string]any{"updates": []map[string]string{{"op": "touch", "relationship": rel}}})
	return b
}

func errorCode(body []byte) string {
	var out struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &out)
	return out.Error.Code
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// followerSlot is a follower that readers and the lag sampler ask while
// it runs. Its client is nil while it is down: a request that fails as it
// goes down is not an error.
type followerSlot struct {
	name string
	c    atomic.Pointer[client]
}

func newSlot(name string, srv *server, env []string) *followerSlot {
	f := &followerSlot{name: name}
	f.up(srv, env)
	return f
}

func (f *followerSlot) up(srv *server, env []string) { f.c.Store(newClient(srv.addr, env, 8)) }
func (f *followerSlot) down()                        { f.c.Store(nil) }
func (f *followerSlot) client() *client              { return f.c.Load() }

// acked is an acknowledged write and the token it returned.
type acked struct {
	rel, tok string
}

// replicaLoad is one load phase in progress.
type replicaLoad struct {
	leader    *client
	leaderURL string
	phase     string
	followers []*followerSlot
	opts      ReplicasOptions

	cancel  context.CancelFunc
	wg      sync.WaitGroup
	stopped atomic.Bool
	started time.Time
	elapsed time.Duration
	latest  atomic.Pointer[acked]

	mu         sync.Mutex
	first      error
	writes     *hdr.Histogram
	reads      *hdr.Histogram
	redirected int64
	written    [][]string // per writer, in order
	lagRevs    []float64
	lagSecs    []float64
}

func newLoad(leader *client, leaderAddr, phase string, followers []*followerSlot, opts ReplicasOptions) *replicaLoad {
	return &replicaLoad{leader: leader, leaderURL: "http://" + leaderAddr, phase: phase, followers: followers, opts: opts,
		writes: hdr.MustNew(time.Minute, 3), reads: hdr.MustNew(time.Minute, 3), written: make([][]string, opts.Writers)}
}

func (l *replicaLoad) fail(err error) {
	l.mu.Lock()
	if l.first == nil {
		l.first = err
	}
	l.mu.Unlock()
	l.stopped.Store(true)
	l.cancel()
}

func (l *replicaLoad) start(ctx context.Context) {
	ctx, l.cancel = context.WithCancel(ctx)
	l.started = time.Now()
	for w := range l.opts.Writers {
		l.wg.Add(1)
		go l.writer(ctx, w)
	}
	for _, f := range l.followers {
		for range l.opts.Readers {
			l.wg.Add(1)
			go l.reader(ctx, f)
		}
		l.wg.Add(1)
		go l.sampleLag(ctx, f)
	}
}

func (l *replicaLoad) writer(ctx context.Context, w int) {
	defer l.wg.Done()
	h := hdr.MustNew(time.Minute, 3)
	var mine []string
	defer func() {
		l.mu.Lock()
		_ = l.writes.Merge(h)
		l.written[w] = mine
		l.mu.Unlock()
	}()
	for i := 0; !l.stopped.Load(); i++ {
		rel := fmt.Sprintf("doc:%sw%dn%d#viewer@user:u%d", l.phase, w, i, i%1000)
		t := time.Now()
		tok, err := l.leader.write(ctx, rel)
		if err != nil {
			if !l.stopped.Load() {
				l.fail(fmt.Errorf("write %s: %w", rel, err))
			}
			return
		}
		h.Record(time.Since(t))
		mine = append(mine, rel)
		l.latest.Store(&acked{rel: rel, tok: tok})
	}
}

func (l *replicaLoad) reader(ctx context.Context, f *followerSlot) {
	defer l.wg.Done()
	h := hdr.MustNew(time.Minute, 3)
	var redirected int64
	defer func() {
		l.mu.Lock()
		_ = l.reads.Merge(h)
		l.redirected += redirected
		l.mu.Unlock()
	}()
	for !l.stopped.Load() {
		c, a := f.client(), l.latest.Load()
		if c == nil || a == nil {
			if sleepCtx(ctx, 2*time.Millisecond) != nil {
				return
			}
			continue
		}
		t := time.Now()
		code, out, hdrs, err := c.rawHeader(ctx, "POST", "/v1/check", relCheck(a.rel, a.tok))
		d := time.Since(t)
		switch {
		case err != nil || code == http.StatusServiceUnavailable:
			// A follower going down mid-request is not a failure.
			if l.stopped.Load() || f.client() != c {
				continue
			}
			l.fail(fmt.Errorf("follower %s: check %s: %d %s %v", f.name, a.rel, code, out, err))
			return
		case code == http.StatusTemporaryRedirect:
			if loc := hdrs.Get("Location"); !strings.HasPrefix(loc, l.leaderURL+"/") {
				l.fail(fmt.Errorf("follower %s redirected a read to %q, not to the leader %s", f.name, loc, l.leaderURL))
				return
			}
			redirected++
		case code == http.StatusOK:
			var ans struct {
				Allowed bool `json:"allowed"`
			}
			if json.Unmarshal(out, &ans) != nil || !ans.Allowed {
				l.fail(fmt.Errorf("follower %s answered %s at the token of its write: %s", f.name, a.rel, out))
				return
			}
			h.Record(d)
		default:
			l.fail(fmt.Errorf("follower %s: check %s: %d %s", f.name, a.rel, code, out))
			return
		}
	}
}

func (l *replicaLoad) sampleLag(ctx context.Context, f *followerSlot) {
	defer l.wg.Done()
	for !l.stopped.Load() {
		if c := f.client(); c != nil {
			var h struct {
				Revs *float64 `json:"lag_revisions"`
				Secs *float64 `json:"lag_seconds"`
			}
			if err := c.do(ctx, "GET", "/readyz", nil, &h); err == nil && h.Revs != nil && h.Secs != nil {
				l.mu.Lock()
				l.lagRevs = append(l.lagRevs, *h.Revs)
				l.lagSecs = append(l.lagSecs, *h.Secs)
				l.mu.Unlock()
			}
		}
		if sleepCtx(ctx, 50*time.Millisecond) != nil {
			return
		}
	}
}

// finish stops the phase and summarises it.
func (l *replicaLoad) finish(ctx context.Context) (ReplicaLoad, error) {
	l.elapsed = time.Since(l.started)
	l.stopped.Store(true)
	l.wg.Wait()
	l.cancel()
	if l.first != nil {
		return ReplicaLoad{}, l.first
	}
	if err := ctx.Err(); err != nil {
		return ReplicaLoad{}, err
	}
	out := ReplicaLoad{Writes: l.writes.Count(), WriteLatency: quantiles(l.writes), Reads: l.reads.Count(),
		Redirected: l.redirected, ReadLatency: quantiles(l.reads), LagRevisions: lagQuantiles(l.lagRevs), LagSeconds: lagQuantiles(l.lagSecs)}
	out.WritesPerSecond = round(float64(out.Writes)/l.elapsed.Seconds(), 0)
	if out.Writes == 0 {
		return out, errors.New("no write was acknowledged")
	}
	if out.Reads == 0 {
		return out, errors.New("no follower answered a read")
	}
	var err error
	if out.Head, err = l.leader.revision(ctx); err != nil {
		return out, err
	}
	return out, nil
}

// sample is up to n acknowledged writes, spread over every writer's.
func (l *replicaLoad) sample(n int) []string {
	var all []string
	for _, w := range l.written {
		all = append(all, w...)
	}
	if len(all) <= n {
		return all
	}
	out := make([]string, 0, n)
	for i := range n {
		out = append(out, all[i*len(all)/n])
	}
	return out
}

// lastToken is the token of the last acknowledged write.
func (l *replicaLoad) lastToken() string { return l.latest.Load().tok }

func quantiles(h *hdr.Histogram) Quantiles {
	return Quantiles{P50: float64(h.Quantile(0.5)), P90: float64(h.Quantile(0.9)), P99: float64(h.Quantile(0.99)),
		P999: float64(h.Quantile(0.999)), Max: float64(h.Max()), Mean: float64(h.Mean())}
}

func lagQuantiles(v []float64) LagQuantiles {
	if len(v) == 0 {
		return LagQuantiles{}
	}
	s := slices.Clone(v)
	slices.Sort(s)
	at := func(q float64) float64 { return round(s[min(len(s)-1, int(q*float64(len(s))))], 3) }
	return LagQuantiles{Samples: len(s), P50: at(0.5), P99: at(0.99), Max: round(s[len(s)-1], 3)}
}

// raw sends a request and returns its status and body, whatever the
// status.
func (c *client) raw(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	code, out, _, err := c.rawHeader(ctx, method, path, body)
	return code, out, err
}

func (c *client) rawHeader(ctx context.Context, method, path string, body []byte) (int, []byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, bytes.TrimSpace(b), resp.Header, nil
}
