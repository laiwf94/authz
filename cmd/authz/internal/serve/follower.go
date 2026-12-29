package serve

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/authz/api"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// Replication: a leader, "authz serve" with storage "disk" and
// replication_keys, serves its disk store's committed batches at
// ReplicationPath (internal/platform/replication). A follower, "authz
// serve" with follow set to the leader's base URL and one of the keys,
// streams them into a copy of the store, restoring a checkpoint first
// when it is behind the leader's retention window, and serves reads from
// the copy at any revision it has applied. The copy is in memory, or with
// storage "disk" and data_dir a diskstore.Replica there, which a restart
// opens and streams on from: only a follower that has fallen behind the
// leader's window downloads a checkpoint again. It answers every write
// with a 307 redirect to the same path on the leader, and /readyz gives
// the revision it has applied. It verifies the leader's consistency
// tokens, so it needs the leader's token_key.

// ReplicationPath is where a leader serves its replication stream and
// checkpoints, and where a follower asks for them.
const ReplicationPath = "/v1/replication"

// replProblem is a replication setting that is wrong: the setting's
// section field name and why.
type replProblem struct{ field, msg string }

// envNames are the GRANTD_ variables of the section fields a problem names.
var envNames = map[string]string{
	"follow":           "GRANTD_FOLLOW",
	"follow_max_lag":   "GRANTD_FOLLOW_MAX_LAG",
	"replication_keys": "GRANTD_REPLICATION_KEYS",
	"data_dir":         "GRANTD_DATA_DIR",
	"token_key":        "GRANTD_TOKEN_KEY",
	"keys_file":        "GRANTD_KEYS_FILE",
	"storage":          "GRANTD_STORAGE",
	"events":           "$.serve.events",
}

// replicationProblems applies the rules of the replication settings, for
// the environment and the section alike.
func replicationProblems(follow string, keys []string, storageKind, dataDir string, tokenKey bool, keysFile string, events bool, maxLag time.Duration) []replProblem {
	var out []replProblem
	for i, k := range keys {
		if len(k) < api.MinKeyLength {
			out = append(out, replProblem{"replication_keys", fmt.Sprintf("key %d is %d characters; each key must be at least %d", i+1, len(k), api.MinKeyLength)})
		}
	}
	if maxLag != 0 && maxLag < MinFollowMaxLag {
		out = append(out, replProblem{"follow_max_lag", fmt.Sprintf("must be 0s (no limit) or at least %v, twice the leader's heartbeat", MinFollowMaxLag)})
	}
	if follow == "" {
		if maxLag != 0 {
			out = append(out, replProblem{"follow_max_lag", "only a follower lags behind a leader; it needs follow"})
		}
		if len(keys) > 0 && (storageKind != StorageDisk || dataDir == "") {
			out = append(out, replProblem{"replication_keys", fmt.Sprintf("a leader serves its replication stream from a disk store; it needs storage %q and data_dir", StorageDisk)})
		}
		return out
	}
	if err := checkLeaderURL(follow); err != nil {
		out = append(out, replProblem{"follow", err.Error()})
	}
	if len(keys) == 0 {
		out = append(out, replProblem{"replication_keys", "is required with follow: the follower presents the first key to the leader"})
	}
	if dataDir != "" && storageKind != StorageDisk {
		out = append(out, replProblem{"storage", fmt.Sprintf("a follower keeps its copy of the leader's store in data_dir as a disk store; it needs storage %q, or no data_dir to keep the copy in memory", StorageDisk)})
	}
	if keysFile != "" {
		out = append(out, replProblem{"keys_file", "a follower verifies the leader's consistency tokens with the leader's token_key; use token_key with follow"})
	} else if !tokenKey {
		out = append(out, replProblem{"token_key", "is required with follow: the leader's token_key, so the follower verifies the tokens the leader issued"})
	}
	if events {
		out = append(out, replProblem{"events", "the leader delivers the event stream; a follower takes no subscriptions"})
	}
	return out
}

// MaxFollowWait is the longest follow_wait: a read held longer would
// outlast most clients' own deadlines.
const MaxFollowWait = time.Minute

// MinFollowMaxLag is the shortest follow_max_lag other than 0s: a
// follower that keeps up reads up to one heartbeat (a second) behind, so a
// shorter limit would fail its readiness between heartbeats.
const MinFollowMaxLag = replication.MinMaxLag

// followerWait is api.Config.FollowerWait for a follow_wait of d, where
// 0 means redirect at once.
func followerWait(d time.Duration) time.Duration {
	if d == 0 {
		return -1
	}
	return d
}

// checkLeaderURL accepts an http or https base URL with a host and no
// query or fragment.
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
func leaderURL(follow string) string {
	for len(follow) > 0 && follow[len(follow)-1] == '/' {
		follow = follow[:len(follow)-1]
	}
	return follow
}

// newReplicationServer serves m, the leader's disk store, to followers
// presenting one of keys, guarded by the leader's fence: a follower or a
// promotion of a newer epoch fences it.
func newReplicationServer(m storage.MVCC, fence *replication.Fence, keys []string, log *slog.Logger) (*replication.Server, error) {
	return replication.NewServer(replication.ServerOptions{Source: m, Fence: fence, Tokens: keys, Logger: log.With("component", "replication")})
}

// withReplication puts the replication stream at ReplicationPath in
// front of the API, with the fence requests a promotion sends (POST).
func withReplication(apiHandler http.Handler, repl *replication.Server) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+ReplicationPath, repl)
	mux.Handle("POST "+ReplicationPath, repl)
	mux.Handle("/", apiHandler)
	return mux
}

// follower is a running follower of a leader's store.
type follower struct {
	f       *replication.Follower
	run     *replication.Running // nil until it has caught up
	replica *diskstore.Replica   // the copy's directory; nil in memory
	st      *store.Store
	done    <-chan struct{} // closed when the stream stops
}

// lag is how far the follower is behind its leader; nil on a leader.
func (fl *follower) lag() *replication.Lag {
	if fl == nil {
		return nil
	}
	return fl.f.Lag()
}

// err is why the stream stopped, once done is closed.
func (fl *follower) err() error { return fl.run.Err() }

// replicaOptions are the disk options of a follower's copy. Its log is
// synced in the background: what a power cut loses of the copy's last
// moment is in the leader's stream, which the follower asks for again
// from the revision the copy kept, so the copy need not sync each of the
// leader's revisions on its own.
var replicaOptions = diskstore.Options{Sync: wal.SyncInterval}

// openCopy opens the follower's copy: a new memory store, or the replica
// in data_dir.
func openCopy(cfg config, log *slog.Logger) (storage.MVCC, *diskstore.Replica, func(storage.Revision, iter.Seq2[storage.Item, error]) (storage.MVCC, error), error) {
	if cfg.dataDir == "" {
		restore := func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
			m, err := memstore.Restore(rev, items)
			if err != nil {
				return nil, err
			}
			return m, nil
		}
		return memstore.New(), nil, restore, nil
	}
	if err := checkLayout(cfg.dataDir, cfg.storage, true); err != nil {
		return nil, nil, nil, err
	}
	r, m, err := diskstore.OpenReplica(cfg.dataDir, replicaOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	log.Info("copy of the leader's store on disk", "data_dir", cfg.dataDir, "copy", r.Dir(), "revision", uint64(m.Head()))
	return m, r, r.Restore, nil
}

// followerWaitLog is how often the follower logs that it is still waiting
// for the leader during its first catch-up.
const followerWaitLog = 10 * time.Second

// startFollower streams the leader's store into its copy, waits until the
// copy has caught up with the leader's head as the first heartbeat gave
// it, and opens the authz store over it. It returns once the follower can
// serve reads; the stream runs until ctx ends or close is called, or
// stops with an error retrying cannot fix, which done and err report.
func startFollower(ctx context.Context, cfg config, log *slog.Logger) (*follower, error) {
	base := leaderURL(cfg.follow)
	client := &replication.Client{URL: base + ReplicationPath, Token: cfg.replKeys[0],
		OnRetry: func(err error, wait time.Duration) {
			log.Warn("replication stream interrupted; reconnecting", "leader", base, "error", err.Error(), "retry_in", wait.String())
		}}
	first, replica, restore, err := openCopy(cfg, log)
	if err != nil {
		return nil, fmt.Errorf("opening the follower's copy: %w", err)
	}
	fl := &follower{f: replication.NewFollower(client, first, restore), replica: replica}

	var st atomic.Pointer[store.Store]
	takeIn := func() {
		if s := st.Load(); s != nil {
			if _, err := s.Sync(); err != nil {
				log.Error("taking in replicated changes failed", "error", err.Error())
			}
		}
	}
	fl.f.OnCheckpoint = func(rev storage.Revision, took time.Duration) {
		log.Info("restored a checkpoint from the leader", "leader", base, "revision", uint64(rev), "seconds", took.Seconds())
	}
	start := time.Now()
	fl.run, err = fl.f.Start(ctx, replication.StartOptions{Applied: takeIn, WaitingEvery: followerWaitLog,
		Waiting: func(rev storage.Revision, waited time.Duration) {
			log.Info("waiting to catch up with the leader", "leader", base, "revision", uint64(rev), "seconds", waited.Seconds())
		}})
	if err != nil {
		fl.close()
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil, err
		}
		return nil, fmt.Errorf("following %s: %w", base, err)
	}
	fl.done = fl.run.Done()
	ts, err := store.NewTenants(fl.f.View())
	if err == nil {
		var s *store.Store
		if s, err = store.Open(store.Options{Storage: ts, Follower: true, Retention: cfg.retention}); err == nil {
			fl.st = s
			st.Store(s)
			_, err = s.Sync()
		}
	}
	if err != nil {
		fl.close()
		if errors.Is(err, replication.ErrReadOnly) {
			err = fmt.Errorf("the leader's store has not been opened by authz serve: %w", err)
		}
		return nil, fmt.Errorf("opening the follower's store: %w", err)
	}
	log.Info("caught up with the leader", "leader", base, "revision", uint64(fl.st.Head()), "seconds", time.Since(start).Seconds())
	return fl, nil
}

// close stops the stream and closes the copy.
func (fl *follower) close() {
	if fl.run != nil {
		fl.run.Stop()
	}
	if fl.st != nil {
		fl.st.Close()
	}
	fl.f.Store().Close()
	if fl.replica != nil {
		fl.replica.Close()
	}
}
