package gateway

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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Replication. A leader, "authz gateway" with data_dir and
// replication_keys, serves the disk store holding its sessions to
// followers at ReplicationPath on its public listener
// (internal/platform/replication), and takes their touches at TouchesPath.
// A follower, "authz gateway" with follow set to the leader's public base
// URL and one of the keys, streams that store into a copy, in memory or,
// with data_dir, on disk (promote.go says how such a copy is promoted), and
// answers forward-auth (/auth and /auth/envoy/) from it: a sign-in or a
// revocation on the leader reaches the follower as soon as it has
// applied the batch that wrote it. The follower's lookups refresh the
// sessions' idle timers in its memory and are sent to the leader in
// batches every touchEvery, so a session used only through followers
// does not idle out on the leader. Everything else that writes, the
// sign-in and logout routes, the sessions page's form and invitations,
// is redirected with a 307 to the same path on the leader; the admin
// API's writes are refused with 409 and code "follower". It seals and
// opens cookies with the leader's cookie_keys and signs upstream tokens
// with its signing_keys, so a follower is configured with the same keys
// and cannot use a keys_file, whose rings rotate in each process.
//
// With a tenancy section, the same as its leader's, a follower serves
// every tenant and organization from the copy: the registry, each scope's
// sessions and each tenant's own providers and apps. Each replicated
// batch is taken in by the session store of every scope the follower has
// opened, and a tenant whose providers or apps the batch changed is built
// again at its next request (server.TenantChanged). Touches are sent per
// scope; the leader stores them in the scope's sessions.

// ReplicationPath is where a leader serves its replication stream and
// checkpoints, and where a follower asks for them.
const ReplicationPath = "/v1/replication"

// TouchesPath is where a leader takes its followers' touches: POST with
// one of the replication keys as the bearer token and a JSON body
// {"tenant": "...", "org": "...", "touches": [{"id": "...", "at": "RFC
// 3339 time"}]}, answered with {"stored": n}. Without tenant the touches
// are of the default tenant's sessions; a scope the leader does not hold,
// or holds disabled, is answered with 404 and code unknown_scope, and the
// follower drops those touches.
const TouchesPath = ReplicationPath + "/touches"

// MaxTouches is the most touches one request to TouchesPath may carry;
// a follower with more sends several.
const MaxTouches = 4096

// maxTouchesBody bounds the body of a request to TouchesPath.
const maxTouchesBody = MaxTouches * 128

// touchEvery is how often a follower sends its touches to the leader; a
// variable for tests.
var touchEvery = 5 * time.Second

// minReplicationKey is the shortest replication key accepted.
const minReplicationKey = 16

// replicationProblems applies the rules of the replication settings, for
// the environment and the section alike: each problem is the setting's
// section field name and why.
func replicationProblems(follow string, keys []string, dataDir, sessionFile, keysFile string, signingKeys int, maxLag time.Duration) [][2]string {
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
			out = append(out, [2]string{"replication_keys", "a leader serves the disk store holding its sessions to followers; it needs data_dir"})
		}
		return out
	}
	if err := checkLeaderURL(follow); err != nil {
		out = append(out, [2]string{"follow", err.Error()})
	}
	if len(keys) == 0 {
		out = append(out, [2]string{"replication_keys", "is required with follow: the follower presents the first key to the leader"})
	}
	if sessionFile != "" {
		out = append(out, [2]string{"session_file", "a follower reads the leader's sessions; leave session_file empty with follow"})
	}
	if keysFile != "" {
		out = append(out, [2]string{"keys_file", "a follower seals cookies and signs upstream tokens with the leader's keys, which a keys file would rotate on its own; use cookie_keys and signing_keys with follow"})
	} else if signingKeys == 0 {
		out = append(out, [2]string{"signing_keys", "is required with follow: the leader's signing keys, so upstream tokens from either verify against one key set"})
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

// newReplicationServer serves m, the leader's disk store, to followers
// presenting one of keys, guarded by the leader's fence: a follower or a
// promotion of a newer epoch fences it.
func newReplicationServer(m storage.MVCC, fence *replication.Fence, keys []string, log *slog.Logger) (*replication.Server, error) {
	return replication.NewServer(replication.ServerOptions{Source: m, Fence: fence, Tokens: keys, Logger: log.With("component", "replication")})
}

// touchesRequest is the body of a request to TouchesPath: touches of the
// sessions of one scope, the default tenant's when Tenant is empty.
type touchesRequest struct {
	Tenant  string          `json:"tenant,omitempty"`
	Org     string          `json:"org,omitempty"`
	Touches []session.Touch `json:"touches"`
}

// scope is the scope the request's touches are of; the zero scope is the
// default tenant's.
func (r touchesRequest) scope() tenant.Scope { return tenant.InOrg(r.Tenant, r.Org) }

// codeUnknownScope is the error code of touches of a scope the leader does
// not serve.
const codeUnknownScope = "unknown_scope"

// leaderHandler puts the replication stream and the touches endpoint in
// front of the gateway's public handler.
func leaderHandler(public http.Handler, repl *replication.Server, stored *sessionStorage, reg *metrics.Registry, log *slog.Logger) http.Handler {
	touched := reg.Counter("wicket_follower_touches_stored_total", "", "Touches from followers that moved a session's last-seen time forward.")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case ReplicationPath:
			// GET streams and checkpoints; POST with ?fence= is a
			// promotion's fence request, which the server answers.
			if r.Method != http.MethodGet && r.Method != http.MethodPost {
				w.Header().Set("Allow", "GET, POST")
				replError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET, or POST with fence")
				return
			}
			repl.ServeHTTP(w, r)
		case TouchesPath:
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
			var req touchesRequest
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTouchesBody))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil || dec.More() {
				replError(w, http.StatusBadRequest, "invalid", "the body must be {\"touches\": [{\"id\": ..., \"at\": ...}]}")
				return
			}
			if len(req.Touches) > MaxTouches {
				replError(w, http.StatusRequestEntityTooLarge, "too_many", fmt.Sprintf("at most %d touches a request", MaxTouches))
				return
			}
			if req.Tenant == "" && req.Org != "" {
				replError(w, http.StatusBadRequest, "invalid", "an org needs its tenant")
				return
			}
			sessions, err := stored.sessionsOf(req.scope())
			if err != nil {
				if errors.Is(err, tenant.ErrNotFound) || errors.Is(err, tenant.ErrDisabled) || errors.Is(err, tenant.ErrInvalid) {
					replError(w, http.StatusNotFound, codeUnknownScope, fmt.Sprintf("this gateway does not serve the sessions of %s", req.scope()))
					return
				}
				log.Error("opening the sessions of followers' touches failed", "scope", req.scope().String(), "error", err.Error())
				replError(w, http.StatusServiceUnavailable, "unavailable", "the sessions could not be opened")
				return
			}
			n, err := sessions.Touch(req.Touches)
			if errors.Is(err, replication.ErrFenced) {
				replError(w, http.StatusServiceUnavailable, codeFenced, "this leader was fenced by a newer epoch promoted elsewhere; follow the new leader")
				return
			}
			if err != nil {
				log.Error("storing followers' touches failed", "error", err.Error())
				replError(w, http.StatusServiceUnavailable, "unavailable", "the sessions could not be written")
				return
			}
			touched.Add(uint64(n))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int{"stored": n})
		default:
			public.ServeHTTP(w, r)
		}
	})
}

func replError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

// servedByFollower reports whether a follower answers r, whose path
// below its scope's prefix is p, on its public listener: forward-auth and
// what only reads, the health check, the key sets, SAML metadata and the
// sessions page. Everything else is the leader's.
func servedByFollower(r *http.Request, p string) bool {
	if p == "/auth" || strings.HasPrefix(p, "/auth/envoy/") {
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	switch p {
	case "/healthz", "/.well-known/jwks.json", "/jwks/client", "/sessions":
		return true
	}
	rest, ok := strings.CutPrefix(p, "/saml/")
	return ok && strings.Count(rest, "/") == 1 && strings.HasSuffix(rest, "/metadata")
}

// followerPublic answers what a follower serves with h and redirects the
// rest to the same path and query on the leader. With tenancy, rv
// resolves each request's scope first, so a route is known by its path
// below the scope's prefix (/t/acme/auth is forward-auth); a request
// whose scope does not resolve is refused by h as the leader would refuse
// it.
func followerPublic(h http.Handler, leader string, rv *tenant.Resolver, reg *metrics.Registry) http.Handler {
	redirects := reg.Counter("wicket_follower_redirects_total", "", "Requests a follower redirected to its leader.")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := scopedPath(r, rv); !ok || servedByFollower(r, p) {
			h.ServeHTTP(w, r)
			return
		}
		redirects.Inc()
		w.Header().Set("Location", leader+r.URL.RequestURI())
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
}

// scopedPath is r's path below its scope's prefix when rv resolves its
// scope (/t/acme/auth is /auth), and r's path without tenancy. ok is
// false when r's scope does not resolve: the gateway's handler refuses it
// as the leader would.
func scopedPath(r *http.Request, rv *tenant.Resolver) (p string, ok bool) {
	p = r.URL.Path
	if rv == nil {
		return p, true
	}
	_, rest, err := rv.Resolve(r)
	if err != nil {
		return p, false
	}
	// rest is a tail of the escaped path.
	if u, err := url.PathUnescape(rest); err == nil {
		p = u
	}
	return p, true
}

// followerAdmin answers the admin API's reads, explain and reload with h
// and refuses its writes, which are the leader's.
func followerAdmin(h http.Handler, leader string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet || r.Method == http.MethodHead,
			r.Method == http.MethodPost && (r.URL.Path == "/admin/explain" || r.URL.Path == "/admin/reload"):
			h.ServeHTTP(w, r)
		default:
			replError(w, http.StatusConflict, "follower", "this gateway is a follower of "+leader+"; send writes to the leader's admin API")
		}
	})
}

// followed is a gateway's running follower of its leader's sessions.
type followed struct {
	leader string
	run    *replication.Running
	// replica is the directory of the copy on disk; nil in memory.
	replica *diskstore.Replica
	stored  *sessionStorage
	// tenants follows which tenants' own providers and apps the
	// replicated batches change; nil without tenancy.
	tenants *tenantWatch
}

// startFollower streams the leader's store into a copy in memory, waits
// until it has caught up with the leader's head as the first heartbeat
// gave it, and opens the default tenant's sessions over it as a
// follower's, with, under a tenancy section, the registry, the tenants'
// own providers and apps and each scope's sessions as they are first
// asked for. The stream runs until ctx ends or the sessions are closed,
// or stops with an error retrying cannot fix, which done reports. getenv
// resolves the client_secret_env of the tenants' own providers.
func startFollower(ctx context.Context, st settings, cfg *config.Config, getenv func(string) string, now func() time.Time, log *slog.Logger) (*followed, error) {
	fl := &followed{leader: leaderURL(st.follow)}
	client := &replication.Client{URL: fl.leader + ReplicationPath, Token: st.replKeys[0],
		OnRetry: func(err error, wait time.Duration) {
			log.Warn("replication stream interrupted; reconnecting", "leader", fl.leader, "error", err.Error(), "retry_in", wait.String())
		}}
	first, replica, restore, err := openCopy(st.dataDir, log)
	if err != nil {
		return nil, fmt.Errorf("opening the follower's copy: %w", err)
	}
	fl.replica = replica
	f := replication.NewFollower(client, first, restore)
	var stored atomic.Pointer[sessionStorage]
	takeIn := func() {
		ss := stored.Load()
		if ss == nil {
			return
		}
		ss.eachSessions(func(sc tenant.Scope, s *session.Store) {
			if _, err := s.Sync(); err != nil && !errors.Is(err, tenant.ErrNotFound) && !errors.Is(err, tenant.ErrDisabled) {
				// A scope the leader removed or disabled is refused by
				// the resolver; its sessions need no taking in.
				log.Error("taking in replicated sessions failed", "scope", scopeName(sc), "error", err.Error())
			}
		})
		if fl.tenants != nil {
			if err := fl.tenants.scan(); err != nil {
				log.Error("reading the tenants a replicated batch changed failed", "error", err.Error())
			}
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
	closeAll := func() error {
		run.Stop()
		err := f.Store().Close()
		if rerr := fl.closeReplica(); err == nil {
			err = rerr
		}
		return err
	}
	// The registry and every row a follower reads are in the copy;
	// openTenancy writes nothing to it with Follower set.
	ss, err := openTenancy(f.View(), cfg, getenv, session.Options{Follower: true, Now: now,
		IdleTimeout: time.Duration(cfg.Session.IdleTimeout), AbsoluteTimeout: time.Duration(cfg.Session.AbsoluteTimeout)})
	if err != nil {
		closeAll()
		if errors.Is(err, replication.ErrReadOnly) {
			err = fmt.Errorf("the leader's store has not been opened by authz gateway with data_dir: %w", err)
		}
		return nil, fmt.Errorf("opening the follower's sessions: %w", err)
	}
	ss.closeStore = closeAll
	if ss.tenancy != nil {
		fl.tenants = newTenantWatch(f.View(), ss.tenants)
	}
	stored.Store(ss)
	// What the stream applied between opening the stores and storing
	// them is taken in now; Sync is idempotent.
	var syncErr error
	ss.eachSessions(func(_ tenant.Scope, s *session.Store) {
		if _, err := s.Sync(); err != nil {
			syncErr = errors.Join(syncErr, err)
		}
	})
	if syncErr != nil {
		ss.close()
		return nil, fmt.Errorf("opening the follower's sessions: %w", syncErr)
	}
	fl.stored = ss
	log.Info("caught up with the leader", "leader", fl.leader, "revision", uint64(f.Store().Head()), "sessions", ss.sessions.Len(),
		"tenancy", ss.tenancy != nil, "seconds", time.Since(start).Seconds())
	return fl, nil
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
	log.Info("copy of the leader's sessions on disk", "data_dir", dataDir, "copy", r.Dir(), "revision", uint64(m.Head()))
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

// scopeName names a scope in logs: the zero scope is the default tenant.
func scopeName(sc tenant.Scope) string {
	if sc == (tenant.Scope{}) {
		return "default"
	}
	return sc.String()
}

// tenantWatch reads a follower's copy for the tenants whose own
// providers and apps (storage.SpaceConfig) the replicated batches changed,
// and tells the server, which builds each again at its next request.
type tenantWatch struct {
	m  storage.MVCC
	ts *tenant.Store
	mu sync.Mutex
	// after is the revision read up to; batches after it are read next.
	after storage.Revision
	// changed is server.TenantChanged once the server exists.
	changed func(tenantID string)
}

func newTenantWatch(m storage.MVCC, ts *tenant.Store) *tenantWatch {
	return &tenantWatch{m: m, ts: ts, after: m.Head()}
}

// notify calls fn with every tenant the batches applied from now on
// change.
func (w *tenantWatch) notify(fn func(tenantID string)) {
	w.mu.Lock()
	w.changed = fn
	w.mu.Unlock()
}

// tenantWatchPage is how many batches scan reads at a time.
const tenantWatchPage = 256

// scan reads the batches applied since the last scan. When the copy no
// longer holds them, because a checkpoint replaced its history, every
// tenant in the registry is taken to have changed.
func (w *tenantWatch) scan() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	head := w.m.Head()
	changed := map[string]bool{}
	for w.after < head {
		if w.after < w.m.MinRevision() {
			return w.allChangedLocked(head)
		}
		batches, err := w.m.Changes(w.after, tenantWatchPage)
		if errors.Is(err, storage.ErrCompacted) {
			return w.allChangedLocked(head)
		}
		if err != nil {
			return err
		}
		if len(batches) == 0 {
			break
		}
		for _, b := range batches {
			scopes, err := tenant.ScopesIn(b, storage.SpaceConfig)
			if err != nil {
				return err
			}
			for _, sc := range scopes {
				changed[sc.Tenant] = true
			}
			w.after = b.Revision
		}
	}
	if w.after < head {
		w.after = head
	}
	if w.changed != nil {
		for _, id := range slices.Sorted(maps.Keys(changed)) {
			w.changed(id)
		}
	}
	return nil
}

// allChangedLocked tells the server that every tenant changed, and reads
// on from head.
func (w *tenantWatch) allChangedLocked(head storage.Revision) error {
	w.after = head
	if w.changed == nil {
		return nil
	}
	list, err := w.ts.Tenants()
	if err != nil {
		return err
	}
	for _, t := range list {
		w.changed(t.ID)
	}
	return nil
}

// done is closed when the stream stops; err says why.
func (fl *followed) done() <-chan struct{} { return fl.run.Done() }
func (fl *followed) err() error            { return fl.run.Err() }

// ready is the follower's readiness probe: its role, its leader, the
// revision it has applied, the leader's newest head it has heard of, and
// how far behind the leader it is (lag_revisions, lag_seconds). With
// maxLag above 0 the probe answers 503 with status "replication lag"
// while the follower is further behind than that, so a load balancer
// sends forward-auth to another replica until it catches up.
func (fl *followed) ready(maxLag time.Duration) http.Handler {
	lag := fl.run.Follower().Lag()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := lag.Readiness(maxLag)
		body["status"], body["role"], body["leader"] = "ready", "follower", fl.leader
		body["revision"] = uint64(fl.run.Follower().Store().Head())
		body["leader_head"] = uint64(lag.Status().LeaderHead)
		code := http.StatusOK
		if err != nil {
			body["status"], body["error"] = "replication lag", err.Error()
			code = http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	})
}

// touchSender sends a follower's touches to its leader, a request per
// scope.
type touchSender struct {
	url    string
	key    string
	client *http.Client
	stored *sessionStorage
	log    *slog.Logger
	sent   *metrics.Counter
	failed *metrics.Counter
}

func newTouchSender(leader, key string, stored *sessionStorage, reg *metrics.Registry, log *slog.Logger) *touchSender {
	return &touchSender{url: leader + TouchesPath, key: key, client: &http.Client{Timeout: 10 * time.Second}, stored: stored, log: log,
		sent:   reg.Counter("wicket_follower_touches_sent_total", "", "Touches a follower sent to its leader."),
		failed: reg.Counter("wicket_follower_touch_failures_total", "", "Sends of touches to the leader that failed; the touches are sent again.")}
}

// run sends the touches every interval until ctx ends, and once more
// then, so a follower shutting down hands over what its lookups saw.
func (t *touchSender) run(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			t.flush(ctx)
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			t.flush(fctx)
			cancel()
			return
		}
	}
}

// flush sends what the lookups of every open scope kept.
func (t *touchSender) flush(ctx context.Context) {
	t.stored.eachSessions(func(sc tenant.Scope, s *session.Store) { t.flushScope(ctx, sc, s) })
}

// flushScope sends what the follower's lookups in scope sc kept,
// MaxTouches at a time. What the leader did not take is kept for the next
// flush, unless the leader does not serve the scope: those touches are
// dropped.
func (t *touchSender) flushScope(ctx context.Context, sc tenant.Scope, sessions *session.Store) {
	ts, err := sessions.TakeTouches()
	if err != nil || len(ts) == 0 {
		return
	}
	for i := 0; i < len(ts); i += MaxTouches {
		part := ts[i:min(i+MaxTouches, len(ts))]
		if err := t.send(ctx, sc, part); err != nil {
			t.failed.Inc()
			if errors.Is(err, errUnknownScope) {
				t.log.Warn("the leader does not serve this scope; its touches are dropped", "leader", t.url, "scope", scopeName(sc), "touches", len(ts)-i)
				return
			}
			_ = sessions.KeepTouches(ts[i:])
			t.log.Warn("sending touches to the leader failed; they are sent again", "leader", t.url, "scope", scopeName(sc), "touches", len(ts)-i, "error", err.Error())
			return
		}
		t.sent.Add(uint64(len(part)))
	}
}

// errUnknownScope is the leader's answer to touches of a scope it does
// not serve.
var errUnknownScope = errors.New("the leader does not serve the scope")

func (t *touchSender) send(ctx context.Context, sc tenant.Scope, ts []session.Touch) error {
	body, err := json.Marshal(touchesRequest{Tenant: sc.Tenant, Org: sc.Org, Touches: ts})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+t.key)
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode == http.StatusNotFound && bytes.Contains(msg, []byte(`"code":"`+codeUnknownScope+`"`)):
		return errUnknownScope
	}
	return fmt.Errorf("the leader answered %d", resp.StatusCode)
}
