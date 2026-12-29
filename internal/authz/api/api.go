// Package api serves grantd over HTTP with JSON bodies.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/authz/check"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/schema"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/ratelimit"
	"github.com/laiwf94/authz/internal/platform/replication"
)

// Request limits.
const (
	MaxBodyBytes      = 1 << 20
	MaxBulkChecks     = engine.MaxBulkChecks
	DefaultTimeout    = 5 * time.Second
	MaxWatchWait      = 30 * time.Second
	DefaultQuantum    = engine.DefaultQuantum
	maxWatchChanges   = 1000
	requestIDHeader   = "X-Request-Id"
	maxRequestIDBytes = 128
	// A relationship write or delete with an Idempotency-Key is committed
	// at most once per key; a retry is answered with the first attempt's
	// result and Idempotent-Replayed: true (store.WriteOnce).
	idempotencyKeyHeader     = "Idempotency-Key"
	idempotentReplayedHeader = "Idempotent-Replayed"
)

// MinKeyLength is the shortest API key New accepts.
const MinKeyLength = 16

// Config configures a Server.
type Config struct {
	Store   *store.Store
	Tokens  *token.Issuer
	APIKeys []string // bearer tokens accepted by /v1; must not be empty
	Logger  *slog.Logger
	Metrics *metrics.Registry
	// StageTiming is engine.Options.StageTiming for the server's engine.
	StageTiming bool
	// CacheSize is the number of check results kept across requests; 0 disables it.
	CacheSize int
	// Quantum is how stale "minimize_latency" reads may be. Snapshots are
	// shared for this long so the cache can serve repeated checks.
	Quantum time.Duration
	Timeout time.Duration
	// Audit, when set, receives a typed record in the platform's hash chain
	// for every schema change and relationship write, with the API key's
	// fingerprint as the actor and the request's correlation ID (see
	// logging.Correlate). It should be opened with audit.Default() schemas.
	// The server does not close it.
	Audit *audit.Log
	// AuditChecks also records every answered check, single or bulk, as an
	// authz.check_decided decision record in Audit: the resource as the
	// subject, the permission as the action, the result as the decision.
	// The record is durable before the answer is sent, and a check whose
	// record cannot be written is answered 503 instead, so every decision a
	// client acted on is in the chain. Each record costs a shared fsync.
	AuditChecks bool
	// KeyLimit is the request rate allowed per API key, enforced with the
	// platform limiter; requests over it get 429 with Retry-After. A zero
	// Rate (the default) means no limit.
	KeyLimit ratelimit.Limit
	// Now is the limiter's clock; nil means time.Now.
	Now func() time.Time
	// MaxPendingWrites is how many writes (relationship writes, filter
	// deletes and schema writes) may wait for the store at once. A write
	// that arrives with this many pending is refused at once with 429
	// resource_exhausted and a Retry-After of about the time a write takes
	// now, before it reaches the store. 0 means DefaultMaxPendingWrites
	// and a negative value no limit.
	MaxPendingWrites int
	// Leader, when set, makes the server a follower's: its store is a
	// read-only copy of the leader's (store.Options.Follower), so every
	// write (PUT /v1/schema, relationship writes and filter deletes) is
	// answered 307 with Location set to the same path on Leader, the
	// leader's base URL, and code "follower", for the client to send it
	// there. /readyz and /healthz say role "follower" and name the leader.
	//
	// Reads on a follower are token-aware: a read whose consistency token,
	// or a watch whose after token, is newer than the revision the follower
	// has applied waits up to FollowerWait for the replication stream to
	// reach it, and is then answered by the follower or, if the stream did
	// not get there in time, answered 307 to the same path on Leader with
	// code "follower_behind". A fully_consistent read is redirected at once,
	// since only the leader knows its newest revision.
	Leader string
	// FollowerWait is how long a follower holds a read for a newer
	// revision before redirecting it. 0 means DefaultFollowerWait and a
	// negative value redirects at once. It is not used on a leader.
	FollowerWait time.Duration
	// Lag, on a follower, is how far it is behind its leader
	// (replication.Follower.Lag). /readyz and /healthz report it as
	// lag_revisions, counted in the replicated log's revisions (a store
	// revision can take more than one), and lag_seconds; the metrics as
	// grantd_replication_lag_revisions, grantd_replication_lag_seconds,
	// grantd_replication_applied_revision and
	// grantd_replication_leader_head_revision.
	Lag *replication.Lag
	// MaxLag, with Lag, is how far behind its leader the follower may be
	// before /readyz answers 503 with status "replication lag", so a load
	// balancer sends its reads elsewhere until it catches up. /healthz is
	// not failed by lag: a follower that lags is alive and catching up.
	// 0 means no limit.
	MaxLag time.Duration
	// Fence, on a leader that replicates its store, is the guard its
	// writes go through (replication.Fence). /readyz and /healthz give the
	// leader's epoch; once a newer epoch promoted elsewhere has fenced it,
	// they give that epoch as fenced_by and /readyz answers 503 with
	// status "fenced", so a load balancer stops sending it requests, and
	// every write is answered 503 with code "fenced". /healthz is not
	// failed: a restart comes back fenced, so restarting does not help.
	Fence *replication.Fence
}

// Server is the HTTP API.
type Server struct {
	st      *store.Store
	eng     *engine.Local
	tokens  *token.Issuer
	keys    atomic.Pointer[keySet]
	keyLim  *ratelimit.Limiter
	limit   ratelimit.Limit
	writes  *writeQueue
	audit   *audit.Log
	checks  bool // record check decisions in audit
	log     *slog.Logger
	m       *metrics.Registry
	quantum time.Duration
	timeout time.Duration
	leader  string
	lag     *replication.Lag
	maxLag  time.Duration
	fence   *replication.Fence
	mux     *http.ServeMux
	// followWait is how long a follower holds a read for a newer revision;
	// 0 or less redirects it at once.
	followWait time.Duration

	snapMu   sync.Mutex
	snapRev  store.Revision
	snapTime time.Time
}

// New builds a server. It returns an error for unsafe configuration.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.Tokens == nil {
		return nil, errors.New("api: store and token issuer are required")
	}
	s := &Server{st: cfg.Store, tokens: cfg.Tokens, log: cfg.Logger, m: cfg.Metrics,
		quantum: cfg.Quantum, timeout: cfg.Timeout, audit: cfg.Audit, limit: cfg.KeyLimit, leader: strings.TrimSuffix(cfg.Leader, "/"),
		lag: cfg.Lag, maxLag: cfg.MaxLag, fence: cfg.Fence}
	if cfg.AuditChecks {
		if cfg.Audit == nil {
			return nil, errors.New("api: AuditChecks needs an audit log")
		}
		s.checks = true
	}
	if err := s.SetAPIKeys(cfg.APIKeys); err != nil {
		return nil, err
	}
	if cfg.MaxPendingWrites == 0 {
		cfg.MaxPendingWrites = DefaultMaxPendingWrites
	}
	s.writes = newWriteQueue(cfg.MaxPendingWrites)
	if !cfg.KeyLimit.Unlimited() {
		// Keys are limited by fingerprint, so a key kept across SetAPIKeys
		// keeps its bucket. The table holds more than the keys configured
		// so that keys added later do not evict the others.
		s.keyLim = ratelimit.New(ratelimit.Options{Now: cfg.Now, MaxKeys: max(4*len(cfg.APIKeys), minLimiterKeys)})
	}
	if s.log == nil {
		s.log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if s.m == nil {
		s.m = metrics.New()
	}
	if s.quantum <= 0 {
		s.quantum = DefaultQuantum
	}
	if s.timeout <= 0 {
		s.timeout = DefaultTimeout
	}
	switch s.followWait = cfg.FollowerWait; {
	case s.followWait == 0:
		s.followWait = DefaultFollowerWait
	case s.followWait < 0:
		s.followWait = 0
	}
	eng, err := engine.New(engine.Options{Store: cfg.Store, Tokens: cfg.Tokens, CacheSize: cfg.CacheSize,
		Snapshot: s.quantizedHead, Metrics: s.m, StageTiming: cfg.StageTiming})
	if err != nil {
		return nil, err
	}
	s.eng = eng
	s.m.Gauge("grantd_head_revision", "Newest committed revision.", func() float64 { return float64(cfg.Store.Head()) })
	if s.lag != nil {
		s.lag.Register(s.m, "grantd")
	}

	s.mux = http.NewServeMux()
	s.route("GET /healthz", s.healthz, false)
	s.route("GET /readyz", s.readyz, false)
	s.route("GET /metrics", s.metricsHandler, true)
	s.route("GET /v1/schema", s.getSchema, true)
	s.route("PUT /v1/schema", s.leaderOnly(s.putSchema), true)
	s.route("POST /v1/relationships/write", s.leaderOnly(s.write), true)
	s.route("POST /v1/relationships/read", s.followerRead(s.read), true)
	s.route("POST /v1/relationships/delete", s.leaderOnly(s.deleteByFilter), true)
	s.route("POST /v1/check", s.followerRead(s.check), true)
	s.route("POST /v1/check/bulk", s.followerRead(s.checkBulk), true)
	s.route("POST /v1/lookup/resources", s.followerRead(s.lookup), true)
	s.route("POST /v1/expand", s.followerRead(s.expand), true)
	s.route("POST /v1/lookup/subjects", s.followerRead(s.lookupSubjects), true)
	s.route("POST /v1/watch", s.followerRead(s.watch), true)
	s.route("/", func(http.ResponseWriter, *http.Request) error {
		return &apiError{http.StatusNotFound, "not_found", "no such endpoint"}
	}, false)
	return s, nil
}

// minLimiterKeys is the smallest per-key limiter table.
const minLimiterKeys = 64

// keySet is the API keys a server accepts, replaced whole by SetAPIKeys.
type keySet struct {
	sums    [][sha256.Size]byte
	ids     []string // fingerprints, for audit actors
	limKeys []string // limiter key per API key
}

// SetAPIKeys replaces the bearer keys the server accepts. A request already
// authorized finishes; every request that starts afterwards is checked
// against the new keys only. It refuses an empty list and a key shorter
// than MinKeyLength, leaving the keys in place.
func (s *Server) SetAPIKeys(keys []string) error {
	if len(keys) == 0 {
		return errors.New("api: at least one API key is required")
	}
	ks := &keySet{}
	for _, k := range keys {
		if len(k) < MinKeyLength {
			return fmt.Errorf("api: API keys must be at least %d characters", MinKeyLength)
		}
		ks.sums = append(ks.sums, sha256.Sum256([]byte(k)))
		ks.ids = append(ks.ids, KeyID(k))
		ks.limKeys = append(ks.limKeys, ratelimit.Key("api_key", KeyID(k)))
	}
	s.keys.Store(ks)
	return nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

type handler func(w http.ResponseWriter, r *http.Request) error

type ctxKey int

const (
	requestIDKey ctxKey = iota
	actorKey
)

// KeyID is the name an API key goes by in audit records: "api_key:" and
// the first 8 hex characters of a domain-separated SHA-256 of the key. It
// tells the keys of a deployment apart without the record revealing them.
func KeyID(key string) string {
	sum := sha256.Sum256([]byte("authz api key id\x00" + key))
	return "api_key:" + hex.EncodeToString(sum[:4])
}

var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func requestID(r *http.Request) string {
	if id := r.Header.Get(requestIDHeader); requestIDRe.MatchString(id) {
		return id
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// statusWriter remembers the response code for logs and metrics.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (s *Server) route(pattern string, h handler, auth bool) {
	path := pattern[strings.IndexByte(pattern, ' ')+1:]
	latency := s.m.Histogram("grantd_http_request_duration_seconds", `route="`+path+`"`, "HTTP request latency.")
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := requestID(r)
		sw := &statusWriter{ResponseWriter: w}
		sw.Header().Set(requestIDHeader, id)
		sw.Header().Set("Cache-Control", "no-store")
		sw.Header().Set("X-Content-Type-Options", "nosniff")
		// The correlation ID (the traceparent's trace ID, or a new one) goes
		// into every log line written with ctx and every audit record.
		r, _ = logging.Correlate(r)
		ctx := context.WithValue(r.Context(), requestIDKey, id)
		r = r.WithContext(ctx)
		defer func() {
			if p := recover(); p != nil {
				s.log.ErrorContext(ctx, "panic", "request_id", id, "route", path, "panic", fmt.Sprint(p))
				if sw.code == 0 {
					writeError(sw, r, http.StatusInternalServerError, "internal", "internal error")
				}
			}
			code := sw.code
			if code == 0 {
				code = http.StatusOK
			}
			latency.Observe(time.Since(start))
			s.m.Counter("grantd_http_requests_total", fmt.Sprintf(`route=%q,code="%d"`, path, code), "HTTP requests.").Inc()
			lvl := slog.LevelInfo
			if code >= 500 {
				lvl = slog.LevelError
			}
			s.log.Log(ctx, lvl, "request", "request_id", id, "method", r.Method, "route", path,
				"status", code, "duration_ms", float64(time.Since(start).Microseconds())/1000)
		}()
		if auth {
			ks, k := s.authorized(r)
			if k < 0 {
				sw.Header().Set("WWW-Authenticate", `Bearer realm="grantd"`)
				writeError(sw, r, http.StatusUnauthorized, "unauthenticated", "missing or invalid API key")
				return
			}
			if s.keyLim != nil {
				if ok, wait := s.keyLim.Take(ks.limKeys[k], s.limit); !ok {
					sw.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(min(wait.Seconds(), 86400))), 10))
					s.m.Counter("grantd_rate_limited_total", "", "Requests refused by the per-key rate limit.").Inc()
					writeError(sw, r, http.StatusTooManyRequests, "resource_exhausted", "API key rate limit exceeded; retry later")
					return
				}
			}
			r = r.WithContext(context.WithValue(r.Context(), actorKey, ks.ids[k]))
		}
		if path != "/" && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				writeError(sw, r, http.StatusUnsupportedMediaType, "invalid_argument", "Content-Type must be application/json")
				return
			}
			r.Body = http.MaxBytesReader(sw, r.Body, MaxBodyBytes)
		}
		if err := h(sw, r); err != nil {
			s.fail(sw, r, err)
		}
	})
}

// authorized compares the bearer token against every key in constant time
// and returns the key set it used and the index of the key it matches, or
// -1.
func (s *Server) authorized(r *http.Request) (*keySet, int) {
	ks := s.keys.Load()
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || tok == "" {
		return ks, -1
	}
	sum := sha256.Sum256([]byte(tok))
	match := -1
	for i, k := range ks.sums {
		match = subtle.ConstantTimeSelect(subtle.ConstantTimeCompare(sum[:], k[:]), i, match)
	}
	return ks, match
}

// record appends one typed audit record, when an audit log is configured.
// The write it describes has committed, so a failure is counted and logged
// rather than returned; /healthz then reports the log unavailable.
func (s *Server) record(ctx context.Context, env audit.Envelope, p audit.Payload) {
	if s.audit == nil {
		return
	}
	env.Actor, _ = ctx.Value(actorKey).(string)
	env.CorrelationID = logging.CorrelationID(ctx)
	if err := s.audit.Write(env, p); err != nil {
		s.m.Counter("grantd_audit_failures_total", "", "Audit records that could not be written.").Inc()
		s.log.ErrorContext(ctx, "audit write failed", "event", p.AuditEvent(), "request_id", ctx.Value(requestIDKey), "error", err.Error())
		return
	}
	s.m.Counter("grantd_audit_records_total", fmt.Sprintf("event=%q", p.AuditEvent()), "Audit records written.").Inc()
}

// errAuditUnavailable answers a check whose decision record could not be
// written.
var errAuditUnavailable = &apiError{status: http.StatusServiceUnavailable, code: "unavailable",
	msg: "the audit log is unavailable, so the decision cannot be recorded; retry later"}

// recordDecisions writes one authz.check_decided record per answered check
// when check auditing is on. Unlike the records of writes, which describe
// something already committed, a decision is only given once its record is
// durable, so a failure is returned. A conditional answer grants nothing,
// so its decision is deny, marked conditional with the missing parameters.
func (s *Server) recordDecisions(ctx context.Context, at string, items []checkItem, decisions []decision, answered []bool) error {
	if !s.checks {
		return nil
	}
	actor, _ := ctx.Value(actorKey).(string)
	corr := logging.CorrelationID(ctx)
	bulk := 0 // a single check
	if answered != nil {
		bulk = len(items)
	}
	envs := make([]audit.Envelope, 0, len(items))
	ps := make([]audit.Payload, 0, len(items))
	for i, it := range items {
		if answered != nil && !answered[i] {
			continue
		}
		d := audit.Deny
		if decisions[i].Allowed {
			d = audit.Allow
		}
		envs = append(envs, audit.Envelope{Actor: actor, Subject: audit.Clean(it.Resource, audit.MaxEnvelopeBytes),
			Action: audit.Clean(it.Permission, audit.MaxEnvelopeBytes), Decision: d, CorrelationID: corr})
		ps = append(ps, audit.CheckDecided{Principal: it.Subject, Revision: at, Bulk: bulk,
			Conditional: decisions[i].Conditional, Missing: decisions[i].Missing})
	}
	// A bulk check's records share one fsync.
	if err := s.audit.WriteAll(envs, ps); err != nil {
		s.m.Counter("grantd_audit_failures_total", "", "Audit records that could not be written.").Inc()
		s.log.ErrorContext(ctx, "audit write failed", "event", audit.EventCheckDecided, "request_id", ctx.Value(requestIDKey), "error", err.Error())
		return errAuditUnavailable
	}
	s.m.Counter("grantd_audit_records_total", fmt.Sprintf("event=%q", audit.EventCheckDecided), "Audit records written.").Add(uint64(len(ps)))
	return nil
}

// apiError carries an HTTP status and stable code.
type apiError struct {
	status int
	code   string
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func badRequest(format string, args ...any) error {
	return &apiError{http.StatusBadRequest, "invalid_argument", fmt.Sprintf(format, args...)}
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	var mbe *http.MaxBytesError
	var full *errWriteQueueFull
	switch {
	case errors.As(err, &full):
		writeQueueFull(w, r, full)
	case errors.As(err, &ae):
		writeError(w, r, ae.status, ae.code, ae.msg)
	case errors.As(err, &mbe):
		writeError(w, r, http.StatusRequestEntityTooLarge, "invalid_argument", fmt.Sprintf("request body is larger than %d bytes", MaxBodyBytes))
	case errors.Is(err, store.ErrIdempotencyMismatch):
		writeError(w, r, http.StatusUnprocessableEntity, "idempotency_key_reused", err.Error())
	case errors.Is(err, engine.ErrInvalidArgument), errors.Is(err, store.ErrInvalid), errors.Is(err, check.ErrUnknownType), errors.Is(err, check.ErrUnknownName),
		errors.Is(err, token.ErrInvalid), errors.Is(err, check.ErrCaveat):
		writeError(w, r, http.StatusBadRequest, "invalid_argument", err.Error())
	case errors.Is(err, store.ErrNoSchema):
		writeError(w, r, http.StatusFailedDependency, "no_schema", "write a schema first (PUT /v1/schema)")
	case errors.Is(err, store.ErrConflict):
		writeError(w, r, http.StatusConflict, "already_exists", err.Error())
	case errors.Is(err, store.ErrPrecondition):
		writeError(w, r, http.StatusPreconditionFailed, "failed_precondition", err.Error())
	case errors.Is(err, store.ErrSnapshotExpired):
		writeError(w, r, http.StatusGone, "snapshot_expired", err.Error())
	case errors.Is(err, check.ErrDepthExceeded), errors.Is(err, check.ErrTooMuchWork), errors.Is(err, store.ErrTooManyCandidate):
		writeError(w, r, http.StatusUnprocessableEntity, "resource_exhausted", err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, r, http.StatusGatewayTimeout, "deadline_exceeded", "the request took too long")
	case errors.Is(err, context.Canceled):
		writeError(w, r, 499, "canceled", "the client went away")
	case errors.Is(err, store.ErrReadOnly):
		writeError(w, r, http.StatusServiceUnavailable, "follower", "this server is a read-only follower")
	case errors.Is(err, store.ErrFenced):
		writeError(w, r, http.StatusServiceUnavailable, "fenced",
			"this leader was fenced by a newer epoch promoted elsewhere; send writes to the new leader")
	case errors.Is(err, store.ErrUnavailable):
		s.log.ErrorContext(r.Context(), "store unavailable", "request_id", r.Context().Value(requestIDKey), "error", err.Error())
		writeError(w, r, http.StatusServiceUnavailable, "unavailable", "storage is unavailable; retry later")
	default:
		s.log.ErrorContext(r.Context(), "internal error", "request_id", r.Context().Value(requestIDKey), "error", err.Error())
		writeError(w, r, http.StatusInternalServerError, "internal", "internal error")
	}
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	id, _ := r.Context().Value(requestIDKey).(string)
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg, "request_id": id}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request, v any) error {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return badRequest("invalid JSON body: %v", err)
	}
	if err := checkDuplicateKeys(data); err != nil {
		return badRequest("invalid JSON body: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest("invalid JSON body: %v", err)
	}
	if dec.More() {
		return badRequest("request body must be a single JSON object")
	}
	return nil
}

func (s *Server) withTimeout(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), s.timeout)
}

// Consistency picks the snapshot a read uses: engine.Consistency, whose
// JSON form is the "consistency" member of every read.
type Consistency = engine.Consistency

// Engine returns the engine the handlers answer with, for callers in the
// same process: they share its cache, its minimize_latency snapshot and
// its consistency tokens with the HTTP API.
func (s *Server) Engine() *engine.Local { return s.eng }

// quantizedHead is the minimize_latency snapshot, shared between the HTTP
// handlers and in-process callers of Engine for up to Quantum.
func (s *Server) quantizedHead() store.Revision {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	if time.Since(s.snapTime) >= s.quantum {
		s.snapRev, s.snapTime = s.st.Head(), time.Now()
	}
	return s.snapRev
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) error {
	s.health(w, false)
	return nil
}

// readyz is healthz, and on a follower with MaxLag also fails when the
// follower is further behind its leader than that.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) error {
	s.health(w, true)
	return nil
}

func (s *Server) health(w http.ResponseWriter, ready bool) {
	body := map[string]any{"status": "ok", "revision": strconv.FormatUint(uint64(s.st.Head()), 10)}
	if s.leader != "" {
		// The revision is the newest one the follower has applied.
		body["role"], body["leader"] = "follower", s.leader
	}
	var fencedBy uint64
	if s.fence != nil {
		body["epoch"] = s.fence.Epoch().Epoch
		if by, ok := s.fence.Fenced(); ok {
			fencedBy = by
			body["fenced_by"] = by
		}
	}
	var lagErr error
	if s.lag != nil {
		limit := time.Duration(0)
		if ready {
			limit = s.maxLag
		}
		var st replication.LagStatus
		st, lagErr = s.lag.Check(limit)
		body["lag_revisions"] = st.Revisions
		body["lag_seconds"] = st.Behind.Seconds()
		if s.maxLag > 0 {
			body["max_lag_seconds"] = s.maxLag.Seconds()
		}
	}
	switch {
	case s.audit != nil && !s.audit.Healthy():
		body["status"] = "audit log unavailable"
	case lagErr != nil:
		body["status"] = "replication lag"
		body["error"] = lagErr.Error()
	case ready && fencedBy != 0:
		body["status"] = "fenced"
		body["error"] = fmt.Sprintf("epoch %d was promoted elsewhere; this leader takes no writes", fencedBy)
	default:
		writeJSON(w, http.StatusOK, body)
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, body)
}

// leaderOnly is h on a leader. On a follower it redirects the write to
// the same path on the leader with 307, so the client sends the same
// method and body there.
func (s *Server) leaderOnly(h handler) handler {
	if s.leader == "" {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Location", s.leader+r.URL.RequestURI())
		s.m.Counter("grantd_follower_redirects_total", "", "Writes a follower redirected to its leader.").Inc()
		writeError(w, r, http.StatusTemporaryRedirect, "follower",
			"this server is a read-only follower; send writes to the leader at "+s.leader)
		return nil
	}
}

func (s *Server) metricsHandler(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Content-Type", metrics.ContentType)
	return s.m.Write(w)
}

func (s *Server) getSchema(w http.ResponseWriter, r *http.Request) error {
	_, src := s.st.Schema()
	if src == "" {
		return store.ErrNoSchema
	}
	writeJSON(w, http.StatusOK, map[string]string{"schema": src})
	return nil
}

func (s *Server) putSchema(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Schema string `json:"schema"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	if strings.TrimSpace(body.Schema) == "" {
		return badRequest("schema is empty")
	}
	q := r.URL.Query()
	dry := false
	if v := q.Get("dry_run"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return badRequest("dry_run must be true or false, not %q", v)
		}
		dry = b
	}
	if q.Has("limit") && !dry {
		return badRequest("limit only applies with dry_run=true")
	}
	if dry {
		return s.dryRunSchema(w, body.Schema, q.Get("limit"))
	}
	release, err := s.admitWrite()
	if err != nil {
		return err
	}
	defer release()
	rev, err := s.st.WriteSchema(body.Schema)
	if err != nil {
		return err
	}
	_, src := s.st.Schema()
	at := s.tokens.Encode(rev)
	sum := sha256.Sum256([]byte(src))
	s.record(r.Context(), audit.Envelope{Action: "schema.write"},
		audit.SchemaWritten{Revision: at, SHA256: hex.EncodeToString(sum[:]), Bytes: len(src)})
	writeJSON(w, http.StatusOK, map[string]string{"schema": src, "written_at": at})
	return nil
}

// dryRunSchema answers PUT /v1/schema?dry_run=true: how the schema differs
// from the one in force, which permissions can answer differently, and
// which stored relationships it would break (the write is refused exactly
// when there are any). Nothing is written or audited.
func (s *Server) dryRunSchema(w http.ResponseWriter, src, limitParam string) error {
	limit := 0
	if limitParam != "" {
		n, err := strconv.Atoi(limitParam)
		if err != nil || n < 1 || n > store.MaxBrokenListed {
			return badRequest("limit must be between 1 and %d", store.MaxBrokenListed)
		}
		limit = n
	}
	res, err := s.st.DryRunSchema(src, limit)
	if err != nil {
		return err
	}
	type broken struct {
		Relationship string `json:"relationship"`
		Reason       string `json:"reason"`
	}
	list := make([]broken, len(res.Broken))
	for i, b := range res.Broken {
		list[i] = broken{b.Relationship.String(), b.Reason}
	}
	diff := schema.Compare(res.Previous, res.Schema)
	writeJSON(w, http.StatusOK, map[string]any{
		"dry_run":                true,
		"valid":                  res.BrokenCount == 0,
		"schema":                 res.Source,
		"changes":                diff.Changes,
		"affected_permissions":   diff.Affected,
		"breaking_relationships": list,
		"breaking_count":         res.BrokenCount,
		"checked_at":             s.tokens.Encode(res.Revision),
	})
	return nil
}

// caveatContext is a caveat context in a request body: a JSON object whose
// numbers are kept as json.Number, so an integer keeps every digit on its
// way to the caveat. null is no context.
type caveatContext map[string]any

func (c *caveatContext) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return fmt.Errorf("context must be a JSON object: %w", err)
	}
	*c = m
	return nil
}

// writeCaveat is the caveat of a written relationship: a caveat the schema
// declares, and the context stored with it.
type writeCaveat struct {
	Name    string        `json:"name"`
	Context caveatContext `json:"context"`
}

type writeBody struct {
	Updates []struct {
		Op           string       `json:"op"`
		Relationship string       `json:"relationship"`
		ExpiresAt    time.Time    `json:"expires_at"`
		Caveat       *writeCaveat `json:"caveat"`
	} `json:"updates"`
	Preconditions []store.Precondition `json:"preconditions"`
}

func (s *Server) write(w http.ResponseWriter, r *http.Request) error {
	var body writeBody
	if err := decode(r, &body); err != nil {
		return err
	}
	updates := make([]store.Update, len(body.Updates))
	for i, u := range body.Updates {
		rel, err := store.ParseRelationship(u.Relationship)
		if err != nil {
			return fmt.Errorf("updates[%d]: %w", i, err)
		}
		updates[i] = store.Update{Op: store.Op(u.Op), Relationship: rel, ExpiresAt: u.ExpiresAt}
		if u.Caveat != nil {
			updates[i].Caveat = &store.Caveat{Name: u.Caveat.Name, Context: u.Caveat.Context}
		}
	}
	release, err := s.admitWrite()
	if err != nil {
		return err
	}
	defer release()
	res, err := s.eng.Write(r.Context(), engine.WriteRequest{Updates: updates, Preconditions: body.Preconditions,
		IdempotencyKey: r.Header.Get(idempotencyKeyHeader)})
	if err != nil {
		return err
	}
	at := res.At.Token
	if res.Replayed {
		// The first attempt was audited when it committed.
		w.Header().Set(idempotentReplayedHeader, "true")
		writeJSON(w, http.StatusOK, map[string]string{"written_at": at})
		return nil
	}
	p := audit.RelationshipsWritten{Revision: at, Preconditions: len(body.Preconditions)}
	for _, u := range updates {
		switch u.Op {
		case store.OpTouch:
			p.Touch++
		case store.OpCreate:
			p.Create++
		case store.OpDelete:
			p.Delete++
		}
	}
	s.record(r.Context(), audit.Envelope{Action: "relationships.write"}, p)
	writeJSON(w, http.StatusOK, map[string]string{"written_at": at})
	return nil
}

// deleteByFilter deletes the relationships matching a filter in one
// revision. The audit record is a relationships write whose delete count is
// what the call removed.
func (s *Server) deleteByFilter(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Filter        store.Filter         `json:"filter"`
		Limit         int                  `json:"limit"`
		AllowPartial  bool                 `json:"allow_partial"`
		Preconditions []store.Precondition `json:"preconditions"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	release, err := s.admitWrite()
	if err != nil {
		return err
	}
	defer release()
	res, err := s.eng.DeleteRelationships(r.Context(), engine.DeleteRequest{Filter: body.Filter, Limit: body.Limit,
		AllowPartial: body.AllowPartial, Preconditions: body.Preconditions, IdempotencyKey: r.Header.Get(idempotencyKeyHeader)})
	if err != nil {
		return err
	}
	at := res.At.Token
	if res.Replayed {
		w.Header().Set(idempotentReplayedHeader, "true")
		writeJSON(w, http.StatusOK, map[string]any{"deleted": res.Deleted, "partial": res.Partial, "deleted_at": at})
		return nil
	}
	s.record(r.Context(), audit.Envelope{Action: "relationships.delete"},
		audit.RelationshipsWritten{Revision: at, Delete: res.Deleted, Preconditions: len(body.Preconditions)})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": res.Deleted, "partial": res.Partial, "deleted_at": at})
	return nil
}

func (s *Server) read(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Filter      store.Filter `json:"filter"`
		Consistency Consistency  `json:"consistency"`
		Cursor      string       `json:"cursor"`
		Limit       int          `json:"limit"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	res, err := s.eng.ReadRelationships(r.Context(), engine.ReadRequest{Filter: body.Filter, Consistency: body.Consistency,
		Cursor: body.Cursor, Limit: body.Limit})
	if err != nil {
		return err
	}
	out := make([]string, len(res.Relationships))
	for i, rel := range res.Relationships {
		out[i] = rel.String()
	}
	resp := map[string]any{"relationships": out, "cursor": res.Cursor, "read_at": res.At.Token}
	// The caveat and expiry of each relationship that has one, keyed by
	// the relationship as listed; absent when none on the page has one.
	if res.Caveats != nil {
		caveats := map[string]*store.Caveat{}
		for i, c := range res.Caveats {
			if c != nil {
				caveats[out[i]] = c
			}
		}
		resp["caveats"] = caveats
	}
	if res.ExpiresAt != nil {
		expires := map[string]time.Time{}
		for i, t := range res.ExpiresAt {
			if !t.IsZero() {
				expires[out[i]] = t
			}
		}
		resp["expires_at"] = expires
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

type checkItem struct {
	Resource   string        `json:"resource"`   // type:id
	Permission string        `json:"permission"` // relation or permission
	Subject    string        `json:"subject"`    // type:id or type:id#relation
	Context    caveatContext `json:"context"`    // caveat parameters, optional
}

// decision is the answer to one check as the API reports and audits it.
type decision struct {
	Allowed     bool     `json:"allowed"`
	Conditional bool     `json:"conditional,omitempty"`
	Missing     []string `json:"missing,omitempty"`
}

func newDecision(p check.Permissionship, missing []string) decision {
	if p == check.Conditional {
		return decision{Conditional: true, Missing: missing}
	}
	return decision{Allowed: p == check.Allowed}
}

func (c checkItem) item() (engine.CheckItem, error) {
	rt, rid, ok := strings.Cut(c.Resource, ":")
	if !ok || rt == "" || rid == "" {
		return engine.CheckItem{}, badRequest("resource %q must be type:id", c.Resource)
	}
	subj, err := store.ParseSubject(c.Subject, false)
	if err != nil {
		return engine.CheckItem{}, err
	}
	return engine.CheckItem{ResourceType: rt, ResourceID: rid, Permission: c.Permission, Subject: subj, Context: c.Context}, nil
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		checkItem
		Consistency Consistency `json:"consistency"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	it, err := body.item()
	if err != nil {
		// Consistency is resolved first, so a bad mode or token is
		// reported ahead of a bad resource or subject.
		if _, rerr := s.eng.Resolve(body.Consistency); rerr != nil {
			return rerr
		}
		return err
	}
	ctx, cancel := s.withTimeout(r)
	defer cancel()
	res, err := s.eng.Check(ctx, engine.CheckRequest{ResourceType: it.ResourceType, ResourceID: it.ResourceID,
		Permission: it.Permission, Subject: it.Subject, Consistency: body.Consistency, Context: it.Context})
	if err != nil {
		return err
	}
	d := newDecision(res.Permissionship, res.Missing)
	if err := s.recordDecisions(r.Context(), res.At.Token, []checkItem{body.checkItem}, []decision{d}, nil); err != nil {
		return err
	}
	out := map[string]any{"allowed": d.Allowed, "checked_at": res.At.Token}
	if d.Conditional {
		out["conditional"], out["missing"] = true, d.Missing
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) checkBulk(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Items       []checkItem `json:"items"`
		Consistency Consistency `json:"consistency"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	if len(body.Items) == 0 || len(body.Items) > MaxBulkChecks {
		return badRequest("items must have between 1 and %d checks", MaxBulkChecks)
	}
	type result struct {
		decision
		Error string `json:"error,omitempty"`
	}
	// An item that does not parse is answered with its error; the rest go
	// to the engine together, at one snapshot.
	results := make([]result, len(body.Items))
	items := make([]engine.CheckItem, 0, len(body.Items))
	index := make([]int, 0, len(body.Items))
	for i, c := range body.Items {
		it, err := c.item()
		if err != nil {
			results[i].Error = err.Error()
			continue
		}
		items = append(items, it)
		index = append(index, i)
	}
	ctx, cancel := s.withTimeout(r)
	defer cancel()
	res, err := s.eng.CheckBulk(ctx, engine.CheckBulkRequest{Items: items, Consistency: body.Consistency})
	if err != nil {
		return err
	}
	for j, ir := range res.Results {
		if ir.Err != nil {
			results[index[j]].Error = ir.Err.Error()
			continue
		}
		results[index[j]].decision = newDecision(ir.Permissionship, ir.Missing)
	}
	if s.checks {
		decisions, answered := make([]decision, len(results)), make([]bool, len(results))
		for i, res := range results {
			decisions[i], answered[i] = res.decision, res.Error == ""
		}
		if err := s.recordDecisions(r.Context(), res.At.Token, body.Items, decisions, answered); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results, "checked_at": res.At.Token})
	return nil
}

func (s *Server) lookup(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		ResourceType string        `json:"resource_type"`
		Permission   string        `json:"permission"`
		Subject      string        `json:"subject"`
		Context      caveatContext `json:"context"` // caveat parameters, optional
		Consistency  Consistency   `json:"consistency"`
		Cursor       string        `json:"cursor"`
		Limit        int           `json:"limit"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	// The page is checked before the subject, as it always was.
	if body.Limit < 0 || body.Limit > check.MaxLookupLimit {
		return badRequest("limit must be between 0 and %d (0 uses the default of %d)", check.MaxLookupLimit, check.DefaultLookupLimit)
	}
	if body.Cursor != "" && !store.ValidID(body.Cursor) {
		return badRequest("cursor is not valid")
	}
	subj, err := store.ParseSubject(body.Subject, false)
	if err != nil {
		return err
	}
	ctx, cancel := s.withTimeout(r)
	defer cancel()
	res, err := s.eng.LookupResources(ctx, engine.LookupResourcesRequest{ResourceType: body.ResourceType,
		Permission: body.Permission, Subject: subj, Consistency: body.Consistency, Cursor: body.Cursor, Limit: body.Limit,
		Context: body.Context})
	if err != nil {
		return err
	}
	out := map[string]any{"resource_ids": res.ResourceIDs, "cursor": res.Cursor, "looked_up_at": res.At.Token}
	// Objects the subject may access, depending on caveat parameters the
	// request left out; absent when there are none.
	if len(res.Conditional) > 0 {
		type conditional struct {
			ID      string   `json:"id"`
			Missing []string `json:"missing"`
		}
		cond := make([]conditional, len(res.Conditional))
		for i, c := range res.Conditional {
			cond[i] = conditional{ID: c.ID, Missing: c.Missing}
		}
		out["conditional"] = cond
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// foundSubject is the JSON form of one subject a subject lookup found:
// "user:alice", "group:eng#member", or "user:*" with the subjects whose
// answer differs from the wildcard's. A conditional subject holds the
// permission only if the caveat parameters it names as missing allow it.
type foundSubject struct {
	Subject     string   `json:"subject"`
	Excluded    []string `json:"excluded,omitempty"`
	Conditional bool     `json:"conditional,omitempty"`
	Missing     []string `json:"missing,omitempty"`
}

// lookupSubjects answers which subjects of a type hold a permission on one
// object, a page at a time.
func (s *Server) lookupSubjects(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Resource        string        `json:"resource"`     // type:id
		Permission      string        `json:"permission"`   // relation or permission
		SubjectType     string        `json:"subject_type"` // e.g. user, or group with subject_relation member
		SubjectRelation string        `json:"subject_relation"`
		Context         caveatContext `json:"context"` // caveat parameters, optional
		Consistency     Consistency   `json:"consistency"`
		Cursor          string        `json:"cursor"`
		Limit           int           `json:"limit"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	rt, rid, ok := strings.Cut(body.Resource, ":")
	if !ok || rt == "" || rid == "" {
		return badRequest("resource %q must be type:id", body.Resource)
	}
	ctx, cancel := s.withTimeout(r)
	defer cancel()
	res, err := s.eng.LookupSubjects(ctx, engine.LookupSubjectsRequest{ResourceType: rt, ResourceID: rid, Permission: body.Permission,
		SubjectType: body.SubjectType, SubjectRelation: body.SubjectRelation, Consistency: body.Consistency,
		Cursor: body.Cursor, Limit: body.Limit, Context: body.Context})
	if err != nil {
		return err
	}
	out := make([]foundSubject, len(res.Subjects))
	for i, f := range res.Subjects {
		subj := store.Subject{Type: body.SubjectType, ID: f.ID, Relation: body.SubjectRelation}
		out[i].Subject = subj.String()
		out[i].Conditional, out[i].Missing = f.Conditional, f.Missing
		for _, id := range f.Excluded {
			out[i].Excluded = append(out[i].Excluded, store.Subject{Type: body.SubjectType, ID: id}.String())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"subjects": out, "cursor": res.Cursor, "looked_up_at": res.At.Token})
	return nil
}

// expandNode is the JSON form of one node of an expand tree:
// check.TraceNode without the fields only a check fills in. Caveat is the
// caveat, with its stored context, of the relationship the node was
// reached through.
type expandNode struct {
	Kind     check.TraceKind `json:"kind"`
	Object   string          `json:"object"`
	Relation string          `json:"relation,omitempty"`
	Expr     string          `json:"expr,omitempty"`
	Subject  string          `json:"subject,omitempty"`
	Caveat   *store.Caveat   `json:"caveat,omitempty"`
	Memo     bool            `json:"memo,omitempty"`
	Cut      bool            `json:"cut,omitempty"`
	Omitted  int             `json:"omitted,omitempty"`
	Children []*expandNode   `json:"children,omitempty"`
}

func toExpandNode(n *check.TraceNode) *expandNode {
	out := &expandNode{Kind: n.Kind, Object: n.Object, Relation: n.Relation, Expr: n.Expr, Subject: n.Subject,
		Memo: n.Memo, Cut: n.Cut, Omitted: n.Omitted}
	if n.Caveat != "" {
		out.Caveat = &store.Caveat{Name: n.Caveat, Context: n.CaveatContext}
	}
	for _, c := range n.Children {
		out.Children = append(out.Children, toExpandNode(c))
	}
	return out
}

// expand answers who holds a permission on one object as a userset tree.
func (s *Server) expand(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Resource    string      `json:"resource"`   // type:id
		Permission  string      `json:"permission"` // relation or permission
		Recursive   bool        `json:"recursive"`
		MaxNodes    int         `json:"max_nodes"`
		Consistency Consistency `json:"consistency"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	rt, rid, ok := strings.Cut(body.Resource, ":")
	if !ok || rt == "" || rid == "" {
		return badRequest("resource %q must be type:id", body.Resource)
	}
	ctx, cancel := s.withTimeout(r)
	defer cancel()
	res, err := s.eng.Expand(ctx, engine.ExpandRequest{ResourceType: rt, ResourceID: rid, Permission: body.Permission,
		Recursive: body.Recursive, MaxNodes: body.MaxNodes, Consistency: body.Consistency})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"tree": toExpandNode(res.Tree.Root), "nodes": res.Tree.Nodes,
		"truncated": res.Tree.Truncated, "expanded_at": res.At.Token})
	return nil
}

// watch long-polls for changes after a token. An empty token starts from the
// current head, so the first call returns at once with a starting token.
func (s *Server) watch(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		After       string `json:"after"`
		WaitSeconds int    `json:"wait_seconds"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	wait := time.Duration(body.WaitSeconds) * time.Second
	if body.WaitSeconds < 0 || wait > MaxWatchWait {
		return badRequest("wait_seconds must be between 0 and %d", int(MaxWatchWait/time.Second))
	}
	if body.After == "" {
		writeJSON(w, http.StatusOK, map[string]any{"changes": []store.Change{}, "next": s.tokens.Encode(s.st.Head())})
		return nil
	}
	after, err := s.tokens.Decode(body.After)
	if err != nil {
		return err
	}
	if after > s.st.Head() {
		return badRequest("token is from a newer revision than this server has")
	}
	if wait > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), wait)
		err := s.st.WaitForRevision(ctx, after)
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
	}
	head := s.st.Head() // read before Changes, so a write landing in between is not skipped
	changes, err := s.st.Changes(after, maxWatchChanges)
	if err != nil {
		return err
	}
	next := after
	if len(changes) > 0 {
		next = changes[len(changes)-1].Revision
	} else if head > next {
		next = head // schema writes advance the head without relationship changes
	}
	type change struct {
		Revision     string        `json:"revision"`
		Op           string        `json:"op"`
		Relationship string        `json:"relationship"`
		ExpiresAt    time.Time     `json:"expires_at,omitzero"`
		Caveat       *store.Caveat `json:"caveat,omitempty"`
	}
	out := make([]change, len(changes))
	for i, c := range changes {
		out[i] = change{Revision: s.tokens.Encode(c.Revision), Op: string(c.Op), Relationship: c.Relationship.String(),
			ExpiresAt: c.ExpiresAt, Caveat: c.Caveat}
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": out, "next": s.tokens.Encode(next)})
	return nil
}
