package replication

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// ContentType is the media type of a replication stream.
const ContentType = "application/vnd.authz.replication"

// Header names a stream's response carries.
const (
	// HeadHeader is the leader's head when the stream started.
	HeadHeader = "Authz-Replication-Head"
	// MinRevisionHeader is the leader's minimum revision when the stream
	// started, or when it refused one for being behind it.
	MinRevisionHeader = "Authz-Replication-Min-Revision"
)

// Stream error codes, in error frames and in the JSON body of a refused
// request.
const (
	CodeSnapshotExpired = "snapshot_expired" // ErrBehind
	CodeRevisionAhead   = "revision_ahead"   // ErrAhead
	CodeUnauthenticated = "unauthenticated"  // ErrUnauthorized
	CodeInvalidArgument = "invalid_argument"
	CodeUnavailable     = "unavailable"
	CodeStaleLeader     = "stale_leader" // ErrStaleLeader
	CodeDiverged        = "diverged"     // ErrDiverged
)

// StreamError is the reason a leader refused or ended a stream.
type StreamError struct {
	Code    string
	Message string
}

func (e *StreamError) Error() string {
	return fmt.Sprintf("replication: leader: %s: %s", e.Code, e.Message)
}

// Unwrap maps the code to the error a follower acts on.
func (e *StreamError) Unwrap() error {
	switch e.Code {
	case CodeSnapshotExpired:
		return ErrBehind
	case CodeRevisionAhead:
		return ErrAhead
	case CodeUnauthenticated:
		return ErrUnauthorized
	case CodeStaleLeader:
		return ErrStaleLeader
	case CodeDiverged:
		return ErrDiverged
	}
	return nil
}

// Server defaults.
const (
	DefaultHeartbeat    = time.Second
	DefaultWriteTimeout = 10 * time.Second
	DefaultMaxStreams   = 64
)

// ServerOptions configures a Server.
type ServerOptions struct {
	// Source is the leader's store. Required.
	Source Source
	// Tokens are the bearer tokens a follower may present; at least one.
	Tokens []string
	// Heartbeat is how often a stream sends a heartbeat: when idle, and
	// between batches when changes keep it busy. Default 1s.
	Heartbeat time.Duration
	// WriteTimeout bounds each write to a follower; one that does not
	// take a frame in time loses its stream. Default 10s.
	WriteTimeout time.Duration
	// MaxStreams is how many streams may be open at once; more are
	// refused with 503. Default 64.
	MaxStreams int
	// BatchLimit caps the batches read from the source at a time.
	// Default DefaultBatchLimit.
	BatchLimit int
	// CheckpointFrameSize is the payload size at which a checkpoint's
	// items frame is cut: a frame holds items up to it, or one larger
	// item. Default DefaultCheckpointFrameSize.
	CheckpointFrameSize int
	// Fence, when set, is the leader's epoch guard: the server answers
	// fence requests with it, a follower that presents a newer epoch
	// fences it, and once it is fenced the server refuses streams and
	// checkpoints and ends the open streams. Without one the server
	// still checks a follower's epoch against the history Source holds.
	Fence *Fence
	// Logger receives one line per stream that ends with an error.
	// Default slog.Default().
	Logger *slog.Logger
}

// Server serves a Source as a replication stream over HTTP.
//
// A follower sends GET with ?after=<revision> and a bearer token. The
// response is 200 with ContentType, then Preamble, a heartbeat, and from
// then on a change frame for every batch committed after the revision, in
// order, with a heartbeat every Heartbeat. The stream runs until the
// follower goes away, a write to it times out, the server is closed, or
// the leader cannot go on, which it says in a final error frame (the
// source compacted past the stream: snapshot_expired; the source closed:
// unavailable). A request it refuses gets a JSON error body
// {"error":{"code","message"}}: 401 unauthenticated, 400 invalid_argument,
// 410 snapshot_expired when after is below the minimum revision, 409
// revision_ahead when it is past the head, 503 unavailable when the
// server is closed or MaxStreams are open.
//
// GET with ?checkpoint (and no other parameter) asks for a checkpoint
// instead: the source's state at its head, for a follower behind the
// minimum revision. The response is 200 with ContentType, then Preamble,
// a checkpoint frame with the revision, items frames holding every item
// at that revision in key order with the revision that last wrote it,
// and a checkpoint end frame with how many there were; or an error frame
// (unavailable) when the source fails or compacts past the revision
// while it is read. A checkpoint counts against MaxStreams and ends on
// Close like a stream.
//
// A follower presents the epoch its copy holds with epoch, epoch_base and
// epoch_id (see EpochStart). The server refuses the stream with 409
// stale_leader when the epoch is newer than the leader's, which fences
// the leader when the server has a Fence, and with 409 diverged when the
// follower holds revisions past what its epoch shares with the leader's
// history, so it needs a checkpoint. A fenced leader answers every stream
// and checkpoint with 409 stale_leader and ends the streams it has open
// with a stale_leader error frame.
//
// POST with ?fence=<epoch> tells the leader that epoch was promoted
// elsewhere; one newer than its own fences it (Fence.Observe). It
// answers 200 with {"epoch","fenced"}: the leader's epoch and the epoch
// that fenced it, 0 when none has; 404 without a Fence. Any other POST is
// refused with 405.
type Server struct {
	o      ServerOptions
	sums   [][sha256.Size]byte
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	streams int
	wg      sync.WaitGroup
}

// NewServer checks o and returns a Server.
func NewServer(o ServerOptions) (*Server, error) {
	if o.Source == nil {
		return nil, errors.New("replication: no source")
	}
	if len(o.Tokens) == 0 {
		return nil, errors.New("replication: no tokens")
	}
	s := &Server{}
	for _, t := range o.Tokens {
		if t == "" {
			return nil, errors.New("replication: empty token")
		}
		s.sums = append(s.sums, sha256.Sum256([]byte(t)))
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = DefaultHeartbeat
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = DefaultWriteTimeout
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = DefaultMaxStreams
	}
	if o.BatchLimit <= 0 {
		o.BatchLimit = DefaultBatchLimit
	}
	if o.CheckpointFrameSize <= 0 {
		o.CheckpointFrameSize = DefaultCheckpointFrameSize
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	s.o = o
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

// Streams is how many streams are open.
func (s *Server) Streams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams
}

// Close ends every open stream, waits for their handlers to return, and
// refuses new streams with 503. A server shutting down calls it before
// draining, since a stream otherwise runs until the drain times out.
func (s *Server) Close() {
	// Under mu, so no stream enters between the cancel and the wait.
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	s.wg.Wait()
}

// Authorized reports whether r carries one of the server's tokens as its
// bearer token, compared in constant time: for a leader's other
// endpoints that followers call with the same token.
func (s *Server) Authorized(r *http.Request) bool { return s.authorized(r) }

func (s *Server) authorized(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	match := 0
	for _, k := range s.sums {
		match |= subtle.ConstantTimeCompare(sum[:], k[:])
	}
	return match == 1
}

func refuse(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		refuse(w, http.StatusMethodNotAllowed, CodeInvalidArgument, "use GET, or POST to fence")
		return
	}
	if !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="replication"`)
		refuse(w, http.StatusUnauthorized, CodeUnauthenticated, "a valid replication token is required")
		return
	}
	q := r.URL.Query()
	if r.Method == http.MethodPost {
		s.serveFence(w, q)
		return
	}
	if q.Has("fence") {
		w.Header().Set("Allow", http.MethodPost)
		refuse(w, http.StatusMethodNotAllowed, CodeInvalidArgument, "fence with POST")
		return
	}
	if by, fenced := s.fenced(); fenced {
		refuse(w, http.StatusConflict, CodeStaleLeader, fmt.Sprintf("this leader was fenced by epoch %d", by))
		return
	}
	if q.Has("checkpoint") {
		if q.Has("after") || q.Get("checkpoint") != "" || q.Has(epochParam) {
			refuse(w, http.StatusBadRequest, CodeInvalidArgument, "ask for a checkpoint with ?checkpoint and nothing else")
			return
		}
		if !s.enter() {
			refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "no more replication streams are accepted")
			return
		}
		defer s.leave()
		s.serveCheckpoint(w, r)
		return
	}
	after, err := strconv.ParseUint(q.Get("after"), 10, 64)
	if err != nil {
		refuse(w, http.StatusBadRequest, CodeInvalidArgument, "after must be a revision")
		return
	}
	fe, presented, err := parseEpochQuery(q.Get, q.Has)
	if err != nil {
		refuse(w, http.StatusBadRequest, CodeInvalidArgument, err.Error())
		return
	}
	if presented {
		if status, code, msg := s.checkEpoch(fe, storage.Revision(after)); status != 0 {
			refuse(w, status, code, msg)
			return
		}
	}
	if !s.enter() {
		refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "no more replication streams are accepted")
		return
	}
	defer s.leave()

	min, head := s.o.Source.MinRevision(), s.o.Source.Head()
	sub, err := Subscribe(s.o.Source, storage.Revision(after), s.o.BatchLimit)
	switch {
	case errors.Is(err, ErrBehind):
		w.Header().Set(MinRevisionHeader, strconv.FormatUint(uint64(min), 10))
		refuse(w, http.StatusGone, CodeSnapshotExpired, err.Error())
		return
	case errors.Is(err, ErrAhead):
		w.Header().Set(HeadHeader, strconv.FormatUint(uint64(head), 10))
		refuse(w, http.StatusConflict, CodeRevisionAhead, err.Error())
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()

	h := w.Header()
	h.Set("Content-Type", ContentType)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	h.Set(HeadHeader, strconv.FormatUint(uint64(head), 10))
	h.Set(MinRevisionHeader, strconv.FormatUint(uint64(min), 10))
	w.WriteHeader(http.StatusOK)
	st := &stream{s: s, w: w, rc: http.NewResponseController(w), bw: bufio.NewWriterSize(w, 64<<10)}
	if err := st.run(ctx, sub); err != nil && ctx.Err() == nil {
		s.o.Logger.Warn("replication stream ended", "after", after, "revision", sub.Revision(), "remote", r.RemoteAddr, "error", err.Error())
	}
}

func (s *Server) enter() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || s.streams >= s.o.MaxStreams {
		return false
	}
	s.streams++
	s.wg.Add(1)
	return true
}

func (s *Server) leave() {
	s.mu.Lock()
	s.streams--
	s.mu.Unlock()
	s.wg.Done()
}

type stream struct {
	s   *Server
	w   http.ResponseWriter
	rc  *http.ResponseController
	bw  *bufio.Writer
	buf []byte
}

// flush writes what is buffered within the write timeout.
func (st *stream) flush() error {
	if err := st.rc.SetWriteDeadline(time.Now().Add(st.s.o.WriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if err := st.bw.Flush(); err != nil {
		return err
	}
	return st.rc.Flush()
}

func (st *stream) write(b []byte) error {
	_, err := st.bw.Write(b)
	return err
}

func (st *stream) heartbeat() error {
	src := st.s.o.Source
	// Read the minimum first: it only grows, so it never passes the head.
	min := src.MinRevision()
	st.buf = AppendHeartbeat(st.buf[:0], Heartbeat{Head: src.Head(), MinRevision: min, Time: time.Now()})
	return st.write(st.buf)
}

func (st *stream) run(ctx context.Context, sub *Subscription) error {
	if err := st.write([]byte(Preamble)); err != nil {
		return err
	}
	if err := st.heartbeat(); err != nil {
		return err
	}
	if err := st.flush(); err != nil {
		return err
	}
	beat := st.s.o.Heartbeat
	last := time.Now()
	for {
		wait := beat - time.Since(last)
		var cs []storage.Change
		var err error
		if wait > 0 {
			wctx, cancel := context.WithTimeout(ctx, wait)
			cs, err = sub.Next(wctx)
			cancel()
		} else {
			err = context.DeadlineExceeded
		}
		if by, fenced := st.s.fenced(); fenced {
			// Nothing numbered at or after the fence marker leaves.
			return st.fail(CodeStaleLeader, fmt.Errorf("%w: fenced by epoch %d", ErrStaleLeader, by))
		}
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err == nil:
			for _, c := range cs {
				if st.buf, err = AppendChange(st.buf[:0], c); err != nil {
					return st.fail(CodeUnavailable, err)
				}
				if err := st.write(st.buf); err != nil {
					return err
				}
			}
		case errors.Is(err, context.DeadlineExceeded):
		case errors.Is(err, ErrBehind):
			return st.fail(CodeSnapshotExpired, err)
		default:
			return st.fail(CodeUnavailable, err)
		}
		if time.Since(last) >= beat {
			if err := st.heartbeat(); err != nil {
				return err
			}
			last = time.Now()
		}
		if err := st.flush(); err != nil {
			return err
		}
	}
}

// fail ends the stream with an error frame and returns cause.
func (st *stream) fail(code string, cause error) error {
	st.buf = AppendError(st.buf[:0], &StreamError{Code: code, Message: cause.Error()})
	if err := st.write(st.buf); err == nil {
		_ = st.flush()
	}
	return cause
}

// DefaultCheckpointFrameSize is where a checkpoint's items frames are cut.
const DefaultCheckpointFrameSize = 1 << 20

// serveCheckpoint streams the source's state at its head: a checkpoint
// frame, items frames in key order and a checkpoint end frame, or an
// error frame when the source compacts past the checkpoint's revision or
// fails while it is read.
func (s *Server) serveCheckpoint(w http.ResponseWriter, r *http.Request) {
	src := s.o.Source
	// The minimum first: it only grows, so it never passes the head.
	min := src.MinRevision()
	head := src.Head()
	snap, err := src.Snapshot(head)
	if err != nil {
		// Compacted to the head between the two reads, or closed: a
		// later ask finds a newer head or another leader.
		refuse(w, http.StatusServiceUnavailable, CodeUnavailable, err.Error())
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()

	h := w.Header()
	h.Set("Content-Type", ContentType)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	h.Set(HeadHeader, strconv.FormatUint(uint64(head), 10))
	h.Set(MinRevisionHeader, strconv.FormatUint(uint64(min), 10))
	w.WriteHeader(http.StatusOK)
	st := &stream{s: s, w: w, rc: http.NewResponseController(w), bw: bufio.NewWriterSize(w, 64<<10)}
	n, err := st.checkpoint(ctx, snap, Checkpoint{Revision: head, MinRevision: min, Head: head})
	if err != nil && ctx.Err() == nil {
		s.o.Logger.Warn("replication checkpoint ended", "revision", head, "items", n, "remote", r.RemoteAddr, "error", err.Error())
	}
}

func (st *stream) checkpoint(ctx context.Context, snap storage.Reader, c Checkpoint) (uint64, error) {
	if err := st.write([]byte(Preamble)); err != nil {
		return 0, err
	}
	if err := st.write(AppendCheckpoint(nil, c)); err != nil {
		return 0, err
	}
	if err := st.flush(); err != nil {
		return 0, err
	}
	var (
		items []storage.Item
		size  int
		werr  error // writing to the follower failed
		ferr  error // the leader cannot go on: an item it cannot send
	)
	send := func() bool {
		if st.buf, ferr = AppendItems(st.buf[:0], items); ferr != nil {
			return false
		}
		c.Items += uint64(len(items))
		items, size = items[:0], 0
		if werr = st.write(st.buf); werr == nil {
			werr = st.flush()
		}
		return werr == nil
	}
	serr := snap.Scan(storage.Range{}, func(it storage.Item) bool {
		if werr = ctx.Err(); werr != nil {
			return false
		}
		if len(items) > 0 && size+ItemsSize(it) > st.s.o.CheckpointFrameSize && !send() {
			return false
		}
		items = append(items, it)
		size += ItemsSize(it)
		return true
	})
	if werr == nil && ferr == nil && serr == nil && len(items) > 0 {
		send()
	}
	switch {
	case werr != nil:
		return c.Items, werr
	case ferr != nil:
		return c.Items, st.fail(CodeUnavailable, ferr)
	case serr != nil:
		// Compacted past the checkpoint while it was read, or failed.
		return c.Items, st.fail(CodeUnavailable, serr)
	}
	if err := st.write(AppendCheckpointEnd(st.buf[:0], c)); err != nil {
		return c.Items, err
	}
	return c.Items, st.flush()
}

func (s *Server) fenced() (uint64, bool) {
	if s.o.Fence == nil {
		return 0, false
	}
	return s.o.Fence.Fenced()
}

// epochs is the history the leader serves under: its Fence's, or what
// Source holds at its head.
func (s *Server) epochs() (Epochs, error) {
	if s.o.Fence != nil {
		return s.o.Fence.Epochs(), nil
	}
	snap, err := s.o.Source.Snapshot(s.o.Source.Head())
	if err != nil {
		return nil, err
	}
	return ReadEpochs(snap)
}

// checkEpoch judges a follower that presents epoch fe and asks for the
// changes after revision after, and returns the refusal, if any.
func (s *Server) checkEpoch(fe EpochStart, after storage.Revision) (status int, code, msg string) {
	hist, err := s.epochs()
	if err != nil {
		return http.StatusServiceUnavailable, CodeUnavailable, err.Error()
	}
	own := hist.Current()
	if fe.Epoch > own.Epoch {
		if s.o.Fence != nil {
			if _, err := s.o.Fence.Observe(fe.Epoch); err != nil {
				s.o.Logger.Error("replication: fencing this leader", "epoch", fe.Epoch, "error", err.Error())
			}
		}
		return http.StatusConflict, CodeStaleLeader, fmt.Sprintf("the follower has seen epoch %d; this leader's is %d", fe.Epoch, own.Epoch)
	}
	if shared, limited := hist.Shared(fe); limited && after > shared {
		return http.StatusConflict, CodeDiverged, fmt.Sprintf("revision %d of epoch %d is past revision %d, the last this leader's history (epoch %d) shares with it", after, fe.Epoch, shared, own.Epoch)
	}
	return 0, "", ""
}

// FenceState is a fence request's answer.
type FenceState struct {
	// Epoch is the leader's epoch.
	Epoch uint64 `json:"epoch"`
	// Fenced is the epoch that fenced the leader, or 0.
	Fenced uint64 `json:"fenced"`
}

func (s *Server) serveFence(w http.ResponseWriter, q url.Values) {
	if !q.Has("fence") {
		w.Header().Set("Allow", http.MethodGet)
		refuse(w, http.StatusMethodNotAllowed, CodeInvalidArgument, "streams and checkpoints use GET; POST only fences")
		return
	}
	if s.o.Fence == nil {
		refuse(w, http.StatusNotFound, CodeInvalidArgument, "this server has no fence")
		return
	}
	if len(q) != 1 {
		refuse(w, http.StatusBadRequest, CodeInvalidArgument, "fence with ?fence=<epoch> and nothing else")
		return
	}
	epoch, err := strconv.ParseUint(q.Get("fence"), 10, 64)
	if err != nil || epoch == 0 {
		refuse(w, http.StatusBadRequest, CodeInvalidArgument, "fence must be an epoch above 0")
		return
	}
	if _, err := s.o.Fence.Observe(epoch); err != nil {
		// Fenced in memory all the same; say so, and that the marker failed.
		s.o.Logger.Error("replication: fencing this leader", "epoch", epoch, "error", err.Error())
	}
	by, _ := s.o.Fence.Fenced()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(FenceState{Epoch: s.o.Fence.Epoch().Epoch, Fenced: by})
}
