// Package approval parks tool calls that need a human decision.
//
// An approval is bound to one agent, one tool and one exact argument hash, and
// is used up by the first call it lets through. A grant therefore cannot be
// replayed, moved to another agent, or stretched to cover different
// arguments. Requests and grants expire, and the store holds a bounded number
// of them.
//
// A store made by New keeps everything in memory. One made by Open also
// keeps it in a wal stream, so pending requests, decisions and unused grants
// survive a restart, and a grant used up before a crash stays used up: the
// record of its use is fsynced before Consume lets the call run. One made by
// OpenStorage keeps the same state in a storage.MVCC instead, in the
// approvals of one tenant or organization (see storage.go). One made by
// OpenFollower reads those approvals from a follower's copy of a leader's
// MVCC and asks the leader to open requests and use grants (see
// follower.go).
//
// A request can need more than one approval (Binding.Required): it stays
// pending until that many distinct administrators have approved it, and a
// single denial before then ends it, whatever approvals it has gathered.
// Every decision is taken under the store's lock, so no interleaving of
// approvals, denials, expiry and use can approve a request after a denial
// was accepted, count one administrator twice, or let a grant run twice.
package approval

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Status of a request.
type Status string

// Statuses.
const (
	Pending  Status = "pending"
	Approved Status = "approved"
	Denied   Status = "denied"
)

// Outcome tells the caller what to do with the call.
type Outcome int

// Outcomes.
const (
	OutcomePending Outcome = iota + 1 // not decided yet
	OutcomeOpened                     // not decided yet; this call opened the request
	OutcomeProceed                    // approved; call Consume just before running the call
	OutcomeDenied                     // a human said no
)

// Errors.
var (
	ErrNotFound   = errors.New("approval: no such request")
	ErrNotPending = errors.New("approval: request is no longer pending")
	ErrTooMany    = errors.New("approval: too many open requests")
	// ErrAlreadyApproved is an administrator approving a request a second
	// time; each approval of a request must come from a different one.
	ErrAlreadyApproved = errors.New("approval: this administrator has already approved the request")
	// ErrUnnamed is an approval of a request that needs several, given
	// without naming the administrator, who could then not be told apart.
	ErrUnnamed = errors.New("approval: a request that needs several approvals takes only named approvers")
	// ErrUnavailable wraps a failure to write the approval log; the
	// operation did not happen.
	ErrUnavailable = errors.New("approval: the approval log cannot be written")
)

// Binding identifies exactly what is being approved.
type Binding struct {
	AgentID   string
	Owner     string
	Tool      string          // namespaced tool name
	ArgsHash  string          // hex SHA-256 of the canonical arguments
	Arguments json.RawMessage // canonical arguments, shown to the approver
	RuleID    string          // the policy rule that required approval
	// Approvers names who may decide the request; nil lets anyone the
	// admin API gives the approver role.
	Approvers *Approvers
	// Required is how many distinct administrators must approve the
	// request, from 1 to MaxRequired; 0 means 1.
	Required int
}

// MaxRequired bounds Binding.Required.
const MaxRequired = 16

// Vote is one administrator's approval of a request that needs several.
type Vote struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
	// TTLSeconds is how long this approver let the grant last; the grant
	// lasts as long as the shortest of them.
	TTLSeconds int64  `json:"ttl_seconds"`
	Note       string `json:"note,omitempty"`
}

// Approvers are the people who may decide one request, fixed when it is
// opened: the named Users, and everyone who holds Relationship. A request
// with Approvers may be decided only by one of them.
type Approvers struct {
	Users        []string      `json:"users,omitempty"`
	Relationship *Relationship `json:"relationship,omitempty"`
}

// Relationship is a permission on one object in the authorization engine:
// an approver whose ID, as a SubjectType subject, holds Permission on
// ResourceType:ResourceID may decide the request. The owner of a
// repository is {repository, acme/api, owner, user}; the members of the
// on-call group are {group, oncall, member, user}.
type Relationship struct {
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Permission   string `json:"permission"`
	SubjectType  string `json:"subject_type"`
}

// String is the relationship as "type:id#permission@subject_type".
func (r Relationship) String() string {
	return r.ResourceType + ":" + r.ResourceID + "#" + r.Permission + "@" + r.SubjectType
}

// Named reports whether id is one of the named users.
func (a *Approvers) Named(id string) bool {
	for _, u := range a.Users {
		if u == id {
			return true
		}
	}
	return false
}

func (b Binding) key() string { return b.AgentID + "\x00" + b.Tool + "\x00" + b.ArgsHash }

// Request is a snapshot of an approval request.
type Request struct {
	ID        string          `json:"id"`
	Status    Status          `json:"status"`
	AgentID   string          `json:"agent_id"`
	Owner     string          `json:"owner,omitempty"`
	Tool      string          `json:"tool"`
	ArgsHash  string          `json:"arguments_sha256"`
	Arguments json.RawMessage `json:"arguments"`
	RuleID    string          `json:"rule_id"`
	Approvers *Approvers      `json:"approvers,omitempty"`
	// ApprovalsRequired is set when the request needs more than one
	// approval; Approvals are the approvals it has gathered, oldest first.
	// A request needing one approval has neither, so its record reads as
	// it did before requests could need several.
	ApprovalsRequired int       `json:"approvals_required,omitempty"`
	Approvals         []Vote    `json:"approvals,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	// ExpiresAt is when a pending request lapses, when an approval stops
	// being usable, or when a denial is forgotten.
	ExpiresAt time.Time `json:"expires_at"`
	DecidedAt time.Time `json:"decided_at,omitzero"`
	DecidedBy string    `json:"decided_by,omitempty"` // the administrator who decided
	Note      string    `json:"note,omitempty"`
}

type entry struct {
	Request
	key  string
	done chan struct{} // closed when decided
}

// Config sets the store's limits.
type Config struct {
	PendingTTL     time.Duration // how long a request waits for a decision
	MaxGrantTTL    time.Duration // longest an approval stays usable
	MaxOpen        int           // requests and unused grants, in total
	MaxOpenByAgent int
	Now            func() time.Time
}

// Store holds requests. It is safe for concurrent use.
type Store struct {
	mu        sync.Mutex
	cfg       Config
	byID      map[string]*entry
	byBinding map[string]*entry

	log *wal.Stream[record] // nil for a memory-only store
	// resync is set after a failed write: the log may disagree with
	// memory, so the next write replaces it with a snapshot.
	resync bool

	kv    *tenant.Store // nil unless made by OpenStorage
	scope tenant.Scope  // the tenant or organization whose requests kv holds
	ownKV bool          // kv's MVCC was opened for this store, which closes it
	// dead holds the requests removed from memory (used, expired or
	// replaced) whose rows are still in kv; the next commit deletes them.
	dead map[string]struct{}

	// follower is set on a follower's store (follower.go): its writes go
	// to the leader. synced is the revision of kv's MVCC it has taken
	// in, and applied is closed and replaced each time synced moves.
	follower *FollowerOptions
	synced   storage.Revision
	applied  chan struct{}
}

// record is one change in the approval log: a request as it now stands
// ("put", for an opened or a decided request), or a grant used up ("used").
type record struct {
	Op      string   `json:"op"`
	Request *Request `json:"request,omitempty"`
	ID      string   `json:"id,omitempty"`
}

const (
	opPut  = "put"
	opUsed = "used"
)

func validRecord(r record) error {
	switch {
	case r.Op == opPut && r.Request != nil && r.Request.ID != "" && r.ID == "" &&
		(r.Request.Status == Pending || r.Request.Status == Approved || r.Request.Status == Denied) &&
		validVotes(r.Request):
		return nil
	case r.Op == opUsed && r.Request == nil && r.ID != "":
		return nil
	}
	return errors.New("not an approval record")
}

// validVotes checks a request's approvals against what it needs: none on a
// request needing one, distinct and named ones otherwise, and fewer than it
// needs unless it was approved, when it has exactly that many.
func validVotes(q *Request) bool {
	n := q.ApprovalsRequired
	if n == 0 {
		return len(q.Approvals) == 0
	}
	if n < 2 || n > MaxRequired || len(q.Approvals) > n || q.Status != Approved && len(q.Approvals) >= n ||
		q.Status == Approved && len(q.Approvals) != n {
		return false
	}
	for i, v := range q.Approvals {
		if v.By == "" || v.TTLSeconds <= 0 || slices.ContainsFunc(q.Approvals[:i], func(w Vote) bool { return w.By == v.By }) {
			return false
		}
	}
	return true
}

// maxRecord bounds one record. Arguments are canonical tool arguments,
// which the gateway already caps far below this.
const maxRecord = 4 << 20

// compactAfter is the smallest log, in records, that is compacted; above it
// a log is rewritten once it holds four records per live request.
const compactAfter = 256

// New returns an empty store that keeps nothing on disk, filling in
// defaults for zero limits.
func New(cfg Config) *Store {
	s := withDefaults(cfg)
	if testStorage != nil {
		// A fresh memory store cannot fail to open or to load.
		m, _ := testStorage("")
		if st, err := openOwned(m, cfg); err == nil {
			return st
		}
	}
	return s
}

// withDefaults is an empty memory-only store with cfg's zero limits filled
// in.
func withDefaults(cfg Config) *Store {
	if cfg.PendingTTL <= 0 {
		cfg.PendingTTL = 10 * time.Minute
	}
	if cfg.MaxGrantTTL <= 0 {
		cfg.MaxGrantTTL = time.Hour
	}
	if cfg.MaxOpen <= 0 {
		cfg.MaxOpen = 1024
	}
	if cfg.MaxOpenByAgent <= 0 {
		cfg.MaxOpenByAgent = 16
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Store{cfg: cfg, byID: map[string]*entry{}, byBinding: map[string]*entry{}}
}

// Open returns a store kept in the wal stream at path, creating the file if
// it is missing. Requests that expired while the store was closed are
// dropped; the rest come back as they were, decided ones included.
//
// Opening a request is written without an fsync, since losing one to a power
// cut only means the agent asks again. A decision and the use of a grant are
// fsynced before they take effect, and that fsync also covers every record
// before them.
//
// A log Open creates has its directory fsynced before Open returns, so the
// name of the file cannot vanish in a power cut with the decisions fsynced
// into it later. A log that holds more than the live requests (an expired
// request, a used grant, a request superseded by its decision) is rewritten
// at once as a snapshot of them: written to a temporary file, fsynced,
// renamed over the log and the directory fsynced, so a crash at any point
// leaves either the old log or the new one. Expired requests, and the
// arguments they carried, leave the disk when the store opens rather than
// at the next compaction. A snapshot that cannot be written does not stop
// the store from opening: the old log still holds its state, and the next
// write tries the snapshot again.
func Open(path string, cfg Config) (*Store, error) {
	if testStorage != nil {
		m, err := testStorage(path)
		if err != nil {
			return nil, err
		}
		return openOwned(m, cfg)
	}
	return open(path, cfg, nil)
}

// syncDir fsyncs a directory; a variable for fault injection in tests.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// open is Open with the stream's OpenFile, for fault injection in tests.
func open(path string, cfg Config, openFile func(string, int) (wal.File, error)) (*Store, error) {
	s := New(cfg)
	_, err := os.Lstat(path)
	created := errors.Is(err, fs.ErrNotExist)
	opts := wal.Options[record]{Codec: wal.JSON[record]{Strict: true}, Sync: wal.SyncNever,
		MaxRecord: maxRecord, Validate: validRecord, OpenFile: openFile}
	l, err := wal.Open(path, opts, s.replay)
	if err != nil {
		return nil, fmt.Errorf("approval: %w", err)
	}
	s.log = l
	if created {
		if err := syncDir(filepath.Dir(path)); err != nil {
			l.Close()
			return nil, fmt.Errorf("approval: fsync the directory of a new log: %w", err)
		}
	}
	s.sweepLocked(s.cfg.Now())
	if l.Records() > len(s.byID) {
		_ = s.snapshotLocked() // sets resync on failure
	}
	return s, nil
}

// replay applies one record from the log.
func (s *Store) replay(r record) error {
	if r.Op == opUsed {
		if e, ok := s.byID[r.ID]; ok {
			s.removeLocked(e)
		}
		return nil
	}
	q := *r.Request
	e := &entry{Request: q, key: Binding{AgentID: q.AgentID, Tool: q.Tool, ArgsHash: q.ArgsHash}.key(), done: make(chan struct{})}
	if old, ok := s.byID[q.ID]; ok {
		s.removeLocked(old)
	}
	if q.Status != Pending {
		close(e.done)
	}
	s.byID[e.ID] = e
	s.byBinding[e.key] = e
	return nil
}

// Close closes the approval log. A memory-only store has nothing to close.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownKV {
		s.ownKV = false
		return s.kv.MVCC().Close()
	}
	if s.log == nil {
		return nil
	}
	return s.log.Close()
}

// writeLocked makes r part of the log, fsynced when durable is set. It
// writes a snapshot instead when an earlier write failed.
func (s *Store) writeLocked(r record, durable bool) error {
	if s.kv != nil {
		return s.commitLocked(r)
	}
	if s.log == nil {
		return nil
	}
	if s.resync {
		return s.snapshotLocked()
	}
	var err error
	if durable {
		err = s.log.AppendSync(r)
	} else {
		err = s.log.Append(r)
	}
	if err != nil {
		s.resync = true
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if n := s.log.Records(); n > compactAfter && n > 4*len(s.byID) {
		// r is in the log already; a failed compaction only means the
		// next write tries again.
		_ = s.snapshotLocked()
	}
	return nil
}

// snapshotLocked replaces the log with the live requests, oldest first. The
// replacement is fsynced, so it is durable whatever the record it stands in
// for asked.
func (s *Store) snapshotLocked() error {
	s.sweepLocked(s.cfg.Now())
	recs := make([]record, 0, len(s.byID))
	for _, e := range s.byID {
		q := e.Request
		recs = append(recs, record{Op: opPut, Request: &q})
	}
	sort.Slice(recs, func(i, j int) bool { return less(*recs[i].Request, *recs[j].Request) })
	if err := s.log.Replace(recs); err != nil {
		s.resync = true
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	s.resync = false
	return nil
}

func less(a, b Request) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.ID < b.ID
}

// MaxGrantTTL is the longest grant Decide accepts.
func (s *Store) MaxGrantTTL() time.Duration { return s.cfg.MaxGrantTTL }

func (s *Store) removeLocked(e *entry) {
	delete(s.byID, e.ID)
	if s.byBinding[e.key] == e {
		delete(s.byBinding, e.key)
	}
	if s.dead != nil {
		s.dead[e.ID] = struct{}{}
	}
}

// sweepLocked forgets every entry past its expiry.
func (s *Store) sweepLocked(now time.Time) {
	for _, e := range s.byID {
		if !now.Before(e.ExpiresAt) {
			s.removeLocked(e)
		}
	}
}

// Begin looks up the binding. An unused approval is reported
// (OutcomeProceed) but not used up: the caller consumes it with Consume once
// nothing else can stop the call, so a call refused later (quota, a busy
// upstream) does not waste a human's approval. A recent denial is reported;
// otherwise the existing pending request is returned (OutcomePending), or a
// new one is opened (OutcomeOpened).
func (s *Store) Begin(b Binding) (Request, Outcome, error) {
	if s.follower != nil {
		return s.beginOnLeader(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	s.sweepLocked(now)
	if e, ok := s.byBinding[b.key()]; ok {
		switch e.Status {
		case Approved:
			return e.Request, OutcomeProceed, nil
		case Denied:
			return e.Request, OutcomeDenied, nil
		default:
			return e.Request, OutcomePending, nil
		}
	}
	if len(s.byID) >= s.cfg.MaxOpen {
		return Request{}, 0, ErrTooMany
	}
	n := 0
	for _, e := range s.byID {
		if e.AgentID == b.AgentID {
			n++
		}
	}
	if n >= s.cfg.MaxOpenByAgent {
		return Request{}, 0, ErrTooMany
	}
	if b.Required < 0 || b.Required > MaxRequired {
		return Request{}, 0, fmt.Errorf("approval: a request needs 1 to %d approvals, not %d", MaxRequired, b.Required)
	}
	required := 0
	if b.Required > 1 {
		required = b.Required
	}
	e := &entry{key: b.key(), done: make(chan struct{}), Request: Request{
		ID: "apr_" + rand.Text(), Status: Pending, AgentID: b.AgentID, Owner: b.Owner, Tool: b.Tool,
		ArgsHash: b.ArgsHash, Arguments: b.Arguments, RuleID: b.RuleID, Approvers: b.Approvers,
		ApprovalsRequired: required, CreatedAt: now, ExpiresAt: now.Add(s.cfg.PendingTTL)}}
	s.byID[e.ID] = e
	s.byBinding[e.key] = e
	q := e.Request
	if err := s.writeLocked(record{Op: opPut, Request: &q}, false); err != nil {
		s.removeLocked(e)
		delete(s.dead, e.ID) // it never reached the store
		return Request{}, 0, err
	}
	return e.Request, OutcomeOpened, nil
}

// Wait blocks until request id is decided, maxWait passes or ctx ends.
func (s *Store) Wait(ctx context.Context, id string, maxWait time.Duration) Outcome {
	s.mu.Lock()
	e, ok := s.byID[id]
	s.mu.Unlock()
	if !ok {
		return OutcomePending
	}
	t := time.NewTimer(maxWait)
	defer t.Stop()
	select {
	case <-e.done:
	case <-t.C:
		return OutcomePending
	case <-ctx.Done():
		return OutcomePending
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case e.Status == Denied:
		return OutcomeDenied
	case s.byID[id] == e && s.cfg.Now().Before(e.ExpiresAt):
		return OutcomeProceed
	default:
		return OutcomePending // another call consumed the grant, or it lapsed
	}
}

// Consume uses up approval id. It succeeds for exactly one caller, and only
// while the approval is unexpired; the call may run only if it returns true.
// With a log, the use is fsynced first. If that fails the grant is still
// used up, without the call running: no crash can make it usable twice.
func (s *Store) Consume(id string) bool {
	if s.follower != nil {
		return s.consumeOnLeader(id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byID[id]
	if !ok || e.Status != Approved || !s.cfg.Now().Before(e.ExpiresAt) {
		return false
	}
	s.removeLocked(e)
	return s.writeLocked(record{Op: opUsed, ID: id}, true) == nil
}

// Decide approves or denies a pending request; DecideAs with no
// administrator named.
func (s *Store) Decide(id string, approve bool, ttl time.Duration, note string) (Request, error) {
	return s.DecideAs(id, "", approve, ttl, note)
}

// DecideAs approves or denies a pending request on behalf of administrator
// by. An approval stays usable for ttl (capped at MaxGrantTTL); a denial is
// remembered for the pending TTL so that retries of the same call are
// refused without asking again. Whether by may decide it is the caller's
// to check, against the request's Approvers.
//
// A request that needs several approvals records each one and stays
// pending until the last arrives (the returned request then has fewer
// Approvals than ApprovalsRequired); the grant lasts as long as the
// shortest ttl any of its approvers gave, from the last approval. Each
// approver must be named and may approve once (ErrUnnamed,
// ErrAlreadyApproved). A denial while it is pending denies it, from any
// approver, one who approved it earlier included.
func (s *Store) DecideAs(id, by string, approve bool, ttl time.Duration, note string) (Request, error) {
	if s.follower != nil {
		return Request{}, ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	s.sweepLocked(now)
	e, ok := s.byID[id]
	if !ok {
		return Request{}, ErrNotFound
	}
	if e.Status != Pending {
		return e.Request, ErrNotPending
	}
	old := e.Request
	ttl = min(max(ttl, time.Second), s.cfg.MaxGrantTTL)
	final := true
	switch need := e.ApprovalsRequired; {
	case !approve:
		e.DecidedAt, e.DecidedBy, e.Note = now, by, note
		e.Status, e.ExpiresAt = Denied, now.Add(s.cfg.PendingTTL)
	case need > 1:
		if by == "" {
			return old, ErrUnnamed
		}
		if slices.ContainsFunc(e.Approvals, func(v Vote) bool { return v.By == by }) {
			return old, ErrAlreadyApproved
		}
		// A new slice, so snapshots handed out earlier never change.
		e.Approvals = append(slices.Clip(e.Approvals), Vote{By: by, At: now, TTLSeconds: int64(ttl / time.Second), Note: note})
		if len(e.Approvals) < need {
			final = false
			break
		}
		for _, v := range e.Approvals {
			ttl = min(ttl, time.Duration(v.TTLSeconds)*time.Second)
		}
		e.DecidedAt, e.DecidedBy, e.Note = now, by, note
		e.Status, e.ExpiresAt = Approved, now.Add(ttl)
	default:
		e.DecidedAt, e.DecidedBy, e.Note = now, by, note
		e.Status, e.ExpiresAt = Approved, now.Add(ttl)
	}
	q := e.Request
	if err := s.writeLocked(record{Op: opPut, Request: &q}, true); err != nil {
		e.Request = old
		return old, err
	}
	if final {
		close(e.done)
	}
	return e.Request, nil
}

// Get returns one request.
func (s *Store) Get(id string) (Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.cfg.Now())
	e, ok := s.byID[id]
	if !ok {
		return Request{}, false
	}
	return e.Request, true
}

// List returns every live request, oldest first.
func (s *Store) List() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.cfg.Now())
	out := make([]Request, 0, len(s.byID))
	for _, e := range s.byID {
		out = append(out, e.Request)
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

// PendingCount returns the number of requests awaiting a decision.
func (s *Store) PendingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	now := s.cfg.Now()
	for _, e := range s.byID {
		if e.Status == Pending && now.Before(e.ExpiresAt) {
			n++
		}
	}
	return n
}
