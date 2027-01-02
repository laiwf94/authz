package mail

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Transport delivers an encoded message, such as SMTP does.
type Transport interface {
	Deliver(ctx context.Context, from, to string, raw []byte) error
}

// Queue defaults.
const (
	// DefaultRetry is the wait before the first retry; each later one
	// waits twice as long as the last, up to DefaultMaxRetry.
	DefaultRetry    = time.Minute
	DefaultMaxRetry = time.Hour
	// DefaultMaxAge is how long a message is tried before it is dropped.
	DefaultMaxAge = 24 * time.Hour
	// DefaultPoll is the longest the queue waits between looks at the
	// store, for messages another process queued.
	DefaultPoll = 30 * time.Second
	// maxBatch is the most messages of one tenant delivered in one pass.
	maxBatch = 100
	// maxErrorLen is the longest last error kept with a message.
	maxErrorLen = 512
)

// Results of a delivery attempt, in Outcome.
const (
	ResultDelivered = "delivered"
	ResultRetry     = "retry"
	ResultRejected  = "rejected"
	ResultExpired   = "expired"
)

// Outcome is what one delivery attempt did.
type Outcome struct {
	Tenant, Kind, ID string
	// Result is ResultDelivered, ResultRetry (it will be tried again),
	// ResultRejected (the server refused it for good) or ResultExpired
	// (tried for MaxAge without success); the last two drop it.
	Result   string
	Attempts int
	Err      error
}

// QueueOptions configures a Queue.
type QueueOptions struct {
	// Clock tells the time and makes the worker's timers; nil is the wall
	// clock.
	Clock clock.Clock
	// DKIM, when set, signs each message as it is queued.
	DKIM *DKIM
	// Random makes message and queue IDs; nil is crypto/rand.
	Random io.Reader
	// Retry, MaxRetry, MaxAge and Poll default to DefaultRetry,
	// DefaultMaxRetry, DefaultMaxAge and DefaultPoll.
	Retry, MaxRetry, MaxAge, Poll time.Duration
	// Log records failed attempts; nil logs nothing.
	Log *slog.Logger
	// Observe, when set, is called after every attempt.
	Observe func(Outcome)
}

// Queue is a Sender that keeps each message in the store, in the rows of
// its tenant, until its Run delivers it through a Transport. A message
// queued is not lost when the process stops: the next Run picks it up.
// Failed deliveries are retried with backoff until the server refuses
// the message for good or it is MaxAge old.
//
// Delivery is at least once: a process that stops after the server took
// a message but before its row is deleted sends it again. One Run at a
// time should work on a store; a follower, which cannot write, runs none.
type Queue struct {
	ts     *tenant.Store
	t      Transport
	o      QueueOptions
	clk    clock.Clock
	wake   chan struct{}
	mu     sync.Mutex // serializes passes and guards random
	random io.Reader
}

// queued is a message's row.
type queued struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind,omitempty"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Created   time.Time `json:"created"`
	Attempts  int       `json:"attempts,omitempty"`
	LastError string    `json:"last_error,omitempty"`
	Raw       []byte    `json:"raw"`
}

// NewQueue returns a queue on ts delivering through t.
func NewQueue(ts *tenant.Store, t Transport, o QueueOptions) (*Queue, error) {
	if ts == nil || t == nil {
		return nil, errors.New("mail: a queue needs a store and a transport")
	}
	if o.DKIM != nil {
		if err := o.DKIM.Check(); err != nil {
			return nil, err
		}
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{{&o.Retry, DefaultRetry}, {&o.MaxRetry, DefaultMaxRetry}, {&o.MaxAge, DefaultMaxAge}, {&o.Poll, DefaultPoll}} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	if o.MaxRetry < o.Retry {
		o.MaxRetry = o.Retry
	}
	random := o.Random
	if random == nil {
		random = rand.Reader
	}
	return &Queue{ts: ts, t: t, o: o, clk: clock.Or(o.Clock), wake: make(chan struct{}, 1), random: random}, nil
}

// key parts of a row: when it is next tried, as fixed-width hex of Unix
// nanoseconds so rows sort by it, and its ID.
func dueKey(due time.Time) string {
	return fmt.Sprintf("%016x", uint64(due.UnixNano()))
}

// Send encodes m, signs it when the queue has a DKIM key, and stores it
// in m.Tenant's rows ("" is tenant.Default) to be delivered at once.
func (q *Queue) Send(ctx context.Context, m Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tid := m.Tenant
	if tid == "" {
		tid = tenant.Default
	}
	if err := tenant.ValidID(tid); err != nil {
		return fmt.Errorf("%w: tenant %q", ErrInvalid, tid)
	}
	now := q.clk.Now()
	q.mu.Lock()
	var id [16]byte
	_, err := io.ReadFull(q.random, id[:])
	var env Envelope
	if err == nil {
		env, err = Prepare(m, now, q.random, q.o.DKIM)
	}
	q.mu.Unlock()
	if err != nil {
		return err
	}
	rec := queued{ID: hex.EncodeToString(id[:]), Kind: m.Kind, From: env.From, To: env.To, Created: now, Raw: env.Raw}
	v, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if _, err := q.ts.Update(tenant.In(tid), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceDirectory, v, directory.MailQueueRow, dueKey(now), rec.ID)
	}); err != nil {
		return fmt.Errorf("mail: queueing: %w", err)
	}
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return nil
}

// Pending is how many messages of tenant tid wait to be delivered.
func (q *Queue) Pending(tid string) (int, error) {
	n := 0
	err := q.ts.View(tenant.In(tid), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{directory.MailQueueRow}, func([]string, []byte) bool {
			n++
			return true
		})
	})
	return n, err
}

// Run delivers queued messages until ctx is done: at once when Send
// queues one, when a retry falls due, and at least every Poll.
func (q *Queue) Run(ctx context.Context) {
	t := q.clk.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		case <-q.wake:
		}
		next, err := q.Flush(ctx)
		if err != nil && ctx.Err() == nil && q.o.Log != nil {
			q.o.Log.Error("mail queue", "error", err.Error())
		}
		wait := q.o.Poll
		if !next.IsZero() {
			wait = min(wait, max(next.Sub(q.clk.Now()), 0))
		}
		t.Reset(wait)
	}
}

// Flush makes one pass over every tenant's queue, trying each message
// that is due, and returns when the earliest message left is due (zero
// when none is left).
func (q *Queue) Flush(ctx context.Context) (next time.Time, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	tenants, err := q.ts.Tenants()
	if err != nil {
		return time.Time{}, err
	}
	var errs []error
	for _, t := range tenants {
		if ctx.Err() != nil {
			break
		}
		if t.Disabled {
			continue
		}
		n, err := q.flushTenant(ctx, t.ID)
		if err != nil {
			errs = append(errs, fmt.Errorf("tenant %s: %w", t.ID, err))
		}
		if !n.IsZero() && (next.IsZero() || n.Before(next)) {
			next = n
		}
	}
	return next, errors.Join(errs...)
}

type due struct {
	key string
	rec queued
}

func (q *Queue) flushTenant(ctx context.Context, tid string) (time.Time, error) {
	sc := tenant.In(tid)
	now := q.clk.Now()
	nowKey := dueKey(now)
	var batch []due
	var next time.Time
	var bad error
	err := q.ts.View(sc, func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceDirectory, []string{directory.MailQueueRow}, func(parts []string, v []byte) bool {
			if len(parts) != 2 {
				return true
			}
			if parts[0] > nowKey || len(batch) == maxBatch {
				if ns, err := strconv.ParseUint(parts[0], 16, 64); err == nil {
					next = time.Unix(0, int64(ns))
				}
				return false
			}
			var rec queued
			if err := json.Unmarshal(v, &rec); err != nil || rec.ID != parts[1] {
				bad = fmt.Errorf("queued message %s is unreadable", parts[1])
				return true
			}
			batch = append(batch, due{key: parts[0], rec: rec})
			return true
		})
	})
	if err != nil {
		return time.Time{}, err
	}
	errs := []error{bad}
	for _, d := range batch {
		if ctx.Err() != nil {
			break
		}
		n, err := q.attempt(ctx, sc, d)
		errs = append(errs, err)
		if !n.IsZero() && (next.IsZero() || n.Before(next)) {
			next = n
		}
	}
	return next, errors.Join(errs...)
}

// attempt tries to deliver one message and records the result: the row
// deleted, or moved to when it is next tried.
func (q *Queue) attempt(ctx context.Context, sc tenant.Scope, d due) (next time.Time, err error) {
	rec := d.rec
	derr := q.t.Deliver(ctx, rec.From, rec.To, rec.Raw)
	if derr != nil && ctx.Err() != nil {
		// Stopping is not the message's fault: it keeps its place.
		return time.Time{}, nil
	}
	rec.Attempts++
	now := q.clk.Now()
	out := Outcome{Tenant: sc.Tenant, Kind: rec.Kind, ID: rec.ID, Attempts: rec.Attempts, Err: derr}
	switch {
	case derr == nil:
		out.Result = ResultDelivered
	case errors.Is(derr, ErrRejected):
		out.Result = ResultRejected
	case now.Sub(rec.Created) >= q.o.MaxAge:
		out.Result = ResultExpired
	default:
		out.Result = ResultRetry
		next = now.Add(q.backoff(rec.Attempts))
		if next.Sub(rec.Created) > q.o.MaxAge {
			// One last try at MaxAge rather than none past it.
			next = rec.Created.Add(q.o.MaxAge)
		}
		msg := derr.Error()
		if len(msg) > maxErrorLen {
			msg = msg[:maxErrorLen]
		}
		rec.LastError = msg
	}
	_, err = q.ts.Update(sc, func(tx *tenant.Tx) error {
		if _, ok, err := tx.Get(storage.SpaceDirectory, directory.MailQueueRow, d.key, rec.ID); err != nil || !ok {
			return err
		}
		if err := tx.Delete(storage.SpaceDirectory, directory.MailQueueRow, d.key, rec.ID); err != nil {
			return err
		}
		if out.Result != ResultRetry {
			return nil
		}
		v, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return tx.Put(storage.SpaceDirectory, v, directory.MailQueueRow, dueKey(next), rec.ID)
	})
	if err != nil {
		err = fmt.Errorf("recording message %s: %w", rec.ID, err)
	}
	if derr != nil && q.o.Log != nil {
		q.o.Log.Warn("mail not delivered", "tenant", sc.Tenant, "kind", rec.Kind, "message", rec.ID,
			"attempts", rec.Attempts, "result", out.Result, "error", derr.Error())
	}
	if q.o.Observe != nil {
		q.o.Observe(out)
	}
	return next, err
}

// backoff is the wait after the n-th failed attempt.
func (q *Queue) backoff(n int) time.Duration {
	d := q.o.Retry
	for i := 1; i < n && d < q.o.MaxRetry; i++ {
		d *= 2
	}
	return min(d, q.o.MaxRetry)
}
