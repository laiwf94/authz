package approval

// Signed notifications of approval events.
//
// A Notifier delivers events (a request opened, approved in part, approved,
// denied) to one webhook. Each delivery is an HTTP POST of the event as JSON,
// signed the way Standard Webhooks signs: the headers webhook-id,
// webhook-timestamp and webhook-signature, the signature being
// "v1,<base64 HMAC-SHA256 of id.timestamp.body>" under each configured secret.
// The receiver checks it with Verify, over the raw body, and refuses a
// timestamp outside its tolerance, so a captured delivery cannot be replayed
// later or altered.
//
// Events wait in a bounded queue and one worker delivers them in order. A
// delivery that fails with a network error, a timeout, 408, 425, 429 or a
// 5xx is retried with exponential backoff and jitter (Retry-After is honoured
// within the backoff ceiling); any other status, a redirect included, ends
// it. Redirects are never followed: the signed body would go to a place
// nobody configured. Every connection passes the egress guard, so a webhook
// URL cannot be pointed at the loopback interface, the metadata address or
// the private network unless the operator allowed that range. Enqueue never
// blocks a tool call: an event that finds the queue full is dropped and
// counted.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/egress"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// EventType names what happened to a request.
type EventType string

// Event types.
const (
	EventRequested         EventType = "approval.requested"
	EventPartiallyApproved EventType = "approval.partially_approved"
	EventApproved          EventType = "approval.approved"
	EventDenied            EventType = "approval.denied"
)

// EventTypes are every event type, in the order a request meets them.
var EventTypes = []EventType{EventRequested, EventPartiallyApproved, EventApproved, EventDenied}

// DecisionEvent is the event a decision on q produces: denied, approved,
// or partially approved while q still waits for more approvals.
func DecisionEvent(q Request) EventType {
	switch q.Status {
	case Denied:
		return EventDenied
	case Approved:
		return EventApproved
	}
	return EventPartiallyApproved
}

// Event is one notification. Its ID stays the same across retries of one
// delivery, so a receiver can drop duplicates.
type Event struct {
	ID         string    `json:"id"`
	Type       EventType `json:"type"`
	OccurredAt time.Time `json:"occurred_at"`
	// Actor is the administrator whose decision caused the event; empty
	// for a request opened by an agent's call.
	Actor   string  `json:"actor,omitempty"`
	Request Request `json:"approval"`
}

// NewEvent returns an event of type t about q, with a fresh ID.
func NewEvent(t EventType, q Request, actor string, at time.Time) Event {
	return Event{ID: "evt_" + rand.Text(), Type: t, OccurredAt: at.UTC(), Actor: actor, Request: q}
}

// Signature headers.
const (
	HeaderID        = "webhook-id"
	HeaderTimestamp = "webhook-timestamp"
	HeaderSignature = "webhook-signature"
)

// MinSecretBytes is the shortest signing secret accepted.
const MinSecretBytes = 32

// Sign returns the webhook-signature header value for a delivery: one
// "v1,<signature>" per secret, separated by spaces, so a receiver keeps
// accepting deliveries while the secret is rotated.
func Sign(secrets [][]byte, id string, ts time.Time, body []byte) string {
	var b strings.Builder
	for i, s := range secrets {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("v1,")
		b.WriteString(base64.StdEncoding.EncodeToString(mac(s, id, ts.Unix(), body)))
	}
	return b.String()
}

func mac(secret []byte, id string, ts int64, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(id))
	m.Write([]byte{'.'})
	m.Write(strconv.AppendInt(nil, ts, 10))
	m.Write([]byte{'.'})
	m.Write(body)
	return m.Sum(nil)
}

// Errors from Verify.
var (
	ErrBadSignature = errors.New("approval: webhook signature does not match")
	ErrStale        = errors.New("approval: webhook timestamp is outside the tolerance")
)

// DefaultTolerance is how far a delivery's timestamp may be from the
// receiver's clock.
const DefaultTolerance = 5 * time.Minute

// Verify checks a delivery's headers against its raw body: the timestamp
// must be within tolerance of now (DefaultTolerance when 0), and one of the
// v1 signatures must be the HMAC under one of secrets. Comparisons take
// constant time.
func Verify(secrets [][]byte, h http.Header, body []byte, now time.Time, tolerance time.Duration) error {
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	id, tsText, sigs := h.Get(HeaderID), h.Get(HeaderTimestamp), h.Get(HeaderSignature)
	if id == "" || tsText == "" || sigs == "" {
		return fmt.Errorf("%w: a signature header is missing", ErrBadSignature)
	}
	ts, err := strconv.ParseInt(tsText, 10, 64)
	if err != nil || strconv.FormatInt(ts, 10) != tsText {
		return fmt.Errorf("%w: unparsable timestamp", ErrBadSignature)
	}
	if d := now.Sub(time.Unix(ts, 0)); d > tolerance || d < -tolerance {
		return ErrStale
	}
	for _, s := range secrets {
		want := mac(s, id, ts, body)
		for _, sig := range strings.Fields(sigs) {
			v, enc, ok := strings.Cut(sig, ",")
			if !ok || v != "v1" {
				continue
			}
			got, err := base64.StdEncoding.DecodeString(enc)
			if err == nil && hmac.Equal(got, want) {
				return nil
			}
		}
	}
	return ErrBadSignature
}

// NotifierConfig configures one webhook.
type NotifierConfig struct {
	// URL receives the POSTs.
	URL string
	// Secrets sign each delivery, the first being the current one; each
	// is at least MinSecretBytes long.
	Secrets [][]byte
	// Events are the event types sent; empty sends all of them.
	Events []EventType
	// IncludeArguments sends the call's canonical arguments in the event;
	// without it the event carries only their SHA-256.
	IncludeArguments bool
	// Guard checks every connection; required.
	Guard *egress.Guard
	// RootCAs, when not nil, replaces the system's trusted CAs.
	RootCAs *x509.CertPool
	// QueueSize bounds the events waiting; 0 is 256.
	QueueSize int
	// MaxAttempts bounds the tries of one delivery; 0 is 8.
	MaxAttempts int
	// MinBackoff and MaxBackoff bound the wait between tries; 0 is 1 s
	// and 1 min.
	MinBackoff, MaxBackoff time.Duration
	// Timeout bounds one try; 0 is 10 s.
	Timeout time.Duration
	// OnResult, when set, is told the outcome of every event: "delivered",
	// "failed" (given up), "dropped" (queue full or closed) or "retried"
	// (one failed try that will be tried again).
	OnResult func(result string)
	Log      *slog.Logger
	Now      func() time.Time
	// transport replaces the guarded transport, for tests of the worker.
	transport http.RoundTripper
}

// Notification results reported to OnResult.
const (
	ResultDelivered = "delivered"
	ResultFailed    = "failed"
	ResultDropped   = "dropped"
	ResultRetried   = "retried"
)

// maxResponseDrain bounds how much of a receiver's reply is read.
const maxResponseDrain = 4 << 10

// Notifier delivers events to one webhook. It is safe for concurrent use.
type Notifier struct {
	cfg    NotifierConfig
	client *http.Client
	events map[EventType]bool

	mu     sync.Mutex
	closed bool
	queue  chan Event

	ctx    context.Context // ends when Close gives up waiting
	cancel context.CancelFunc
	done   chan struct{}
}

// CheckWebhookURL reports whether u can be a webhook URL: absolute https,
// without user info or fragment.
func CheckWebhookURL(u string) error {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.Fragment != "" {
		return errors.New("must be an absolute https URL without user info or fragment")
	}
	return nil
}

// NewNotifier starts a notifier's worker. Close stops it.
func NewNotifier(cfg NotifierConfig) (*Notifier, error) {
	p, err := url.Parse(cfg.URL)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.User != nil || p.Fragment != "" {
		return nil, fmt.Errorf("approval: webhook URL %q must be an absolute http(s) URL without user info or fragment", cfg.URL)
	}
	if cfg.Guard == nil && cfg.transport == nil {
		return nil, errors.New("approval: a webhook needs an egress guard")
	}
	if len(cfg.Secrets) == 0 {
		return nil, errors.New("approval: a webhook needs a signing secret")
	}
	for _, s := range cfg.Secrets {
		if len(s) < MinSecretBytes {
			return nil, fmt.Errorf("approval: a webhook secret must be at least %d bytes", MinSecretBytes)
		}
	}
	events := map[EventType]bool{}
	for _, t := range cfg.Events {
		if !slices.Contains(EventTypes, t) {
			return nil, fmt.Errorf("approval: unknown event type %q", t)
		}
		events[t] = true
	}
	if len(events) == 0 {
		for _, t := range EventTypes {
			events[t] = true
		}
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 256
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 8
	}
	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = time.Minute
	}
	cfg.MaxBackoff = max(cfg.MaxBackoff, cfg.MinBackoff)
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.OnResult == nil {
		cfg.OnResult = func(string) {}
	}
	cfg.Secrets = slices.Clone(cfg.Secrets)
	rt := cfg.transport
	if rt == nil {
		rt = cfg.Guard.Transport(cfg.RootCAs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &Notifier{cfg: cfg, events: events, queue: make(chan Event, cfg.QueueSize),
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
		client: &http.Client{Transport: trace.Transport(rt), Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	go n.run()
	return n, nil
}

// URL is the webhook's URL.
func (n *Notifier) URL() string { return n.cfg.URL }

// Queued is the number of events waiting.
func (n *Notifier) Queued() int { return len(n.queue) }

// Enqueue queues an event for delivery and reports whether it was queued.
// It never blocks: an event of a type the webhook does not take is
// ignored (true), and one that finds the queue full or the notifier closed
// is dropped (false).
func (n *Notifier) Enqueue(e Event) bool {
	if !n.events[e.Type] {
		return true
	}
	if !n.cfg.IncludeArguments {
		e.Request.Arguments = nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.closed {
		select {
		case n.queue <- e:
			return true
		default:
		}
	}
	n.cfg.OnResult(ResultDropped)
	n.cfg.Log.Warn("approval notification dropped: the queue is full", "webhook", n.cfg.URL, "event_id", e.ID, "type", string(e.Type))
	return false
}

// Close stops taking events and delivers those queued until ctx ends; a
// delivery still waiting then is abandoned (counted as failed).
func (n *Notifier) Close(ctx context.Context) error {
	n.mu.Lock()
	if !n.closed {
		n.closed = true
		close(n.queue)
	}
	n.mu.Unlock()
	select {
	case <-n.done:
		return nil
	case <-ctx.Done():
		n.cancel()
		<-n.done
		return ctx.Err()
	}
}

func (n *Notifier) run() {
	defer close(n.done)
	defer n.cancel()
	for e := range n.queue {
		n.deliver(e)
	}
}

// errPermanent marks a reply that a retry cannot change.
var errPermanent = errors.New("not retried")

// deliver tries one event until it is accepted, fails for good, runs out
// of attempts or the notifier is abandoned.
func (n *Notifier) deliver(e Event) {
	body, err := json.Marshal(e)
	if err != nil { // a Request always marshals
		n.cfg.OnResult(ResultFailed)
		n.cfg.Log.Error("approval notification could not be encoded", "event_id", e.ID, "error", err.Error())
		return
	}
	for attempt := 1; ; attempt++ {
		wait, err := n.try(e.ID, body)
		if err == nil {
			n.cfg.OnResult(ResultDelivered)
			return
		}
		if errors.Is(err, errPermanent) || attempt >= n.cfg.MaxAttempts || n.ctx.Err() != nil {
			n.cfg.OnResult(ResultFailed)
			n.cfg.Log.Error("approval notification failed", "webhook", n.cfg.URL, "event_id", e.ID,
				"type", string(e.Type), "attempts", attempt, "error", err.Error())
			return
		}
		n.cfg.OnResult(ResultRetried)
		d := n.backoff(attempt)
		if wait > d {
			d = min(wait, n.cfg.MaxBackoff)
		}
		n.cfg.Log.Warn("approval notification will be retried", "webhook", n.cfg.URL, "event_id", e.ID,
			"attempt", attempt, "retry_in", d.String(), "error", err.Error())
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-n.ctx.Done():
			t.Stop()
			n.cfg.OnResult(ResultFailed)
			n.cfg.Log.Error("approval notification abandoned at shutdown", "webhook", n.cfg.URL, "event_id", e.ID)
			return
		}
	}
}

// backoff is the wait after failed try number attempt: a random duration
// up to MinBackoff doubled attempt-1 times, capped at MaxBackoff, and no
// less than half of that.
func (n *Notifier) backoff(attempt int) time.Duration {
	d := n.cfg.MaxBackoff
	if attempt < 32 {
		d = min(n.cfg.MinBackoff<<(attempt-1), n.cfg.MaxBackoff)
	}
	if d <= 0 { // overflow
		d = n.cfg.MaxBackoff
	}
	return d/2 + mrand.N(d/2+1)
}

// try makes one delivery. It returns the receiver's Retry-After, if any,
// with a retryable error.
func (n *Notifier) try(id string, body []byte) (time.Duration, error) {
	ts := n.cfg.Now()
	req, err := http.NewRequestWithContext(n.ctx, http.MethodPost, n.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errPermanent, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "toolgate-webhook/1")
	req.Header.Set(HeaderID, id)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts.Unix(), 10))
	req.Header.Set(HeaderSignature, Sign(n.cfg.Secrets, id, ts, body))
	resp, err := n.client.Do(req)
	if err != nil {
		var blocked *egress.BlockedError
		if errors.As(err, &blocked) {
			return 0, fmt.Errorf("%w: %v", errPermanent, err)
		}
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))
	resp.Body.Close()
	switch s := resp.StatusCode; {
	case s >= 200 && s < 300:
		return 0, nil
	case s == http.StatusRequestTimeout, s == http.StatusTooEarly, s == http.StatusTooManyRequests, s >= 500:
		return retryAfter(resp.Header.Get("Retry-After"), ts), fmt.Errorf("the receiver answered %d", s)
	case s >= 300 && s < 400:
		return 0, fmt.Errorf("%w: the receiver answered %d; redirects are not followed", errPermanent, s)
	default:
		return 0, fmt.Errorf("%w: the receiver answered %d", errPermanent, s)
	}
}

// retryAfter parses a Retry-After header, in seconds or as an HTTP date.
func retryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s > 0 {
		return time.Duration(min(s, 86400)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}
