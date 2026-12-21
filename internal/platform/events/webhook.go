package events

// Webhook delivery of subscription queues.
//
// A Sender runs one worker per enabled subscription. The worker reads the
// subscription's queue in order, POSTs each event to the subscription's
// endpoint and acknowledges it once the receiver accepts it (any 2xx), so
// delivery is at least once and in queue order; a restart, or another
// sender taking over the store, delivers the unacknowledged events again.
//
// Each POST is signed the way Standard Webhooks signs: the headers
// webhook-id (the event ID, the same on every retry and replay),
// webhook-timestamp and webhook-signature, the signature being
// "v1,<base64 HMAC-SHA256 of id.timestamp.body>" under each of the
// subscription's secrets, the current one first, so a receiver keeps
// verifying while a secret is rotated. The receiver checks it with
// VerifyWebhook over the raw body and refuses a timestamp outside its
// tolerance.
//
// A try that fails with a network error, a timeout, 408, 425, 429 or a 5xx
// is tried again after an exponential backoff with jitter (Retry-After is
// honoured up to the backoff ceiling). Any other status, a redirect
// included, a connection the egress guard refuses, or running out of
// attempts moves the event into the subscription's dead letters, and the
// worker goes on with the next event. Redirects are never followed: the
// signed body would go to a place nobody configured. Every connection
// passes the egress guard, so an endpoint cannot be pointed at the
// loopback interface, the metadata address or the private network unless
// the operator allowed the range.

import (
	"bytes"
	"context"
	"crypto/hmac"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/agents/egress"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// Signature headers of a webhook delivery.
const (
	HeaderWebhookID        = "webhook-id"
	HeaderWebhookTimestamp = "webhook-timestamp"
	HeaderWebhookSignature = "webhook-signature"
)

// MinSecretBytes is the shortest webhook signing secret accepted.
const MinSecretBytes = 32

// DefaultTolerance is how far a delivery's timestamp may be from the
// receiver's clock.
const DefaultTolerance = 5 * time.Minute

// Errors from VerifyWebhook.
var (
	ErrBadSignature = errors.New("events: webhook signature does not match")
	ErrStale        = errors.New("events: webhook timestamp is outside the tolerance")
)

// SignWebhook returns the webhook-signature header value of a delivery:
// one "v1,<signature>" per secret, separated by spaces.
func SignWebhook(secrets [][]byte, id string, ts time.Time, body []byte) string {
	var b strings.Builder
	for i, s := range secrets {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("v1,")
		b.WriteString(base64.StdEncoding.EncodeToString(webhookMAC(s, id, ts.Unix(), body)))
	}
	return b.String()
}

func webhookMAC(secret []byte, id string, ts int64, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(id))
	m.Write([]byte{'.'})
	m.Write(strconv.AppendInt(nil, ts, 10))
	m.Write([]byte{'.'})
	m.Write(body)
	return m.Sum(nil)
}

// VerifyWebhook checks a delivery's headers against its raw body: the
// timestamp must be within tolerance of now (DefaultTolerance when 0), and
// one of the v1 signatures must be the HMAC under one of secrets.
// Comparisons take constant time.
func VerifyWebhook(secrets [][]byte, h http.Header, body []byte, now time.Time, tolerance time.Duration) error {
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	id, tsText, sigs := h.Get(HeaderWebhookID), h.Get(HeaderWebhookTimestamp), h.Get(HeaderWebhookSignature)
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
		want := webhookMAC(s, id, ts, body)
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

// DeriveSecrets returns a Secrets function that gives each subscription
// its own signing secrets, derived from the operator's master keys (the
// current one first): HMAC-SHA256 of the subscription ID under each key.
// The subscriber is handed DeriveSecret(master, id) once, when the
// subscription is created, and a leaked secret exposes one subscription,
// not the others. Rotating a master key while the old one is still listed
// signs with both, so receivers move over without a gap.
func DeriveSecrets(masters [][]byte) (func(Subscription) ([][]byte, error), error) {
	if len(masters) == 0 {
		return nil, fmt.Errorf("%w: a webhook signer needs a master key", ErrInvalid)
	}
	for _, m := range masters {
		if len(m) < MinSecretBytes {
			return nil, fmt.Errorf("%w: a webhook master key must be at least %d bytes", ErrInvalid, MinSecretBytes)
		}
	}
	keys := make([][]byte, len(masters))
	for i, m := range masters {
		keys[i] = bytes.Clone(m)
	}
	return func(s Subscription) ([][]byte, error) {
		out := make([][]byte, len(keys))
		for i, k := range keys {
			out[i] = DeriveSecret(k, s.ID)
		}
		return out, nil
	}, nil
}

// DeriveSecret is the signing secret of subscription id under master.
func DeriveSecret(master []byte, id string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("authz events webhook v1\x00"))
	m.Write([]byte(id))
	return m.Sum(nil)
}

// Delivery body: the subscription, the event's place in its queue and the
// event, so a receiver can check the order it is handed events in.
type webhookBody struct {
	Subscription string          `json:"subscription"`
	Sequence     uint64          `json:"sequence"`
	Event        json.RawMessage `json:"event"`
}

// WebhookBody is a delivery's body as a receiver decodes it.
type WebhookBody struct {
	Subscription string `json:"subscription"`
	Sequence     uint64 `json:"sequence"`
	Event        Event  `json:"event"`
}

// SenderConfig configures a Sender.
type SenderConfig struct {
	// Bus holds the subscriptions and their queues; required.
	Bus *Bus
	// Secrets gives a subscription's signing secrets, the current one
	// first, each at least MinSecretBytes long; required. DeriveSecrets
	// makes one from master keys.
	Secrets func(Subscription) ([][]byte, error)
	// Guard checks every connection; required.
	Guard *egress.Guard
	// RootCAs, when not nil, replaces the system's trusted CAs.
	RootCAs *x509.CertPool
	// MaxAttempts bounds the tries of one event before it becomes a dead
	// letter; 0 is 8.
	MaxAttempts int
	// MinBackoff and MaxBackoff bound the wait between tries; 0 is 1 s
	// and 5 min.
	MinBackoff, MaxBackoff time.Duration
	// Timeout bounds one try; 0 is 10 s.
	Timeout time.Duration
	// Refresh is how often the subscription set is read again to start,
	// stop and restart workers; 0 is 1 s.
	Refresh time.Duration
	// Batch is how many events a worker reads from its queue at a time;
	// 0 is 64.
	Batch int
	// OnResult, when set, is told each outcome: the subscription and
	// "delivered", "retried" (one failed try that will be tried again) or
	// "dead_lettered".
	OnResult func(subscription, result string)
	// OnTry, when set, is told each POST's round trip: the subscription,
	// the receiver's status (0 when there was no answer) and how long the
	// try took, from sending the request to reading the reply.
	OnTry func(subscription string, status int, took time.Duration)
	Log   *slog.Logger
	Clock clock.Clock
	// transport replaces the guarded transport, for tests of the worker.
	transport http.RoundTripper
}

// Delivery results reported to OnResult.
const (
	ResultDelivered    = "delivered"
	ResultRetried      = "retried"
	ResultDeadLettered = "dead_lettered"
)

// maxResponseDrain bounds how much of a receiver's reply is read.
const maxResponseDrain = 4 << 10

// Sender delivers every enabled subscription's queue to its endpoint. A
// disabled subscription's queue is kept and not delivered until it is
// enabled again.
type Sender struct {
	cfg    SenderConfig
	client *http.Client

	mu      sync.Mutex
	workers map[string]*worker
}

type worker struct {
	raw    string // the subscription as stored, to notice a change
	cancel context.CancelFunc
	done   chan struct{}
}

// NewSender checks cfg and returns a sender; Run starts it.
func NewSender(cfg SenderConfig) (*Sender, error) {
	if cfg.Bus == nil {
		return nil, fmt.Errorf("%w: a webhook sender needs a bus", ErrInvalid)
	}
	if cfg.Secrets == nil {
		return nil, fmt.Errorf("%w: a webhook sender needs signing secrets", ErrInvalid)
	}
	if cfg.Guard == nil && cfg.transport == nil {
		return nil, fmt.Errorf("%w: a webhook sender needs an egress guard", ErrInvalid)
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 8
	}
	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 5 * time.Minute
	}
	cfg.MaxBackoff = max(cfg.MaxBackoff, cfg.MinBackoff)
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Refresh <= 0 {
		cfg.Refresh = time.Second
	}
	if cfg.Batch <= 0 {
		cfg.Batch = 64
	}
	if cfg.OnResult == nil {
		cfg.OnResult = func(string, string) {}
	}
	if cfg.OnTry == nil {
		cfg.OnTry = func(string, int, time.Duration) {}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	cfg.Clock = clock.Or(cfg.Clock)
	rt := cfg.transport
	if rt == nil {
		rt = cfg.Guard.Transport(cfg.RootCAs)
	}
	return &Sender{cfg: cfg, workers: map[string]*worker{},
		client: &http.Client{Transport: trace.Transport(rt), Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Run delivers until ctx ends, then stops every worker and returns. An
// event being delivered when ctx ends is not acknowledged, so the next
// Run delivers it again.
func (s *Sender) Run(ctx context.Context) {
	defer s.stopAll()
	t := s.cfg.Clock.NewTicker(s.cfg.Refresh)
	defer t.Stop()
	for {
		s.reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
	}
}

// Workers lists the subscriptions being delivered, for tests and status.
func (s *Sender) Workers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.workers))
	for id := range s.workers {
		out = append(out, id)
	}
	return out
}

// reconcile starts a worker for every enabled subscription without one,
// and stops the workers of subscriptions deleted, disabled or changed (a
// changed one gets a new worker with its new endpoint).
func (s *Sender) reconcile(ctx context.Context) {
	subs, err := s.cfg.Bus.List()
	if err != nil {
		s.cfg.Log.Error("webhook sender cannot read subscriptions", "error", err.Error())
		return
	}
	want := map[string]Subscription{}
	for _, sub := range subs {
		if !sub.Disabled {
			want[sub.ID] = sub
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, w := range s.workers {
		sub, ok := want[id]
		if ok && string(encodeSub(&sub)) == w.raw {
			continue
		}
		w.cancel()
		<-w.done
		delete(s.workers, id)
	}
	for id, sub := range want {
		if _, ok := s.workers[id]; ok || ctx.Err() != nil {
			continue
		}
		wctx, cancel := context.WithCancel(ctx)
		w := &worker{raw: string(encodeSub(&sub)), cancel: cancel, done: make(chan struct{})}
		s.workers[id] = w
		go func() {
			defer close(w.done)
			s.work(wctx, sub)
		}()
	}
}

func (s *Sender) stopAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, w := range s.workers {
		w.cancel()
		<-w.done
		delete(s.workers, id)
	}
}

// sleep waits d or until ctx ends, and reports whether ctx is still live.
func (s *Sender) sleep(ctx context.Context, d time.Duration) bool {
	t := s.cfg.Clock.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C():
		return true
	case <-ctx.Done():
		return false
	}
}

// work delivers one subscription's queue until ctx ends or the
// subscription is deleted.
func (s *Sender) work(ctx context.Context, sub Subscription) {
	b, id, log := s.cfg.Bus, sub.ID, s.cfg.Log.With("subscription", sub.ID)
	var secrets [][]byte
	for ctx.Err() == nil {
		if secrets == nil {
			var err error
			if secrets, err = s.secrets(sub); err != nil {
				log.Error("webhook delivery paused: no signing secret", "error", err.Error())
				secrets = nil
				if !s.sleep(ctx, s.cfg.Refresh) {
					return
				}
				continue
			}
		}
		st, err := b.Stats(id)
		if errors.Is(err, ErrNotFound) {
			return
		}
		if err == nil && st.Pending == 0 {
			err = b.Wait(ctx, id, st.Queued)
			if errors.Is(err, ErrNotFound) || ctx.Err() != nil {
				return
			}
			if err == nil {
				continue
			}
		}
		var ds []Delivery
		if err == nil {
			ds, err = b.Peek(id, s.cfg.Batch)
		}
		if errors.Is(err, ErrNotFound) {
			return
		}
		if err != nil {
			log.Error("webhook sender cannot read the queue", "error", err.Error())
			if !s.sleep(ctx, s.cfg.Refresh) {
				return
			}
			continue
		}
		for _, d := range ds {
			if !s.deliver(ctx, sub, secrets, d, log) {
				return
			}
		}
	}
}

func (s *Sender) secrets(sub Subscription) ([][]byte, error) {
	secrets, err := s.cfg.Secrets(sub)
	if err != nil {
		return nil, err
	}
	if len(secrets) == 0 {
		return nil, errors.New("none given")
	}
	for _, k := range secrets {
		if len(k) < MinSecretBytes {
			return nil, fmt.Errorf("a secret is shorter than %d bytes", MinSecretBytes)
		}
	}
	return secrets, nil
}

// deliver tries one event until the receiver accepts it or the sender
// gives up and dead-letters it, then acknowledges it. It reports false
// when the worker must stop: ctx ended or the subscription is gone.
func (s *Sender) deliver(ctx context.Context, sub Subscription, secrets [][]byte, d Delivery, log *slog.Logger) bool {
	b, id := s.cfg.Bus, sub.ID
	ev, err := encode(&d.Event)
	if err == nil {
		ev, err = json.Marshal(webhookBody{Subscription: id, Sequence: d.Seq, Event: ev})
	}
	if err != nil { // an event read from a queue always encodes
		log.Error("webhook event could not be encoded", "seq", d.Seq, "error", err.Error())
		return false
	}
	for attempt := 1; ; attempt++ {
		start := s.cfg.Clock.Now()
		status, wait, err := s.try(ctx, sub.Endpoint, secrets, d.Event.ID, ev)
		if ctx.Err() != nil {
			return false
		}
		s.cfg.OnTry(id, status, s.cfg.Clock.Since(start))
		if err == nil {
			if err := b.Ack(ctx, id, d.Seq); err != nil {
				log.Error("webhook delivered but not acknowledged; it will be delivered again", "seq", d.Seq, "error", err.Error())
				return false
			}
			s.cfg.OnResult(id, ResultDelivered)
			return true
		}
		if errors.Is(err, errPermanent) || attempt >= s.cfg.MaxAttempts {
			moved, derr := b.DeadLetter(ctx, id, d.Seq, DeadLetterInfo{Attempts: attempt, Status: status, Error: err.Error()})
			if derr != nil {
				log.Error("webhook failed and could not be dead-lettered", "seq", d.Seq, "error", derr.Error())
				return false
			}
			if moved {
				s.cfg.OnResult(id, ResultDeadLettered)
				log.Error("webhook dead-lettered", "seq", d.Seq, "event_id", d.Event.ID, "attempts", attempt, "error", err.Error())
			}
			return true
		}
		s.cfg.OnResult(id, ResultRetried)
		wait = max(wait, s.backoff(attempt))
		wait = min(wait, s.cfg.MaxBackoff)
		log.Warn("webhook will be retried", "seq", d.Seq, "event_id", d.Event.ID, "attempt", attempt,
			"retry_in", wait.String(), "error", err.Error())
		if !s.sleep(ctx, wait) {
			return false
		}
	}
}

// backoff is the wait after failed try number attempt: a random duration
// from half of MinBackoff doubled attempt-1 times (capped at MaxBackoff)
// up to all of it.
func (s *Sender) backoff(attempt int) time.Duration {
	d := s.cfg.MaxBackoff
	if attempt < 32 {
		d = min(s.cfg.MinBackoff<<(attempt-1), s.cfg.MaxBackoff)
	}
	if d <= 0 { // overflow
		d = s.cfg.MaxBackoff
	}
	return d/2 + mrand.N(d/2+1)
}

// errPermanent marks a failure a retry cannot change.
var errPermanent = errors.New("not retried")

// try makes one delivery. It returns the receiver's status (0 without
// one), its Retry-After with a retryable error, and the error.
func (s *Sender) try(ctx context.Context, endpoint string, secrets [][]byte, id string, body []byte) (int, time.Duration, error) {
	ts := s.cfg.Clock.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %v", errPermanent, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "authz-events/1")
	req.Header.Set(HeaderWebhookID, id)
	req.Header.Set(HeaderWebhookTimestamp, strconv.FormatInt(ts.Unix(), 10))
	req.Header.Set(HeaderWebhookSignature, SignWebhook(secrets, id, ts, body))
	resp, err := s.client.Do(req)
	if err != nil {
		if errors.Is(err, egress.ErrBlocked) {
			return 0, 0, fmt.Errorf("%w: %v", errPermanent, err)
		}
		return 0, 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))
	resp.Body.Close()
	switch st := resp.StatusCode; {
	case st >= 200 && st < 300:
		return st, 0, nil
	case st == http.StatusRequestTimeout, st == http.StatusTooEarly, st == http.StatusTooManyRequests, st >= 500:
		return st, retryAfter(resp.Header.Get("Retry-After"), ts), fmt.Errorf("the receiver answered %d", st)
	case st >= 300 && st < 400:
		return st, 0, fmt.Errorf("%w: the receiver answered %d; redirects are not followed", errPermanent, st)
	default:
		return st, 0, fmt.Errorf("%w: the receiver answered %d", errPermanent, st)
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
