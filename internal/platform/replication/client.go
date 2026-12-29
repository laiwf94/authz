package replication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

var (
	// ErrUnauthorized means the leader refused the follower's token.
	ErrUnauthorized = errors.New("replication: leader refused the token")
	// ErrStalled means the leader sent nothing, not even a heartbeat,
	// for the client's IdleTimeout.
	ErrStalled = errors.New("replication: stream stalled")
)

// StatusError is a refusal the client does not map to one of the package's
// errors, such as a 503 from a leader at its stream limit.
type StatusError struct {
	Status int
	Err    *StreamError // the leader's JSON error, when it sent one
}

func (e *StatusError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("replication: leader answered %d: %s: %s", e.Status, e.Err.Code, e.Err.Message)
	}
	return fmt.Sprintf("replication: leader answered %d", e.Status)
}

// ApplyError is an error the client's frame function returned. Follow
// stops on it.
type ApplyError struct{ Err error }

func (e *ApplyError) Error() string { return "replication: applying: " + e.Err.Error() }
func (e *ApplyError) Unwrap() error { return e.Err }

// Client defaults.
const (
	DefaultIdleTimeout = 5 * time.Second
	DefaultMinBackoff  = 100 * time.Millisecond
	DefaultMaxBackoff  = 5 * time.Second
)

// Client reads a leader's replication stream.
type Client struct {
	// URL is the stream's URL; the client adds the after parameter.
	URL string
	// Token is the bearer token the leader accepts.
	Token string
	// HTTP sends the requests. Default: a client with no overall timeout,
	// since a stream runs for as long as it can.
	HTTP *http.Client
	// IdleTimeout is how long the client waits for any frame before it
	// gives the connection up with ErrStalled. It must be longer than
	// the leader's heartbeat. Default 5s.
	IdleTimeout time.Duration
	// MinBackoff and MaxBackoff bound Follow's wait between attempts,
	// which doubles from MinBackoff with jitter and starts again once a
	// stream delivers a frame. Defaults 100ms and 5s.
	MinBackoff, MaxBackoff time.Duration
	// OnRetry, when set, is told of every error Follow retries and how
	// long it waits first.
	OnRetry func(err error, wait time.Duration)
}

// Stream opens one stream after revision after and calls fn with every
// change and heartbeat frame in order, until the stream ends, ctx ends or
// fn fails. It checks that the changes follow on from after without a gap
// and that no heartbeat's head is behind what it delivered, and returns
// the last revision fn accepted (after, when none) with the reason the
// stream ended: ErrBehind, ErrAhead, ErrUnauthorized, ErrStalled,
// ErrCorrupt, an *ApplyError wrapping fn's error, a *StatusError, a
// *StreamError, ctx's error, or the transport's.
func (c *Client) Stream(ctx context.Context, after storage.Revision, fn func(Frame) error) (storage.Revision, error) {
	return c.stream(ctx, after, nil, fn)
}

// stream is Stream presenting epoch, when not nil, as the follower's.
func (c *Client) stream(ctx context.Context, after storage.Revision, epoch *EpochStart, fn func(Frame) error) (storage.Revision, error) {
	o, err := c.open(ctx, func(q url.Values) {
		q.Set("after", strconv.FormatUint(uint64(after), 10))
		if epoch != nil {
			setEpochQuery(q, *epoch)
		}
	})
	if err != nil {
		return after, err
	}
	defer o.close()
	last := after
	for {
		f, err := o.fr.Read()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF // the leader ends a stream with an error frame
			}
			return last, streamCause(o.ctx, err)
		}
		o.watchdog.Reset(o.idle)
		switch f.Kind {
		case FrameError:
			return last, f.Err
		case FrameChange:
			if f.Change.Revision != last+1 {
				return last, fmt.Errorf("%w: revision %d after %d", ErrCorrupt, f.Change.Revision, last)
			}
		case FrameHeartbeat:
			if f.Heartbeat.Head < last {
				return last, fmt.Errorf("%w: leader's head %d, applied %d", ErrAhead, f.Heartbeat.Head, last)
			}
		default:
			return last, fmt.Errorf("%w: %s frame in a stream", ErrCorrupt, f.Kind)
		}
		if err := fn(f); err != nil {
			return last, &ApplyError{Err: err}
		}
		if f.Kind == FrameChange {
			last = f.Change.Revision
		}
	}
}

// opened is a stream the leader accepted, read up to its first frame.
type opened struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	watchdog *time.Timer
	idle     time.Duration
	body     io.Closer
	fr       *FrameReader
}

func (o *opened) close() {
	o.watchdog.Stop()
	o.body.Close()
	o.cancel(nil)
}

// open sends the request with the query parameters set sets and reads
// the preamble. The stream's context is cancelled with ErrStalled when no
// frame arrives for IdleTimeout; the caller resets the watchdog after
// every frame and closes what open returns.
func (c *Client) open(ctx context.Context, set func(url.Values)) (_ *opened, err error) {
	idle := c.IdleTimeout
	if idle <= 0 {
		idle = DefaultIdleTimeout
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, fmt.Errorf("replication: leader URL: %w", err)
	}
	q := u.Query()
	for _, k := range []string{"after", "checkpoint", "fence", epochParam, epochBaseParam, epochIDParam} {
		q.Del(k)
	}
	set(q)
	u.RawQuery = q.Encode()

	sctx, cancel := context.WithCancelCause(ctx)
	// The watchdog cancels the request when no frame arrives in time.
	watchdog := time.AfterFunc(idle, func() { cancel(ErrStalled) })
	defer func() {
		if err != nil {
			watchdog.Stop()
			cancel(nil)
		}
	}()
	req, err := http.NewRequestWithContext(sctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("replication: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", ContentType)
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, streamCause(sctx, err)
	}
	defer func() {
		if err != nil {
			resp.Body.Close()
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, refusal(resp)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != ContentType {
		return nil, fmt.Errorf("%w: response is %q, not a replication stream", ErrCorrupt, resp.Header.Get("Content-Type"))
	}
	fr := NewFrameReader(resp.Body)
	if err := fr.ReadPreamble(); err != nil {
		return nil, streamCause(sctx, err)
	}
	return &opened{ctx: sctx, cancel: cancel, watchdog: watchdog, idle: idle, body: resp.Body, fr: fr}, nil
}

// streamCause prefers the reason the stream's context ended, such as the
// watchdog's ErrStalled or the caller's cancellation, over the transport
// error it caused.
func streamCause(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		if errors.Is(cause, ErrStalled) {
			return ErrStalled
		}
		return cause
	}
	return err
}

func refusal(resp *http.Response) error {
	var body struct {
		Error *StreamError `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body)
	if se := body.Error; se != nil {
		if errors.Unwrap(se) != nil {
			return se
		}
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusGone:
		return ErrBehind
	case http.StatusConflict:
		return ErrAhead
	}
	return &StatusError{Status: resp.StatusCode, Err: body.Error}
}

// Terminal reports whether Follow stops on err rather than retrying: the
// follower is behind the retention window, ahead of the leader or
// diverged from it, its token is refused, its own apply failed, or the
// leader refused the request as malformed. A stale leader is retried, so
// a follower picks up again once its leader address leads to the current
// leader.
func Terminal(err error) bool {
	var ae *ApplyError
	var se *StatusError
	switch {
	case errors.Is(err, ErrBehind), errors.Is(err, ErrAhead), errors.Is(err, ErrDiverged), errors.Is(err, ErrUnauthorized), errors.As(err, &ae):
		return true
	case errors.As(err, &se):
		return se.Status >= 400 && se.Status < 500 && se.Status != http.StatusTooManyRequests && se.Status != http.StatusRequestTimeout
	}
	return false
}

// Follow streams from the leader after revision after for as long as ctx
// lasts, opening a new stream after the last revision fn accepted whenever
// one ends, with backoff. It returns the last revision fn accepted with
// ctx's error, or with the first error Terminal reports, such as ErrBehind
// for a follower that must start again from a checkpoint.
func (c *Client) Follow(ctx context.Context, after storage.Revision, fn func(Frame) error) (storage.Revision, error) {
	return c.follow(ctx, after, nil, fn)
}

// follow is Follow presenting, when epoch is not nil, the epoch it returns
// at the start of every stream.
func (c *Client) follow(ctx context.Context, after storage.Revision, epoch func() (EpochStart, error), fn func(Frame) error) (storage.Revision, error) {
	minB, maxB := c.minBackoff(), c.maxBackoff()
	backoff := minB
	for {
		var ep *EpochStart
		if epoch != nil {
			e, err := epoch()
			if err != nil {
				return after, &ApplyError{Err: err}
			}
			ep = &e
		}
		last, err := c.stream(ctx, after, ep, func(f Frame) error {
			backoff = minB
			return fn(f)
		})
		after = last
		if ctx.Err() != nil {
			return after, ctx.Err()
		}
		if Terminal(err) {
			return after, err
		}
		wait := backoff/2 + rand.N(backoff/2+1)
		backoff = min(2*backoff, maxB)
		if c.OnRetry != nil {
			c.OnRetry(err, wait)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return after, ctx.Err()
		case <-t.C:
		}
	}
}

func (c *Client) minBackoff() time.Duration {
	if c.MinBackoff <= 0 {
		return DefaultMinBackoff
	}
	return c.MinBackoff
}

func (c *Client) maxBackoff() time.Duration {
	if minB := c.minBackoff(); c.MaxBackoff < minB {
		return max(DefaultMaxBackoff, minB)
	}
	return c.MaxBackoff
}

// Fence tells the leader at the client's URL that epoch was promoted
// elsewhere, as a newly promoted leader tells the one it replaced; a
// leader whose epoch is older is fenced at once and refuses writes from
// then on. It returns the leader's answer: its epoch and the epoch that
// fenced it, 0 when its own is not older.
func (c *Client) Fence(ctx context.Context, epoch uint64) (FenceState, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return FenceState{}, fmt.Errorf("replication: leader URL: %w", err)
	}
	u.RawQuery = url.Values{"fence": {strconv.FormatUint(epoch, 10)}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return FenceState{}, fmt.Errorf("replication: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return FenceState{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return FenceState{}, refusal(resp)
	}
	var st FenceState
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&st); err != nil {
		return FenceState{}, fmt.Errorf("replication: fence answer: %w", err)
	}
	return st, nil
}
