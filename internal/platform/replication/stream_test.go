package replication

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

const token = "replication-test-token"

func newLeader(t *testing.T, src Source, o ServerOptions) (*Server, *httptest.Server) {
	t.Helper()
	o.Source = src
	if o.Tokens == nil {
		o.Tokens = []string{"other-token", token}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	s, err := NewServer(o)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s)
	t.Cleanup(func() {
		s.Close()
		hs.Close()
	})
	return s, hs
}

// applier applies change frames to a follower store and records
// heartbeats.
type applier struct {
	mu         sync.Mutex
	dst        storage.MVCC
	heartbeats []Heartbeat
	changes    int
}

func (a *applier) frame(f Frame) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch f.Kind {
	case FrameChange:
		a.changes++
		return Apply(a.dst, f.Change)
	case FrameHeartbeat:
		a.heartbeats = append(a.heartbeats, f.Heartbeat)
	}
	return nil
}

func (a *applier) beats() []Heartbeat {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Heartbeat(nil), a.heartbeats...)
}

// TestFollowerKeepsUpThroughTheStream runs four writers on the leader
// while a follower streams over HTTP, then checks the follower holds the
// leader's state at every revision and heard heartbeats with the leader's
// head throughout.
func TestFollowerKeepsUpThroughTheStream(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	commitN(t, leader, 20)
	_, hs := newLeader(t, leader, ServerOptions{Heartbeat: 10 * time.Millisecond, BatchLimit: 3})

	follower := memstore.New()
	defer follower.Close()
	a := &applier{dst: follower}
	c := &Client{URL: hs.URL + "/replication", Token: token, IdleTimeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		rev storage.Revision
		err error
	}
	done := make(chan result, 1)
	go func() {
		rev, err := c.Follow(ctx, 0, a.frame)
		done <- result{rev, err}
	}()
	waitFor(t, func() bool { return len(a.beats()) > 0 })

	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				var b storage.Batch
				b.Put([]byte{'w', byte('0' + w)}, []byte{byte(i)})
				if _, err := leader.Commit(&b); err != nil {
					t.Error(err)
				}
				if i%10 == 0 {
					time.Sleep(15 * time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
	head := leader.Head()
	waitFor(t, func() bool { return follower.Head() == head })
	// Idle now: heartbeats keep coming with the head.
	n := len(a.beats())
	waitFor(t, func() bool { return len(a.beats()) >= n+3 })
	cancel()
	r := <-done
	if !errors.Is(r.err, context.Canceled) || r.rev != head {
		t.Fatalf("Follow returned %d, %v; want %d, context.Canceled", r.rev, r.err, head)
	}
	for rev := storage.Revision(1); rev <= head; rev++ {
		sameState(t, leader, follower, rev)
	}
	beats := a.beats()
	if beats[0].Head != 20 {
		t.Fatalf("first heartbeat's head %d, want 20", beats[0].Head)
	}
	for i, h := range beats {
		if i > 0 && h.Head < beats[i-1].Head {
			t.Fatalf("heartbeat head went back from %d to %d", beats[i-1].Head, h.Head)
		}
		if time.Since(h.Time) > time.Minute || h.Time.After(time.Now()) {
			t.Fatalf("heartbeat time %v", h.Time)
		}
	}
	if last := beats[len(beats)-1]; last.Head != head {
		t.Fatalf("last heartbeat's head %d, want %d", last.Head, head)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestBusyStreamStillSendsHeartbeats keeps the leader committing faster
// than the heartbeat period, so the stream is never idle, and checks the
// heartbeats still arrive.
func TestBusyStreamStillSendsHeartbeats(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	_, hs := newLeader(t, leader, ServerOptions{Heartbeat: 20 * time.Millisecond, BatchLimit: 1})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			var b storage.Batch
			b.Put([]byte("k"), []byte("v"))
			if _, err := leader.Commit(&b); err != nil {
				return
			}
			time.Sleep(100 * time.Microsecond)
		}
	}()
	var beats, changes atomic.Int64
	c := &Client{URL: hs.URL, Token: token}
	_, err := c.Stream(ctx, 0, func(f Frame) error {
		if f.Kind == FrameHeartbeat {
			beats.Add(1)
		} else {
			changes.Add(1)
		}
		if beats.Load() >= 6 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stream: %v", err)
	}
	if changes.Load() < 20 {
		t.Fatalf("%d changes between 6 heartbeats; the stream was not busy", changes.Load())
	}
}

// cutting closes each stream's connection after a random number of
// writes, so the follower must reconnect over and over.
type cutting struct {
	h   http.Handler
	rng *rand.Rand
	mu  sync.Mutex
	cut atomic.Int64
}

type cutWriter struct {
	http.ResponseWriter
	left   int
	cancel context.CancelFunc
}

func (w *cutWriter) Write(p []byte) (int, error) {
	if w.left <= 0 {
		w.cancel()
		return 0, errors.New("cut")
	}
	w.left--
	if w.left == 0 && len(p) > 1 {
		// Send part of the frame, then cut.
		n, _ := w.ResponseWriter.Write(p[:len(p)/2])
		w.ResponseWriter.(http.Flusher).Flush()
		w.cancel()
		return n, errors.New("cut")
	}
	return w.ResponseWriter.Write(p)
}

func (w *cutWriter) Flush() { w.ResponseWriter.(http.Flusher).Flush() }

func (c *cutting) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	left := 1 + c.rng.IntN(6)
	c.mu.Unlock()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	c.cut.Add(1)
	c.h.ServeHTTP(&cutWriter{ResponseWriter: w, left: left, cancel: cancel}, r.WithContext(ctx))
	// Drop the connection so the client sees the stream end.
	panic(http.ErrAbortHandler)
}

// TestFollowResumesAfterEveryCut cuts the stream at random points, some
// in the middle of a frame, while the leader keeps committing; the
// follower must reconnect after what it applied and end with every
// revision applied exactly once.
func TestFollowResumesAfterEveryCut(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	s, err := NewServer(ServerOptions{Source: leader, Tokens: []string{token}, Heartbeat: 5 * time.Millisecond, BatchLimit: 2, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ch := &cutting{h: s, rng: rand.New(rand.NewPCG(9, 10))}
	hs := httptest.NewServer(ch)
	defer hs.Close()
	defer s.Close()

	follower := memstore.New()
	defer follower.Close()
	a := &applier{dst: follower}
	var retries atomic.Int64
	c := &Client{URL: hs.URL, Token: token, MinBackoff: time.Millisecond, MaxBackoff: 4 * time.Millisecond,
		OnRetry: func(error, time.Duration) { retries.Add(1) }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Follow(ctx, 0, a.frame)
		done <- err
	}()
	for i := 0; i < 300; i++ {
		commitN(t, leader, 1)
		if i%20 == 0 {
			time.Sleep(3 * time.Millisecond)
		}
	}
	waitFor(t, func() bool { return follower.Head() == 300 })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if a.changes != 300 {
		t.Fatalf("%d changes applied, want 300", a.changes)
	}
	if ch.cut.Load() < 20 || retries.Load() < 20 {
		t.Fatalf("only %d streams and %d retries", ch.cut.Load(), retries.Load())
	}
	for rev := storage.Revision(1); rev <= 300; rev += 7 {
		sameState(t, leader, follower, rev)
	}
}

func TestStreamRefusals(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	commitN(t, leader, 10)
	if err := leader.Compact(4); err != nil {
		t.Fatal(err)
	}
	_, hs := newLeader(t, leader, ServerOptions{})
	nop := func(Frame) error { return nil }
	ctx := context.Background()

	for name, tc := range map[string]struct {
		token string
		after storage.Revision
		want  error
	}{
		"bad token": {"nope", 5, ErrUnauthorized},
		"no token":  {"", 5, ErrUnauthorized},
		"behind":    {token, 3, ErrBehind},
		"ahead":     {token, 11, ErrAhead},
	} {
		c := &Client{URL: hs.URL, Token: tc.token}
		rev, err := c.Stream(ctx, tc.after, nop)
		if !errors.Is(err, tc.want) || rev != tc.after {
			t.Errorf("%s: %d, %v; want %v", name, rev, err, tc.want)
		}
		if !Terminal(err) {
			t.Errorf("%s: %v is not terminal", name, err)
		}
		// Follow stops on them too.
		if _, err := c.Follow(ctx, tc.after, nop); !errors.Is(err, tc.want) {
			t.Errorf("%s: Follow: %v", name, err)
		}
	}

	get := func(method, query, tok string) *http.Response {
		req, _ := http.NewRequest(method, hs.URL+query, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	if r := get(http.MethodPost, "?after=5", token); r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", r.StatusCode)
	}
	if r := get(http.MethodGet, "?after=x", token); r.StatusCode != http.StatusBadRequest {
		t.Errorf("bad after: %d", r.StatusCode)
	}
	if r := get(http.MethodGet, "?after=1", token); r.StatusCode != http.StatusGone || r.Header.Get(MinRevisionHeader) != "4" {
		t.Errorf("behind: %d %q", r.StatusCode, r.Header.Get(MinRevisionHeader))
	}
	if r := get(http.MethodGet, "?after=12", token); r.StatusCode != http.StatusConflict || r.Header.Get(HeadHeader) != "10" {
		t.Errorf("ahead: %d %q", r.StatusCode, r.Header.Get(HeadHeader))
	}
	if r := get(http.MethodGet, "?after=1", "nope"); r.StatusCode != http.StatusUnauthorized || r.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("unauthorized: %d", r.StatusCode)
	}
}

func TestNewServerChecksOptions(t *testing.T) {
	m := memstore.New()
	defer m.Close()
	for name, o := range map[string]ServerOptions{
		"no source":   {Tokens: []string{"t"}},
		"no tokens":   {Source: m},
		"empty token": {Source: m, Tokens: []string{"t", ""}},
	} {
		if _, err := NewServer(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestStreamLimitAndClose fills MaxStreams, checks the next is refused
// with 503 and retried, then closes the server: every stream ends and
// new ones are refused.
func TestStreamLimitAndClose(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	s, hs := newLeader(t, leader, ServerOptions{MaxStreams: 2, Heartbeat: 10 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			c := &Client{URL: hs.URL, Token: token}
			_, err := c.Stream(ctx, 0, func(Frame) error { return nil })
			ended <- err
		}()
	}
	waitFor(t, func() bool { return s.Streams() == 2 })
	c := &Client{URL: hs.URL, Token: token}
	_, err := c.Stream(ctx, 0, func(Frame) error { return nil })
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusServiceUnavailable || se.Err == nil || se.Err.Code != CodeUnavailable || Terminal(err) {
		t.Fatalf("third stream: %v", err)
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("error text %q", err)
	}
	s.Close()
	for i := 0; i < 2; i++ {
		if err := <-ended; !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("stream ended with %v", err)
		}
	}
	if s.Streams() != 0 {
		t.Fatalf("%d streams after Close", s.Streams())
	}
	if _, err := c.Stream(ctx, 0, func(Frame) error { return nil }); !errors.As(err, &se) || se.Status != http.StatusServiceUnavailable {
		t.Fatalf("after Close: %v", err)
	}
}

// TestStreamEndsWithErrorFrames: when the source compacts past a stream
// or closes under it, the leader says so in an error frame.
func TestStreamEndsWithErrorFrames(t *testing.T) {
	leader := memstore.New()
	commitN(t, leader, 5)
	var calls atomic.Int64
	src := brokenSource{leader, func(after storage.Revision, limit int) ([]storage.Change, error) {
		if calls.Add(1) > 1 {
			return nil, storage.ErrCompacted
		}
		return leader.Changes(after, limit)
	}}
	_, hs := newLeader(t, src, ServerOptions{BatchLimit: 2})
	c := &Client{URL: hs.URL, Token: token}
	rev, err := c.Stream(context.Background(), 0, func(Frame) error { return nil })
	var se *StreamError
	if !errors.Is(err, ErrBehind) || !errors.As(err, &se) || se.Code != CodeSnapshotExpired || rev != 2 {
		t.Fatalf("compacted under the stream: %d, %v", rev, err)
	}
	if !strings.Contains(se.Error(), "snapshot_expired") {
		t.Fatalf("error text %q", se)
	}

	_, hs2 := newLeader(t, leader, ServerOptions{})
	go func() {
		time.Sleep(20 * time.Millisecond)
		leader.Close()
	}()
	rev, err = c2(hs2.URL).Stream(context.Background(), 5, func(Frame) error { return nil })
	if !errors.As(err, &se) || se.Code != CodeUnavailable || Terminal(err) || rev != 5 {
		t.Fatalf("closed under the stream: %d, %v", rev, err)
	}
}

func c2(url string) *Client { return &Client{URL: url, Token: token} }

// TestStreamStallsAndBadLeaders covers leaders that misbehave: one that
// goes quiet, one that is not a replication server, and ones whose frames
// do not follow on.
func TestStreamStallsAndBadLeaders(t *testing.T) {
	serve := func(body func(w http.ResponseWriter)) string {
		hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body(w)
		}))
		t.Cleanup(hs.Close)
		return hs.URL
	}
	stream := func(frames ...[]byte) func(w http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", ContentType)
			io.WriteString(w, Preamble)
			for _, f := range frames {
				w.Write(f)
			}
			w.(http.Flusher).Flush()
			time.Sleep(200 * time.Millisecond)
		}
	}
	change := func(rev storage.Revision) []byte {
		b, err := AppendChange(nil, storage.Change{Revision: rev, Mutations: []storage.Mutation{{Key: []byte("k")}}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	nop := func(Frame) error { return nil }
	ctx := context.Background()

	quiet := serve(stream())
	start := time.Now()
	if _, err := (&Client{URL: quiet, IdleTimeout: 30 * time.Millisecond}).Stream(ctx, 0, nop); !errors.Is(err, ErrStalled) || Terminal(err) {
		t.Fatalf("quiet leader: %v", err)
	}
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Fatalf("stall noticed after %v", d)
	}
	cases := map[string]struct {
		url  string
		want error
	}{
		"not a stream": {serve(func(w http.ResponseWriter) { io.WriteString(w, "<html>") }), ErrCorrupt},
		"wrong bytes": {serve(func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", ContentType)
			io.WriteString(w, "garbage!")
		}), ErrCorrupt},
		"gap":         {serve(stream(change(1), change(3))), ErrCorrupt},
		"head behind": {serve(stream(change(1), AppendHeartbeat(nil, Heartbeat{Head: 0}))), ErrAhead},
		"clean end":   {serve(func(w http.ResponseWriter) { w.Header().Set("Content-Type", ContentType); io.WriteString(w, Preamble) }), io.ErrUnexpectedEOF},
		"bare 401":    {serve(func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) }), ErrUnauthorized},
		"bare 410":    {serve(func(w http.ResponseWriter) { w.WriteHeader(http.StatusGone) }), ErrBehind},
		"bare 409":    {serve(func(w http.ResponseWriter) { w.WriteHeader(http.StatusConflict) }), ErrAhead},
		"teapot": {serve(func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusTeapot)
		}), nil},
	}
	for name, tc := range cases {
		_, err := (&Client{URL: tc.url, IdleTimeout: 100 * time.Millisecond}).Stream(ctx, 0, nop)
		if tc.want == nil {
			var se *StatusError
			if !errors.As(err, &se) || se.Status != http.StatusTeapot || !Terminal(err) || !strings.Contains(err.Error(), "418") {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// An apply error stops Follow and is returned wrapped.
	boom := errors.New("boom")
	rev, err := (&Client{URL: serve(stream(change(1), change(2)))}).Follow(ctx, 0, func(f Frame) error {
		if f.Kind == FrameChange && f.Change.Revision == 2 {
			return boom
		}
		return nil
	})
	var ae *ApplyError
	if !errors.Is(err, boom) || !errors.As(err, &ae) || rev != 1 || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("apply error: %d, %v", rev, err)
	}
	// Bad URLs and an unreachable leader.
	if _, err := (&Client{URL: "://"}).Stream(ctx, 0, nop); err == nil {
		t.Fatal("bad URL accepted")
	}
	if _, err := (&Client{URL: "http://127.0.0.1:1/\x7f"}).Stream(ctx, 0, nop); err == nil {
		t.Fatal("bad request accepted")
	}
	// Follow retries an unreachable leader until its context ends.
	fctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	var tries atomic.Int64
	_, err = (&Client{URL: "http://127.0.0.1:1", MinBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond,
		OnRetry: func(error, time.Duration) { tries.Add(1) }}).Follow(fctx, 0, nop)
	if !errors.Is(err, context.DeadlineExceeded) || tries.Load() < 3 {
		t.Fatalf("unreachable: %v after %d tries", err, tries.Load())
	}
	// With the default backoff the context ends during the wait.
	fctx2, cancel2 := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel2()
	if _, err := (&Client{URL: "http://127.0.0.1:1"}).Follow(fctx2, 0, nop); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unreachable, default backoff: %v", err)
	}
}

// TestSlowFollowerLosesItsStream: a follower that stops reading is cut
// off by the write timeout instead of holding a stream open.
func TestSlowFollowerLosesItsStream(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	s, hs := newLeader(t, leader, ServerOptions{WriteTimeout: 50 * time.Millisecond, Heartbeat: 5 * time.Millisecond})
	big := make([]byte, 1<<20)
	for i := 0; i < 16; i++ {
		var b storage.Batch
		b.Put([]byte{byte(i)}, big)
		if _, err := leader.Commit(&b); err != nil {
			t.Fatal(err)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, hs.URL+"?after=0", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// Read nothing; the leader must give the stream up.
	waitFor(t, func() bool { return s.Streams() == 0 })
}
