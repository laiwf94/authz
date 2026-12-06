package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// notes collects the methods OnListChanged was called with.
type notes struct {
	mu sync.Mutex
	m  []string
	ch chan string
}

func newNotes() *notes { return &notes{ch: make(chan string, 1024)} }

func (n *notes) add(method string) {
	n.mu.Lock()
	n.m = append(n.m, method)
	n.mu.Unlock()
	n.ch <- method
}

func (n *notes) all() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.m...)
}

// next waits for the next method.
func (n *notes) next(t *testing.T) string {
	t.Helper()
	select {
	case m := <-n.ch:
		return m
	case <-time.After(5 * time.Second):
		t.Fatalf("no list change arrived; got %v", n.all())
		return ""
	}
}

// expect waits for exactly the given methods, in any order.
func (n *notes) expect(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	for range want {
		got = append(got, n.next(t))
	}
	if strings.Join(sorted(got), ",") != strings.Join(sorted(want), ",") {
		t.Fatalf("list changes %v, want %v", got, want)
	}
}

// quiet checks that nothing more arrives for d.
func (n *notes) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case m := <-n.ch:
		t.Fatalf("unexpected list change %s", m)
	case <-time.After(d):
	}
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// legacyOnly refuses modern requests the way a 2025 SDK server does, so
// that the client falls back to a session.
func legacyOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderProtocolVersion) == VersionModern {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// A legacy session whose server promises list changes keeps a GET stream
// open, and the notifications on it reach OnListChanged.
func TestListenerDeliversListChanged(t *testing.T) {
	h := &testHandler{}
	srv := NewServer(ServerConfig{Info: Implementation{Name: "up", Version: "1"}, Handler: h, ListChanged: true})
	ts := httptest.NewServer(legacyOnly(srv))
	t.Cleanup(ts.Close)
	n := newNotes()
	c := clientFor(ts.URL, func(cc *ClientConfig) { cc.OnListChanged = n.add })
	t.Cleanup(func() { c.Close() })

	if _, err := c.ListTools(ctxFor(t, 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if !c.Listening() {
		t.Fatal("no notification stream for a server that promises list changes")
	}
	waitFor(t, "the stream", func() bool { return srv.StreamCount() == 1 })
	srv.NotifyListChanged(MethodToolsListChanged)
	n.expect(t, MethodToolsListChanged)
	srv.NotifyListChanged(MethodPromptsListChanged)
	srv.NotifyListChanged("notifications/message") // not a list change: not sent
	n.expect(t, MethodPromptsListChanged)
	n.quiet(t, 50*time.Millisecond)

	// Close ends the stream on both sides.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if c.Listening() {
		t.Fatal("still listening after Close")
	}
	waitFor(t, "the stream to end", func() bool { return srv.StreamCount() == 0 })
	srv.NotifyListChanged(MethodToolsListChanged)
	n.quiet(t, 50*time.Millisecond)
}

// Without OnListChanged, or when the server promises nothing, no stream is
// opened.
func TestListenerOnlyWhenPromised(t *testing.T) {
	for _, tc := range []struct {
		name        string
		listChanged bool
		hook        bool
	}{{"no hook", true, false}, {"not promised", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(ServerConfig{Info: Implementation{Name: "up", Version: "1"}, Handler: &testHandler{}, ListChanged: tc.listChanged})
			ts := httptest.NewServer(legacyOnly(srv))
			t.Cleanup(ts.Close)
			c := clientFor(ts.URL, func(cc *ClientConfig) {
				if tc.hook {
					cc.OnListChanged = func(string) {}
				}
			})
			t.Cleanup(func() { c.Close() })
			if _, err := c.ListTools(ctxFor(t, 5*time.Second)); err != nil {
				t.Fatal(err)
			}
			if c.Listening() {
				t.Fatal("listening")
			}
		})
	}
	// A modern session has no stream either.
	srv := NewServer(ServerConfig{Info: Implementation{Name: "up", Version: "1"}, Handler: &testHandler{}, ListChanged: true})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	c := clientFor(ts.URL, func(cc *ClientConfig) { cc.OnListChanged = func(string) {} })
	if _, err := c.ListTools(ctxFor(t, 5*time.Second)); err != nil || c.Listening() {
		t.Fatalf("modern: %v, listening %v", err, c.Listening())
	}
}

func TestAdvertisedLists(t *testing.T) {
	for in, want := range map[string]string{
		`{"capabilities":{"tools":{"listChanged":true},"prompts":{"listChanged":true},"resources":{"listChanged":true}}}`: "notifications/tools/list_changed,notifications/prompts/list_changed,notifications/resources/list_changed",
		`{"capabilities":{"tools":{"listChanged":false},"prompts":{"listChanged":true}}}`:                                 "notifications/prompts/list_changed",
		`{"capabilities":{"tools":{}}}`: "",
		`{"capabilities":[]}`:           "",
		`not json`:                      "",
	} {
		if got := strings.Join(advertisedLists(json.RawMessage(in)), ","); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	for _, m := range ListChangedMethods {
		if !IsListChanged(m) {
			t.Errorf("%s", m)
		}
	}
	if IsListChanged("notifications/progress") || IsListChanged("tools/list") {
		t.Error("IsListChanged too wide")
	}
}

// scripted is a legacy server whose notification stream each test
// scripts: stream is called for each GET with the attempt number.
type scripted struct {
	t            *testing.T
	caps         string
	inits        atomic.Int32
	gets         atomic.Int32
	mu           sync.Mutex
	lastEventIDs []string
	posted       []string // bodies of posted responses
	stream       func(n int, w http.ResponseWriter, r *http.Request)
}

func (s *scripted) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		n := int(s.gets.Add(1))
		s.mu.Lock()
		s.lastEventIDs = append(s.lastEventIDs, r.Header.Get("Last-Event-ID"))
		s.mu.Unlock()
		if r.Header.Get(HeaderSessionID) != "sess-1" || r.Header.Get("Authorization") != "Bearer alice" ||
			r.Header.Get(HeaderProtocolVersion) != Version251125 || r.Header.Get("Accept") != "text/event-stream" {
			http.Error(w, "bad stream request", http.StatusTeapot)
			return
		}
		s.stream(n, w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &msg)
	if r.Header.Get(HeaderProtocolVersion) == VersionModern {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch msg.Method {
	case MethodInitialize:
		s.inits.Add(1)
		w.Header().Set(HeaderSessionID, "sess-1")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":%s,"serverInfo":{"name":"s","version":"1"}}}`,
			msg.ID, Version251125, s.caps)
	case MethodInitialized:
		w.WriteHeader(http.StatusAccepted)
	case MethodToolsList:
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}`, msg.ID)
	case "":
		s.mu.Lock()
		s.posted = append(s.posted, string(body))
		s.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}
}

func (s *scripted) postedBodies() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.posted...)
}

func (s *scripted) eventIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lastEventIDs...)
}

const allCaps = `{"tools":{"listChanged":true},"prompts":{"listChanged":true},"resources":{"listChanged":true}}`

func startScripted(t *testing.T, caps string, stream func(n int, w http.ResponseWriter, r *http.Request), mut ...func(*ClientConfig)) (*scripted, *Client, *notes) {
	t.Helper()
	s := &scripted{t: t, caps: caps, stream: stream}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	n := newNotes()
	c := clientFor(ts.URL, append([]func(*ClientConfig){func(cc *ClientConfig) {
		cc.OnListChanged = n.add
		cc.ListenMinBackoff = 5 * time.Millisecond
		cc.ListenMaxBackoff = 20 * time.Millisecond
	}}, mut...)...)
	t.Cleanup(func() { c.Close() })
	if _, err := c.ListTools(ctxFor(t, 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	return s, c, n
}

func sse(w http.ResponseWriter, lines ...string) {
	for _, l := range lines {
		io.WriteString(w, l+"\n")
	}
	w.(http.Flusher).Flush()
}

func open(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
}

// A dropped stream is opened again with Last-Event-ID, and every promised
// list is taken as changed, since announcements in between were lost.
func TestListenerReconnectsAndResyncs(t *testing.T) {
	s, _, n := startScripted(t, `{"tools":{"listChanged":true},"prompts":{"listChanged":true}}`, func(k int, w http.ResponseWriter, r *http.Request) {
		open(w)
		switch k {
		case 1:
			sse(w, ": hello", "id: ev-7", "event: message",
				`data: {"jsonrpc":"2.0",`,
				`data:  "method":"notifications/tools/list_changed"}`, "",
				// A broken event and another notification are skipped.
				"data: {not json", "", `data: {"jsonrpc":"2.0","method":"notifications/progress"}`, "",
				// An id that cannot be a header is not remembered.
				"id: bad\x01id", `data: {"jsonrpc":"2.0","method":"notifications/resources/list_changed"}`, "")
			// The stream ends.
		default:
			<-r.Context().Done()
		}
	})
	n.expect(t, MethodToolsListChanged, MethodResourcesListChanged)
	// Reconnection: only the promised lists are resynced.
	n.expect(t, MethodToolsListChanged, MethodPromptsListChanged)
	n.quiet(t, 50*time.Millisecond)
	if ids := s.eventIDs(); len(ids) != 2 || ids[0] != "" || ids[1] != "ev-7" {
		t.Fatalf("Last-Event-ID per attempt: %q", ids)
	}
}

// Failing attempts back off, doubling to ListenMaxBackoff, and nothing
// is resynced until a stream is open again.
func TestListenerBacksOff(t *testing.T) {
	var times []time.Time
	var mu sync.Mutex
	s, _, n := startScripted(t, allCaps, func(k int, w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		switch {
		case k == 1:
			open(w) // opens, then drops
		case k < 6:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case k == 6:
			// 200 but not an event stream.
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "{}")
		default:
			open(w)
			<-r.Context().Done()
		}
	}, func(cc *ClientConfig) {
		cc.ListenMinBackoff = 10 * time.Millisecond
		cc.ListenMaxBackoff = 40 * time.Millisecond
	})
	n.expect(t, ListChangedMethods...) // the one reconnection that worked
	n.quiet(t, 50*time.Millisecond)
	if got := s.gets.Load(); got != 7 {
		t.Fatalf("%d attempts", got)
	}
	mu.Lock()
	defer mu.Unlock()
	// Waits: 10, 20, 40, 40, 40, 40 ms.
	for i, want := range []time.Duration{10, 20, 40, 40, 40, 40} {
		if gap := times[i+1].Sub(times[i]); gap < want*time.Millisecond {
			t.Errorf("wait %d: %s, want at least %dms", i+1, gap, want)
		}
	}
}

// A stream that stays silent for ListenIdle is dead: it is opened again.
func TestListenerIdleTimeout(t *testing.T) {
	s, _, n := startScripted(t, allCaps, func(k int, w http.ResponseWriter, r *http.Request) {
		open(w)
		if k > 1 {
			// Comments keep the second stream alive.
			for {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(10 * time.Millisecond):
					sse(w, ": ping")
				}
			}
		}
		<-r.Context().Done()
	}, func(cc *ClientConfig) { cc.ListenIdle = 60 * time.Millisecond })
	n.expect(t, ListChangedMethods...)
	n.quiet(t, 200*time.Millisecond)
	if got := s.gets.Load(); got != 2 {
		t.Fatalf("%d attempts", got)
	}
}

// An event over MaxResponseBytes drops the stream; the next one works.
func TestListenerEventLimit(t *testing.T) {
	_, _, n := startScripted(t, allCaps, func(k int, w http.ResponseWriter, r *http.Request) {
		open(w)
		switch k {
		case 1:
			sse(w, "data: "+strings.Repeat("x", 600), "data: "+strings.Repeat("x", 600), "",
				`data: {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`, "")
		case 2:
			sse(w, "data: "+strings.Repeat("y", 5000), "")
		default:
			sse(w, `data: {"jsonrpc":"2.0","method":"notifications/prompts/list_changed"}`, "")
			<-r.Context().Done()
		}
	}, func(cc *ClientConfig) { cc.MaxResponseBytes = 1000 })
	// Neither oversized stream delivered its notification; each
	// reconnection resyncs, then the third stream's notification arrives.
	n.expect(t, ListChangedMethods...)
	n.expect(t, ListChangedMethods...)
	n.expect(t, MethodPromptsListChanged)
}

// 405 means the server keeps no stream; 404 at once means the same for
// this session. Neither is retried nor resyncs, and the session stays.
func TestListenerRefused(t *testing.T) {
	for _, code := range []int{http.StatusMethodNotAllowed, http.StatusNotFound} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			s, c, n := startScripted(t, allCaps, func(k int, w http.ResponseWriter, r *http.Request) {
				http.Error(w, "no", code)
			})
			waitFor(t, "listening to end", func() bool { return !c.Listening() })
			n.quiet(t, 50*time.Millisecond)
			if _, err := c.ListTools(ctxFor(t, 5*time.Second)); err != nil {
				t.Fatal(err)
			}
			if s.gets.Load() != 1 || s.inits.Load() != 1 {
				t.Fatalf("%d attempts, %d handshakes", s.gets.Load(), s.inits.Load())
			}
		})
	}
}

// 404 after a stream was open: the session expired. It is forgotten, so
// the next call starts a new one with its own stream, and every list is
// taken as changed.
func TestListenerSessionGone(t *testing.T) {
	s, c, n := startScripted(t, `{"tools":{"listChanged":true}}`, func(k int, w http.ResponseWriter, r *http.Request) {
		switch k {
		case 1:
			open(w)
		case 2:
			http.Error(w, "gone", http.StatusNotFound)
		default:
			open(w)
			<-r.Context().Done()
		}
	})
	// The stream drops, and opening it again finds the session gone.
	n.expect(t, ListChangedMethods...)
	waitFor(t, "listening to end", func() bool { return !c.Listening() })
	if _, err := c.ListTools(ctxFor(t, 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if s.inits.Load() != 2 {
		t.Fatalf("%d handshakes", s.inits.Load())
	}
	waitFor(t, "a new stream", func() bool { return s.gets.Load() == 3 && c.Listening() })
}

// A ping on the stream is answered, and any other request refused, by POST
// in the session.
func TestListenerAnswersRequests(t *testing.T) {
	s, _, _ := startScripted(t, allCaps, func(k int, w http.ResponseWriter, r *http.Request) {
		open(w)
		if k == 1 {
			sse(w, `data: {"jsonrpc":"2.0","id":"p1","method":"ping"}`, "",
				`data: {"jsonrpc":"2.0","id":"p2","method":"roots/list"}`, "")
		}
		<-r.Context().Done()
	})
	waitFor(t, "the answers", func() bool { return len(s.postedBodies()) == 2 })
	got := strings.Join(sorted(s.postedBodies()), "\n")
	if !strings.Contains(got, `{"jsonrpc":"2.0","id":"p1","result":{}}`) || !strings.Contains(got, `"id":"p2","error":{"code":-32601`) {
		t.Fatalf("answers:\n%s", got)
	}
}

// A notification inside the event stream that answers a request reaches
// OnListChanged, in either era.
func TestInlineListChanged(t *testing.T) {
	for _, modern := range []bool{true, false} {
		t.Run(fmt.Sprint("modern=", modern), func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var msg struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				_ = json.NewDecoder(r.Body).Decode(&msg)
				pv := r.Header.Get(HeaderProtocolVersion)
				switch {
				case pv == VersionModern && !modern:
					http.Error(w, "bad request", http.StatusBadRequest)
				case msg.Method == MethodInitialize:
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%q,"capabilities":{}}}`, msg.ID, Version251125)
				case msg.ID == nil:
					w.WriteHeader(http.StatusAccepted)
				default:
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n"+
						"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"+
						"data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[]}}\n\n", msg.ID)
				}
			}))
			t.Cleanup(ts.Close)
			n := newNotes()
			c := clientFor(ts.URL, func(cc *ClientConfig) { cc.OnListChanged = n.add })
			t.Cleanup(func() { c.Close() })
			if _, err := c.ListTools(ctxFor(t, 5*time.Second)); err != nil {
				t.Fatal(err)
			}
			n.expect(t, MethodToolsListChanged)
			n.quiet(t, 20*time.Millisecond)
			if c.Listening() {
				t.Fatal("listening without a promise")
			}
		})
	}
}

// The server side of the stream: who may open one, keep-alives, the end
// of the session, and CloseStreams.
func TestServerStreams(t *testing.T) {
	h := &testHandler{}
	srv := NewServer(ServerConfig{Info: Implementation{Name: "up", Version: "1"}, Handler: h, ListChanged: true,
		StreamKeepAlive: 20 * time.Millisecond})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	initialize := func() string {
		req, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
		req.Header.Set("Authorization", "Bearer alice")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(body), `"tools":{"listChanged":true}`) {
			t.Fatalf("capabilities: %s", body)
		}
		return resp.Header.Get(HeaderSessionID)
	}
	get := func(ctx context.Context, h map[string]string) *http.Response {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
		req.Header.Set("Accept", "text/event-stream")
		for k, v := range h {
			if v == "" {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	sess := initialize()
	alice := map[string]string{"Authorization": "Bearer alice", HeaderSessionID: sess}
	for name, tc := range map[string]struct {
		h    map[string]string
		code int
	}{
		"no credential": {map[string]string{HeaderSessionID: sess}, 401},
		"no session":    {map[string]string{"Authorization": "Bearer alice"}, 400},
		"other owner":   {map[string]string{"Authorization": "Bearer bob", HeaderSessionID: sess}, 404},
		"unknown":       {map[string]string{"Authorization": "Bearer alice", HeaderSessionID: "nope"}, 404},
		"no accept":     {map[string]string{"Authorization": "Bearer alice", HeaderSessionID: sess, "Accept": ""}, 406},
		"json only":     {map[string]string{"Authorization": "Bearer alice", HeaderSessionID: sess, "Accept": "application/json"}, 406},
		"version":       {map[string]string{"Authorization": "Bearer alice", HeaderSessionID: sess, HeaderProtocolVersion: Version251125}, 400},
	} {
		resp := get(context.Background(), tc.h)
		resp.Body.Close()
		if resp.StatusCode != tc.code {
			t.Errorf("%s: HTTP %d, want %d", name, resp.StatusCode, tc.code)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp := get(ctx, map[string]string{"Authorization": "Bearer alice", HeaderSessionID: sess, HeaderProtocolVersion: "2025-06-18", "Accept": "text/*"})
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream: HTTP %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	lines := make(chan string, 100)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	readUntil := func(want string) []string {
		var seen []string
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("stream ended before %q; saw %q", want, seen)
				}
				seen = append(seen, l)
				if l == want {
					return seen
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("no %q; saw %q", want, seen)
			}
		}
	}
	readUntil(": stream open")
	// A second stream for the session is refused.
	if r2 := get(context.Background(), alice); r2.StatusCode != http.StatusConflict {
		t.Fatalf("second stream: HTTP %d", r2.StatusCode)
	} else {
		r2.Body.Close()
	}
	readUntil(": keep-alive")
	// A burst is sent once per list, each with an id.
	for range 20 {
		srv.NotifyListChanged(MethodToolsListChanged)
	}
	srv.NotifyListChanged(MethodResourcesListChanged)
	seen := readUntil(`data: {"jsonrpc":"2.0","method":"notifications/resources/list_changed"}`)
	if n := strings.Count(strings.Join(seen, "\n"), "tools/list_changed"); n < 1 || n > 2 {
		t.Fatalf("burst sent %d times: %q", n, seen)
	}
	if !strings.HasPrefix(seen[len(seen)-3], "id: ") || seen[len(seen)-2] != "event: message" {
		t.Fatalf("event: %q", seen)
	}
	// Deleting the session ends its stream at the next keep-alive.
	req, _ := http.NewRequest(http.MethodDelete, ts.URL, nil)
	req.Header.Set("Authorization", "Bearer alice")
	req.Header.Set(HeaderSessionID, sess)
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != 204 {
		t.Fatalf("delete: %v", err)
	}
	for range lines {
	}
	waitFor(t, "the stream to go", func() bool { return srv.StreamCount() == 0 })

	// CloseStreams ends open streams and refuses new ones.
	sess = initialize()
	alice[HeaderSessionID] = sess
	r3 := get(context.Background(), alice)
	waitFor(t, "a stream", func() bool { return srv.StreamCount() == 1 })
	srv.CloseStreams()
	io.Copy(io.Discard, r3.Body)
	r3.Body.Close()
	if r4 := get(context.Background(), alice); r4.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("after CloseStreams: HTTP %d", r4.StatusCode)
	}
}

// Without ListChanged, GET stays refused with 405, before authentication,
// and nothing is promised.
func TestServerWithoutStreams(t *testing.T) {
	srv := NewServer(ServerConfig{Info: Implementation{Name: "up", Version: "1"}, Handler: &testHandler{}})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	resp, err := http.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 405 || resp.Header.Get("Allow") != "POST, DELETE" {
		t.Fatalf("GET: HTTP %d", resp.StatusCode)
	}
	srv.NotifyListChanged(MethodToolsListChanged) // nothing to do
	if srv.StreamCount() != 0 {
		t.Fatal("streams")
	}
}

// A stdio process's list change notifications reach OnListChanged, and a
// process started after another counts as a change to every list.
func TestStdioListChanged(t *testing.T) {
	n := newNotes()
	sc := &StdioConfig{Command: testExe(t), Env: []string{"STDIO_FAKE=ok", raceExit},
		MinBackoff: 10 * time.Millisecond, MaxBackoff: 20 * time.Millisecond, StopTimeout: 500 * time.Millisecond}
	c := NewClient(ClientConfig{Stdio: sc, Info: Implementation{Name: "toolgate", Version: "test"}, OnListChanged: n.add})
	t.Cleanup(func() { c.Close() })
	if got := mustText(t, c, "announce", nil); got != "announced" {
		t.Fatal(got)
	}
	n.expect(t, MethodToolsListChanged) // the first start is no change
	n.quiet(t, 20*time.Millisecond)
	if _, err := callText(t, c, ctxFor(t, 5*time.Second), "exit", nil); err == nil {
		t.Fatal("exit answered")
	}
	n.quiet(t, 20*time.Millisecond) // nothing until a new process runs
	mustText(t, c, "echo", map[string]any{"text": "x"})
	n.expect(t, ListChangedMethods...)
	n.quiet(t, 20*time.Millisecond)
}
