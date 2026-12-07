package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// stdioTestHandler is resHandler for stdio clients, which carry no
// credentials, with two more tools: wait (returns only when its context
// ends, and counts that) and the echo tool of testHandler.
type stdioTestHandler struct {
	resHandler
	waiting   chan struct{} // gets a value when wait starts
	cancelled atomic.Int64
}

func newStdioTestHandler() *stdioTestHandler {
	return &stdioTestHandler{waiting: make(chan struct{}, 8)}
}

func (h *stdioTestHandler) Authenticate(r *http.Request) (any, string, error) {
	if !FromStdio(r) {
		return nil, "", NewError(http.StatusUnauthorized, CodeUnauthenticated, "stdio only")
	}
	return "local-principal", "local", nil
}

func (h *stdioTestHandler) CallTool(ctx context.Context, c *Caller, name string, args map[string]any) (map[string]any, error) {
	if name == "wait" {
		h.waiting <- struct{}{}
		<-ctx.Done()
		h.cancelled.Add(1)
		return nil, ctx.Err()
	}
	return h.resHandler.CallTool(ctx, c, name, args)
}

// serveStdioServer is the "server" mode of the stdio fake: this package's
// Server on the process's standard input and output.
func serveStdioServer() int {
	srv := NewServer(ServerConfig{Info: Implementation{Name: "stdio-server", Version: "1"}, Handler: newStdioTestHandler(), ListChanged: true})
	if err := srv.ServeStdio(context.Background(), os.Stdin, os.Stdout); err != nil {
		return 1
	}
	return 0
}

// stdioPipe drives ServeStdio over pipes.
type stdioPipe struct {
	t     *testing.T
	srv   *Server
	h     *stdioTestHandler
	in    *io.PipeWriter
	lines chan map[string]any
	raw   chan string
	done  chan error
	stop  context.CancelFunc
}

func newStdioPipe(t *testing.T, cfg ServerConfig) *stdioPipe {
	t.Helper()
	h := newStdioTestHandler()
	cfg.Handler = h
	cfg.Info = Implementation{Name: "stdio-server", Version: "1"}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = 4096
	}
	srv := NewServer(cfg)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	p := &stdioPipe{t: t, srv: srv, h: h, in: inW, lines: make(chan map[string]any, 64), raw: make(chan string, 64),
		done: make(chan error, 1), stop: cancel}
	go func() { p.done <- srv.ServeStdio(ctx, inR, outW); outW.Close() }()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				p.raw <- "not JSON: " + sc.Text()
				continue
			}
			p.raw <- sc.Text()
			p.lines <- m
		}
		close(p.lines)
	}()
	t.Cleanup(func() {
		cancel()
		inW.Close()
		io.Copy(io.Discard, outR) //nolint:errcheck
	})
	return p
}

func (p *stdioPipe) send(line string) {
	p.t.Helper()
	if _, err := io.WriteString(p.in, line+"\n"); err != nil {
		p.t.Fatalf("write: %v", err)
	}
}

func (p *stdioPipe) next() map[string]any {
	p.t.Helper()
	select {
	case m, ok := <-p.lines:
		if !ok {
			p.t.Fatal("output ended")
		}
		<-p.raw
		return m
	case <-time.After(5 * time.Second):
		p.t.Fatal("no message within 5s")
	}
	return nil
}

func (p *stdioPipe) initialize() {
	p.t.Helper()
	p.send(`{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	m := p.next()
	res, _ := m["result"].(map[string]any)
	if m["id"] != "init" || res["protocolVersion"] != "2025-06-18" {
		p.t.Fatalf("initialize: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
}

func lineCode(m map[string]any) float64 {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}

func TestServeStdioHandshakeAndMethods(t *testing.T) {
	p := newStdioPipe(t, ServerConfig{})
	// Before initialize there is no session, and no modern header to
	// stand in for one.
	p.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if m := p.next(); m["id"] != float64(1) || m["error"] == nil {
		t.Fatalf("tools/list before initialize: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	m := p.next()
	res, _ := m["result"].(map[string]any)
	caps, _ := res["capabilities"].(map[string]any)
	if res["protocolVersion"] != "2025-11-25" || caps["resources"] == nil || caps["tools"] == nil {
		t.Fatalf("initialize: %v", m)
	}
	if p.srv.SessionCount() != 1 {
		t.Fatalf("sessions = %d, want 1", p.srv.SessionCount())
	}
	// A notification, an answer to nothing and a blank line get no
	// answer: the next line out is the ping's.
	p.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	p.send(`{"jsonrpc":"2.0","id":99,"result":{}}`)
	p.send(``)
	p.send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if m := p.next(); m["id"] != float64(2) || m["result"] == nil {
		t.Fatalf("ping: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if m := p.next(); !strings.Contains(mustJSON(m), `"name":"echo"`) {
		t.Fatalf("tools/list: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`)
	if m := p.next(); !strings.Contains(mustJSON(m), `echo:{\"text\":\"hi\"}`) {
		t.Fatalf("tools/call: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"file:///a.txt"}}`)
	if m := p.next(); !strings.Contains(mustJSON(m), `"text":"hello"`) {
		t.Fatalf("resources/read: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"file:///nope"}}`)
	if m := p.next(); lineCode(m) != CodeResourceNotFound {
		t.Fatalf("resources/read of a missing URI: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","id":7,"method":"no/such"}`)
	if m := p.next(); lineCode(m) != -32601 {
		t.Fatalf("unknown method: %v", m)
	}
	// Broken lines are answered with a parse error and a null id, and the
	// next line is read as usual.
	p.send(`not json`)
	if m := p.next(); lineCode(m) != -32700 || m["id"] != nil {
		t.Fatalf("garbage: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","id":8,"method":"ping","params":{"pad":"` + strings.Repeat("x", 5000) + `"}}`)
	if m := p.next(); lineCode(m) != -32700 || !strings.Contains(mustJSON(m), "larger than 4096 bytes") {
		t.Fatalf("long line: %v", m)
	}
	p.send(`{"jsonrpc":"2.0","id":9,"method":"ping"}`)
	if m := p.next(); m["id"] != float64(9) || m["result"] == nil {
		t.Fatalf("ping after a long line: %v", m)
	}
	// The end of input ends the server, and its session with it.
	p.in.Close()
	select {
	case err := <-p.done:
		if err != nil {
			t.Fatalf("ServeStdio = %v, want nil at the end of input", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not return at the end of input")
	}
	if n := p.srv.SessionCount(); n != 0 {
		t.Fatalf("sessions after the end = %d, want 0", n)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Requests run concurrently: a slow one does not hold up the next, and
// notifications/cancelled ends the one it names.
func TestServeStdioConcurrentAndCancelled(t *testing.T) {
	p := newStdioPipe(t, ServerConfig{})
	p.initialize()
	p.send(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"wait","arguments":{}}}`)
	<-p.h.waiting
	p.send(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)
	if m := p.next(); m["id"] != float64(11) {
		t.Fatalf("first answer = %v, want the echo's (11)", m)
	}
	// A cancellation of something else changes nothing.
	p.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":12}}`)
	p.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId": 10, "reason":"user"}}`)
	m := p.next()
	if m["id"] != float64(10) || m["error"] == nil {
		t.Fatalf("cancelled call: %v", m)
	}
	if n := p.h.cancelled.Load(); n != 1 {
		t.Fatalf("cancelled = %d, want 1", n)
	}
}

// At most MaxStdioInFlight requests run at once; the next waits for one
// of them, and the server still ends with its context.
func TestServeStdioBoundsRequestsAndEndsWithContext(t *testing.T) {
	p := newStdioPipe(t, ServerConfig{})
	p.initialize()
	for i := range MaxStdioInFlight + 1 {
		p.send(`{"jsonrpc":"2.0","id":` + itoaTest(100+i) + `,"method":"tools/call","params":{"name":"wait","arguments":{}}}`)
	}
	for range MaxStdioInFlight {
		<-p.h.waiting
	}
	select {
	case <-p.h.waiting:
		t.Fatalf("more than %d requests run at once", MaxStdioInFlight)
	case <-time.After(100 * time.Millisecond):
	}
	p.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":100}}`)
	if m := p.next(); m["id"] != float64(100) {
		t.Fatalf("answer = %v, want 100's", m)
	}
	<-p.h.waiting // the one that waited for a slot
	p.stop()
	select {
	case err := <-p.done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeStdio = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not return when its context ended")
	}
	if n := p.h.cancelled.Load(); n != MaxStdioInFlight+1 {
		t.Fatalf("cancelled = %d, want %d: every request's context ends with the server's", n, MaxStdioInFlight+1)
	}
}

func itoaTest(n int) string { b, _ := json.Marshal(n); return string(b) }

// List change notifications are written to the output, once per burst,
// and only with ServerConfig.ListChanged.
func TestServeStdioListChanged(t *testing.T) {
	p := newStdioPipe(t, ServerConfig{ListChanged: true})
	p.initialize()
	if n := p.srv.StreamCount(); n != 1 {
		t.Fatalf("streams = %d, want 1 for the stdio client", n)
	}
	p.srv.NotifyListChanged(MethodResourcesListChanged)
	if m := p.next(); m["method"] != MethodResourcesListChanged || m["id"] != nil {
		t.Fatalf("notification: %v", m)
	}
	p.srv.CloseStreams()
	p.send(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if m := p.next(); m["id"] != float64(1) {
		t.Fatalf("ping after CloseStreams: %v", m)
	}

	q := newStdioPipe(t, ServerConfig{})
	q.initialize()
	q.srv.NotifyListChanged(MethodToolsListChanged)
	q.send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if m := q.next(); m["id"] != float64(2) {
		t.Fatalf("without ListChanged the next line = %v, want the ping's answer", m)
	}
}

// The session a stdio client opened does not idle out while the process
// runs, however quiet the client is.
func TestServeStdioSessionDoesNotIdleOut(t *testing.T) {
	p := newStdioPipe(t, ServerConfig{SessionIdle: 60 * time.Millisecond})
	p.initialize()
	time.Sleep(300 * time.Millisecond)
	p.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if m := p.next(); m["result"] == nil {
		t.Fatalf("tools/list after a quiet spell: %v", m)
	}
	// A second initialize replaces the session.
	p.initialize()
	if n := p.srv.SessionCount(); n != 1 {
		t.Fatalf("sessions after a second initialize = %d, want 1", n)
	}
}

// A Client with a stdio upstream speaks to ServeStdio: the handshake,
// every method, and a cancelled call.
func TestServeStdioWithClient(t *testing.T) {
	c, _ := newStdioClient(t, "server", 1<<20)
	ctx := ctxFor(t, 10*time.Second)
	tools, err := c.ListTools(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name != "echo" {
		t.Fatalf("ListTools = %v, %v", tools, err)
	}
	res, err := c.CallTool(ctx, "echo", map[string]any{"text": "over stdio"}, nil)
	if err != nil || !strings.Contains(mustJSON(res), "over stdio") {
		t.Fatalf("CallTool = %v, %v", res, err)
	}
	list, err := c.ListResources(ctx)
	if err != nil || len(list) != 1 || list[0].URI != "file:///a.txt" {
		t.Fatalf("ListResources = %v, %v", list, err)
	}
	read, err := c.ReadResource(ctx, "file:///a.txt")
	if err != nil || !strings.Contains(mustJSON(read), "hello") {
		t.Fatalf("ReadResource = %v, %v", read, err)
	}
	if _, err := c.ReadResource(ctx, "file:///missing"); err == nil {
		t.Fatal("ReadResource of a missing URI succeeded")
	}
	// The call's context ends at the client: the server is told, and the
	// next call is served as usual.
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := c.CallTool(short, "wait", map[string]any{}, nil); err == nil {
		t.Fatal("wait returned before its context ended")
	}
	if _, err := c.CallTool(ctx, "echo", map[string]any{"text": "again"}, nil); err != nil {
		t.Fatalf("CallTool after a cancelled call: %v", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// A write that fails ends the server with the write's error.
func TestServeStdioEndsOnAFailedWrite(t *testing.T) {
	srv := NewServer(ServerConfig{Info: Implementation{Name: "s", Version: "1"}, Handler: newStdioTestHandler()})
	inR, inW := io.Pipe()
	defer inW.Close()
	done := make(chan error, 1)
	go func() { done <- srv.ServeStdio(context.Background(), inR, failingWriter{}) }()
	io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n") //nolint:errcheck
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "broken pipe") {
			t.Fatalf("ServeStdio = %v, want the write's error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not end on a failed write")
	}
}
