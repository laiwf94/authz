package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The test binary doubles as a stdio MCP server: with STDIO_FAKE set it
// serves on its standard input and output instead of running tests.
func TestMain(m *testing.M) {
	if mode := os.Getenv("STDIO_FAKE"); mode != "" {
		os.Exit(runStdioFake(mode))
	}
	os.Exit(m.Run())
}

// runStdioFake is a small stdio MCP server. mode changes how it behaves:
//
//	ok         a well-behaved server
//	badinit    answers initialize with an unknown version
//	exit1      exits before reading anything
//	deaf       answers initialize, then never reads again
//	closeout   answers initialize, then closes its output and keeps running
//	stubborn   ignores the end of its input and SIGTERM
//	server     Server.ServeStdio with stdioTestHandler (stdioserver_test.go)
//
// Tools of the ok server: echo, env, pid, exit (exits without answering),
// hang (stops answering anything), slow (a notification, then the answer
// after 600 ms, without blocking other requests), cancelled (how many
// notifications/cancelled arrived), big (a result line of n bytes),
// garbage (a line that is not JSON), fail (a JSON-RPC error), ask (sends
// ping and sampling requests and returns the answers), stderr (writes n
// lines to standard error), child (starts a sleeping child that shares
// its output, and returns its pid), announce (a tools list change
// notification and a log message before the answer).
func runStdioFake(mode string) int {
	if mode == "server" { // this package's own Server, over stdio
		return serveStdioServer()
	}
	if mode == "exit1" {
		return 1
	}
	if mode == "sleep" {
		time.Sleep(time.Hour)
		return 0
	}
	if mode == "stubborn" {
		signal.Ignore(syscall.SIGTERM)
	}
	in := bufio.NewReader(os.Stdin)
	var wmu sync.Mutex
	write := func(v any) {
		b, _ := json.Marshal(v)
		wmu.Lock()
		os.Stdout.Write(append(b, '\n'))
		wmu.Unlock()
	}
	answers := make(chan map[string]any, 8)
	var cancelled atomic.Int64
	result := func(id any, r any) { write(map[string]any{"jsonrpc": "2.0", "id": id, "result": r}) }
	text := func(s string) map[string]any {
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}}
	}
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			if mode == "stubborn" {
				time.Sleep(time.Hour)
			}
			return 0
		}
		var msg struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
			Result any            `json:"result"`
			Error  any            `json:"error"`
		}
		if json.Unmarshal(line, &msg) != nil {
			return 2
		}
		if msg.Method == "" { // an answer to one of our requests
			answers <- map[string]any{"result": msg.Result, "error": msg.Error}
			continue
		}
		switch msg.Method {
		case "initialize":
			v := "2025-11-25"
			if mode == "badinit" {
				v = "1999-01-01"
			}
			result(msg.ID, map[string]any{"protocolVersion": v, "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "stdiofake", "version": "1"}})
			switch mode {
			case "deaf":
				time.Sleep(time.Hour)
			case "closeout":
				os.Stdout.Close()
				time.Sleep(time.Hour)
			}
		case "notifications/initialized":
		case "notifications/cancelled":
			cancelled.Add(1)
		case "tools/list":
			result(msg.ID, map[string]any{"tools": []any{map[string]any{"name": "echo", "inputSchema": map[string]any{"type": "object"}}}})
		case "resources/list":
			result(msg.ID, map[string]any{"resources": []any{map[string]any{"uri": "file:///r/a.txt", "name": "a"}}})
		case "tools/call":
			args, _ := msg.Params["arguments"].(map[string]any)
			n, _ := args["n"].(float64)
			switch msg.Params["name"] {
			case "echo":
				s, _ := args["text"].(string)
				result(msg.ID, text(s))
			case "env":
				env := os.Environ()
				result(msg.ID, text(strings.Join(env, "\n")))
			case "pid":
				result(msg.ID, text(strconv.Itoa(os.Getpid())))
			case "announce":
				write(map[string]any{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
				write(map[string]any{"jsonrpc": "2.0", "method": "notifications/message", "params": map[string]any{}})
				result(msg.ID, text("announced"))
			case "exit":
				return 3
			case "hang":
				time.Sleep(time.Hour)
			case "slow":
				write(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": map[string]any{"progress": 1}})
				go func(id any) {
					time.Sleep(600 * time.Millisecond)
					result(id, text("slow"))
				}(msg.ID)
			case "cancelled":
				result(msg.ID, text(strconv.FormatInt(cancelled.Load(), 10)))
			case "big":
				pad := int(n) - len(`{"jsonrpc":"2.0","id":,"result":{"p":""}}`) - len(fmt.Sprint(msg.ID))
				write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"p": strings.Repeat("x", pad)}})
			case "garbage":
				wmu.Lock()
				os.Stdout.WriteString("starting up...\n")
				wmu.Unlock()
			case "fail":
				write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": map[string]any{"code": -32000, "message": "it broke"}})
			case "orphan":
				write(map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32700, "message": "parse error"}})
				write(map[string]any{"jsonrpc": "2.0", "id": 999999, "result": map[string]any{}})
				result(msg.ID, text("after"))
			case "ask":
				go func(id any) {
					write(map[string]any{"jsonrpc": "2.0", "id": "s1", "method": "ping"})
					a := <-answers
					write(map[string]any{"jsonrpc": "2.0", "id": "s2", "method": "sampling/createMessage", "params": map[string]any{}})
					b := <-answers
					out, _ := json.Marshal([]any{a, b})
					result(id, text(string(out)))
				}(msg.ID)
			case "stderr":
				for i := 0; i < int(n); i++ {
					fmt.Fprintf(os.Stderr, "line %d %s\n", i, strings.Repeat("e", 2000*(i%2)))
				}
				result(msg.ID, text("done"))
			case "child":
				exe, _ := os.Executable()
				c := exec.Command(exe)
				c.Env = []string{"STDIO_FAKE=sleep", raceExit}
				c.Stdout = os.Stdout
				if err := c.Start(); err != nil {
					result(msg.ID, text(err.Error()))
					continue
				}
				result(msg.ID, text(strconv.Itoa(c.Process.Pid)))
			}
		default:
			if msg.ID != nil {
				write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": map[string]any{"code": -32601, "message": "no"}})
			}
		}
	}
}

// logSink collects log records.
type logSink struct {
	mu   sync.Mutex
	recs []string
}

func (s *logSink) Enabled(context.Context, slog.Level) bool { return true }
func (s *logSink) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool { fmt.Fprintf(&b, " %s=%v", a.Key, a.Value); return true })
	s.mu.Lock()
	s.recs = append(s.recs, b.String())
	s.mu.Unlock()
	return nil
}
func (s *logSink) WithAttrs([]slog.Attr) slog.Handler { return s }
func (s *logSink) WithGroup(string) slog.Handler      { return s }
func (s *logSink) count(prefix string) (n int, last string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if strings.HasPrefix(r, prefix) {
			n++
			last = r
		}
	}
	return n, last
}

// raceExit stops a race-enabled child from sleeping a second on exit.
const raceExit = "GORACE=atexit_sleep_ms=0"

func testExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

type stdioOpt func(*StdioConfig)

func newStdioClient(t *testing.T, mode string, limit int64, opts ...stdioOpt) (*Client, *logSink) {
	t.Helper()
	sink := &logSink{}
	sc := &StdioConfig{Command: testExe(t), Env: []string{"STDIO_FAKE=" + mode, "ALLOWED=yes", raceExit},
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 80 * time.Millisecond, StopTimeout: 500 * time.Millisecond,
		Log: slog.New(sink)}
	for _, o := range opts {
		o(sc)
	}
	c := NewClient(ClientConfig{Stdio: sc, MaxResponseBytes: limit, Info: Implementation{Name: "toolgate", Version: "test"}})
	t.Cleanup(func() { c.Close() })
	if !c.Stdio() {
		t.Fatal("Stdio() = false")
	}
	return c, sink
}

func ctxFor(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func callText(t *testing.T, c *Client, ctx context.Context, tool string, args map[string]any) (string, error) {
	t.Helper()
	res, err := c.CallTool(ctx, tool, args, nil)
	if err != nil {
		return "", err
	}
	content, _ := res["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("result %v", res)
	}
	s, _ := content[0].(map[string]any)["text"].(string)
	return s, nil
}

func mustText(t *testing.T, c *Client, tool string, args map[string]any) string {
	t.Helper()
	s, err := callText(t, c, ctxFor(t, 10*time.Second), tool, args)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return s
}

func TestStdioMethods(t *testing.T) {
	t.Setenv("STDIO_SECRET", "must not reach the child")
	c, sink := newStdioClient(t, "ok", 1<<20)
	tools, err := c.ListTools(ctxFor(t, 10*time.Second))
	if err != nil || len(tools) != 1 || tools[0].Name != "echo" {
		t.Fatalf("tools %v, %v", tools, err)
	}
	if got := mustText(t, c, "echo", map[string]any{"text": "line one\nline two"}); got != "line one\nline two" {
		t.Fatalf("echo %q", got)
	}
	res, err := c.ListResources(ctxFor(t, 10*time.Second))
	if err != nil || len(res) != 1 || res[0].URI != "file:///r/a.txt" {
		t.Fatalf("resources %v, %v", res, err)
	}
	// Methods it does not serve come back as errors; prompts treat that as
	// an empty list.
	if ps, err := c.ListPrompts(ctxFor(t, 10*time.Second)); err != nil || len(ps) != 0 {
		t.Fatalf("prompts %v, %v", ps, err)
	}
	// The environment is exactly the configured one.
	env := strings.Split(mustText(t, c, "env", nil), "\n")
	if strings.Join(env, ",") != "STDIO_FAKE=ok,ALLOWED=yes,"+raceExit {
		t.Fatalf("child environment %q", env)
	}
	_, err = callText(t, c, ctxFor(t, 10*time.Second), "fail", nil)
	var re *RPCError
	if !errors.As(err, &re) || re.Err.Code != -32000 || re.Err.Message != "it broke" {
		t.Fatalf("fail: %v", err)
	}
	// An error without an id, and an answer to no request, are dropped.
	if got := mustText(t, c, "orphan", nil); got != "after" {
		t.Fatalf("orphan %q", got)
	}
	if n, _ := sink.count("stdio upstream sent an error without an id"); n != 1 {
		t.Fatalf("orphan error logged %d times", n)
	}
	if n, _ := sink.count("stdio upstream started"); n != 1 {
		t.Fatalf("started %d times", n)
	}
	if c.stdio.running() == 0 {
		t.Fatal("no process running")
	}
}

func TestStdioConcurrentCalls(t *testing.T) {
	c, _ := newStdioClient(t, "ok", 1<<20)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			want := fmt.Sprintf("call %d", i)
			got, err := callText(t, c, ctxFor(t, 20*time.Second), "echo", map[string]any{"text": want})
			if err != nil || got != want {
				errs <- fmt.Errorf("%q, %v", got, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n, _ := c.stdio.sinkStarts(); n != 1 {
		t.Fatalf("%d processes started for concurrent first calls", n)
	}
}

// sinkStarts counts started processes, for tests.
func (t *stdioTransport) sinkStarts() (int, string) {
	return t.log.Handler().(*logSink).count("stdio upstream started")
}

func TestStdioRestartsWithBackoff(t *testing.T) {
	var exits atomic.Int64
	c, sink := newStdioClient(t, "ok", 1<<20, func(sc *StdioConfig) {
		sc.MinBackoff, sc.MaxBackoff = 300*time.Millisecond, time.Second
		sc.OnExit = func(error) { exits.Add(1) }
	})
	pid1 := mustText(t, c, "pid", nil)
	_, err := callText(t, c, ctxFor(t, 10*time.Second), "exit", nil)
	if !errors.Is(err, ErrUpstreamExited) || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("exit: %v", err)
	}
	// Inside the backoff, a call whose deadline comes first fails at once.
	start := time.Now()
	_, err = callText(t, c, ctxFor(t, 50*time.Millisecond), "pid", nil)
	if !errors.Is(err, ErrUpstreamRestarting) || time.Since(start) > 40*time.Millisecond {
		t.Fatalf("inside the backoff: %v after %s", err, time.Since(start))
	}
	// One with time to spare waits for it, and gets a new process.
	pid2 := mustText(t, c, "pid", nil)
	if pid2 == pid1 || time.Since(start) < 200*time.Millisecond {
		t.Fatalf("restart: pid %s then %s, after %s", pid1, pid2, time.Since(start))
	}
	if exits.Load() != 1 {
		t.Fatalf("OnExit called %d times", exits.Load())
	}
	if n, last := sink.count("stdio upstream ended"); n != 1 || !strings.Contains(last, "exit status 3") {
		t.Fatalf("ended logged %d times: %s", n, last)
	}
	// A call cancelled while it waits out the backoff says so.
	if _, err := callText(t, c, ctxFor(t, 10*time.Second), "exit", nil); !errors.Is(err, ErrUpstreamExited) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if _, err := c.CallTool(ctx, "pid", nil, nil); !errors.Is(err, ErrUpstreamRestarting) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled in the backoff: %v", err)
	}
}

func TestStdioBackoffSchedule(t *testing.T) {
	tr := newStdioTransport(StdioConfig{MinBackoff: 100 * time.Millisecond, MaxBackoff: time.Second, StableAfter: time.Minute}, Implementation{}, 1024, new(atomic.Int64))
	var got []time.Duration
	for n := 1; n <= 6; n++ {
		got = append(got, tr.backoff(n))
	}
	want := []time.Duration{100, 200, 400, 800, 1000, 1000}
	for i := range want {
		if got[i] != want[i]*time.Millisecond {
			t.Fatalf("backoff %v", got)
		}
	}
	// A process that stayed up for StableAfter starts the count again.
	now := time.Unix(1000, 0)
	tr.failures = 4
	tr.reap(&stdioProc{started: now, diedAt: now.Add(2 * time.Minute)})
	if tr.failures != 1 || !tr.nextStart.Equal(now.Add(2*time.Minute+100*time.Millisecond)) {
		t.Fatalf("after a stable run: failures %d, next %v", tr.failures, tr.nextStart)
	}
	tr.reap(&stdioProc{started: now, diedAt: now.Add(time.Second)})
	if tr.failures != 2 || !tr.nextStart.Equal(now.Add(time.Second+200*time.Millisecond)) {
		t.Fatalf("after an early end: failures %d, next %v", tr.failures, tr.nextStart)
	}
	// Defaults.
	d := newStdioTransport(StdioConfig{}, Implementation{}, 1024, new(atomic.Int64))
	if d.cfg.MinBackoff != DefaultStdioMinBackoff || d.cfg.MaxBackoff != DefaultStdioMaxBackoff ||
		d.cfg.StableAfter != DefaultStdioStableAfter || d.cfg.StopTimeout != DefaultStdioStopTimeout {
		t.Fatalf("defaults %+v", d.cfg)
	}
	if e := newStdioTransport(StdioConfig{MinBackoff: time.Hour}, Implementation{}, 1024, new(atomic.Int64)); e.cfg.MaxBackoff != time.Hour {
		t.Fatalf("max below min: %v", e.cfg.MaxBackoff)
	}
}

func TestStdioHungProcessIsKilled(t *testing.T) {
	c, _ := newStdioClient(t, "ok", 1<<20)
	pid := mustText(t, c, "pid", nil)
	start := time.Now()
	_, err := callText(t, c, ctxFor(t, 300*time.Millisecond), "hang", nil)
	if !IsTimeout(err) {
		t.Fatalf("hang: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the call took %s", d)
	}
	waitGone(t, pid)
	// The next call restarts it.
	if got := mustText(t, c, "pid", nil); got == pid {
		t.Fatal("same process after the kill")
	}
}

func TestStdioSlowCallIsCancelledNotKilled(t *testing.T) {
	c, _ := newStdioClient(t, "ok", 1<<20)
	pid := mustText(t, c, "pid", nil)
	_, err := callText(t, c, ctxFor(t, 300*time.Millisecond), "slow", nil)
	if !IsTimeout(err) {
		t.Fatalf("slow: %v", err)
	}
	// It wrote a notification, so it is alive: the request is cancelled,
	// and its late answer is dropped.
	time.Sleep(500 * time.Millisecond)
	if got := mustText(t, c, "pid", nil); got != pid {
		t.Fatalf("process replaced: %s then %s", pid, got)
	}
	if got := mustText(t, c, "cancelled", nil); got != "1" {
		t.Fatalf("cancellations received: %s", got)
	}
}

func TestStdioMessageLimit(t *testing.T) {
	c, _ := newStdioClient(t, "ok", 4096)
	res, err := c.CallTool(ctxFor(t, 10*time.Second), "big", map[string]any{"n": 4096}, nil)
	if p, _ := res["p"].(string); err != nil || len(p) < 4000 {
		t.Fatalf("a line of exactly the limit: %v", err)
	}
	pid := c.stdio.running()
	_, err = c.CallTool(ctxFor(t, 10*time.Second), "big", map[string]any{"n": 4097}, nil)
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
	waitGone(t, strconv.Itoa(pid))
}

func TestReadLine(t *testing.T) {
	for _, tc := range []struct {
		in    string
		limit int64
		want  string
		err   error
	}{
		{"abcd\n", 4, "abcd\n", nil},
		{"abcde\n", 4, "", ErrResponseTooLarge},
		{"abcd", 4, "abcd", io.EOF},
		{"abcde", 4, "", ErrResponseTooLarge},
		{strings.Repeat("y", 40) + "\nz", 40, strings.Repeat("y", 40) + "\n", nil},
		{strings.Repeat("y", 41) + "\n", 40, "", ErrResponseTooLarge},
		{"", 4, "", io.EOF},
	} {
		br := bufio.NewReaderSize(strings.NewReader(tc.in), 16)
		got, err := readLine(br, tc.limit, nil)
		if string(got) != tc.want || !errors.Is(err, tc.err) && err != tc.err {
			t.Errorf("readLine(%q, %d) = %q, %v; want %q, %v", tc.in, tc.limit, got, err, tc.want, tc.err)
		}
	}
}

func TestStdioProtocolViolations(t *testing.T) {
	c, _ := newStdioClient(t, "ok", 1<<20)
	_, err := c.CallTool(ctxFor(t, 10*time.Second), "garbage", nil, nil)
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "not a JSON-RPC message") {
		t.Fatalf("garbage: %v", err)
	}
	if _, err := c.CallTool(ctxFor(t, 10*time.Second), "pid", nil, nil); err != nil {
		t.Fatalf("after a restart: %v", err)
	}
}

func TestStdioServerRequests(t *testing.T) {
	c, _ := newStdioClient(t, "ok", 1<<20)
	got := mustText(t, c, "ask", nil)
	var answers []map[string]any
	if err := json.Unmarshal([]byte(got), &answers); err != nil || len(answers) != 2 {
		t.Fatalf("answers %s: %v", got, err)
	}
	if r, ok := answers[0]["result"].(map[string]any); !ok || len(r) != 0 || answers[0]["error"] != nil {
		t.Fatalf("ping answer %v", answers[0])
	}
	if e, ok := answers[1]["error"].(map[string]any); !ok || e["code"] != float64(-32601) {
		t.Fatalf("sampling answer %v", answers[1])
	}
}

func TestStdioStartFailures(t *testing.T) {
	for _, tc := range []struct {
		name, mode, command string
		want                string
	}{
		{"missing command", "ok", "/nonexistent/server", "starting /nonexistent/server"},
		{"exits at once", "exit1", "", "exit status 1"},
		{"unknown version", "badinit", "", `unsupported version "1999-01-01"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, sink := newStdioClient(t, tc.mode, 1<<20, func(sc *StdioConfig) {
				if tc.command != "" {
					sc.Command = tc.command
				}
			})
			_, err := c.ListTools(ctxFor(t, 10*time.Second))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if n, _ := sink.count("stdio upstream did not start"); n != 1 {
				t.Fatalf("logged %d times", n)
			}
			if c.stdio.failures != 1 || c.stdio.running() != 0 {
				t.Fatalf("failures %d, running %d", c.stdio.failures, c.stdio.running())
			}
		})
	}
}

func TestStdioStartTimesOut(t *testing.T) {
	// A process that never answers initialize is killed when the first
	// call's deadline passes.
	c, _ := newStdioClient(t, "ok", 1<<20, func(sc *StdioConfig) { sc.Env = []string{"STDIO_FAKE=sleep", raceExit} })
	_, err := c.ListTools(ctxFor(t, 300*time.Millisecond))
	if !IsTimeout(err) || !strings.Contains(err.Error(), "initializing") {
		t.Fatalf("got %v", err)
	}
}

func TestStdioStartError(t *testing.T) {
	c, _ := newStdioClient(t, "ok", 1<<20)
	c.stdio.startCmd = func(*exec.Cmd) error { return errors.New("no processes left") }
	if _, err := c.ListTools(ctxFor(t, 10*time.Second)); err == nil || !strings.Contains(err.Error(), "no processes left") {
		t.Fatalf("got %v", err)
	}
}

func TestStdioStopsReadingInput(t *testing.T) {
	c, _ := newStdioClient(t, "deaf", 1<<20)
	// A request larger than the pipe's buffer cannot be written to a
	// process that stopped reading: the write gives up at the deadline.
	_, err := c.CallTool(ctxFor(t, 500*time.Millisecond), "echo", map[string]any{"text": strings.Repeat("a", 1<<20)}, nil)
	if !IsTimeout(err) {
		t.Fatalf("got %v", err)
	}
	if c.stdio.running() != 0 {
		t.Fatal("still running")
	}
}

func TestStdioClosedOutput(t *testing.T) {
	c, sink := newStdioClient(t, "closeout", 1<<20)
	_, err := c.ListTools(ctxFor(t, 10*time.Second))
	if !errors.Is(err, ErrUpstreamExited) {
		t.Fatalf("got %v", err)
	}
	if n, last := sink.count("stdio upstream ended"); n != 1 || !strings.Contains(last, "closed its output") {
		t.Fatalf("ended %d: %s", n, last)
	}
}

func TestStdioStderrIsLoggedWithinARate(t *testing.T) {
	c, sink := newStdioClient(t, "ok", 1<<20)
	mustText(t, c, "stderr", map[string]any{"n": 120})
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	n, _ := sink.count("stdio upstream stderr line=")
	if n != stderrBurst {
		t.Fatalf("logged %d lines", n)
	}
	// 70 of its lines, and any the test binary itself writes on exit (a
	// coverage build warns there).
	d, last := sink.count("stdio upstream stderr lines dropped")
	dropped, _ := strconv.Atoi(strings.TrimPrefix(last, "stdio upstream stderr lines dropped lines="))
	if d != 1 || dropped < 70 || dropped > 72 {
		t.Fatalf("dropped: %d %s", d, last)
	}
	_, long := sink.count("stdio upstream stderr line=line 1 ")
	if len(long) > len("stdio upstream stderr line=")+stderrLineBytes+20 {
		t.Fatalf("long line not cut: %d bytes", len(long))
	}
}

func TestStdioClose(t *testing.T) {
	c, sink := newStdioClient(t, "ok", 1<<20)
	pid := mustText(t, c, "pid", nil)
	start := time.Now()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// It exits when its input ends, well before the stop timeout.
	if d := time.Since(start); d > 400*time.Millisecond {
		t.Fatalf("close took %s", d)
	}
	waitGone(t, pid)
	if _, err := c.ListTools(context.Background()); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("after close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if n, _ := sink.count("stdio upstream ended"); n != 0 {
		t.Fatal("a stop through Close was reported as an exit")
	}
	if err := NewClient(ClientConfig{URL: "http://127.0.0.1:1"}).Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStdioCloseEscalates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no SIGTERM")
	}
	c, _ := newStdioClient(t, "stubborn", 1<<20, func(sc *StdioConfig) { sc.StopTimeout = 200 * time.Millisecond })
	pid := mustText(t, c, "pid", nil)
	start := time.Now()
	c.Close()
	if d := time.Since(start); d < 400*time.Millisecond || d > 3*time.Second {
		t.Fatalf("close took %s", d)
	}
	waitGone(t, pid)
}

func TestStdioCloseDuringStart(t *testing.T) {
	c, _ := newStdioClient(t, "ok", 1<<20)
	started := make(chan struct{})
	c.stdio.startCmd = func(cmd *exec.Cmd) error {
		err := cmd.Start()
		c.Close()
		close(started)
		return err
	}
	if _, err := c.ListTools(ctxFor(t, 10*time.Second)); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("got %v", err)
	}
	<-started
}

func TestStdioKillsTheProcessGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no process groups")
	}
	c, _ := newStdioClient(t, "ok", 1<<20)
	child := mustText(t, c, "child", nil)
	if _, err := strconv.Atoi(child); err != nil {
		t.Fatalf("child: %s", child)
	}
	// The server exits; its child still holds the output open, and is
	// killed with the group, so the exit is seen at once.
	start := time.Now()
	if _, err := callText(t, c, ctxFor(t, 10*time.Second), "exit", nil); !errors.Is(err, ErrUpstreamExited) {
		t.Fatalf("exit: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("exit seen after %s", d)
	}
	waitGone(t, child)
}

// waitGone waits for a process to be gone (or a zombie of the test's).
func waitGone(t *testing.T, pid string) {
	t.Helper()
	n, err := strconv.Atoi(pid)
	if err != nil {
		t.Fatalf("pid %q", pid)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !alive(n) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("process %d still running", n)
}

func alive(pid int) bool {
	if runtime.GOOS != "linux" {
		p, err := os.FindProcess(pid)
		return err == nil && p.Signal(syscall.Signal(0)) == nil
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// A zombie (state Z) has exited; its parent has not reaped it yet.
	f := bytes.Fields(b[bytes.LastIndexByte(b, ')')+1:])
	return len(f) > 0 && string(f[0]) != "Z"
}
