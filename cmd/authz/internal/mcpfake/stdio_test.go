package mcpfake

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
	"github.com/laiwf94/authz/internal/agents/mcp"
)

// The test binary doubles as authz mcpfake: with MCPFAKE_TEST_CHILD set it
// runs the command on its own standard input, output and error.
func TestMain(m *testing.M) {
	if os.Getenv("MCPFAKE_TEST_CHILD") != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := Run(ctx, nil, os.Getenv, os.Stdin, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	os.Exit(m.Run())
}

type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) Enabled(context.Context, slog.Level) bool { return true }
func (l *logLines) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool { b.WriteString(" " + a.String()); return true })
	l.mu.Lock()
	l.lines = append(l.lines, b.String())
	l.mu.Unlock()
	return nil
}
func (l *logLines) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logLines) WithGroup(string) slog.Handler      { return l }
func (l *logLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func sandbox(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "reports"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "reports", "q3.txt"), []byte("revenue up"), 0o600)
	return dir
}

// stdioClient starts the fake as a stdio upstream with env added to the
// child's environment.
// exitLog records why each process ended.
type exitLog struct {
	n       atomic.Int64
	mu      sync.Mutex
	reasons []error
}

func (e *exitLog) Load() int64 { return e.n.Load() }
func (e *exitLog) add(err error) {
	e.mu.Lock()
	e.reasons = append(e.reasons, err)
	e.mu.Unlock()
	e.n.Add(1)
}
func (e *exitLog) last() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.reasons) == 0 {
		return nil
	}
	return e.reasons[len(e.reasons)-1]
}

func stdioClient(t *testing.T, limit int64, env ...string) (*mcp.Client, *logLines, *exitLog) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logs := &logLines{}
	exits := &exitLog{}
	c := mcp.NewClient(mcp.ClientConfig{MaxResponseBytes: limit, Info: mcp.Implementation{Name: "test", Version: "1"},
		Stdio: &mcp.StdioConfig{Command: exe, Args: []string{"-test.run=^$"},
			Env: append([]string{"MCPFAKE_TEST_CHILD=1", "MCPFAKE_STDIO=1", "MCPFAKE_SANDBOX=" + sandbox(t),
				"GORACE=atexit_sleep_ms=0"}, env...),
			MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond, StopTimeout: 2 * time.Second,
			Log: slog.New(logs), OnExit: exits.add}})
	t.Cleanup(func() { c.Close() })
	return c, logs, exits
}

func callCtx(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestStdioServesToolsResourcesAndPrompts(t *testing.T) {
	c, logs, exits := stdioClient(t, 1<<20, "MCPFAKE_RESOURCES=1", "MCPFAKE_PROMPTS=1", "MCPFAKE_OPS=1")
	ctx := callCtx(t, 20*time.Second)
	tools, err := c.ListTools(ctx)
	if err != nil || len(tools) != 6 {
		t.Fatalf("ListTools = %d tools, %v", len(tools), err)
	}
	res, err := c.CallTool(ctx, "echo", map[string]any{"text": "over stdio"}, nil)
	if err != nil || !strings.Contains(fmtJSON(res), "over stdio") {
		t.Fatalf("echo = %v, %v", res, err)
	}
	list, err := c.ListResources(ctx)
	if err != nil || len(list) != 1 || list[0].URI != "file:///reports/q3.txt" {
		t.Fatalf("ListResources = %+v, %v", list, err)
	}
	read, err := c.ReadResource(ctx, "file:///reports/q3.txt")
	if err != nil || !strings.Contains(fmtJSON(read), "revenue up") {
		t.Fatalf("ReadResource = %v, %v", read, err)
	}
	prompts, err := c.ListPrompts(ctx)
	if err != nil || len(prompts) != 2 {
		t.Fatalf("ListPrompts = %+v, %v", prompts, err)
	}
	got, err := c.GetPrompt(ctx, "summarize", map[string]string{"text": "long text"})
	if err != nil || !strings.Contains(fmtJSON(got), "long text") {
		t.Fatalf("GetPrompt = %v, %v", got, err)
	}
	// Its log goes to standard error, which the client logs; standard
	// output is the protocol's alone.
	if !strings.Contains(logs.String(), "serving on standard input and output") {
		t.Fatalf("the child's log did not reach standard error:\n%s", logs)
	}
	if n := exits.Load(); n != 0 {
		t.Fatalf("exits = %d", n)
	}
}

// crash exits with status 3 at the operation after MCPFAKE_MISBEHAVE_AFTER;
// the client fails the call and starts a new process, which counts afresh.
func TestStdioCrash(t *testing.T) {
	c, logs, exits := stdioClient(t, 1<<20, "MCPFAKE_MISBEHAVE=crash", "MCPFAKE_MISBEHAVE_AFTER=1")
	ctx := callCtx(t, 20*time.Second)
	echo := func() error {
		_, err := c.CallTool(ctx, "echo", map[string]any{"text": "x"}, nil)
		return err
	}
	// Each process serves one call and crashes at its second; a call
	// made during the restart backoff fails at once, and the next process
	// counts from zero again.
	for proc := int64(1); proc <= 3; proc++ {
		deadline := time.Now().Add(5 * time.Second)
		for {
			err := echo()
			if err == nil {
				break
			}
			if !errors.Is(err, mcp.ErrUpstreamRestarting) || time.Now().After(deadline) {
				t.Fatalf("process %d, first call: %v", proc, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := echo(); !errors.Is(err, mcp.ErrUpstreamExited) {
			t.Fatalf("process %d, second call: %v, want ErrUpstreamExited", proc, err)
		}
		for exits.Load() < proc && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if n := exits.Load(); n != proc {
			t.Fatalf("process %d: exits = %d", proc, n)
		}
		if r := exits.last(); r == nil || !strings.Contains(r.Error(), "exit status 3") {
			t.Fatalf("process %d: exit reason %v, want exit status 3", proc, r)
		}
	}
	if !strings.Contains(logs.String(), `"msg":"misbehaving","mode":"crash"`) {
		t.Fatalf("no misbehaving log:\n%s", logs)
	}
}

// hang never answers, so the client kills the process at the call's
// deadline and the next process serves.
func TestStdioHang(t *testing.T) {
	c, _, exits := stdioClient(t, 1<<20, "MCPFAKE_MISBEHAVE=hang", "MCPFAKE_MISBEHAVE_AFTER=1")
	if _, err := c.CallTool(callCtx(t, 20*time.Second), "echo", map[string]any{"text": "x"}, nil); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := c.CallTool(callCtx(t, 500*time.Millisecond), "echo", map[string]any{"text": "x"}, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hung call: %v, want the deadline", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("hung call took %v", d)
	}
	deadline := time.Now().Add(5 * time.Second)
	for exits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r := exits.last(); !errors.Is(r, mcp.ErrUpstreamHung) {
		t.Fatalf("exit reason %v, want ErrUpstreamHung", r)
	}
	time.Sleep(60 * time.Millisecond) // past the backoff
	if _, err := c.CallTool(callCtx(t, 20*time.Second), "echo", map[string]any{"text": "x"}, nil); err != nil {
		t.Fatalf("after the hang: %v", err)
	}
}

// flood answers past the client's message limit and fills standard error:
// the client kills the process and logs only some of the lines.
func TestStdioFlood(t *testing.T) {
	c, logs, exits := stdioClient(t, 1<<20, "MCPFAKE_MISBEHAVE=flood")
	_, err := c.CallTool(callCtx(t, 20*time.Second), "echo", map[string]any{"text": "x"}, nil)
	if !errors.Is(err, mcp.ErrResponseTooLarge) {
		t.Fatalf("flood: %v, want ErrResponseTooLarge", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for exits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if exits.Load() == 0 {
		t.Fatal("the flooding process was not stopped")
	}
	if n := strings.Count(logs.String(), "flood flood"); n == 0 || n >= fakeserver.FloodLines {
		t.Fatalf("%d flood lines logged, want some but not all %d", n, fakeserver.FloodLines)
	}
}

func TestStdioConfigErrors(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"MCPFAKE_ADDR": "127.0.0.1:0"}, "MCPFAKE_ADDR does not apply with MCPFAKE_STDIO=1"},
		{map[string]string{"MCPFAKE_TOKEN": "t-0123456789"}, "MCPFAKE_TOKEN does not apply"},
		{map[string]string{"MCPFAKE_ADMIN_TOKEN": "t-0123456789"}, "MCPFAKE_ADMIN_TOKEN does not apply"},
		{map[string]string{"MCPFAKE_LEGACY": "1"}, "MCPFAKE_LEGACY does not apply"},
		{map[string]string{"MCPFAKE_STDIO": "yes"}, "MCPFAKE_STDIO must be 0 or 1"},
		{map[string]string{"MCPFAKE_MISBEHAVE": "explode"}, `unknown misbehaviour "explode"`},
		{map[string]string{"MCPFAKE_MISBEHAVE": "hang", "MCPFAKE_MISBEHAVE_AFTER": "-1"}, "MCPFAKE_MISBEHAVE_AFTER must be"},
		{map[string]string{"MCPFAKE_MISBEHAVE": "hang", "MCPFAKE_MISBEHAVE_AFTER": "x"}, "MCPFAKE_MISBEHAVE_AFTER must be"},
		{map[string]string{"MCPFAKE_MISBEHAVE_AFTER": "2"}, "MCPFAKE_MISBEHAVE_AFTER needs MCPFAKE_MISBEHAVE"},
		{map[string]string{"MCPFAKE_RESOURCES": "on"}, "MCPFAKE_RESOURCES must be 0 or 1"},
		{map[string]string{"MCPFAKE_PROMPTS": "2"}, "MCPFAKE_PROMPTS must be 0 or 1"},
	}
	for _, tc := range cases {
		env := map[string]string{"MCPFAKE_SANDBOX": dir, "MCPFAKE_STDIO": "1"}
		for k, v := range tc.env {
			env[k] = v
		}
		var errb strings.Builder
		code := Run(context.Background(), nil, func(k string) string { return env[k] }, strings.NewReader(""), io.Discard, &errb)
		if code == 0 || !strings.Contains(errb.String(), tc.want) {
			t.Errorf("%v: exit %d, %q; want %q", tc.env, code, errb.String(), tc.want)
		}
	}
	// The end of standard input is a clean stop.
	env := map[string]string{"MCPFAKE_SANDBOX": dir, "AUTHZ_MCPFAKE_STDIO": "1"}
	var out, errb strings.Builder
	if code := Run(context.Background(), nil, func(k string) string { return env[k] }, strings.NewReader(""), &out, &errb); code != 0 || out.Len() != 0 {
		t.Fatalf("empty input: exit %d, stdout %q, stderr %q", code, out.String(), errb.String())
	}
}

// Over HTTP, crash ends the process too: the exit function gets status 3.
func TestHTTPCrashExits(t *testing.T) {
	env := map[string]string{"MCPFAKE_ADDR": "127.0.0.1:0", "MCPFAKE_SANDBOX": t.TempDir(), "MCPFAKE_MISBEHAVE": "crash"}
	codes := make(chan int, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, func(k string) string { return env[k] }, procIO{stdout: io.Discard, stderr: io.Discard,
			exit: func(code int) { codes <- code }}, func(a string) { addr <- a })
	}()
	var a string
	select {
	case a = <-addr:
	case err := <-done:
		t.Fatal(err)
	}
	c := mcp.NewClient(mcp.ClientConfig{URL: "http://" + a + "/mcp", HTTP: &http.Client{Timeout: 5 * time.Second, CheckRedirect: mcp.NoRedirects}})
	call, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if _, err := c.CallTool(call, "echo", map[string]any{"text": "x"}, nil); err == nil {
		t.Fatal("a crashing call was answered")
	}
	select {
	case code := <-codes:
		if code != CrashCode {
			t.Fatalf("exit code %d, want %d", code, CrashCode)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("crash did not exit")
	}
	cancel()
	<-done
}

func fmtJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
