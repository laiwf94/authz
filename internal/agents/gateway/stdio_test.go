package gateway

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as a stdio upstream: with GATEWAY_STDIO_FAKE set
// it serves MCP on its standard input and output instead of running tests.
func TestMain(m *testing.M) {
	if os.Getenv("GATEWAY_STDIO_FAKE") != "" {
		os.Exit(serveStdioFake())
	}
	if os.Getenv("GATEWAY_STDIO_MCPFAKE") != "" {
		os.Exit(serveStdioMcpfake())
	}
	os.Exit(m.Run())
}

// serveStdioFake offers echo, pid, env (its environment, one variable per
// line), exit (exits without answering) and announce (adds a tool named
// added and sends notifications/tools/list_changed before answering).
func serveStdioFake() int {
	added := false
	in := bufio.NewReader(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	text := func(s string) map[string]any {
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}}
	}
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return 0
		}
		var m struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if json.Unmarshal(line, &m) != nil || m.ID == nil {
			continue
		}
		var res any
		switch m.Method {
		case "initialize":
			res = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "local", "version": "1"}}
		case "tools/list":
			var tools []any
			names := []string{"echo", "pid", "env", "exit", "announce"}
			if added {
				names = append(names, "added")
			}
			for _, n := range names {
				tools = append(tools, map[string]any{"name": n, "inputSchema": map[string]any{"type": "object"}})
			}
			res = map[string]any{"tools": tools}
		case "tools/call":
			args, _ := m.Params["arguments"].(map[string]any)
			switch m.Params["name"] {
			case "echo":
				s, _ := args["text"].(string)
				res = text(s)
			case "pid":
				res = text(strconv.Itoa(os.Getpid()))
			case "env":
				res = text(strings.Join(os.Environ(), "\n"))
			case "exit":
				return 7
			case "announce", "added":
				added = true
				_ = out.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
				res = text("announced")
			}
		default:
			_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32601, "message": "no"}})
			continue
		}
		_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": res})
	}
}

func stdioUpstream(t *testing.T, env map[string]string) UpstreamConfig {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, _ := json.Marshal(map[string]any{"name": "local", "command": exe, "args": []string{"-test.run=^$"},
		"env_allow": []string{"GATEWAY_STDIO_FAKE", "GORACE", "LOCAL_TOKEN", "UNSET_VAR"}, "timeout_ms": 5000})
	cfg, err := ParseConfig([]byte(`{"upstreams":[`+string(src)+`]}`), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Upstreams[0]
}

const stdioPolicy = `{"version":1,"rules":[
 {"id":"local","effect":"allow","agents":["alice-bot"],"upstreams":["local"],"tools":["*"]},
 {"id":"echo-all","effect":"allow","agents":["*"],"upstreams":["fake"],"tools":["echo"]}
]}`

func TestStdioUpstream(t *testing.T) {
	t.Setenv("GATEWAY_SECRET", "kept from the upstream")
	up := stdioUpstream(t, map[string]string{"GATEWAY_STDIO_FAKE": "1", "GORACE": "atexit_sleep_ms=0", "LOCAL_TOKEN": "s3cret"})
	e := newEnv(t, func(c *Config) {
		c.Upstreams = append(c.Upstreams, up)
		c.Limits.ToolRPS = 0
		c.Agents[0].Limits.ToolRPS = 0
	})
	writePolicy(t, e, stdioPolicy)
	gw := e.gw
	t.Cleanup(func() { gw.Close() })

	names := toolNames(e.rpc(aliceKey, "tools/list", map[string]any{}, nil))
	for _, n := range []string{"local.echo", "local.pid", "local.env", "local.exit", "fake.echo"} {
		if !strings.Contains(strings.Join(names, ","), n) {
			t.Fatalf("tools %v lack %s", names, n)
		}
	}
	// Policy applies as to any upstream: bob may not see its tools.
	if r := e.call(bobKey, "local.echo", map[string]any{"text": "hi"}); r.errCode() != -32602 || !strings.Contains(r.raw, "Unknown tool") {
		t.Fatalf("bob: %s", r.raw)
	}
	if r := e.call(aliceKey, "local.echo", map[string]any{"text": "over stdio"}); r.text() != "over stdio" {
		t.Fatalf("echo: %s", r.raw)
	}
	// The process sees only the allowed variables that are set.
	if got := e.call(aliceKey, "local.env", nil).text(); got != "GATEWAY_STDIO_FAKE=1\nGORACE=atexit_sleep_ms=0\nLOCAL_TOKEN=s3cret" {
		t.Fatalf("environment %q", got)
	}
	pid := e.call(aliceKey, "local.pid", nil).text()

	// It exits mid-session: the call fails as an unavailable upstream,
	// the exit is counted, and the next call runs on a new process.
	if r := e.call(aliceKey, "local.exit", nil); r.errCode() != -31007 || !strings.Contains(r.raw, "upstream local is unavailable") {
		t.Fatalf("exit: %s", r.raw)
	}
	if m := e.admin("GET", "/metrics", "").raw; !strings.Contains(m, `toolgate_stdio_exits_total{upstream="local"} 1`) {
		t.Fatalf("metrics lack the exit")
	}
	if got := e.call(aliceKey, "local.pid", nil).text(); got == pid || got == "" {
		t.Fatalf("pid %s after a restart from %s", got, pid)
	}
	outcomes := map[string]int{}
	for _, r := range e.auditRecords() {
		var d struct {
			Upstream string `json:"upstream"`
			Outcome  string `json:"outcome"`
		}
		if r.Event == "tool_call" && json.Unmarshal(r.Data, &d) == nil && d.Upstream == "local" {
			outcomes[d.Outcome]++
		}
	}
	if outcomes["upstream_error"] != 1 || outcomes["ok"] != 4 {
		t.Fatalf("audited outcomes %v", outcomes)
	}

	// Close stops the process; it is not counted as an exit.
	cur, _ := strconv.Atoi(e.call(aliceKey, "local.pid", nil).text())
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for processRunning(cur) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d still running after Close", cur)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if m := e.admin("GET", "/metrics", "").raw; !strings.Contains(m, `toolgate_stdio_exits_total{upstream="local"} 1`) {
		t.Fatalf("the stop was counted as an exit")
	}
}

func processRunning(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		p, ferr := os.FindProcess(pid)
		return ferr == nil && p.Signal(nil) == nil
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	return len(f) > 0 && f[0] != "Z"
}

func TestStdioUpstreamConfig(t *testing.T) {
	for _, tc := range []struct {
		up   string
		want string
	}{
		{`{"name":"a","command":"/bin/srv","url":"http://x/mcp"}`, "exclusive"},
		{`{"name":"a","command":"srv"}`, "absolute, clean path"},
		{`{"name":"a","command":"/bin/../bin/srv"}`, "absolute, clean path"},
		{`{"name":"a","command":"/bin/srv","credential_env":"T"}`, "pass a stdio server its credential with env_allow"},
		{`{"name":"a","command":"/bin/srv","args":["a\u0000b"]}`, "args[0]"},
		{`{"name":"a","command":"/bin/srv","args":["` + strings.Repeat("a", MaxStdioArgBytes+1) + `"]}`, "args[0]"},
		{`{"name":"a","command":"/bin/srv","args":[` + strings.TrimSuffix(strings.Repeat(`"a",`, MaxStdioArgs+1), ",") + `]}`, "args: at most 64"},
		{`{"name":"a","command":"/bin/srv","env_allow":["1X"]}`, "not a variable name"},
		{`{"name":"a","command":"/bin/srv","env_allow":["toolgate_audit_key"]}`, "gateway's own variables"},
		{`{"name":"a","command":"/bin/srv","env_allow":["AUTHZ_MCP_ADMIN_TOKEN"]}`, "gateway's own variables"},
		{`{"name":"a","command":"/bin/srv","env_allow":["HOME","HOME"]}`, "listed twice"},
		{`{"name":"a","command":"/bin/srv","env_allow":[` + strings.TrimSuffix(strings.Repeat(`"A",`, MaxEnvAllow+1), ",") + `]}`, "at most 64 names"},
		{`{"name":"a","command":"/bin/srv","env_allow":["NUL"]}`, "contains NUL"},
		{`{"name":"a","url":"http://x/mcp","args":["-v"]}`, "need command"},
		{`{"name":"a","url":"http://x/mcp","env_allow":["HOME"]}`, "need command"},
		{`{"name":"a","command":"/bin/srv","timeout_ms":5}`, "timeout_ms"},
	} {
		_, err := ParseConfig([]byte(`{"upstreams":[`+tc.up+`]}`), func(k string) string {
			if k == "NUL" {
				return "a\x00b"
			}
			return ""
		})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", tc.up, err, tc.want)
		}
	}
	// Without getenv (commands that only read agents) nothing is resolved.
	c, err := ParseConfig([]byte(`{"upstreams":[{"name":"a","command":"/bin/srv","args":["-v"],"env_allow":["HOME"]}]}`), nil)
	if err != nil || c.Upstreams[0].env != nil || c.Upstreams[0].TimeoutMS != 10_000 {
		t.Fatalf("%+v, %v", c, err)
	}
}
