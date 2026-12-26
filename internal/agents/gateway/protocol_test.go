package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// The protocol matrix: every method the gateway gained for resources,
// prompts and list changes, asked by an agent in each era, against an
// upstream reached over each transport (Streamable HTTP in the current
// revision, Streamable HTTP that speaks only the handshake revisions, and
// stdio), first behaving and then crashing, hanging and flooding. The
// upstream is the real fakeserver in every case, so the gateway meets
// what mcpfake serves.

// serveStdioMcpfake serves fakeserver over stdio, with resources and
// prompts, misbehaving as GATEWAY_MCPFAKE_MISBEHAVE says. A crash exits
// with fakeserver's status 3.
func serveStdioMcpfake() int {
	mis, err := fakeserver.ParseMisbehaviour(os.Getenv("GATEWAY_MCPFAKE_MISBEHAVE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	after, _ := strconv.Atoi(os.Getenv("GATEWAY_MCPFAKE_MISBEHAVE_AFTER"))
	s, err := fakeserver.New(fakeserver.Config{Sandbox: os.Getenv("GATEWAY_MCPFAKE_SANDBOX"), Resources: true, Prompts: true,
		Misbehave: mis, MisbehaveAfter: after, Crash: func() { os.Exit(3) }, Noise: os.Stderr})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer s.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if err := s.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
		return 1
	}
	return 0
}

// Transports of the upstream under test.
const (
	transportHTTP   = "http"   // Streamable HTTP, current revision
	transportLegacy = "legacy" // Streamable HTTP, handshake revisions only
	transportStdio  = "stdio"
)

// The upstream's call timeout: short where the upstream hangs, so the
// test does not wait long, and long enough elsewhere that a crash or a
// flood is answered as itself even on a loaded machine under the race
// detector.
const (
	hangTimeout = 3 * time.Second
	callTimeout = 15 * time.Second
)

const protocolPolicy = `{"version":1,"rules":[
 {"id":"no-env","effect":"deny","agents":["*"],"upstreams":["up"],"resources":["file:///reports/.env"]},
 {"id":"up-echo","effect":"allow","agents":["*"],"upstreams":["up"],"tools":["echo"]},
 {"id":"up-reports","effect":"allow","agents":["*"],"upstreams":["up"],"resources":["file:///reports/*"]},
 {"id":"up-review","effect":"allow","agents":["*"],"upstreams":["up"],"prompts":["review_code"]},
 {"id":"echo-all","effect":"allow","agents":["*"],"upstreams":["fake"],"tools":["echo"]}
]}`

// protoEnv is a gateway with the upstream "up" next to the default
// "fake", which stays healthy whatever "up" does.
type protoEnv struct {
	*env
	transport string
	modernAsk *atomic.Int64 // current-revision requests the legacy upstream refused
}

func newProtoEnv(t *testing.T, transport string, mis fakeserver.Misbehaviour, timeout time.Duration) *protoEnv {
	t.Helper()
	pe := &protoEnv{transport: transport, modernAsk: new(atomic.Int64)}
	var up UpstreamConfig
	add := func(c *Config) {
		c.Limits.ToolRPS = 0
		for i := range c.Agents {
			c.Agents[i].Limits = nil
		}
		c.Upstreams = append(c.Upstreams, up)
	}
	dir := t.TempDir()
	sandbox := filepath.Join(dir, "sandbox")
	for p, content := range map[string]string{
		"reports/q1.txt": "Revenue grew 12%.",
		"reports/.env":   "SECRET=1",
		"notes/a.md":     "note",
	} {
		full := filepath.Join(sandbox, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	src := map[string]any{"name": "up", "timeout_ms": timeout.Milliseconds(), "max_response_bytes": 1 << 20,
		"max_concurrency": 8, "tools_ttl_seconds": 30}
	env := map[string]string{}
	switch transport {
	case transportHTTP, transportLegacy:
		var ts *httptest.Server
		fs, err := fakeserver.New(fakeserver.Config{Sandbox: sandbox, Resources: true, Prompts: true, Misbehave: mis,
			// A crash of an HTTP server: every connection drops mid-answer.
			Crash: func() { ts.CloseClientConnections() }, Noise: discard{}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { fs.Close() })
		var h http.Handler = fs
		if transport == transportLegacy {
			h = legacyOnly(fs, pe.modernAsk)
		}
		ts = httptest.NewServer(h)
		t.Cleanup(ts.Close)
		src["url"] = ts.URL + "/mcp"
	case transportStdio:
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		src["command"], src["args"] = exe, []string{"-test.run=^$"}
		src["env_allow"] = []string{"GATEWAY_STDIO_MCPFAKE", "GATEWAY_MCPFAKE_SANDBOX", "GATEWAY_MCPFAKE_MISBEHAVE", "GORACE"}
		env = map[string]string{"GATEWAY_STDIO_MCPFAKE": "1", "GATEWAY_MCPFAKE_SANDBOX": sandbox,
			"GATEWAY_MCPFAKE_MISBEHAVE": string(mis), "GORACE": "atexit_sleep_ms=0"}
	}
	raw, _ := json.Marshal(src)
	cfg, err := ParseConfig([]byte(`{"upstreams":[`+string(raw)+`]}`), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	up = cfg.Upstreams[0]
	pe.env = newEnv(t, add)
	writePolicy(t, pe.env, protocolPolicy)
	return pe
}

// upstreamOps counts the requests the gateway sent on to "up": each is
// audited as started before it is sent. It is polled while calls are
// being audited, so it reads only complete lines: a last line without its
// newline is a record still being written, counted on the next poll
// (#298).
func (e *protoEnv) upstreamOps() int {
	e.t.Helper()
	data, err := os.ReadFile(e.auditPath)
	if err != nil {
		e.t.Fatal(err)
	}
	if i := strings.LastIndexByte(string(data), '\n'); i >= 0 {
		data = data[:i+1]
	} else {
		data = nil
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var rec audit.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			e.t.Fatalf("audit line %q: %v", line, err)
		}
		var d struct{ Upstream, Stage string }
		if json.Unmarshal(rec.Data, &d) == nil && d.Upstream == "up" && d.Stage == "started" {
			n++
		}
	}
	return n
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// agent speaks to the gateway in one era: "modern" sends each request
// on its own with the revision in _meta and headers; "legacy" opens a
// session with initialize and sends requests in it.
type agent struct {
	e       *env
	era     string
	session string
	version string
}

func (e *env) agentIn(era string) *agent {
	e.t.Helper()
	a := &agent{e: e, era: era}
	if era == "legacy" {
		init := e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test-agent","version":"1"}}}`), nil)
		a.session = init.header.Get(mcp.HeaderSessionID)
		a.version = fmt.Sprint(init.result()["protocolVersion"])
		if a.session == "" || a.version != mcp.Version251125 {
			e.t.Fatalf("initialize: %d %s", init.status, init.raw)
		}
		h := map[string]string{mcp.HeaderSessionID: a.session, mcp.HeaderProtocolVersion: a.version}
		if r := e.post(e.gwURL, aliceKey, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), h); r.status != http.StatusAccepted {
			e.t.Fatalf("initialized: %d %s", r.status, r.raw)
		}
	}
	return a
}

func (a *agent) rpc(method string, params map[string]any) reply {
	a.e.t.Helper()
	if a.era == "modern" {
		h := map[string]string{}
		switch method {
		case mcp.MethodResourcesRead:
			h[mcp.HeaderName] = mcp.EncodeHeaderValue(params["uri"].(string))
		case mcp.MethodPromptsGet:
			h[mcp.HeaderName] = mcp.EncodeHeaderValue(params["name"].(string))
		}
		return a.e.rpc(aliceKey, method, params, h)
	}
	msg := map[string]any{"jsonrpc": "2.0", "id": reqID.Add(1), "method": method}
	if params != nil {
		msg["params"] = params
	}
	body, _ := json.Marshal(msg)
	return a.e.post(a.e.gwURL, aliceKey, body, map[string]string{mcp.HeaderSessionID: a.session, mcp.HeaderProtocolVersion: a.version})
}

// failStatus is the HTTP status a refused request carries in the era:
// its own in the current revision, 200 in a session.
func (a *agent) failStatus(status int) int {
	if a.era == "legacy" {
		return http.StatusOK
	}
	return status
}

// operation is one of the methods that reach the upstream for a single
// item, and how to tell its answer is right.
type operation struct {
	name   string
	method string
	params map[string]any
	audit  string // audit event
	ok     func(r reply) bool
}

var protoOps = []operation{
	{"call", mcp.MethodToolsCall, map[string]any{"name": "up.echo", "arguments": map[string]any{"text": "hello"}}, "tool_call",
		func(r reply) bool { return r.text() == "hello" }},
	{"read", mcp.MethodResourcesRead, map[string]any{"uri": "file:///reports/q1.txt"}, "resource_read",
		func(r reply) bool { c := contents(r); return len(c) == 1 && c[0]["text"] == "Revenue grew 12%." }},
	{"get", mcp.MethodPromptsGet, map[string]any{"name": "up.review_code", "arguments": map[string]any{"code": "x := 1", "language": "Go"}}, "prompt_get",
		func(r reply) bool {
			got := messageTexts(r)
			return len(got) == 1 && strings.HasPrefix(got[0], "Review Go code for bugs") && strings.HasSuffix(got[0], "x := 1")
		}},
}

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

var (
	protoTransports = []string{transportHTTP, transportLegacy, transportStdio}
	protoEras       = []string{"modern", "legacy"}
)

// TestProtocolMethods asks every new method in both eras over every
// transport of a behaving upstream.
func TestProtocolMethods(t *testing.T) {
	for _, tr := range protoTransports {
		for _, era := range protoEras {
			t.Run(tr+"/"+era, func(t *testing.T) {
				t.Parallel()
				e := newProtoEnv(t, tr, "", callTimeout)
				a := e.agentIn(era)

				// Lists: only what the rules allow, under the gateway's names.
				if got := strings.Join(toolNames(a.rpc(mcp.MethodToolsList, nil)), ","); got != "fake.echo,up.echo" {
					t.Fatalf("tools/list: %s", got)
				}
				r := a.rpc(mcp.MethodResourcesList, nil)
				if got := strings.Join(resourceURIs(r), ","); got != "file:///reports/q1.txt" {
					t.Fatalf("resources/list: %s", r.raw)
				}
				r = a.rpc(mcp.MethodPromptsList, nil)
				if got := strings.Join(promptNames(r), ","); got != "up.review_code" {
					t.Fatalf("prompts/list: %s", r.raw)
				}
				for _, it := range r.result()["prompts"].([]any) {
					if args, _ := it.(map[string]any)["arguments"].([]any); len(args) != 2 {
						t.Fatalf("review_code lost its arguments: %v", it)
					}
				}
				// Each operation, answered by the upstream.
				for _, op := range protoOps {
					if r := a.rpc(op.method, clone(op.params)); r.status != http.StatusOK || !op.ok(r) {
						t.Fatalf("%s: %d %s", op.name, r.status, r.raw)
					}
				}
				// Refusals happen at the gateway, before the upstream: what
				// the agent may not see is not found, a deny rule says which
				// rule, and a prompt is checked against its pinned arguments.
				// Only a malformed request has an HTTP status of its own, and
				// only in the current revision.
				refusals := []struct {
					method string
					params map[string]any
					code   int
					status int
				}{
					{mcp.MethodResourcesRead, map[string]any{"uri": "file:///reports/.env"}, mcp.CodePolicyDenied, http.StatusOK},
					{mcp.MethodResourcesRead, map[string]any{"uri": "file:///notes/a.md"}, mcp.CodeResourceNotFound, http.StatusOK},
					{mcp.MethodResourcesRead, map[string]any{"uri": "file:///reports/../notes/a.md"}, jsonrpc.CodeInvalidParams, http.StatusBadRequest},
					{mcp.MethodPromptsGet, map[string]any{"name": "up.summarize", "arguments": map[string]any{"text": "t"}}, mcp.CodePolicyDenied, http.StatusOK},
					{mcp.MethodPromptsGet, map[string]any{"name": "up.review_code"}, jsonrpc.CodeInvalidParams, http.StatusOK},
					{mcp.MethodToolsCall, map[string]any{"name": "up.read_file", "arguments": map[string]any{"path": "reports/q1.txt"}}, jsonrpc.CodeInvalidParams, http.StatusOK},
				}
				before := e.upstreamOps()
				for _, ref := range refusals {
					r := a.rpc(ref.method, ref.params)
					if r.errCode() != ref.code || r.status != a.failStatus(ref.status) {
						t.Errorf("%s %v: %d %s", ref.method, ref.params["uri"], r.status, r.raw)
					}
				}
				if after := e.upstreamOps(); after != before {
					t.Errorf("refused requests reached the upstream: %d operations before, %d after", before, after)
				}
				// A tool error from the upstream is a result, not a failure.
				r = a.rpc(mcp.MethodToolsCall, map[string]any{"name": "up.echo", "arguments": map[string]any{"text": strings.Repeat("y", fakeserver.MaxEchoChars+1)}})
				if r.status != http.StatusOK || r.result()["isError"] != true {
					t.Errorf("tool error: %d %s", r.status, truncate(r.raw, 300))
				}
				if tr == transportLegacy && e.modernAsk.Load() == 0 {
					t.Error("the legacy upstream was never asked in the current revision first")
				}
			})
		}
	}
}

// TestProtocolMisbehavingUpstreams runs every operation against an
// upstream that crashes, hangs or floods, in both eras and over every
// transport. Each must be answered with a bounded error, in about the
// call timeout at most, without the flood reaching the agent; the
// gateway's lists and its other upstream keep working; each failure is
// audited; and a stdio process that crashed or hung is replaced.
func TestProtocolMisbehavingUpstreams(t *testing.T) {
	type want struct {
		status, code int
		audit        string // outcome and error recorded
		message      string
	}
	modes := map[fakeserver.Misbehaviour]want{
		fakeserver.Crash: {http.StatusBadGateway, mcp.CodeUpstreamError, "upstream_error unavailable", "is unavailable"},
		fakeserver.Hang:  {http.StatusGatewayTimeout, mcp.CodeUpstreamTimeout, "upstream_timeout", "did not answer in time"},
		fakeserver.Flood: {http.StatusBadGateway, mcp.CodeUpstreamError, "upstream_error response too large", "larger than the limit"},
	}
	for _, tr := range protoTransports {
		for _, era := range protoEras {
			for mis, w := range modes {
				t.Run(tr+"/"+era+"/"+string(mis), func(t *testing.T) {
					t.Parallel()
					timeout := callTimeout
					if mis == fakeserver.Hang {
						timeout = hangTimeout
					}
					e := newProtoEnv(t, tr, mis, timeout)
					a := e.agentIn(era)
					echo := func(when string) {
						t.Helper()
						if r := a.rpc(mcp.MethodToolsCall, map[string]any{"name": "fake.echo", "arguments": map[string]any{"text": "still here"}}); r.text() != "still here" {
							t.Fatalf("fake.echo %s: %s", when, r.raw)
						}
					}
					for _, op := range protoOps {
						// Listing is not an operation: it keeps working.
						if r := a.rpc(mcp.MethodPromptsList, nil); len(promptNames(r)) != 1 {
							t.Fatalf("prompts/list before %s: %s", op.name, r.raw)
						}
						started := e.upstreamOps()
						type answer struct {
							r    reply
							took time.Duration
						}
						done := make(chan answer, 1)
						go func() {
							start := time.Now()
							r := a.rpc(op.method, clone(op.params))
							done <- answer{r, time.Since(start)}
						}()
						if mis == fakeserver.Hang {
							// While the operation hangs, the other upstream answers.
							waitUntil(t, op.name+" sent upstream", func() bool { return e.upstreamOps() > started })
							echo("while " + op.name + " hangs")
							select {
							case <-done:
								t.Fatalf("%s was answered before the other upstream", op.name)
							default:
							}
						}
						var got answer
						select {
						case got = <-done:
						case <-time.After(timeout + 10*time.Second):
							t.Fatalf("%s: no answer", op.name)
						}
						r := got.r
						if r.status != a.failStatus(w.status) || r.errCode() != w.code || !strings.Contains(r.raw, w.message) {
							t.Errorf("%s: %d %s", op.name, r.status, truncate(r.raw, 300))
						}
						if len(r.raw) > 4096 {
							t.Errorf("%s: a %d-byte answer reached the agent", op.name, len(r.raw))
						}
						if mis == fakeserver.Hang && got.took < timeout {
							t.Errorf("%s timed out after %v, before the call timeout", op.name, got.took)
						}
						echo("after " + op.name)
					}
					// Each failure is audited under its own event, as started and
					// then completed with the outcome, in the agent's revision.
					protocol := mcp.VersionModern
					if era == "legacy" {
						protocol = mcp.Version251125
					}
					stages := map[string][]string{}
					for _, rec := range e.auditRecords() {
						var d struct {
							Upstream, Stage, Outcome, Protocol, Error string
						}
						if json.Unmarshal(rec.Data, &d) == nil && d.Upstream == "up" {
							if d.Protocol != protocol {
								t.Errorf("%s audited in revision %q", rec.Event, d.Protocol)
							}
							stages[rec.Event] = append(stages[rec.Event], strings.Join(strings.Fields(d.Stage+" "+d.Outcome+" "+d.Error), " "))
						}
					}
					for _, op := range protoOps {
						if got := strings.Join(stages[op.audit], ", "); got != "started, completed "+w.audit {
							t.Errorf("%s audited as %q, want started, completed %s", op.audit, got, w.audit)
						}
					}
					if tr != transportStdio {
						return
					}
					// A process that crashed, or wrote a line over the limit, is
					// gone, and each operation started a new one. A hung one is
					// killed when it wrote nothing at all since the request; if
					// it answered anything else meanwhile (the gateway lists a
					// new process at once) the request is cancelled instead and
					// the process kept. The first process is always killed.
					if mis != fakeserver.Hang {
						waitUntil(t, "three stdio exits counted", func() bool {
							return e.metric(`toolgate_stdio_exits_total{upstream="up"} 3`)
						})
						return
					}
					m := e.admin("GET", "/metrics", "").raw
					if !strings.Contains(m, `toolgate_stdio_exits_total{upstream="up"} 1`) &&
						!strings.Contains(m, `toolgate_stdio_exits_total{upstream="up"} 2`) &&
						!strings.Contains(m, `toolgate_stdio_exits_total{upstream="up"} 3`) {
						t.Errorf("hung processes killed: %s", grepLines(m, "toolgate_stdio_exits"))
					}
				})
			}
		}
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
