package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
	"github.com/laiwf94/authz/internal/platform/logging"
)

// svcSpan is a span received by an otlpSink with the service.name of the
// resource it came under.
type svcSpan struct {
	sinkSpan
	Service string
}

// serviceSpans returns every span s received, each with its service.
func (s *otlpSink) serviceSpans(t *testing.T) []svcSpan {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []svcSpan
	for _, b := range s.traces {
		var r struct {
			ResourceSpans []struct {
				Resource struct {
					Attributes []struct {
						Key   string `json:"key"`
						Value struct {
							StringValue string `json:"stringValue"`
						} `json:"value"`
					} `json:"attributes"`
				} `json:"resource"`
				ScopeSpans []struct {
					Spans []sinkSpan `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		for _, rs := range r.ResourceSpans {
			svc := ""
			for _, a := range rs.Resource.Attributes {
				if a.Key == "service.name" {
					svc = a.Value.StringValue
				}
			}
			for _, ss := range rs.ScopeSpans {
				for _, sp := range ss.Spans {
					out = append(out, svcSpan{sp, svc})
				}
			}
		}
	}
	return out
}

// childOf returns the spans of service svc named name (any name when
// empty) whose parent is parent.
func childOf(spans []svcSpan, svc, name, parent string) []svcSpan {
	var out []svcSpan
	for _, s := range spans {
		if s.Service == svc && (name == "" || s.Name == name) && s.ParentSpanID == parent {
			out = append(out, s)
		}
	}
	return out
}

// mcpAnswer is one answer of a gateway's /mcp.
type mcpAnswer struct {
	status int
	header http.Header
	Result json.RawMessage
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
}

func (a mcpAnswer) ok() bool { return a.status == 200 && strings.Contains(string(a.Result), "hello") }

// callTool calls tool with read_file's arguments on the gateway at addr as
// the agent holding key, with traceparent when it is not empty.
func callTool(t *testing.T, addr, key, tool, traceparent string) mcpAnswer {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"path":"a.txt"},`+
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, tool)
	req, _ := http.NewRequest("POST", "http://"+addr+"/mcp", strings.NewReader(body))
	for k, v := range map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"Authorization": "Bearer " + key, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": tool} {
		req.Header.Set(k, v)
	}
	if traceparent != "" {
		req.Header.Set("Traceparent", traceparent)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	a := mcpAnswer{status: resp.StatusCode, header: resp.Header}
	b, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatalf("%s: answer %d %q: %v", tool, resp.StatusCode, b, err)
	}
	return a
}

// readyz is the admin /readyz of a gateway: its status and each
// upstream's breaker.
type readyz struct {
	Status    string `json:"status"`
	Upstreams map[string]struct {
		State             string `json:"state"`
		Failures          int    `json:"failures"`
		RetryAfterSeconds int64  `json:"retry_after_seconds"`
		Opened            uint64 `json:"opened"`
	} `json:"upstreams"`
}

func getReadyz(t *testing.T, admin string) readyz {
	t.Helper()
	resp, err := http.Get("http://" + admin + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v readyz
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil || resp.StatusCode != 200 {
		t.Fatalf("/readyz: %d %v", resp.StatusCode, err)
	}
	return v
}

// adminMetric returns the value of the sample line of the admin /metrics
// that starts with series, or "" when there is none.
func adminMetric(t *testing.T, admin, token, series string) string {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+admin+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			return v
		}
	}
	return ""
}

// count is the number of log lines with message msg.
func (l *lineLog) count(msg string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range l.lines {
		if m["msg"] == msg {
			n++
		}
	}
	return n
}

// TestMainMCPObservabilityAcrossReplicas runs two authz mcp serve
// processes, an edge replica whose upstream "team" is a second replica
// whose upstream "files" is an MCP server, all three exporting to one OTLP
// receiver, and checks the week's three operational promises through the
// binary:
//
//   - One call is one trace. The caller's traceparent becomes the edge's
//     server span; under its tool call and upstream stage the edge's client
//     span is the parent of the team replica's server span; under the
//     team's own call and upstream stage its client span is the parent the
//     MCP server receives. Both replicas' audit records carry the trace ID.
//   - A failing upstream trips its breaker: after failure_threshold
//     failures calls are refused at once with 503 -31013 and Retry-After
//     without reaching it, /readyz shows the breaker open while the replica
//     stays ready, and once the upstream is back the probe after open_seconds
//     closes it.
//   - A config change is applied live: the edge is configured by a platform
//     file, and a new upstream and the policy rule for it, written while an
//     agent keeps calling, are in force after SIGHUP without a restart and
//     without one call failing.
func TestMainMCPObservabilityAcrossReplicas(t *testing.T) {
	sink := newOTLPSink(t)
	dir := t.TempDir()
	box := filepath.Join(dir, "box")
	os.MkdirAll(box, 0o700)
	os.WriteFile(filepath.Join(box, "a.txt"), []byte("hello from the box"), 0o600)
	fs, err := fakeserver.New(fakeserver.Config{Sandbox: box})
	if err != nil {
		t.Fatal(err)
	}
	// The MCP server remembers each tools/call's traceparent, counts the
	// calls it answers and, while failing is set, answers everything with
	// a 503 and no JSON-RPC body, as a server going down behind its proxy.
	var (
		mu       sync.Mutex
		upTP     []string
		failing  atomic.Bool
		upCalls  atomic.Int64
		upFailed atomic.Int64
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isCall := strings.Contains(peek(r), `"method":"tools/call"`)
		if failing.Load() {
			if isCall {
				upFailed.Add(1)
			}
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if isCall {
			upCalls.Add(1)
			mu.Lock()
			upTP = append(upTP, r.Header.Get("Traceparent"))
			mu.Unlock()
		}
		fs.ServeHTTP(w, r)
	}))
	defer up.Close()

	const (
		agentKey   = "tgk_obs_agent_0123456789abcdefghijklmn"
		edgeKey    = "tgk_obs_edge_0123456789abcdefghijklmno" // the edge's credential at the team replica
		adminToken = "admin-0123456789abcdefghijklmnopqrstuv"
		auditKey   = "abababababababababababababababababababababababababababababababab"
	)
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, p); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// The team replica: environment variables, one upstream with a breaker
	// that opens after two failures for two seconds. The tool lists are
	// fetched at start and kept for an hour on both replicas, so only the
	// calls this test makes count towards the breaker.
	teamCfg := write("team.json", fmt.Sprintf(`{"tokens":{"issuer":"authz","audience":"team"},
	  "agents":[{"id":"edge","owner":"platform","scopes":["files:read"],"token_sha256":%q}],
	  "upstreams":[{"name":"files","url":"%s/mcp","tools_ttl_seconds":3600,"breaker":{"failure_threshold":2,"open_seconds":2,"max_open_seconds":2}}]}`,
		sha256Hex(edgeKey), up.URL))
	teamPol := write("team-policy.json", `{"version":1,"rules":[{"id":"files","effect":"allow","scopes":["files:read"],"upstreams":["files"],"tools":["read_file"]}]}`)
	teamAudit := filepath.Join(dir, "team-audit.jsonl")
	teamCmd, teamCh := startChild(t, "authz", "mcp serve", false, "AUTHZ_MCP_ADDR=127.0.0.1:0", "AUTHZ_MCP_ADMIN_ADDR=127.0.0.1:0",
		"AUTHZ_MCP_ADMIN_TOKEN="+adminToken, "AUTHZ_MCP_CONFIG="+teamCfg, "AUTHZ_MCP_POLICY="+teamPol,
		"AUTHZ_MCP_AUDIT_LOG="+teamAudit, "AUTHZ_MCP_AUDIT_KEY="+auditKey, "AUTHZ_MCP_POLICY_POLL=0",
		"OTEL_EXPORTER_OTLP_ENDPOINT="+sink.srv.URL, "OTEL_SERVICE_NAME=authz-mcp-team", "OTEL_METRIC_EXPORT_INTERVAL=3600000")
	teamLogs := collect(teamCh)
	team := waitAddr(t, teamLogs)
	teamAdmin := waitAdminAddr(t, teamLogs)

	// The edge replica: a platform configuration file naming its agents
	// config and policy, which it watches.
	edgeAgents := func(direct bool) string {
		ups := fmt.Sprintf(`{"name":"team","url":"http://%s/mcp","credential_env":"TEAM_KEY","tools_ttl_seconds":3600}`, team)
		if direct {
			ups += fmt.Sprintf(`,{"name":"direct","url":"%s/mcp"}`, up.URL)
		}
		return fmt.Sprintf(`{"tokens":{"issuer":"authz","audience":"edge"},
		  "agents":[{"id":"bot","owner":"alice","scopes":["files:read"],"token_sha256":%q}],
		  "upstreams":[%s]}`, sha256Hex(agentKey), ups)
	}
	edgePolicy := func(direct bool) string {
		rules := `{"id":"team","effect":"allow","scopes":["files:read"],"upstreams":["team"],"tools":["files.read_file"]}`
		if direct {
			rules += `,{"id":"direct","effect":"allow","scopes":["files:read"],"upstreams":["direct"],"tools":["read_file"]}`
		}
		return `{"version":1,"rules":[` + rules + `]}`
	}
	edgeCfg := write("edge.json", edgeAgents(false))
	edgePol := write("edge-policy.json", edgePolicy(false))
	edgeAudit := filepath.Join(dir, "edge-audit.jsonl")
	platform := write("authz.json", fmt.Sprintf(`{"version":1,"mcp":{"addr":"127.0.0.1:0","admin_addr":"127.0.0.1:0",
	  "admin_token":{"env":"EDGE_ADMIN_TOKEN"},"config":%q,"policy":%q,"audit_log":%q,
	  "audit_key":{"env":"EDGE_AUDIT_KEY"},"policy_poll":"0s"}}`, edgeCfg, edgePol, edgeAudit))
	edgeCmd, edgeCh := startChild(t, "authz", "mcp serve", false, "AUTHZ_CONFIG="+platform,
		"EDGE_ADMIN_TOKEN="+adminToken, "EDGE_AUDIT_KEY="+auditKey, "TEAM_KEY="+edgeKey,
		"OTEL_EXPORTER_OTLP_ENDPOINT="+sink.srv.URL, "OTEL_SERVICE_NAME=authz-mcp-edge", "OTEL_METRIC_EXPORT_INTERVAL=3600000")
	edgeLogs := collect(edgeCh)
	edge := waitAddr(t, edgeLogs)
	edgeAdmin := waitAdminAddr(t, edgeLogs)

	// One call, traced by its caller, through both replicas.
	if a := callTool(t, edge, agentKey, "team.files.read_file", corrTP); !a.ok() {
		t.Fatalf("call through both replicas: %d %s %+v", a.status, a.Result, a.Error)
	}

	// The upstream fails: two calls reach it and fail, then the breaker
	// refuses calls without sending them.
	failing.Store(true)
	for i := range 2 {
		if a := callTool(t, team, edgeKey, "files.read_file", ""); a.status != 502 || a.Error == nil || a.Error.Code != -31007 {
			t.Fatalf("failing call %d: %d %+v, want 502 -31007", i+1, a.status, a.Error)
		}
	}
	a := callTool(t, team, edgeKey, "files.read_file", "")
	if ra := a.header.Get("Retry-After"); a.status != 503 || a.Error == nil || a.Error.Code != -31013 || (ra != "1" && ra != "2") {
		t.Fatalf("call with the breaker open: %d Retry-After %q %+v, want 503 -31013 and Retry-After of at most 2",
			a.status, a.header.Get("Retry-After"), a.Error)
	}
	if n := upFailed.Load(); n != 2 {
		t.Fatalf("%d calls reached the failing upstream, want the 2 before the breaker opened", n)
	}
	rz := getReadyz(t, teamAdmin)
	if b := rz.Upstreams["files"]; rz.Status != "ready" || b.State != "open" || b.Failures != 2 || b.Opened != 1 || b.RetryAfterSeconds < 1 || b.RetryAfterSeconds > 2 {
		t.Fatalf("/readyz with the breaker open: %+v", rz)
	}
	if v := adminMetric(t, teamAdmin, adminToken, `toolgate_upstream_breaker_state{upstream="files"}`); v != "2" {
		t.Fatalf("breaker state gauge %q, want 2 (open)", v)
	}

	// The upstream comes back; after open_seconds a probe goes through and
	// closes the breaker.
	failing.Store(false)
	opened := time.Now()
	var refused int
	eventually(t, "breaker closes", func() bool {
		a := callTool(t, team, edgeKey, "files.read_file", "")
		if !a.ok() {
			if a.status != 503 || a.Error == nil || a.Error.Code != -31013 {
				t.Fatalf("call while recovering: %d %+v", a.status, a.Error)
			}
			refused++
		}
		return a.ok()
	})
	if d := time.Since(opened); d > 5*time.Second {
		t.Errorf("recovered %s after the upstream came back, want about open_seconds", d)
	}
	rz = getReadyz(t, teamAdmin)
	if b := rz.Upstreams["files"]; b.State != "closed" || b.Failures != 0 || b.Opened != 1 {
		t.Fatalf("/readyz after recovery: %+v", rz)
	}
	for _, s := range []string{"open", "half_open", "closed"} {
		if v := adminMetric(t, teamAdmin, adminToken, `toolgate_upstream_breaker_transitions_total{upstream="files",state="`+s+`"}`); v != "1" {
			t.Errorf("transitions to %s: %q, want 1", s, v)
		}
	}
	t.Logf("breaker refused %d calls while open, closed %s after the upstream came back",
		refused, time.Since(opened).Round(time.Millisecond))

	// A new upstream and its rule, written while the agent keeps calling
	// through the team replica, apply on SIGHUP without a restart.
	if a := callTool(t, edge, agentKey, "direct.read_file", ""); a.ok() || a.Error == nil {
		t.Fatalf("direct before it is configured: %d %s", a.status, a.Result)
	}
	stopLoad := make(chan struct{})
	var loadCalls, loadFailures atomic.Int64
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopLoad:
					return
				default:
				}
				loadCalls.Add(1)
				if a := callTool(t, edge, agentKey, "team.files.read_file", ""); !a.ok() {
					loadFailures.Add(1)
					t.Errorf("call during the reload: %d %s %+v", a.status, a.Result, a.Error)
				}
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	write("edge.json", edgeAgents(true))
	write("edge-policy.json", edgePolicy(true))
	if err := edgeCmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	reloaded := waitField(t, edgeLogs, "upstreams reloaded", "msg")
	eventually(t, "new upstream in force", func() bool { return callTool(t, edge, agentKey, "direct.read_file", "").ok() })
	time.Sleep(50 * time.Millisecond)
	close(stopLoad)
	wg.Wait()
	if loadCalls.Load() == 0 || loadFailures.Load() != 0 {
		t.Fatalf("%d of %d calls failed during the reload", loadFailures.Load(), loadCalls.Load())
	}
	edgeLogs.mu.Lock()
	var added any
	for _, m := range edgeLogs.lines {
		if m["msg"] == reloaded {
			added = m["added"]
		}
	}
	edgeLogs.mu.Unlock()
	if fmt.Sprint(added) != "[direct]" {
		t.Errorf("upstreams reloaded: added %v, want [direct]", added)
	}
	if n := edgeLogs.count("listening"); n != 1 {
		t.Errorf("the edge logged %d listening lines, want 1: the change must not restart it", n)
	}
	rz = getReadyz(t, edgeAdmin)
	if _, ok := rz.Upstreams["direct"]; !ok || len(rz.Upstreams) != 2 {
		t.Errorf("edge /readyz after the reload: %+v", rz)
	}
	t.Logf("%d calls through both replicas during the reload, none failed", loadCalls.Load())

	// Every span is exported by the time each replica has stopped.
	stop(t, edgeCmd)
	stop(t, teamCmd)

	var spans []svcSpan
	for _, s := range sink.serviceSpans(t) {
		if s.TraceID == corrTrace {
			spans = append(spans, s)
		}
	}
	one := func(what string, got []svcSpan) svcSpan {
		t.Helper()
		if len(got) != 1 {
			var names []string
			for _, s := range spans {
				names = append(names, s.Service+":"+s.Name+"<"+s.ParentSpanID)
			}
			t.Fatalf("%d %s spans, want 1; the trace has %q", len(got), what, names)
		}
		return got[0]
	}
	const edgeSvc, teamSvc = "authz-mcp-edge", "authz-mcp-team"
	eServer := one("edge server", childOf(spans, edgeSvc, "POST /mcp", "00f067aa0ba902b7"))
	eCall := one("edge call", childOf(spans, edgeSvc, "mcp.call_tool", eServer.SpanID))
	eUp := one("edge upstream", childOf(spans, edgeSvc, "mcp.upstream", eCall.SpanID))
	eClient := one("edge client", childOf(spans, edgeSvc, "", eUp.SpanID))
	tServer := one("team server", childOf(spans, teamSvc, "POST /mcp", eClient.SpanID))
	tCall := one("team call", childOf(spans, teamSvc, "mcp.call_tool", tServer.SpanID))
	tUp := one("team upstream", childOf(spans, teamSvc, "mcp.upstream", tCall.SpanID))
	tClient := one("team client", childOf(spans, teamSvc, "", tUp.SpanID))
	if eServer.Kind != 2 || tServer.Kind != 2 || eClient.Kind != 3 || tClient.Kind != 3 {
		t.Errorf("span kinds: edge server %d, edge client %d, team server %d, team client %d; want 2 for servers, 3 for clients",
			eServer.Kind, eClient.Kind, tServer.Kind, tClient.Kind)
	}
	mu.Lock()
	first := upTP[0]
	mu.Unlock()
	if want := "00-" + corrTrace + "-" + tClient.SpanID + "-01"; first != want {
		t.Errorf("the MCP server received traceparent %q, want %q: the team replica's client span as parent", first, want)
	}
	if id, ok := logging.ParseTraceparent(first); !ok || id != corrTrace {
		t.Errorf("upstream traceparent %q does not carry the trace", first)
	}
	// Both replicas wrote the call's decision and outcome under the trace ID.
	for path, want := range map[string]int{edgeAudit: 2, teamAudit: 2} {
		n := 0
		for _, c := range auditCorrelations(t, path, "tool_call") {
			if c == corrTrace {
				n++
			}
		}
		if n != want {
			t.Errorf("%s: %d tool_call records under the trace ID, want %d", filepath.Base(path), n, want)
		}
	}
}
