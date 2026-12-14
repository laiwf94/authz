package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/internal/agents/fakeserver"
)

// otlpSink is an OTLP/HTTP JSON receiver that keeps what it is sent.
type otlpSink struct {
	srv    *httptest.Server
	mu     sync.Mutex
	traces [][]byte
	mets   [][]byte
	hdrs   []http.Header
}

func newOTLPSink(t *testing.T) *otlpSink {
	s := &otlpSink{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") != "application/json" || !json.Valid(b) {
			t.Errorf("%s: content type %q, valid JSON %v", r.URL.Path, r.Header.Get("Content-Type"), json.Valid(b))
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.hdrs = append(s.hdrs, r.Header.Clone())
		switch r.URL.Path {
		case "/v1/traces":
			s.traces = append(s.traces, b)
		case "/v1/metrics":
			s.mets = append(s.mets, b)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

type sinkSpan struct {
	TraceID      string `json:"traceId"`
	SpanID       string `json:"spanId"`
	ParentSpanID string `json:"parentSpanId"`
	Name         string `json:"name"`
	Kind         int    `json:"kind"`
}

// spans returns every span received and the service.name of each request.
func (s *otlpSink) spans(t *testing.T) ([]sinkSpan, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []sinkSpan
	var services []string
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
			for _, a := range rs.Resource.Attributes {
				if a.Key == "service.name" {
					services = append(services, a.Value.StringValue)
				}
			}
			for _, ss := range rs.ScopeSpans {
				out = append(out, ss.Spans...)
			}
		}
	}
	return out, services
}

// metricNames returns the names of every metric received.
func (s *otlpSink) metricNames(t *testing.T) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := map[string]bool{}
	for _, b := range s.mets {
		var r struct {
			ResourceMetrics []struct {
				ScopeMetrics []struct {
					Metrics []struct {
						Name string `json:"name"`
					} `json:"metrics"`
				} `json:"scopeMetrics"`
			} `json:"resourceMetrics"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		for _, rm := range r.ResourceMetrics {
			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					names[m.Name] = true
				}
			}
		}
	}
	return names
}

func byName(spans []sinkSpan, name string) []sinkSpan {
	var out []sinkSpan
	for _, s := range spans {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

// TestMainMCPExportsTelemetry runs authz mcp serve with the OpenTelemetry
// variables pointing at a receiver: a traced tool call's spans, from the
// server span under the caller's parent down to the upstream request, and
// the gateway's metrics reach it by the time SIGTERM has stopped the
// process. A call the caller did not sample sends no spans.
func TestMainMCPExportsTelemetry(t *testing.T) {
	sink := newOTLPSink(t)
	dir := t.TempDir()
	box := filepath.Join(dir, "box")
	os.MkdirAll(box, 0o700)
	os.WriteFile(filepath.Join(box, "a.txt"), []byte("hello"), 0o600)
	fs, err := fakeserver.New(fakeserver.Config{Sandbox: box})
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(fs)
	defer up.Close()
	const agentKey = "tgk_otel_test_0123456789abcdefghijklmnop"
	cfg := fmt.Sprintf(`{"tokens":{"issuer":"authz","audience":"otel-test"},
	  "agents":[{"id":"bot","owner":"alice","scopes":["files:read"],"token_sha256":%q}],
	  "upstreams":[{"name":"fake","url":"%s/mcp"}]}`, sha256Hex(agentKey), up.URL)
	pol := `{"version":1,"rules":[{"id":"files","effect":"allow","scopes":["files:read"],"upstreams":["fake"],"tools":["read_file"]}]}`
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(dir, "policy.json"), []byte(pol), 0o600)
	cmd, ch := startChild(t, "authz", "mcp serve", false, "AUTHZ_MCP_ADDR=127.0.0.1:0", "AUTHZ_MCP_ADMIN_ADDR=127.0.0.1:0",
		"AUTHZ_MCP_ADMIN_TOKEN=admin-0123456789abcdefghijklmnopqrstuv",
		"AUTHZ_MCP_CONFIG="+filepath.Join(dir, "config.json"), "AUTHZ_MCP_POLICY="+filepath.Join(dir, "policy.json"),
		"AUTHZ_MCP_AUDIT_LOG="+filepath.Join(dir, "audit.jsonl"), "AUTHZ_MCP_AUDIT_KEY="+strings.Repeat("ab", 32), "AUTHZ_MCP_POLICY_POLL=0",
		"OTEL_EXPORTER_OTLP_ENDPOINT="+sink.srv.URL, "OTEL_SERVICE_NAME=authz-mcp-test",
		"OTEL_EXPORTER_OTLP_HEADERS=x-api-key=k%3D1", "OTEL_METRIC_EXPORT_INTERVAL=3600000")
	logs := collect(ch)
	addr := waitAddr(t, logs)
	waitField(t, logs, "otlp export on", "traces")
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fake.read_file","arguments":{"path":"a.txt"},` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	hdr := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"Authorization": "Bearer " + agentKey, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "fake.read_file"}
	send(t, "POST", "http://"+addr+"/mcp", body, corrTP, hdr)
	// Not sampled by the caller: propagated, not recorded.
	send(t, "POST", "http://"+addr+"/mcp", body, "00-"+strings.Repeat("7", 32)+"-00f067aa0ba902b7-00", hdr)
	stop(t, cmd)

	spans, services := sink.spans(t)
	for _, s := range spans {
		if s.TraceID != corrTrace {
			t.Errorf("span %s in trace %s, want only the sampled call's %s", s.Name, s.TraceID, corrTrace)
		}
	}
	server := byName(spans, "POST /mcp")
	call := byName(spans, "mcp.call_tool")
	upstream := byName(spans, "mcp.upstream")
	if len(server) != 1 || len(call) != 1 || len(upstream) != 1 {
		names := []string{}
		for _, s := range spans {
			names = append(names, s.Name)
		}
		t.Fatalf("spans %q, want one server span, one call and one upstream stage", names)
	}
	if server[0].ParentSpanID != "00f067aa0ba902b7" || server[0].Kind != 2 || call[0].ParentSpanID != server[0].SpanID ||
		upstream[0].ParentSpanID != call[0].SpanID {
		t.Errorf("parentage: server %+v, call %+v, upstream %+v", server[0], call[0], upstream[0])
	}
	client := 0
	for _, s := range spans {
		if s.ParentSpanID == upstream[0].SpanID && s.Kind == 3 {
			client++
		}
	}
	if client != 1 {
		t.Errorf("%d client spans under the upstream stage, want 1", client)
	}
	for _, s := range services {
		if s != "authz-mcp-test" {
			t.Errorf("service.name %q", s)
		}
	}
	names := sink.metricNames(t)
	for _, n := range []string{"toolgate_tool_calls_total", "toolgate_http_request_duration_seconds", "authz_telemetry_spans_exported_total"} {
		if !names[n] {
			t.Errorf("metric %s was not exported", n)
		}
	}
	sink.mu.Lock()
	for _, h := range sink.hdrs {
		if h.Get("X-Api-Key") != "k=1" {
			t.Errorf("x-api-key header %q", h.Get("X-Api-Key"))
		}
	}
	sink.mu.Unlock()
}

// TestMainRunExportsTelemetry runs every part under authz run with one
// exporter: a traced schema write reaches the receiver as serve's server
// span, and one metrics export carries every part's families.
func TestMainRunExportsTelemetry(t *testing.T) {
	sink := newOTLPSink(t)
	p := newPlatform(t)
	p.env = append(p.env, "OTEL_EXPORTER_OTLP_ENDPOINT="+sink.srv.URL, "OTEL_METRIC_EXPORT_INTERVAL=3600000")
	r := p.start()
	send(t, "PUT", "http://"+r.api+"/v1/schema", `{"schema":"definition user {}"}`, corrTP,
		map[string]string{"Authorization": "Bearer " + runAPIKey, "Content-Type": "application/json"})
	stop(t, r.cmd)
	spans, services := sink.spans(t)
	put := byName(spans, "PUT /v1/schema")
	if len(put) != 1 || put[0].TraceID != corrTrace || put[0].ParentSpanID != "00f067aa0ba902b7" {
		t.Fatalf("schema write spans %+v", put)
	}
	for _, s := range services {
		if s != "authz" {
			t.Errorf("service.name %q, want the default", s)
		}
	}
	names := sink.metricNames(t)
	for _, n := range []string{"grantd_http_requests_total", "wicket_sessions", "toolgate_approvals_pending", "authz_telemetry_spans_queued"} {
		if !names[n] {
			t.Errorf("metric %s was not exported", n)
		}
	}
	// One exporter for the process: one final metrics export, not one per part.
	sink.mu.Lock()
	n := len(sink.mets)
	sink.mu.Unlock()
	if n != 1 {
		t.Errorf("%d metrics exports, want 1", n)
	}
}

// TestMainTelemetryConfigErrors: a malformed OpenTelemetry variable stops
// the process at start with the variable named, rather than quietly
// leaving telemetry off.
func TestMainTelemetryConfigErrors(t *testing.T) {
	// serve needs no other config to reach it; run reads the variables before
	// any part starts.
	for _, args := range []string{"serve", "run"} {
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), "AUTHZ_TEST_MAIN_ARGS="+args, "AUTHZ_CONFIG=",
			"OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:1", "OTEL_EXPORTER_OTLP_PROTOCOL=grpc")
		cmd.Env = append(cmd.Env, serveEnv...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if err := waitExit(t, cmd); err == nil {
			t.Errorf("%s started with an unsupported OTLP protocol", args)
		}
		if !strings.Contains(out.String(), "OTEL_EXPORTER_OTLP_PROTOCOL") {
			t.Errorf("%s: output does not name the variable:\n%s", args, out.String())
		}
	}
}

// TestMainMCPCollectorHangs runs authz mcp serve against a collector that
// takes every request and never answers. Tool calls stay fast, the spans
// that do not fit the queue are dropped and counted on the admin
// /metrics, and SIGTERM still ends the process with exit 0 once the last
// export has had its few seconds, not the minute of its request timeout.
func TestMainMCPCollectorHangs(t *testing.T) {
	release := make(chan struct{})
	var held atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		held.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(sink.Close)
	t.Cleanup(func() { close(release) }) // runs first, so Close does not wait on held requests
	dir := t.TempDir()
	box := filepath.Join(dir, "box")
	os.MkdirAll(box, 0o700)
	os.WriteFile(filepath.Join(box, "a.txt"), []byte("hello"), 0o600)
	fs, err := fakeserver.New(fakeserver.Config{Sandbox: box})
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(fs)
	defer up.Close()
	const agentKey = "tgk_otel_hang_0123456789abcdefghijklmnop"
	const adminToken = "admin-0123456789abcdefghijklmnopqrstuv"
	cfg := fmt.Sprintf(`{"tokens":{"issuer":"authz","audience":"otel-test"},
	  "agents":[{"id":"bot","owner":"alice","scopes":["files:read"],"token_sha256":%q}],
	  "upstreams":[{"name":"fake","url":"%s/mcp"}]}`, sha256Hex(agentKey), up.URL)
	pol := `{"version":1,"rules":[{"id":"files","effect":"allow","scopes":["files:read"],"upstreams":["fake"],"tools":["read_file"]}]}`
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(dir, "policy.json"), []byte(pol), 0o600)
	cmd, ch := startChild(t, "authz", "mcp serve", false, "AUTHZ_MCP_ADDR=127.0.0.1:0", "AUTHZ_MCP_ADMIN_ADDR=127.0.0.1:0",
		"AUTHZ_MCP_ADMIN_TOKEN="+adminToken,
		"AUTHZ_MCP_CONFIG="+filepath.Join(dir, "config.json"), "AUTHZ_MCP_POLICY="+filepath.Join(dir, "policy.json"),
		"AUTHZ_MCP_AUDIT_LOG="+filepath.Join(dir, "audit.jsonl"), "AUTHZ_MCP_AUDIT_KEY="+strings.Repeat("ab", 32), "AUTHZ_MCP_POLICY_POLL=0",
		"OTEL_EXPORTER_OTLP_ENDPOINT="+sink.URL, "OTEL_EXPORTER_OTLP_TIMEOUT=60000", "OTEL_BSP_SCHEDULE_DELAY=10",
		"OTEL_BSP_MAX_QUEUE_SIZE=16", "OTEL_BSP_MAX_EXPORT_BATCH_SIZE=4", "OTEL_METRIC_EXPORT_INTERVAL=3600000")
	logs := collect(ch)
	addr := waitAddr(t, logs)
	admin := waitAdminAddr(t, logs)
	waitField(t, logs, "otlp export on", "traces")
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fake.read_file","arguments":{"path":"a.txt"},` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	hdr := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"Authorization": "Bearer " + agentKey, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "fake.read_file"}
	var slowest time.Duration
	for range 60 {
		start := time.Now()
		send(t, "POST", "http://"+addr+"/mcp", body, "", hdr)
		slowest = max(slowest, time.Since(start))
	}
	if slowest > 2*time.Second {
		t.Fatalf("the slowest call with the collector hanging took %s", slowest)
	}
	if held.Load() != 1 {
		t.Fatalf("the collector holds %d requests, want the exporter's one", held.Load())
	}
	req, _ := http.NewRequest("GET", "http://"+admin+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	dropped := ""
	for _, line := range strings.Split(string(m), "\n") {
		if v, ok := strings.CutPrefix(line, `authz_telemetry_spans_dropped_total{reason="queue_full"} `); ok {
			dropped = v
		}
	}
	if dropped == "" || dropped == "0" {
		t.Fatalf("queue_full drops %q on the admin /metrics", dropped)
	}

	// The drain waits up to five seconds on a connection the client
	// dialled and never used; closing them leaves only the exporter's
	// time to measure.
	http.DefaultClient.CloseIdleConnections()
	start := time.Now()
	stop(t, cmd)
	if d := time.Since(start); d > part.TelemetryStopTimeout+3*time.Second {
		t.Fatalf("stopping took %s with the collector hanging", d)
	} else {
		t.Logf("slowest call %s; %s spans dropped with the queue full; stopped in %s", slowest, dropped, d)
	}
}
