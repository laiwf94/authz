package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/fakeserver"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/agents/policy"
	"github.com/laiwf94/authz/internal/platform/audit"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// The in-process benchmarks measure what the gateway itself spends on a tool
// call. The agent's request is handed to Gateway.Handler without a network
// or an HTTP client, and the upstream is an http.RoundTripper that answers
// tools/call of echo from a canned body (anything else goes to the fake MCP
// server). What remains in the count is the gateway's work: reading the
// request, authentication, policy, canonical arguments, the audit records,
// the upstream client and the response, plus a few allocations of the
// harness that are the same before and after any change to the gateway.

// memUpstream answers tools/call from a fixed result and passes every other
// request to the fake MCP server through a recorder.
type memUpstream struct {
	fake *fakeserver.Server
	mu   sync.Mutex
	body []byte
	out  []byte
}

var (
	idMember     = []byte(`"id":`)
	toolsCallReq = []byte(`"method":"tools/call"`)
)

type memBody struct{ bytes.Reader }

func (*memBody) Close() error { return nil }

func (m *memUpstream) RoundTrip(r *http.Request) (*http.Response, error) {
	m.mu.Lock()
	m.body = m.body[:0]
	var err error
	for {
		if len(m.body) == cap(m.body) {
			m.body = append(m.body, 0)[:len(m.body)]
		}
		var n int
		n, err = r.Body.Read(m.body[len(m.body):cap(m.body)])
		m.body = m.body[:len(m.body)+n]
		if err != nil {
			break
		}
	}
	_ = r.Body.Close()
	if err != io.EOF {
		m.mu.Unlock()
		return nil, err
	}
	if !bytes.Contains(m.body, toolsCallReq) {
		body := bytes.Clone(m.body)
		m.mu.Unlock()
		r2 := r.Clone(r.Context())
		r2.Body = io.NopCloser(bytes.NewReader(body))
		rec := httptest.NewRecorder()
		m.fake.ServeHTTP(rec, r2)
		return rec.Result(), nil
	}
	i := bytes.Index(m.body, idMember) + len(idMember)
	j := i
	for j < len(m.body) && m.body[j] >= '0' && m.body[j] <= '9' {
		j++
	}
	m.out = append(m.out[:0], `{"jsonrpc":"2.0","id":`...)
	m.out = append(m.out, m.body[i:j]...)
	m.out = append(m.out, `,"result":{"content":[{"type":"text","text":"hello"}]}}`...)
	b := &memBody{}
	b.Reset(bytes.Clone(m.out))
	m.mu.Unlock()
	return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: b, ContentLength: int64(b.Len()), Request: r}, nil
}

// memWriter is a reusable http.ResponseWriter.
type memWriter struct {
	h      http.Header
	status int
	buf    bytes.Buffer
}

func (w *memWriter) Header() http.Header         { return w.h }
func (w *memWriter) WriteHeader(code int)        { w.status = code }
func (w *memWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *memWriter) reset() {
	clear(w.h)
	w.status = http.StatusOK
	w.buf.Reset()
}

type inProcess struct {
	gw   *Gateway
	h    http.Handler
	url  *url.URL
	w    memWriter
	body bytes.Reader
}

func newInProcess(tb testing.TB) *inProcess {
	tb.Helper()
	dir := tb.TempDir()
	fake, err := fakeserver.New(fakeserver.Config{Sandbox: dir, Token: upstreamKey})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { fake.Close() })
	cfg, err := ParseConfig([]byte(fmt.Sprintf(`{
	  "agents": [{"id": "bob-bot", "owner": "bob", "token_sha256": %q},
	             {"id": "alice-bot", "owner": "alice", "token_sha256": %q}],
	  "upstreams": [{"name": "fake", "url": "http://upstream.invalid/mcp", "credential_env": "FAKE_TOKEN", "timeout_ms": 2000, "tools_ttl_seconds": 3600}]
	}`, hashHex(bobKey), hashHex(aliceKey))), func(string) string { return upstreamKey })
	if err != nil {
		tb.Fatal(err)
	}
	auth, err := cfg.NewAuthenticator(nil, "")
	if err != nil {
		tb.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(testPolicy), 0o600); err != nil {
		tb.Fatal(err)
	}
	pol, err := policy.OpenStore(policyPath, nil)
	if err != nil {
		tb.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(dir, "audit.jsonl"), time.Now)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { al.Close() })
	ps, err := pins.Open(filepath.Join(dir, "pins.json"), time.Now)
	if err != nil {
		tb.Fatal(err)
	}
	gw, err := New(Options{Config: cfg, Auth: auth, Policy: pol, Audit: al, Pins: ps, AuditKey: bytes.Repeat([]byte{9}, 32),
		Metrics: metrics.New(), Transport: &memUpstream{fake: fake}})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { gw.Close() })
	gw.Refresh(context.Background())
	u, _ := url.Parse("http://gateway.invalid/mcp")
	return &inProcess{gw: gw, h: gw.Handler(), url: u, w: memWriter{h: http.Header{}}}
}

// agentCall is a tools/call request in the current protocol revision, with
// the headers it needs.
type agentCall struct {
	body []byte
	hdr  http.Header
}

func newAgentCall(id int, tool, args string) agentCall {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	h.Set("Authorization", "Bearer "+bobKey)
	h.Set(mcp.HeaderProtocolVersion, mcp.VersionModern)
	h.Set(mcp.HeaderMethod, mcp.MethodToolsCall)
	h.Set(mcp.HeaderName, mcp.EncodeHeaderValue(tool))
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s,`+
		`"_meta":{%q:%q,%q:{},%q:{"name":"bench-agent","version":"1"}}}}`, id, tool, args,
		mcp.MetaProtocolVersion, mcp.VersionModern, mcp.MetaClientCapabilities, mcp.MetaClientInfo)
	return agentCall{body: []byte(body), hdr: h}
}

// do serves one agent request and returns the status and response body,
// which is valid until the next call.
func (p *inProcess) do(c agentCall) (int, []byte) {
	body := c.body
	p.body.Reset(body)
	r := &http.Request{Method: http.MethodPost, URL: p.url, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: c.hdr.Clone(), Body: io.NopCloser(&p.body), ContentLength: int64(len(body)), Host: p.url.Host,
		RemoteAddr: "192.0.2.1:1234", RequestURI: p.url.RequestURI()}
	r = r.WithContext(context.Background())
	p.w.reset()
	p.h.ServeHTTP(&p.w, r)
	return p.w.status, p.w.buf.Bytes()
}

var (
	echoCall   = newAgentCall(7, "fake.echo", `{"text":"hello"}`)
	deniedCall = newAgentCall(8, "fake.read_file", `{"path":"../../etc/passwd"}`)
)

// BenchmarkInProcessToolCall is an allowed tools/call of echo: two audit
// records and an upstream round trip through the in-memory transport.
func BenchmarkInProcessToolCall(b *testing.B) {
	p := newInProcess(b)
	if st, out := p.do(echoCall); st != http.StatusOK || !bytes.Contains(out, []byte(`"text":"hello"`)) {
		b.Fatalf("%d %s", st, out)
	}
	b.ReportAllocs()
	for b.Loop() {
		if st, _ := p.do(echoCall); st != http.StatusOK {
			b.Fatal(st)
		}
	}
}

// BenchmarkInProcessToolCallDenied is a call no rule allows (bob-bot has no
// files:read scope): one audit record and no upstream request.
func BenchmarkInProcessToolCallDenied(b *testing.B) {
	p := newInProcess(b)
	if st, out := p.do(deniedCall); st != http.StatusOK || !bytes.Contains(out, []byte(`"error"`)) {
		b.Fatalf("%d %s", st, out)
	}
	b.ReportAllocs()
	for b.Loop() {
		if st, _ := p.do(deniedCall); st != http.StatusOK {
			b.Fatal(st)
		}
	}
}
