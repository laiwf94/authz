package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// The benchmarks in this file are the MCP paths bench/thresholds.json
// gates beside BenchmarkToolCall and BenchmarkToolCallDenied: a call that
// needs a person's approval, and a call whose upstream answers as an event
// stream. Like those two they run end to end over HTTP against newEnv's
// gateway, so a change anywhere on the path shows up in the gate.

// approvalCycle is the whole life of an approved call: the agent's call
// opens a request and is told it is pending, an approver approves it
// through the admin API, and the agent's retry runs once on the upstream.
// It returns the pending reply's request id and the final reply.
func approvalCycle(e *env, args map[string]any) (string, reply, error) {
	r := e.call(aliceKey, "fake.translate", args, lang("de"))
	if r.errCode() != mcp.CodeApprovalPending {
		return "", r, fmt.Errorf("first call: want pending (%d), got %s", mcp.CodeApprovalPending, r.raw)
	}
	id, _ := r.errData()["approval_id"].(string)
	if id == "" {
		return "", r, fmt.Errorf("pending reply without approval_id: %s", r.raw)
	}
	if d := e.admin("POST", "/admin/approvals/"+id+"/approve", `{}`); d.status != http.StatusOK {
		return id, d, fmt.Errorf("approve %s: %d %s", id, d.status, d.raw)
	}
	r = e.call(aliceKey, "fake.translate", args, lang("de"))
	if r.status != http.StatusOK || r.body["error"] != nil {
		return id, r, fmt.Errorf("approved call: %s", r.raw)
	}
	return id, r, nil
}

func approvalEnv(tb testing.TB) *env {
	// No rate limit or quota: the benchmark makes thousands of calls.
	return newEnv(tb, func(c *Config) { c.Agents[0].Limits = nil })
}

// BenchmarkToolCallApproval measures the approval path.
//
//   - pending: a call that joins a request already waiting for approval
//     and is answered -31004 at once (approvals.wait_seconds 0): policy,
//     the approval binding over the canonical arguments, one audit record.
//   - approved: approvalCycle, three requests per op: the call that opens
//     the request (approval_requested and the call's records), the admin
//     API's approval (approval_decided), and the call that uses the grant
//     and reaches the upstream.
func BenchmarkToolCallApproval(b *testing.B) {
	b.Run("pending", func(b *testing.B) {
		e := approvalEnv(b)
		args := map[string]any{"text": "hello", "language": "de"}
		if r := e.call(aliceKey, "fake.translate", args, lang("de")); r.errCode() != mcp.CodeApprovalPending {
			b.Fatal(r.raw)
		}
		for b.Loop() {
			if r := e.call(aliceKey, "fake.translate", args, lang("de")); r.errCode() != mcp.CodeApprovalPending {
				b.Fatal(r.raw)
			}
		}
	})
	b.Run("approved", func(b *testing.B) {
		e := approvalEnv(b)
		args := map[string]any{"text": "hello", "language": "de"}
		for b.Loop() {
			if _, _, err := approvalCycle(e, args); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// sseProgressEvents is how many notifications/progress events the
// streaming upstream sends before the result.
const sseProgressEvents = 8

// sseUpstream stands in front of the fake MCP server. It answers
// tools/call of echo itself, as an event stream (text/event-stream) of
// progress notifications followed by the result, the way a server that
// reports progress on a long call answers; everything else (initialize,
// tools/list) goes to the fake unchanged.
type sseUpstream struct {
	fake  http.Handler
	calls atomic.Int64
}

func (s *sseUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string `json:"name"`
			Arguments struct {
				Text string `json:"text"`
			} `json:"arguments"`
			Meta struct {
				ProgressToken json.RawMessage `json:"progressToken"`
			} `json:"_meta"`
		} `json:"params"`
	}
	if json.Unmarshal(body, &req) != nil || req.Method != "tools/call" || req.Params.Name != "echo" {
		r.Body = io.NopCloser(bytes.NewReader(body))
		s.fake.ServeHTTP(w, r)
		return
	}
	s.calls.Add(1)
	token := req.Params.Meta.ProgressToken
	if len(token) == 0 {
		token = json.RawMessage(`"bench"`)
	}
	text, _ := json.Marshal(req.Params.Arguments.Text)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	f, _ := w.(http.Flusher)
	for i := 1; i <= sseProgressEvents; i++ {
		fmt.Fprintf(w, "id: %d\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\","+
			"\"params\":{\"progressToken\":%s,\"progress\":%d,\"total\":%d,\"message\":\"step %d of %d\"}}\n\n",
			i, token, i, sseProgressEvents+1, i, sseProgressEvents+1)
		if f != nil {
			f.Flush()
		}
	}
	fmt.Fprintf(w, "id: %d\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":%s}]}}\n\n",
		sseProgressEvents+1, req.ID, text)
}

// streamingEnv is newEnv with its upstream behind sseUpstream.
func streamingEnv(tb testing.TB) (*env, *sseUpstream) {
	up := &sseUpstream{}
	e := newEnv(tb, func(c *Config) {
		target, err := url.Parse(c.Upstreams[0].URL)
		if err != nil {
			tb.Fatal(err)
		}
		up.fake = httputil.NewSingleHostReverseProxy(&url.URL{Scheme: target.Scheme, Host: target.Host})
		ts := httptest.NewServer(up)
		tb.Cleanup(ts.Close)
		c.Upstreams[0].URL = ts.URL + target.Path
	})
	return e, up
}

// BenchmarkToolCallStreaming measures an allowed call of echo whose
// upstream answers as an event stream: eight progress events, then the
// result. The gateway reads the stream up to the response with the call's
// id, under the upstream's response limit, and answers the agent with
// JSON; beside BenchmarkToolCall it isolates the cost of reading events.
func BenchmarkToolCallStreaming(b *testing.B) {
	e, _ := streamingEnv(b)
	args := map[string]any{"text": "hello"}
	if r := e.call(bobKey, "fake.echo", args); r.status != http.StatusOK || r.text() != "hello" {
		b.Fatal(r.raw)
	}
	for b.Loop() {
		if r := e.call(bobKey, "fake.echo", args); r.status != http.StatusOK {
			b.Fatal(r.raw)
		}
	}
}

// TestGatedApprovalPath checks what BenchmarkToolCallApproval measures, so
// the gate cannot time a path that went wrong: every cycle opens a new
// request, the approved call reaches the upstream exactly once, the grant
// is used up, and the audit log records each step and still verifies.
func TestGatedApprovalPath(t *testing.T) {
	e := approvalEnv(t)
	args := map[string]any{"text": "hello", "language": "de"}
	before := e.fake.Calls()
	seen := map[string]bool{}
	const cycles = 5
	for i := range cycles {
		id, r, err := approvalCycle(e, args)
		if err != nil {
			t.Fatalf("cycle %d: %v", i, err)
		}
		if seen[id] {
			t.Fatalf("cycle %d reused request %s", i, id)
		}
		seen[id] = true
		if !strings.Contains(r.text(), "hello") {
			t.Fatalf("cycle %d: approved call answered %s", i, r.raw)
		}
		if again := e.admin("GET", "/admin/approvals/"+id, ""); again.status != http.StatusNotFound {
			t.Fatalf("cycle %d: request %s after use: %d %s", i, id, again.status, again.raw)
		}
	}
	if got := e.fake.Calls() - before; got != cycles {
		t.Fatalf("the upstream ran %d calls in %d cycles", got, cycles)
	}
	// The pending variant: joining a waiting request opens no new one.
	r := e.call(aliceKey, "fake.translate", args, lang("de"))
	id, _ := r.errData()["approval_id"].(string)
	for range 3 {
		j := e.call(aliceKey, "fake.translate", args, lang("de"))
		if j.errCode() != mcp.CodeApprovalPending || j.errData()["approval_id"] != id {
			t.Fatalf("joining %s: %s", id, j.raw)
		}
	}
	if got := e.fake.Calls() - before; got != cycles {
		t.Fatalf("a pending call reached the upstream: %d calls", got)
	}
	n := 0
	for _, rec := range e.auditRecords() {
		if rec.Event == audit.EventApprovalDecided {
			n++
		}
	}
	if n != cycles {
		t.Fatalf("%d approval_decided records, want %d", n, cycles)
	}
	verifyAuditLog(t, e)
}

// TestGatedStreamingPath checks what BenchmarkToolCallStreaming measures:
// the call is answered from the event stream's result, once per call, and
// the progress events before it do not end the read early or reach the
// agent as the answer.
func TestGatedStreamingPath(t *testing.T) {
	e, up := streamingEnv(t)
	for i := range 5 {
		text := fmt.Sprintf("hello %d", i)
		r := e.call(bobKey, "fake.echo", map[string]any{"text": text})
		if r.status != http.StatusOK || r.body["error"] != nil || r.text() != text {
			t.Fatalf("call %d: %d %s", i, r.status, r.raw)
		}
	}
	if got := up.calls.Load(); got != 5 {
		t.Fatalf("the streaming upstream answered %d calls, want 5", got)
	}
	// The upstream really streams: its answer is an event stream with the
	// progress events first.
	req, _ := http.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"}}}`))
	rec := httptest.NewRecorder()
	up.ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("upstream content type %q", ct)
	}
	if n := strings.Count(rec.Body.String(), "notifications/progress"); n != sseProgressEvents {
		t.Fatalf("%d progress events, want %d", n, sseProgressEvents)
	}
	verifyAuditLog(t, e)
}
