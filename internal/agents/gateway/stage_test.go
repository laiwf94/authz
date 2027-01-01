package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/laiwf94/authz/internal/platform/audit"

	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/authz/engine"
)

// stageCounts reads every stage's ok and error counts.
func stageCounts(g *Gateway) map[string][2]uint64 {
	out := map[string][2]uint64{}
	for name, s := range map[string]interface{ Count(bool) uint64 }{
		"list_tools": g.stages.listTools, "call_tool": g.stages.callTool, "policy": g.stages.policy,
		"approval": g.stages.approval, "upstream": g.stages.upstream, "authenticate": g.stages.authenticate,
		"audit_started": g.stages.auditStarted, "audit_result": g.stages.auditResult,
	} {
		out[name] = [2]uint64{s.Count(false), s.Count(true)}
	}
	return out
}

func stageDiff(after, before map[string][2]uint64) string {
	var b strings.Builder
	for _, n := range []string{"list_tools", "call_tool", "policy", "approval", "upstream", "authenticate", "audit_started", "audit_result"} {
		fmt.Fprintf(&b, "%s %d/%d ", n, after[n][0]-before[n][0], after[n][1]-before[n][1])
	}
	return strings.TrimSpace(b.String())
}

// Every tool call's stages are timed into authz_stage_duration_seconds with
// no trace recorded. A stage is an error when it could not do its work: a
// relationship check that could not be made, an upstream that failed, a
// call that ended in an outage. A denial or a call waiting for approval is
// not an error.
func TestToolCallStages(t *testing.T) {
	eng := localEngine(t, "project:p1#editor@user:alice")
	var down atomic.Bool
	e := newCheckEnv(t, func(context.Context) (engine.Engine, error) {
		if down.Load() {
			return nil, errors.New("engine stopped")
		}
		return eng, nil
	})
	step := func(name, want string, call func()) {
		t.Helper()
		before := stageCounts(e.gw)
		call()
		if got := stageDiff(stageCounts(e.gw), before); got != want {
			t.Errorf("%s: stages %s, want %s", name, got, want)
		}
	}
	step("first call, which lists the tools", "list_tools 1/0 call_tool 1/0 policy 1/0 approval 0/0 upstream 1/0 authenticate 1/0 audit_started 1/0 audit_result 1/0", func() {
		if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "p1"}, nil); r.text() != "p1" {
			t.Fatalf("call: %s", r.raw)
		}
	})
	step("denied by the check", "list_tools 0/0 call_tool 1/0 policy 1/0 approval 0/0 upstream 0/0 authenticate 1/0 audit_started 0/0 audit_result 1/0", func() {
		if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "p2"}, nil); !strings.Contains(r.raw, "denied") {
			t.Fatalf("call: %s", r.raw)
		}
	})
	step("unknown tool", "list_tools 0/0 call_tool 1/0 policy 0/0 approval 0/0 upstream 0/0 authenticate 1/0 audit_started 0/0 audit_result 1/0", func() {
		e.call(aliceKey, "nope.tool", map[string]any{}, nil)
	})
	down.Store(true)
	step("engine down", "list_tools 0/0 call_tool 0/1 policy 0/1 approval 0/0 upstream 0/0 authenticate 1/0 audit_started 0/0 audit_result 1/0", func() {
		if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "p1"}, nil); r.errCode() != mcp.CodeCheckUnavailable {
			t.Fatalf("call: %s", r.raw)
		}
	})
}

func TestToolCallStagesApprovalAndFailure(t *testing.T) {
	var listFails atomic.Bool
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &m)
		if m.Method != "tools/list" || listFails.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"boom","inputSchema":{"type":"object"}}]}}`, m.ID)
	}))
	defer bad.Close()
	e := newEnv(t, func(c *Config) {
		c.Upstreams = append(c.Upstreams, UpstreamConfig{Name: "bad", URL: bad.URL, TimeoutMS: 2000, ToolsTTLSeconds: 30})
	})
	e.rpc(aliceKey, "tools/list", nil, nil)
	step := func(name, want string, call func()) {
		t.Helper()
		before := stageCounts(e.gw)
		call()
		if got := stageDiff(stageCounts(e.gw), before); got != want {
			t.Errorf("%s: stages %s, want %s", name, got, want)
		}
	}
	step("waits for approval", "list_tools 0/0 call_tool 1/0 policy 1/0 approval 1/0 upstream 0/0 authenticate 1/0 audit_started 0/0 audit_result 1/0", func() {
		if r := e.call(aliceKey, "fake.translate", map[string]any{"text": "hello", "language": "de"}, lang("de")); r.errCode() != mcp.CodeApprovalPending {
			t.Fatalf("call needing approval: %s", r.raw)
		}
	})
	writePolicy(t, e, `{"version":1,"rules":[{"id":"all","effect":"allow","agents":["*"],"upstreams":["*"],"tools":["*"]}]}`)
	e.rpc(bobKey, "tools/list", nil, nil)
	step("failing upstream", "list_tools 0/0 call_tool 0/1 policy 1/0 approval 0/0 upstream 0/1 authenticate 1/0 audit_started 1/0 audit_result 1/0", func() {
		if r := e.call(bobKey, "bad.boom", nil, nil); r.errCode() != mcp.CodeUpstreamError {
			t.Fatalf("call to a failing upstream: %s", r.raw)
		}
	})
	// A list that fails is an error of its own stage.
	listFails.Store(true)
	before := stageCounts(e.gw)
	_, err := e.gw.toolsOf(context.Background(), &upstream{cfg: e.gw.upstreams().get("bad").cfg, client: e.gw.upstreams().get("bad").client, br: e.gw.upstreams().get("bad").br})
	if err == nil {
		t.Fatal("a failing tools/list succeeded")
	}
	if got := stageDiff(stageCounts(e.gw), before); got != "list_tools 0/1 call_tool 0/0 policy 0/0 approval 0/0 upstream 0/0 authenticate 0/0 audit_started 0/0 audit_result 0/0" {
		t.Fatalf("failed list: stages %s", got)
	}
}

// A call the audit log cannot take is an error of the audit_started stage,
// and of the call (an outage); the upstream is never contacted, and no
// record ends the call, since the started record was never written.
func TestToolCallStagesAuditFailure(t *testing.T) {
	e := newEnv(t)
	e.rpc(aliceKey, "tools/list", nil, nil)
	e.auditLog.Close() // every write now fails
	before := stageCounts(e.gw)
	if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "x"}); r.errCode() != mcp.CodeAuditUnavailable {
		t.Fatalf("call with the audit log closed: %s", r.raw)
	}
	want := "list_tools 0/0 call_tool 0/1 policy 1/0 approval 0/0 upstream 0/0 authenticate 1/0 audit_started 0/1 audit_result 0/0"
	if got := stageDiff(stageCounts(e.gw), before); got != want {
		t.Fatalf("stages %s, want %s", got, want)
	}
	// A refusal's record that cannot be written is an error of audit_result.
	before = stageCounts(e.gw)
	e.call(aliceKey, "nope.tool", map[string]any{})
	want = "list_tools 0/0 call_tool 1/0 policy 0/0 approval 0/0 upstream 0/0 authenticate 1/0 audit_started 0/0 audit_result 0/1"
	if got := stageDiff(stageCounts(e.gw), before); got != want {
		t.Fatalf("unknown tool: stages %s, want %s", got, want)
	}
}

// With DeferResultSync the record that ends a call is written, not yet
// fsynced, when the agent is answered: a completed call's two records and a
// refusal's one are in the file by then, the stages are timed as before,
// and closing the log leaves them all durable and verified.
func TestDeferResultSync(t *testing.T) {
	e := newEnv(t)
	e.gw.opt.DeferResultSync = true
	e.rpc(aliceKey, "tools/list", nil, nil)
	stagesIn := func() map[string]int {
		t.Helper()
		n := map[string]int{}
		for _, r := range e.auditRecords() {
			var d struct{ Stage string }
			if json.Unmarshal(r.Data, &d) == nil && d.Stage != "" {
				n[d.Stage]++
			}
		}
		return n
	}
	before := stageCounts(e.gw)
	if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "deferred"}); r.text() != "deferred" {
		t.Fatalf("call: %s", r.raw)
	}
	want := "list_tools 0/0 call_tool 1/0 policy 1/0 approval 0/0 upstream 1/0 authenticate 1/0 audit_started 1/0 audit_result 1/0"
	if got := stageDiff(stageCounts(e.gw), before); got != want {
		t.Errorf("stages %s, want %s", got, want)
	}
	if n := stagesIn(); n["started"] != 1 || n["completed"] != 1 {
		t.Fatalf("records when the answer arrived: %v", n)
	}
	e.call(aliceKey, "nope.tool", map[string]any{})
	e.call(aliceKey, "fake.read_file", map[string]any{"path": "../secret.txt"})
	if n := stagesIn(); n["refused"] != 2 {
		t.Fatalf("refusals' records when the answers arrived: %v", n)
	}
	if err := e.auditLog.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := e.auditLog.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if res, err := audit.Verify(f); err != nil || res.TornBytes != 0 {
		t.Fatalf("verify: %+v %v", res, err)
	}
}
