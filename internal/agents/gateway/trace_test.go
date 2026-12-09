package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/trace"
	"github.com/laiwf94/authz/internal/platform/trace/tracetest"
)

// localEngine is an in-process engine over checkTestSchema with
// relationships, so the relationship checks a tool rule makes go through
// engine.Local and its spans.
func localEngine(t *testing.T, relationships ...string) *engine.Local {
	t.Helper()
	st, err := store.Open(store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tok, err := token.NewIssuer(bytes.Repeat([]byte{3}, token.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Options{Store: st, Tokens: tok, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteSchema(checkTestSchema); err != nil {
		t.Fatal(err)
	}
	ups := make([]store.Update, len(relationships))
	for i, s := range relationships {
		r, err := store.ParseRelationship(s)
		if err != nil {
			t.Fatal(err)
		}
		ups[i] = store.Update{Op: store.OpTouch, Relationship: r}
	}
	if _, err := eng.Write(context.Background(), engine.WriteRequest{Updates: ups}); err != nil {
		t.Fatal(err)
	}
	return eng
}

// A tool call under a recorded trace has a span for the call with a child
// per stage: the policy decision with the in-process check it made, and
// the upstream request with the client span the upstream sees as its
// parent. The caller's trace ID runs through all of them and is the
// correlation ID of the call's audit records.
func TestToolCallSpans(t *testing.T) {
	eng := localEngine(t, "project:p1#editor@user:alice")
	e := newCheckEnv(t, func(context.Context) (engine.Engine, error) { return eng, nil })
	var rec tracetest.Recorder
	ts := httptest.NewServer(trace.Middleware(rec.Tracer(), e.gw.Handler()))
	defer ts.Close()
	e.gwURL = ts.URL + "/mcp"

	const callerTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
	tp := "00-" + callerTrace + "-00f067aa0ba902b7-01"
	// The first call fetches the upstream's tools, under its own stage.
	if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "p1"}, map[string]string{"Traceparent": tp}); r.text() != "p1" {
		t.Fatalf("call: %s", r.raw)
	}
	lt := rec.Named("mcp.list_tools")
	if len(lt) != 1 || tracetest.Attr(lt[0], "mcp.upstream") != "fake" || len(rec.Named("HTTP POST")) < 2 {
		t.Fatalf("tools list spans %+v", rec.Spans())
	}
	if tree, _ := tracetest.Tree(rec.Spans()); !strings.HasPrefix(tree, "POST /mcp\n  mcp.call_tool\n    mcp.list_tools\n      HTTP POST\n") {
		t.Fatalf("first call's trace\n%s", tree)
	}
	rec.Reset()
	r := e.call(aliceKey, "fake.echo", map[string]any{"text": "p1"}, map[string]string{"Traceparent": tp, "Tracestate": "rojo=1"})
	if r.text() != "p1" {
		t.Fatalf("call: %s", r.raw)
	}
	spans := rec.Spans()
	tree, err := tracetest.Tree(spans)
	if err != nil {
		t.Fatal(err)
	}
	want := "POST /mcp\n  mcp.call_tool\n    mcp.policy\n      authz.check\n    mcp.upstream\n      HTTP POST\n"
	if tree != want {
		t.Fatalf("trace\n%s\nwant\n%s", tree, want)
	}
	for _, s := range spans {
		if s.TraceID.String() != callerTrace || s.State != "rojo=1" || !s.Sampled() {
			t.Fatalf("span %s: %s %q", s.Name, s.Traceparent(), s.State)
		}
	}
	root := rec.Named("POST /mcp")[0]
	if root.Parent.String() != "00f067aa0ba902b7" || tracetest.Attr(root, "http.response.status_code") != int64(200) {
		t.Fatalf("server span %+v", root)
	}
	call := rec.Named("mcp.call_tool")[0]
	for k, v := range map[string]any{"mcp.agent": "alice-bot", "mcp.tool": "fake.echo", "mcp.outcome": "ok",
		"mcp.decision": "allow", "mcp.rule_id": "echo-projects"} {
		if got := tracetest.Attr(call, k); got != v {
			t.Errorf("call span %s = %v, want %v", k, got, v)
		}
	}
	pol := rec.Named("mcp.policy")[0]
	if tracetest.Attr(pol, "mcp.allowed") != true || tracetest.Attr(pol, "mcp.checks") != int64(1) {
		t.Errorf("policy span %+v", pol.Attrs)
	}
	chk := rec.Named("authz.check")[0]
	if tracetest.Attr(chk, "authz.allowed") != true || tracetest.Attr(chk, "authz.permission") != "edit" ||
		tracetest.Attr(chk, "authz.resource_type") != "project" {
		t.Errorf("check span %+v", chk.Attrs)
	}
	up := rec.Named("mcp.upstream")[0]
	client := rec.Named("HTTP POST")[0]
	if tracetest.Attr(up, "mcp.upstream") != "fake" || client.Kind != trace.KindClient ||
		tracetest.Attr(client, "http.response.status_code") != int64(200) {
		t.Errorf("upstream spans %+v %+v", up.Attrs, client.Attrs)
	}
	// Each of the calls' audit records carries the caller's trace ID.
	n := 0
	for _, a := range e.auditRecords() {
		if a.Event == "tool_call" && a.CorrelationID == callerTrace {
			n++
		}
	}
	if n != 4 {
		t.Fatalf("%d tool_call records with the caller's trace ID, want 4 (started and completed, for both calls)", n)
	}

	// A call the check denies ends at the policy stage, and the outcome
	// is on the call's span.
	rec.Reset()
	r = e.call(aliceKey, "fake.echo", map[string]any{"text": "p2"}, map[string]string{"Traceparent": tp})
	if !strings.Contains(r.raw, "denied") {
		t.Fatalf("call: %s", r.raw)
	}
	tree, _ = tracetest.Tree(rec.Spans())
	if want := "POST /mcp\n  mcp.call_tool\n    mcp.policy\n      authz.check\n"; tree != want {
		t.Fatalf("trace\n%s\nwant\n%s", tree, want)
	}
	call = rec.Named("mcp.call_tool")[0]
	if tracetest.Attr(call, "mcp.outcome") != "denied" || tracetest.Attr(call, "mcp.decision") != "deny" ||
		tracetest.Attr(rec.Named("authz.check")[0], "authz.allowed") != false {
		t.Fatalf("denied call span %+v", call.Attrs)
	}

	// An unknown tool is refused before any stage.
	rec.Reset()
	e.call(aliceKey, "nope.tool", map[string]any{}, map[string]string{"Traceparent": tp})
	if tree, _ = tracetest.Tree(rec.Spans()); tree != "POST /mcp\n  mcp.call_tool\n" ||
		tracetest.Attr(rec.Named("mcp.call_tool")[0], "mcp.outcome") != "unknown_tool" {
		t.Fatalf("unknown tool trace %q", tree)
	}

	// A caller that does not sample is followed: nothing is recorded,
	// and the upstream still gets the caller's trace ID.
	rec.Reset()
	if r := e.call(aliceKey, "fake.echo", map[string]any{"text": "p1"}, map[string]string{"Traceparent": tp[:53] + "00"}); r.text() != "p1" {
		t.Fatalf("call: %s", r.raw)
	}
	if n := len(rec.Spans()); n != 0 {
		t.Fatalf("%d spans recorded for an unsampled trace", n)
	}
}

// A call waiting for approval has an approval stage, and an upstream that
// fails marks its stage and client span as failed.
func TestToolCallSpansApprovalAndFailure(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &m)
		if m.Method != "tools/list" {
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
	var rec tracetest.Recorder
	ts := httptest.NewServer(trace.Middleware(rec.Tracer(), e.gw.Handler()))
	defer ts.Close()
	e.gwURL = ts.URL + "/mcp"
	tp := "00-" + logging.NewCorrelationID() + "-00f067aa0ba902b7-01"

	e.rpc(aliceKey, "tools/list", nil, nil)
	rec.Reset()
	hdr := lang("de")
	hdr["Traceparent"] = tp
	r := e.call(aliceKey, "fake.translate", map[string]any{"text": "hello", "language": "de"}, hdr)
	if r.errCode() != mcp.CodeApprovalPending {
		t.Fatalf("call needing approval: %s", r.raw)
	}
	tree, _ := tracetest.Tree(rec.Spans())
	if want := "POST /mcp\n  mcp.call_tool\n    mcp.policy\n    mcp.approval\n"; tree != want {
		t.Fatalf("trace\n%s\nwant\n%s", tree, want)
	}
	ap := rec.Named("mcp.approval")[0]
	if tracetest.Attr(ap, "mcp.outcome") != "approval_pending" || tracetest.Attr(ap, "mcp.approvals_required") != int64(1) {
		t.Fatalf("approval span %+v", ap.Attrs)
	}

	writePolicy(t, e, `{"version":1,"rules":[{"id":"all","effect":"allow","agents":["*"],"upstreams":["*"],"tools":["*"]}]}`)
	e.rpc(bobKey, "tools/list", nil, nil)
	rec.Reset()
	r = e.call(bobKey, "bad.boom", nil, map[string]string{"Traceparent": tp})
	if r.errCode() != mcp.CodeUpstreamError {
		t.Fatalf("call to a failing upstream: %s", r.raw)
	}
	tree, _ = tracetest.Tree(rec.Spans())
	if want := "POST /mcp\n  mcp.call_tool\n    mcp.policy\n    mcp.upstream\n      HTTP POST\n"; tree != want {
		t.Fatalf("trace\n%s\nwant\n%s", tree, want)
	}
	up, cl := rec.Named("mcp.upstream")[0], rec.Named("HTTP POST")[0]
	if up.Status != trace.StatusError || cl.Status != trace.StatusError ||
		tracetest.Attr(cl, "http.response.status_code") != int64(500) {
		t.Fatalf("upstream spans %+v %+v", up, cl)
	}
	if tracetest.Attr(rec.Named("mcp.call_tool")[0], "mcp.outcome") != "upstream_error" {
		t.Fatalf("call span %+v", rec.Named("mcp.call_tool")[0].Attrs)
	}
}
