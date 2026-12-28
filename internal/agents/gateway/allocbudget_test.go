package gateway

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/agents/jsonrpc"
	"github.com/laiwf94/authz/internal/agents/mcp"
)

// The allocation budgets hold every request path through the gateway to the
// number of heap allocations it makes per request today, so that a change
// that adds one fails CI (#105). Each path is a request the in-process
// harness (inprocess_bench_test.go) serves from end to end: the agent's
// request read, authenticated, decided and answered, with its audit records
// and, for an allowed call, the upstream round trip through the in-memory
// transport. The budgets are in testdata/alloc-budgets.json.
//
// A path is over budget when its mean count per request is more than half an
// allocation above the budget, which an extra allocation on every request
// always is. It is under budget, and fails too, when the mean is more than
// half an allocation below: the budget is then lowered so that the saving
// stays. The half allocation of slack absorbs the pool refills after a
// garbage collection, which add a few allocations every few hundred
// requests. After a change that lowers a count, or one whose extra cost is
// justified, rewrite the file with
//
//	go test -run '^TestAllocationBudgets$' ./internal/agents/gateway -update-budgets
//
// and say why in the commit. The budgets are not held under the race
// detector or the secret scan (budgetsSkip); CI's test job holds them in a
// run of their own.

var updateBudgets = flag.Bool("update-budgets", false, "rewrite testdata/alloc-budgets.json from the measured counts")

const budgetsFile = "testdata/alloc-budgets.json"

// budgetPath is one request path: the request, and what the answer must be,
// so that a path that starts taking another way through the gateway (and
// with it another count) fails as that rather than as a budget change.
type budgetPath struct {
	name string
	call agentCall
	// status is the HTTP status of the answer; code the JSON-RPC error code,
	// 0 for a result.
	status int
	code   int
	runs   int
}

// mcpRequest is a JSON-RPC request in the current protocol revision with
// the given params members besides _meta.
func mcpRequest(key string, id int, method, params string, extra http.Header) agentCall {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	h.Set("Authorization", "Bearer "+key)
	h.Set(mcp.HeaderProtocolVersion, mcp.VersionModern)
	h.Set(mcp.HeaderMethod, method)
	for k, v := range extra {
		h[k] = v
	}
	if params != "" {
		params += ","
	}
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{%s"_meta":{%q:%q,%q:{},%q:{"name":"bench-agent","version":"1"}}}}`,
		id, method, params, mcp.MetaProtocolVersion, mcp.VersionModern, mcp.MetaClientCapabilities, mcp.MetaClientInfo)
	return agentCall{body: []byte(body), hdr: h}
}

func budgetPaths() []budgetPath {
	withKey := func(c agentCall, key string, extra http.Header) agentCall {
		c.hdr = c.hdr.Clone()
		c.hdr.Set("Authorization", "Bearer "+key)
		for k, v := range extra {
			c.hdr[k] = v
		}
		return c
	}
	return []budgetPath{
		// echo, allowed to every agent: two audit records and the upstream.
		{name: "tool_call_allowed", call: echoCall, status: http.StatusOK, runs: 400},
		// read_file, which no rule lets bob-bot see: refused as unknown.
		{name: "tool_call_hidden", call: deniedCall, status: http.StatusOK, code: jsonrpc.CodeInvalidParams, runs: 1000},
		// http_get to a host its rule does not allow: refused by policy.
		{name: "tool_call_denied", call: withKey(newAgentCall(9, "fake.http_get", `{"url":"https://evil.example.net/"}`), aliceKey, nil),
			status: http.StatusOK, code: mcp.CodePolicyDenied, runs: 1000},
		// translate needs approval: every call joins the one pending request.
		{name: "tool_call_pending_approval", call: withKey(newAgentCall(10, "fake.translate", `{"text":"hi","language":"de"}`), aliceKey,
			http.Header{"Mcp-Param-Language": {"de"}}), status: http.StatusOK, code: mcp.CodeApprovalPending, runs: 1000},
		// A key no agent holds: refused before anything else is read.
		{name: "tool_call_unauthenticated", call: withKey(echoCall, "tgk_nobody_0123456789abcdefghijklmnopqrst", nil),
			status: http.StatusUnauthorized, code: mcp.CodeUnauthenticated, runs: 2000},
		// The tools bob-bot may see, from the cached upstream list.
		{name: "tools_list", call: mcpRequest(bobKey, 11, mcp.MethodToolsList, "", nil), status: http.StatusOK, runs: 1000},
		{name: "server_discover", call: mcpRequest(bobKey, 12, mcp.MethodDiscover, "", nil), status: http.StatusOK, runs: 2000},
	}
}

// measureAllocs is testing.AllocsPerRun without its truncation to a whole
// number: the mean heap allocations per call of f, over runs calls after one
// to warm up, with one P so that nothing else runs between them.
func measureAllocs(runs int, f func()) float64 {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	f()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		f()
	}
	runtime.ReadMemStats(&after)
	return float64(after.Mallocs-before.Mallocs) / float64(runs)
}

func readBudgets(t *testing.T) map[string]int {
	t.Helper()
	data, err := os.ReadFile(budgetsFile)
	if err != nil {
		t.Fatal(err)
	}
	var budgets map[string]int
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&budgets); err != nil {
		t.Fatalf("%s: %v", budgetsFile, err)
	}
	return budgets
}

// checkBudget compares a measured mean with its budget: "" when it is
// within half an allocation, otherwise what is wrong.
func checkBudget(name string, mean float64, budget int, ok bool) string {
	switch {
	case !ok:
		return fmt.Sprintf("%s: no budget in %s (measured %.2f allocations per request)", name, budgetsFile, mean)
	case mean > float64(budget)+0.5:
		return fmt.Sprintf("%s: %.2f allocations per request, over its budget of %d", name, mean, budget)
	case mean < float64(budget)-0.5:
		return fmt.Sprintf("%s: %.2f allocations per request, under its budget of %d: lower the budget with -update-budgets so the saving stays",
			name, mean, budget)
	}
	return ""
}

func TestAllocationBudgets(t *testing.T) {
	if budgetsSkip != "" {
		t.Skip(budgetsSkip)
	}
	if testing.Short() {
		t.Skip("measures every path hundreds of times")
	}
	p := newInProcess(t)
	budgets := readBudgets(t)
	paths := budgetPaths()
	measured := make(map[string]int, len(paths))
	var problems []string
	for _, bp := range paths {
		st, out := p.do(bp.call)
		var answer struct {
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(out, &answer); err != nil {
			t.Fatalf("%s: %d %s: %v", bp.name, st, out, err)
		}
		code := 0
		if answer.Error != nil {
			code = answer.Error.Code
		}
		if st != bp.status || code != bp.code || (code == 0 && len(answer.Result) == 0) {
			t.Fatalf("%s: answered %d with code %d, want %d with code %d: %s", bp.name, st, code, bp.status, bp.code, out)
		}
		mean := measureAllocs(bp.runs, func() {
			if st, _ := p.do(bp.call); st != bp.status {
				panic(fmt.Sprintf("%s: status %d", bp.name, st))
			}
		})
		measured[bp.name] = int(math.Round(mean))
		budget, ok := budgets[bp.name]
		t.Logf("%-28s %7.2f allocations per request, budget %d", bp.name, mean, budget)
		if msg := checkBudget(bp.name, mean, budget, ok); msg != "" {
			problems = append(problems, msg)
		}
	}
	for name := range budgets {
		if _, ok := measured[name]; !ok {
			problems = append(problems, fmt.Sprintf("%s: a budget in %s for no path", name, budgetsFile))
		}
	}
	if *updateBudgets {
		data, err := json.MarshalIndent(measured, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.FromSlash(budgetsFile), append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", budgetsFile)
		return
	}
	if len(problems) > 0 {
		slices.Sort(problems)
		t.Fatalf("allocation budgets (%s):\n%s", budgetsFile, strings.Join(problems, "\n"))
	}
}

func TestCheckBudget(t *testing.T) {
	for _, c := range []struct {
		mean   float64
		budget int
		ok     bool
		want   string
	}{
		{183, 183, true, ""},
		{183.49, 183, true, ""},
		{182.51, 183, true, ""},
		{183.51, 183, true, "over its budget of 183"},
		{184, 183, true, "over its budget of 183"},
		{182.4, 183, true, "under its budget of 183"},
		{12, 0, false, "no budget in"},
	} {
		got := checkBudget("p", c.mean, c.budget, c.ok)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("checkBudget(%v, %d, %v) = %q, want %q", c.mean, c.budget, c.ok, got, c.want)
		}
	}
}

// The budgets file names every path once and nothing else, so a path added
// without a budget, or a budget left behind by a removed path, fails even in
// the builds that skip the measurement.
func TestAllocationBudgetsFile(t *testing.T) {
	budgets := readBudgets(t)
	var names []string
	for _, bp := range budgetPaths() {
		names = append(names, bp.name)
		if b, ok := budgets[bp.name]; !ok || b <= 0 {
			t.Errorf("%s: budget %d in %s", bp.name, b, budgetsFile)
		}
	}
	if len(names) != len(budgets) {
		t.Errorf("%s has %d budgets for %d paths", budgetsFile, len(budgets), len(names))
	}
}
