//go:build unix

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
)

// AUTHZ_MCP_AUDIT_RESULT_SYNC and $.mcp.audit_result_sync choose when the
// record that ends a tool call is fsynced: before the answer (the default)
// or after it. Anything else is refused, and a change needs a restart. The
// setting is new, so it has no TOOLGATE_ name.
func TestAuditResultSyncSettings(t *testing.T) {
	s := newSetup(t)
	c, err := loadConfig(s.getenv)
	if err != nil || c.deferResult {
		t.Fatalf("unset: %v %v", c.deferResult, err)
	}
	for v, want := range map[string]bool{"before_answer": false, "after_answer": true, " after_answer ": true} {
		s.env["AUTHZ_MCP_AUDIT_RESULT_SYNC"] = v
		if c, err = loadConfig(s.getenv); err != nil || c.deferResult != want {
			t.Errorf("%q: %v %v, want %v", v, c.deferResult, err, want)
		}
	}
	s.env["AUTHZ_MCP_AUDIT_RESULT_SYNC"] = "later"
	want := `AUTHZ_MCP_AUDIT_RESULT_SYNC must be before_answer or after_answer, not "later"`
	if _, err := loadConfig(s.getenv); err == nil || err.Error() != want {
		t.Errorf("later: %v, want %q", err, want)
	}
	// A bad value stops the gateway before it opens anything.
	var out, errb bytes.Buffer
	if code := Run(context.Background(), nil, s.getenv, nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), want) {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	delete(s.env, "AUTHZ_MCP_AUDIT_RESULT_SYNC")
	s.env["TOOLGATE_AUDIT_RESULT_SYNC"] = "after_answer"
	if c, err = loadConfig(s.getenv); err != nil || c.deferResult {
		t.Errorf("TOOLGATE_AUDIT_RESULT_SYNC was read: %v %v", c.deferResult, err)
	}

	sc := mcpSchema(t, upstreamEnv)
	for extra, want := range map[string]string{
		`{"audit_result_sync": "after_answer"}`:  "",
		`{"audit_result_sync": "before_answer"}`: "",
		`{"audit_result_sync": "eventually"}`:    `$.mcp.audit_result_sync: must be before_answer or after_answer, not "eventually"`,
		`{"audit_result_sync": true}`:            "$.mcp.audit_result_sync:",
	} {
		var m map[string]any
		json.Unmarshal([]byte(extra), &m)
		r := sc.Check(goodSection(t, m), goodEnviron)
		if got := fmt.Sprint(r.Problems.Err()); (want == "" && got != "<nil>") || (want != "" && !strings.HasPrefix(got, want)) {
			t.Errorf("%s: %s, want %q", extra, got, want)
			continue
		}
		if want == "" {
			c, err := sectionConfig(pcfg.Get[Settings](r.Config, SectionName))
			if err != nil || c.deferResult != (m["audit_result_sync"] == "after_answer") {
				t.Errorf("%s: config %v %v", extra, c.deferResult, err)
			}
		}
	}
	// AUTHZ_MCP_ overrides the section, as for every member.
	r := sc.Check(goodSection(t, map[string]any{"audit_result_sync": "before_answer"}), append(goodEnviron, "AUTHZ_MCP_AUDIT_RESULT_SYNC=after_answer"))
	if s := pcfg.Get[Settings](r.Config, SectionName); r.Problems.Err() != nil || s.AuditResultSync != "after_answer" {
		t.Errorf("AUTHZ_MCP_AUDIT_RESULT_SYNC: %v %q", r.Problems.Err(), s.AuditResultSync)
	}

	a := config{auditPath: "/a"}
	b := a
	b.deferResult = true
	f := newFileSetup(t)
	sc2 := Schema(f.getenv)
	pc, err := sc2.Load(f.path, sc2.Environ(f.getenv))
	if err != nil {
		t.Fatal(err)
	}
	ag := pcfg.Get[Settings](pc, SectionName).agents
	if got := restartOnly(a, b, ag, ag); !slices.Equal(got, []string{"audit_result_sync"}) {
		t.Errorf("restartOnly: %q", got)
	}
}

// With after_answer the gateway still answers only once both of a call's
// records are in the log, refusals' records too, and on a clean stop every
// record is on disk and the chain verifies.
func TestAuditResultSyncAfterAnswer(t *testing.T) {
	s := newSetup(t)
	s.env["AUTHZ_MCP_AUDIT_RESULT_SYNC"] = "after_answer"
	logPath := s.env["TOOLGATE_AUDIT_LOG"]
	r := s.start(t)
	countStages := func() map[string]int {
		t.Helper()
		f, err := os.Open(logPath)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		n := map[string]int{}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var rec audit.Record
			if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
				t.Fatalf("a torn or partial record was visible after an answer: %q", sc.Text())
			}
			if rec.Event != "tool_call" {
				continue
			}
			var d struct{ Stage string }
			json.Unmarshal(rec.Data, &d)
			n[d.Stage]++
		}
		return n
	}
	for i := range 5 {
		res := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "fake.echo", "arguments": map[string]any{"text": fmt.Sprint("hi", i)}})
		if !strings.Contains(fmt.Sprint(res["result"]), fmt.Sprint("hi", i)) {
			t.Fatalf("call %d: %v", i, res)
		}
		// The answer came after both records were written.
		if n := countStages(); n["started"] != i+1 || n["completed"] != i+1 {
			t.Fatalf("after call %d: %v", i, n)
		}
	}
	// A refusal's one record is written before its answer too.
	res := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "nowhere.echo", "arguments": map[string]any{}})
	if res["error"] == nil {
		t.Fatalf("unknown tool answered: %v", res)
	}
	if n := countStages(); n["refused"] != 1 {
		t.Fatalf("after the refusal: %v", n)
	}
	r.stop(t)
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if res, err := audit.VerifyWith(f, audit.Default()); err != nil || res.TornBytes != 0 {
		t.Fatalf("verify after the stop: %+v %v", res, err)
	}
}
