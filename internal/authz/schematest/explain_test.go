package schematest

import (
	"fmt"
	"strings"
	"testing"
)

const shapesSchema = `caveat on_vpn(vpn bool) { vpn }
definition user {}
definition group {
  relation member: user | user with on_vpn | group#member
}
definition folder {
  relation viewer: group#member
}
definition doc {
  relation parent: folder
  relation reader: user | group#member
  relation signed: user
  permission view = parent->viewer
  permission read = reader & signed
}`

// Every kind of trace node, written as the report writes it: arrows,
// intersections, usersets, a subject that is the userset itself, a cycle
// in the data, and a caveat that is false.
func TestExplainNodes(t *testing.T) {
	src := "schema: |-\n" + indent(shapesSchema) + `
relationships: |-
  doc:a#parent@folder:f
  folder:f#viewer@group:eng#member
  group:eng#member@group:ops#member
  group:ops#member@group:eng#member
  group:eng#member@user:carol[on_vpn:{"vpn": false}]
  doc:a#reader@group:eng#member
  doc:a#signed@user:dan
  doc:b#reader@group:x#member
  doc:b#reader@group:y#member
  group:x#member@group:z#member
  group:y#member@group:z#member
assertions:
  assertTrue:
    - doc:a#view@user:carol
    - doc:a#read@user:dan
    - doc:b#reader@user:dan
  assertFalse:
    - group:eng#member@group:eng#member
`
	rep := run(t, src, noFiles)
	want := `FAIL t.yaml:31: assertion assertTrue doc:a#view@user:carol
       want allowed, got denied
       why doc:a#view@user:carol: denied (* decided it)
         * doc:a#view: denied
           * arrow parent->viewer on doc:a: denied
             * folder:f#viewer: denied
               * group:eng#member: denied
                 * group:ops#member: denied
                   * group:eng#member: denied (a cycle: not reached this way)
                 * relationship to user:carol [on_vpn]: found, caveat false
FAIL t.yaml:32: assertion assertTrue doc:a#read@user:dan
       want allowed, got denied
       why doc:a#read@user:dan: denied (* decided it)
         * doc:a#read: denied
           * intersection reader & signed on doc:a: denied
             * doc:a#reader: denied
               * group:eng#member: denied
                 * group:ops#member: denied
                   * group:eng#member: denied (a cycle: not reached this way)
FAIL t.yaml:33: assertion assertTrue doc:b#reader@user:dan
       want allowed, got denied
       why doc:b#reader@user:dan: denied (* decided it)
         * doc:b#reader: denied
           * group:x#member: denied
             * group:z#member: denied
           * group:y#member: denied
             * group:z#member: denied (evaluated above)
FAIL t.yaml:35: assertion assertFalse group:eng#member@group:eng#member
       want denied, got allowed
       why group:eng#member@group:eng#member: allowed (* decided it)
         * group:eng#member is the subject itself: allowed
t.yaml: 0 passed, 4 failed
`
	if got := text(rep, false); got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
	e := rep.Results[0].Explains
	if len(e) != 1 || e[0].Line != 31 || e[0].Check != "doc:a#view@user:carol" || e[0].Answer != "denied" || e[0].Problem != 0 || e[0].Trace == nil {
		t.Errorf("explains: %+v", e)
	}
}

// A result explains its first MaxExplains wrong answers and counts the
// rest; an answer only a lookup gives (a wildcard) and a list case have no
// trace to show.
func TestExplainLimits(t *testing.T) {
	var rels strings.Builder
	for i := range 5 {
		fmt.Fprintf(&rels, "  doc:a#reader@user:u%d\n", i)
	}
	src := "schema: |-\n" + indent(shapesSchema) + "\nrelationships: |\n" + rels.String() + `  doc:b#reader@user:u0
validation:
  doc:a#reader: []
  doc:b#reader:
    - "[user:*]"
    - "[user:u0] is <doc:b#signed>"
`
	rep := run(t, src, noFiles)
	if rep.Failed != 2 {
		t.Fatalf("report:\n%s", text(rep, false))
	}
	r := rep.Results[0]
	if len(r.Explains) != MaxExplains || r.Unexplained != 5-MaxExplains || len(r.Problems) != 5 {
		t.Fatalf("explains %d, unexplained %d, problems %d", len(r.Explains), r.Unexplained, len(r.Problems))
	}
	for i, e := range r.Explains {
		if e.Problem != i || e.Line != 0 || e.Answer != "allowed" || e.Check != fmt.Sprintf("doc:a#reader@user:u%d", i) {
			t.Errorf("explain %d: %+v", i, e)
		}
	}
	if out := text(rep, false); !strings.Contains(out, "       (2 more wrong answers not explained)\n") {
		t.Errorf("report:\n%s", out)
	}
	// The wildcard has no trace; the via relation that does not give the
	// subject does, under its line.
	r = rep.Results[1]
	if len(r.Problems) != 2 || len(r.Explains) != 1 {
		t.Fatalf("doc:b: %+v", r)
	}
	if e := r.Explains[0]; e.Problem != 1 || e.Line != 28 || e.Check != "doc:b#signed@user:u0" || e.Answer != "denied" {
		t.Errorf("via: %+v", e)
	}

	// A list case has nothing to explain past the tools it lists.
	src = `toolPolicies:
  - policy: {version: 1, rules: [{id: all, effect: allow, agents: ["*"], upstreams: ["*"], tools: ["*"]}]}
    cases: {"version": 1, "cases": [{"name": "list", "subject": {"agent": "x"}, "list": ["a.b"], "expect": {"visible": []}}]}
`
	rep = run(t, src, noFiles)
	if rep.Failed != 1 || len(rep.Results[0].Explains) != 0 {
		t.Errorf("list case: %+v", rep.Results)
	}
}

// A trace is bounded: past TraceNodes the report says where it stops and
// how many children each cut node left out.
func TestExplainTruncated(t *testing.T) {
	var rels strings.Builder
	for i := range TraceNodes + 50 {
		fmt.Fprintf(&rels, "  doc:a#reader@group:g%d#member\n", i)
	}
	src := "schema: |-\n" + indent(shapesSchema) + "\nrelationships: |\n" + rels.String() +
		"assertions:\n  assertTrue: [doc:a#reader@user:nobody]\n"
	rep := run(t, src, noFiles)
	if rep.Failed != 1 {
		t.Fatalf("report:\n%s", text(rep, false))
	}
	e := rep.Results[0].Explains[0]
	if !e.Trace.Truncated || e.Trace.Nodes != TraceNodes {
		t.Fatalf("trace: %d nodes, truncated %v", e.Trace.Nodes, e.Trace.Truncated)
	}
	out := text(rep, false)
	for _, s := range []string{
		"           * group:g0#member: denied\n",
		"           ... 51 more not recorded\n",
		fmt.Sprintf("         the trace stops at %d nodes; the rest was evaluated but is not shown\n", TraceNodes),
	} {
		if !strings.Contains(out, s) {
			t.Errorf("report lacks %q:\n%s", s, out)
		}
	}
	if n := strings.Count(out, "\n"); n > TraceNodes+10 {
		t.Errorf("%d lines for a trace of %d nodes", n, TraceNodes)
	}
}
