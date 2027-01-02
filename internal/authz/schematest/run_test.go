package schematest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/agents/policy"
)

func run(t *testing.T, src string, read func(string) ([]byte, error)) Report {
	t.Helper()
	f, err := Parse("t.yaml", []byte(src), read)
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), f)
}

func text(rep Report, verbose bool) string {
	var b bytes.Buffer
	rep.WriteText(&b, verbose)
	return b.String()
}

const caveatSchema = `caveat on_vpn(vpn bool) { vpn }
definition user {}
definition group {
  relation member: user | group#member
}
definition doc {
  relation owner: user
  relation viewer: user | user with on_vpn | user:* | group#member
  relation banned: user
  permission view = owner + viewer - banned
  permission edit = owner
}`

// The example file next to the tests: examples/docs.schema with
// toolgate's demo policies and cases, read unchanged from their files.
func TestDocsExample(t *testing.T) {
	f, err := ReadFile("testdata/docs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rep := Run(context.Background(), f)
	if rep.Failed != 0 {
		t.Fatalf("failures:\n%s", text(rep, false))
	}
	// Every tool case of both case files ran, as the policy test command
	// runs them.
	want := 0
	for _, name := range []string{"policy", "rules"} {
		p, err := os.ReadFile("../../../toolgate/examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		c, err := os.ReadFile("../../../toolgate/examples/" + name + "_cases.json")
		if err != nil {
			t.Fatal(err)
		}
		pol, err := policy.Parse(p)
		if err != nil {
			t.Fatal(err)
		}
		cs, err := policy.ParseCases(c)
		if err != nil {
			t.Fatal(err)
		}
		cr := policy.RunCases(pol, cs)
		if cr.Failed != 0 {
			t.Fatalf("%s: %d cases fail", name, cr.Failed)
		}
		want += cr.Passed
	}
	tools := 0
	for _, r := range rep.Results {
		if r.Kind == KindToolCase {
			tools++
		}
	}
	if tools != want || want == 0 {
		t.Errorf("%d tool cases ran, want %d", tools, want)
	}
	if rep.Passed != len(rep.Results) || rep.Passed != tools+len(f.Assertions)+len(f.Validations) {
		t.Errorf("passed %d of %d results", rep.Passed, len(rep.Results))
	}
}

func TestAssertions(t *testing.T) {
	src := "schema: |-\n" + indent(caveatSchema) + `
relationships: |-
  doc:a#owner@user:alice
  doc:a#viewer@user:carol[on_vpn]
  doc:a#viewer@user:dan[on_vpn:{"vpn": true}]
  doc:a#viewer@user:erin[on_vpn:{"vpn": false}]
  doc:a#viewer@group:eng#member
  group:eng#member@user:bob
  doc:a#banned@user:bob
assertions:
  assertTrue:
    - doc:a#view@user:alice
    - doc:a#view@user:dan
    - 'doc:a#view@user:carol with {"vpn": true}'
    - doc:a#view@user:bob
    - doc:a#view@user:carol
    - doc:a#nope@user:alice
  assertFalse:
    - doc:a#view@user:erin
    - 'doc:a#view@user:carol with {"vpn": false}'
    - doc:a#edit@user:alice
  assertCaveated:
    - doc:a#view@user:carol
    - doc:a#view@user:alice
`
	rep := run(t, src, noFiles)
	got := map[string]string{}
	for _, r := range rep.Results {
		if r.Kind != KindAssertion {
			t.Fatalf("unexpected %+v", r)
		}
		got[fmt.Sprintf("%d %s", r.Line, r.Name)] = strings.Join(r.Problems, "; ")
	}
	want := map[string]string{
		"24 assertTrue doc:a#view@user:alice":                      "",
		"25 assertTrue doc:a#view@user:dan":                        "",
		`26 assertTrue doc:a#view@user:carol with {"vpn": true}`:   "",
		"27 assertTrue doc:a#view@user:bob":                        "want allowed, got denied",
		"28 assertTrue doc:a#view@user:carol":                      "want allowed, got conditional on vpn",
		"29 assertTrue doc:a#nope@user:alice":                      `the check failed: unknown relation or permission: "doc" has no relation or permission "nope"`,
		"31 assertFalse doc:a#view@user:erin":                      "",
		`32 assertFalse doc:a#view@user:carol with {"vpn": false}`: "",
		"33 assertFalse doc:a#edit@user:alice":                     "want denied, got allowed",
		"35 assertCaveated doc:a#view@user:carol":                  "",
		"36 assertCaveated doc:a#view@user:alice":                  "want conditional, got allowed",
	}
	if len(got) != len(want) {
		t.Errorf("got %d results: %v", len(got), got)
	}
	for k, w := range want {
		if g, ok := got[k]; !ok || g != w {
			t.Errorf("%s: got %q (present %v), want %q", k, g, ok, w)
		}
	}
	if rep.Passed != 6 || rep.Failed != 5 {
		t.Errorf("passed %d failed %d", rep.Passed, rep.Failed)
	}
}

func TestValidation(t *testing.T) {
	src := "schema: |-\n" + indent(caveatSchema) + `
relationships: |-
  doc:a#owner@user:alice
  doc:a#viewer@user:carol[on_vpn]
  doc:a#viewer@group:eng#member
  group:eng#member@user:bob
  group:eng#member@user:mallory
  doc:a#banned@user:mallory
  doc:pub#viewer@user:*
  doc:pub#banned@user:mallory
  doc:pub#owner@user:alice
validation:
  doc:a#view:
    - "[user:alice] is <doc:a#owner>"
    - "[user:bob] is <doc:a#viewer>/<group:eng#member>"
    - "[user:carol[...]] is <doc:a#viewer>"
  doc:pub#view:
    - "[user:* - {user:mallory}] is <doc:pub#viewer>"
  doc:none#view: []
`
	rep := run(t, src, noFiles)
	if rep.Failed != 0 || rep.Passed != 3 {
		t.Fatalf("failures:\n%s", text(rep, true))
	}

	// Each way a validation can be wrong, in one result per target.
	bad := "schema: |-\n" + indent(caveatSchema) + `
relationships: |-
  doc:a#owner@user:alice
  doc:a#viewer@user:carol[on_vpn]
  doc:a#viewer@group:eng#member
  group:eng#member@user:bob
  doc:pub#viewer@user:*
  doc:pub#banned@user:mallory
  doc:pub#owner@user:alice
validation:
  doc:a#view:
    - "[user:alice[...]]"
    - "[user:carol]"
    - "[user:dan]"
    - "[user:bob] is <doc:a#owner>/<doc:a#nope>"
  doc:pub#view:
    - "[user:*]"
    - "[user:alice]"
  doc:b#view:
    - "[user:*]"
  doc:a#nope: []
`
	rep = run(t, bad, noFiles)
	if rep.Failed != 4 {
		t.Fatalf("want 4 failures:\n%s", text(rep, true))
	}
	want := `FAIL t.yaml:23: validation doc:a#view
       line 24: want [user:alice[...]], found [user:alice]
       why doc:a#view@user:alice: allowed (* decided it)
         * doc:a#view: allowed
           * exclusion owner + viewer - banned on doc:a: allowed
             * union owner + viewer on doc:a: allowed
               * doc:a#owner: allowed
                 * relationship to user:alice: found
             * doc:a#banned: denied
       line 25: want [user:carol], found [user:carol[...]]
       why doc:a#view@user:carol: conditional on vpn (* decided it)
         * doc:a#view: conditional on vpn
           * exclusion owner + viewer - banned on doc:a: conditional on vpn
             * union owner + viewer on doc:a: conditional on vpn
               * doc:a#owner: denied
               * doc:a#viewer: conditional on vpn
                 * group:eng#member: denied
                 * relationship to user:carol [on_vpn]: conditional on vpn
             * doc:a#banned: denied
       line 26: [user:dan] is listed but does not hold view
       why doc:a#view@user:dan: denied (* decided it)
         * doc:a#view: denied
           * exclusion owner + viewer - banned on doc:a: denied
             * union owner + viewer on doc:a: denied
               * doc:a#owner: denied
               * doc:a#viewer: denied
                 * group:eng#member: denied
       line 27: <doc:a#owner> does not give user:bob
       line 27: <doc:a#nope>: unknown relation or permission: "doc" has no relation or permission "nope"
       (1 more wrong answer not explained)
FAIL t.yaml:28: validation doc:pub#view
       line 29: want [user:*], found [user:* - {user:mallory}]
       line 30: [user:alice] holds view only as one of [user:* - {user:mallory}]; list the wildcard alone
FAIL t.yaml:31: validation doc:b#view
       line 32: [user:*] is listed but does not hold view
FAIL t.yaml:33: validation doc:a#nope
       the lookup failed: unknown relation or permission: "doc" has no relation or permission "nope"
t.yaml: 0 passed, 4 failed
`
	if got := text(rep, false); got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}

	// A subject found but not listed, of any type the schema defines.
	extra := "schema: |-\n" + indent(caveatSchema) + `
relationships: |-
  doc:a#owner@user:alice
  doc:a#viewer@user:carol[on_vpn]
  doc:a#viewer@group:eng#member
validation:
  doc:a#view:
    - "[user:alice]"
`
	rep = run(t, extra, noFiles)
	want = `FAIL t.yaml:19: validation doc:a#view
       [user:carol[...]] holds view but is not listed
       why doc:a#view@user:carol: conditional on vpn (* decided it)
         * doc:a#view: conditional on vpn
           * exclusion owner + viewer - banned on doc:a: conditional on vpn
             * union owner + viewer on doc:a: conditional on vpn
               * doc:a#owner: denied
               * doc:a#viewer: conditional on vpn
                 * group:eng#member: denied
                 * relationship to user:carol [on_vpn]: conditional on vpn
             * doc:a#banned: denied
t.yaml: 0 passed, 1 failed
`
	if got := text(rep, false); got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
}

// A validation pages through every subject, past one lookup page.
func TestValidationPages(t *testing.T) {
	var rels, subjects strings.Builder
	for i := range 2500 {
		fmt.Fprintf(&rels, "  doc:a#viewer@user:u%04d\n", i)
		fmt.Fprintf(&subjects, "    - '[user:u%04d]'\n", i)
	}
	src := "schema: |-\n" + indent(caveatSchema) + "\nrelationships: |\n" + rels.String() +
		"assertions:\n  assertTrue: [doc:a#view@user:u2499]\nvalidation:\n  doc:a#view:\n" + subjects.String() +
		"  doc:b#view: ['[user:u0001] is <doc:a#viewer>']\n"
	rep := run(t, src, noFiles)
	if rep.Passed != 2 || rep.Failed != 1 {
		t.Fatalf("report:\n%s", text(rep, true))
	}
	if r := rep.Results[2]; !strings.Contains(strings.Join(r.Problems, "\n"), "[user:u0001] is <doc:a#viewer> is listed but does not hold view") {
		t.Errorf("doc:b: %+v", r)
	}
	// The via relation is paged too: the last subject is on the third page.
	src = "schema: |-\n" + indent(caveatSchema) + "\nrelationships: |\n" + rels.String() + "  doc:b#owner@user:u2499\n" +
		"validation:\n  doc:b#view: ['[user:u2499] is <doc:a#viewer>']\n"
	if rep := run(t, src, noFiles); rep.Failed != 0 {
		t.Fatalf("report:\n%s", text(rep, true))
	}
}

func TestSetupFailures(t *testing.T) {
	rep := run(t, "schema: |-\n  definition user {\n\nassertions:\n  assertTrue: [user:a#x@user:b]\n", noFiles)
	if len(rep.Results) != 1 || rep.Results[0].Kind != KindSetup || rep.Results[0].Name != "schema" || rep.Results[0].Line != 1 || rep.Failed != 1 {
		t.Fatalf("bad schema: %+v", rep)
	}

	src := "schema: |-\n" + indent(caveatSchema) + `
relationships: |-
  doc:a#owner@user:alice
  doc:a#owner@group:eng#member
assertions:
  assertTrue: [doc:a#view@user:alice]
`
	rep = run(t, src, noFiles)
	if len(rep.Results) != 1 || rep.Failed != 1 {
		t.Fatalf("results: %+v", rep.Results)
	}
	r := rep.Results[0]
	if r.Kind != KindSetup || r.Line != 16 || r.Name != "relationship doc:a#owner@group:eng#member" || len(r.Problems) != 1 {
		t.Errorf("refused relationship: %+v", r)
	}

	// The refused relationship is found in a later batch too.
	var b strings.Builder
	for i := range 1500 {
		fmt.Fprintf(&b, "  doc:a#viewer@user:u%d\n", i)
	}
	b.WriteString("  doc:a#viewer@user:x[no_such_caveat]\n")
	rep = run(t, "schema: |-\n"+indent(caveatSchema)+"\nrelationships: |\n"+b.String(), noFiles)
	if len(rep.Results) != 1 || rep.Results[0].Line != 1515 || rep.Results[0].Name != "relationship doc:a#viewer@user:x" {
		t.Fatalf("results: %+v", rep.Results)
	}
}

var policyHash = regexp.MustCompile(`policy: [0-9a-f]{64}`)

func TestToolPolicies(t *testing.T) {
	read := files(map[string]string{
		"p.json": `{"version": 1, "rules": [
		  {"id": "echo", "effect": "allow", "agents": ["alice-bot"], "upstreams": ["fake"], "tools": ["echo"]}]}`,
	})
	src := `toolPolicies:
  - name: echo
    policy: p.json
    cases:
      version: 1
      cases:
        - name: alice echoes
          subject: {agent: alice-bot}
          call: {tool: fake.echo, arguments: {text: hi}}
          expect: {decision: allow, rule: echo}
        - name: bob echoes
          subject: {agent: bob-bot}
          call: {tool: fake.echo}
          expect: {decision: allow}
  - policy:
      version: 1
      rules:
        - {id: all, effect: allow, agents: ["*"], upstreams: ["*"], tools: ["*"]}
    cases: {"version": 1, "cases": [{"name": "anyone", "subject": {"agent": "x"}, "call": {"tool": "a.b"}, "expect": {"decision": "allow", "rule": "gone"}}]}
`
	rep := run(t, src, read)
	// Each case names its toolPolicies entry's line, and a wrong decision
	// comes with the policy's walk of its rules.
	want := `ok   t.yaml:2: tool case echo: alice echoes
FAIL t.yaml:2: tool case echo: bob echoes
       decision: want allow, got deny
       decided: deny by default-deny, tool hidden from the agent: no rule allows this call
       why bob echoes:
         fake.echo: deny by default-deny
           reason: no rule allows this call
           hidden: the agent cannot see the tool and is told it is unknown
           at: unknown time
           policy: HASH
         rules (1 for this upstream, 0 for others):
             allow echo                     subject_not_matched
FAIL t.yaml:15: tool case tool policy 2: anyone
       rule: want gone (defined in the policy), got no rule with that id
       rule: want gone, got all
       decided: allow by all: allowed by rule all
       why anyone:
         a.b: allow by all
           reason: allowed by rule all
           at: unknown time
           policy: HASH
         rules (1 for this upstream, 0 for others):
           * allow all                      matched
t.yaml: 1 passed, 2 failed
`
	if got := policyHash.ReplaceAllString(text(rep, true), "policy: HASH"); got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
}

func TestWriteTextVerbose(t *testing.T) {
	src := "schema: |-\n" + indent(caveatSchema) + `
relationships: doc:a#owner@user:alice
assertions:
  assertTrue: [doc:a#edit@user:alice]
  assertFalse: [doc:a#edit@user:alice]
validation:
  doc:a#edit: ['[user:alice]']
`
	rep := run(t, src, noFiles)
	want := `ok   t.yaml:16: assertion assertTrue doc:a#edit@user:alice
FAIL t.yaml:17: assertion assertFalse doc:a#edit@user:alice
       want denied, got allowed
       why doc:a#edit@user:alice: allowed (* decided it)
         * doc:a#edit: allowed
           * doc:a#owner: allowed
             * relationship to user:alice: found
ok   t.yaml:19: validation doc:a#edit
t.yaml: 2 passed, 1 failed
`
	if got := text(rep, true); got != want {
		t.Errorf("verbose:\n%s\nwant:\n%s", got, want)
	}
	if got := text(rep, false); got != strings.Join(strings.Split(want, "\n")[1:7], "\n")+"\nt.yaml: 2 passed, 1 failed\n" {
		t.Errorf("quiet:\n%s", got)
	}
}
