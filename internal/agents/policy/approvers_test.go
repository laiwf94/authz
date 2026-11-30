package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
)

const approversTestPolicy = `{"version":1,"rules":[
 {"id":"deploy","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["deploy"],"requires_approval":true,
  "approvers":{"users":["carol","dave"],"relationship":{"resource":"repository:{args.repo.name}","permission":"owner"}}},
 {"id":"page","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["page"],"requires_approval":true,
  "approvers":{"relationship":{"resource":"group:oncall","permission":"member","subject_type":"person"}}},
 {"id":"restart","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["restart"],"requires_approval":true,
  "approvers":{"users":["carol"]}},
 {"id":"status","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["status"],"requires_approval":true}
]}`

// A rule's approvers come with its decision and are filled in from the
// call: the repository's owner, the on-call group's members, named users.
func TestApproversResolve(t *testing.T) {
	p := mustParse(t, approversTestPolicy)
	s := Subject{AgentID: "ci-bot", Owner: "alice"}
	resolve := func(tool string, args any) (*approval.Approvers, error) {
		t.Helper()
		d := p.Decide(context.Background(), s, "ops", tool, args, nil)
		if !d.Allowed || !d.RequiresApproval {
			t.Fatalf("%s: %+v", tool, d)
		}
		return d.Approvers.Resolve(s, args)
	}
	got, err := resolve("deploy", map[string]any{"repo": map[string]any{"name": "acme-api"}})
	want := &approval.Approvers{Users: []string{"carol", "dave"},
		Relationship: &approval.Relationship{ResourceType: "repository", ResourceID: "acme-api", Permission: "owner", SubjectType: "user"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("deploy: %+v %v", got, err)
	}
	if got.Relationship.String() != "repository:acme-api#owner@user" || !got.Named("dave") || got.Named("erin") {
		t.Fatalf("deploy approvers: %s", got.Relationship)
	}
	if got, err := resolve("page", nil); err != nil || got.Users != nil || got.Relationship == nil ||
		*got.Relationship != (approval.Relationship{ResourceType: "group", ResourceID: "oncall", Permission: "member", SubjectType: "person"}) {
		t.Fatalf("page: %+v %v", got, err)
	}
	if got, err := resolve("restart", nil); err != nil || got.Relationship != nil || !got.Named("carol") {
		t.Fatalf("restart: %+v %v", got, err)
	}
	if got, err := resolve("status", nil); err != nil || got != nil {
		t.Fatalf("status names no approvers: %+v %v", got, err)
	}
	if !p.Rules[0].Approvers.HasRelationship() || p.Rules[2].Approvers.HasRelationship() || p.Rules[3].Approvers.HasRelationship() {
		t.Error("HasRelationship")
	}
	for _, args := range []any{nil, map[string]any{"repo": map[string]any{"name": "two words"}}, map[string]any{"repo": "x"}} {
		if _, err := resolve("deploy", args); err == nil || !strings.HasPrefix(err.Error(), "approvers: resource") {
			t.Errorf("deploy with %v: %v", args, err)
		}
	}
	// The resolved users are a copy: changing them does not change the rule.
	got, _ = resolve("restart", nil)
	got.Users[0] = "mallory"
	if again, _ := resolve("restart", nil); !again.Named("carol") {
		t.Error("the rule's users changed")
	}
}

func TestParseApproversErrors(t *testing.T) {
	rule := func(extra string) string {
		return `{"version":1,"rules":[{"id":"r","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["deploy"]` + extra + `}]}`
	}
	many := strings.Repeat(`"u",`, MaxApproverUsers) + `"v"`
	for _, c := range []struct{ src, want string }{
		{`,"approvers":{"users":["carol"]}`, "approvers apply only to rules with requires_approval"},
		{`,"requires_approval":true,"approvers":{}`, "approvers needs users, a relationship or both"},
		{`,"requires_approval":true,"approvers":{"users":["two words"]}`, "is not an administrator ID"},
		{`,"requires_approval":true,"approvers":{"users":["*"]}`, "is not an administrator ID"},
		{`,"requires_approval":true,"approvers":{"users":["c","c"]}`, `names "c" twice`},
		{`,"requires_approval":true,"approvers":{"users":[` + many + `]}`, "more than 64 entries"},
		{`,"requires_approval":true,"approvers":{"relationship":{"permission":"owner"}}`, "resource is required"},
		{`,"requires_approval":true,"approvers":{"relationship":{"resource":"repo","permission":"owner"}}`, "must be type:id"},
		{`,"requires_approval":true,"approvers":{"relationship":{"resource":"repo:{nope}","permission":"owner"}}`, "unknown variable {nope}"},
		{`,"requires_approval":true,"approvers":{"relationship":{"resource":"repo:a#b","permission":"owner"}}`, "without #relation"},
		{`,"requires_approval":true,"approvers":{"relationship":{"resource":"repo:a","permission":"Owner"}}`, "must be a relation or permission name"},
		{`,"requires_approval":true,"approvers":{"relationship":{"resource":"repo:a","permission":"owner","subject_type":"User"}}`, "must be a type name"},
		{`,"requires_approval":true,"approvers":{"groups":["x"]}`, "unknown field"},
	} {
		_, err := Parse([]byte(rule(c.src)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.src, err, c.want)
		}
	}
	deny := `{"version":1,"rules":[{"id":"r","effect":"deny","agents":["*"],"upstreams":["ops"],"tools":["deploy"],"approvers":{"users":["c"]}}]}`
	if _, err := Parse([]byte(deny)); err == nil {
		t.Error("a deny rule took approvers")
	}
}

const quorumTestPolicy = `{"version":1,"rules":[
 {"id":"deploy","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["deploy"],"requires_approval":true,
  "approvals_required":2,"approvers":{"relationship":{"resource":"group:oncall","permission":"member"}}},
 {"id":"restart","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["restart"],"requires_approval":true,
  "approvals_required":2,"approvers":{"users":["carol","dave"]}},
 {"id":"page","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["page"],"requires_approval":true,"approvals_required":3},
 {"id":"status","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["status"],"requires_approval":true},
 {"id":"echo","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["echo"]}
]}`

// approvals_required comes with the decision; a rule without it needs one
// approval, and explain says how many.
func TestApprovalsRequired(t *testing.T) {
	p := mustParse(t, quorumTestPolicy)
	s := Subject{AgentID: "ci-bot"}
	for tool, want := range map[string]int{"deploy": 2, "restart": 2, "page": 3, "status": 1, "echo": 1} {
		if d := p.Decide(context.Background(), s, "ops", tool, nil, nil); !d.Allowed || d.ApprovalsRequired != want {
			t.Errorf("%s: %+v, want %d approvals", tool, d, want)
		}
	}
	for tool, want := range map[string]string{"deploy": "  requires approval by 2 distinct approvers\n", "status": "  requires approval\n"} {
		_, ex := p.Explain(context.Background(), time.Time{}, s, "ops", tool, nil, nil, 0)
		var b bytes.Buffer
		ex.WriteText(&b)
		if !strings.Contains(b.String(), want) {
			t.Errorf("%s: text lacks %q:\n%s", tool, want, b.String())
		}
		raw, _ := json.Marshal(ex)
		if has := strings.Contains(string(raw), `"approvals_required":2`); has != (tool == "deploy") {
			t.Errorf("%s: json %s", tool, raw)
		}
	}
	rep := RunCases(p, mustCases(t, casesDoc(
		`{"name":"two","subject":{"agent":"a"},"call":{"tool":"ops.deploy"},"expect":{"decision":"allow","approvals_required":2}}`,
		`{"name":"one","subject":{"agent":"a"},"call":{"tool":"ops.status"},"expect":{"decision":"allow","requires_approval":true,"approvals_required":1}}`,
		`{"name":"wrong","subject":{"agent":"a"},"call":{"tool":"ops.page"},"expect":{"decision":"allow","approvals_required":2}}`,
		`{"name":"none","subject":{"agent":"a"},"call":{"tool":"ops.echo"},"expect":{"decision":"allow","approvals_required":1}}`,
	)))
	got := map[string]string{}
	for _, r := range rep.Results {
		got[r.Name] = fmt.Sprint(r.Mismatches)
	}
	if got["two"] != "[]" || got["one"] != "[]" || got["wrong"] != "[{approvals_required 2 3}]" || got["none"] != "[{approvals_required 1 0}]" {
		t.Errorf("case mismatches: %v", got)
	}
	var b bytes.Buffer
	rep.WriteText(&b, true)
	if !strings.Contains(b.String(), "allow by page, requires approval by 3 approvers: ") {
		t.Errorf("report:\n%s", b.String())
	}
	for _, c := range []struct{ src, want string }{
		{`{"name":"c","subject":{"agent":"a"},"call":{"tool":"ops.x"},"expect":{"decision":"deny","approvals_required":2}}`, "only to allowed calls"},
		{`{"name":"c","subject":{"agent":"a"},"call":{"tool":"ops.x"},"expect":{"decision":"allow","approvals_required":0}}`, "at least 1"},
		{`{"name":"c","subject":{"agent":"a"},"call":{"tool":"ops.x"},"expect":{"decision":"allow","requires_approval":false,"approvals_required":2}}`, "needs a call that requires approval"},
		{`{"name":"c","subject":{"agent":"a"},"list":["ops.x"],"expect":{"visible":[],"approvals_required":2}}`, "expects only visible"},
	} {
		if _, err := ParseCases([]byte(casesDoc(c.src))); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.src, err, c.want)
		}
	}
}

func TestParseApprovalsRequiredErrors(t *testing.T) {
	rule := func(extra string) string {
		return `{"version":1,"rules":[{"id":"r","effect":"allow","agents":["*"],"upstreams":["ops"],"tools":["deploy"]` + extra + `}]}`
	}
	for _, c := range []struct{ src, want string }{
		{`,"approvals_required":2`, "approvals_required applies only to rules with requires_approval"},
		{`,"requires_approval":true,"approvals_required":-1`, "must be from 1 to 16"},
		{`,"requires_approval":true,"approvals_required":17`, "must be from 1 to 16"},
		{`,"requires_approval":true,"approvals_required":3,"approvers":{"users":["carol","dave"]}`, "names only 2, so no call could be approved"},
		{`,"requires_approval":true,"approvals_required":"2"`, "cannot unmarshal"},
	} {
		_, err := Parse([]byte(rule(c.src)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.src, err, c.want)
		}
	}
	// Enough named users, or a relationship that may hold for any number.
	for _, ok := range []string{
		`,"requires_approval":true,"approvals_required":1`,
		`,"requires_approval":true,"approvals_required":2,"approvers":{"users":["carol","dave"]}`,
		`,"requires_approval":true,"approvals_required":16,"approvers":{"users":["carol"],"relationship":{"resource":"group:ops","permission":"member"}}`,
	} {
		if _, err := Parse([]byte(rule(ok))); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	deny := `{"version":1,"rules":[{"id":"r","effect":"deny","agents":["*"],"upstreams":["ops"],"tools":["deploy"],"approvals_required":2}]}`
	if _, err := Parse([]byte(deny)); err == nil {
		t.Error("a deny rule took approvals_required")
	}
}
