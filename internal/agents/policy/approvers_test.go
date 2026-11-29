package policy

import (
	"context"
	"reflect"
	"strings"
	"testing"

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
