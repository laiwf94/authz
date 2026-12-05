package policy

import (
	"strings"
	"testing"
	"time"
)

func TestPromptRuleErrors(t *testing.T) {
	rule := func(extra string) string {
		return `{"version":1,"rules":[{"id":"r","effect":"allow","agents":["*"],"upstreams":["docs"]` + extra + `}]}`
	}
	for _, c := range []struct{ src, want string }{
		{rule(`,"prompts":["p"],"tools":["t"]`), "one of tools, resources or prompts"},
		{rule(`,"prompts":["p"],"resources":["file:///a"]`), "one of tools, resources or prompts"},
		{rule(`,"prompts":[]`), "prompts must have 1 to 256"},
		{rule(`,"prompts":[` + strings.Repeat(`"p",`, MaxSelectorItems) + `"q"]`), "prompts must have 1 to 256"},
		{rule(`,"prompts":["a*b"]`), `must be a prompt name`},
		{rule(`,"prompts":["a b"]`), `must be a prompt name`},
		{rule(`,"prompts":[""]`), `must be a prompt name`},
		{rule(`,"prompts":["p"],"arguments":{"type":"object"}`), "arguments applies only to tool rules, not to a rule with prompts"},
		{rule(`,"prompts":["p"],"requires_approval":true`), "requires_approval applies only to tool rules"},
		{rule(`,"prompts":["p"],"approvers":{"users":["carol"]}`), "approvers applies only"},
		{rule(`,"prompts":["p"],"approvals_required":2`), "approvals_required applies only"},
		{rule(`,"prompts":["p"],"check":{"resource":"doc:{args.id}","permission":"read"}`), "check applies only"},
		{rule(`,"prompts":["p"],"when":"true"`), "when applies only"},
		{rule(`,"prompts":["p"],"limits":{"daily":3}`), "limits applies only"},
		{rule(`,"prompts":["p"],"output":{"max_bytes":-1}`), "output"},
		{rule(`,"prompts":["p"],"windows":[{"zone":"Nowhere/Land","from":"09:00","to":"17:00"}]`), "zone"},
		{`{"version":1,"rules":[{"id":"r","effect":"deny","agents":["*"],"upstreams":["docs"],"prompts":["p"],"output":{"max_bytes":5}}]}`, "output applies only to allow rules"},
	} {
		_, err := Parse([]byte(c.src))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.src, err, c.want)
		}
	}
}

const promptPolicy = `{"version":1,"rules":[
 {"id":"no-admin","effect":"deny","agents":["*"],"upstreams":["*"],"prompts":["admin_*"]},
 {"id":"night-lock","effect":"deny","agents":["*"],"upstreams":["docs"],"prompts":["release_notes"],
  "windows":[{"zone":"UTC","from":"20:00","to":"06:00"}]},
 {"id":"review","effect":"allow","scopes":["prompts:review"],"upstreams":["docs"],"prompts":["review_*"],
  "output":{"max_bytes":100}},
 {"id":"office","effect":"allow","agents":["*"],"upstreams":["docs"],"prompts":["standup"],
  "windows":[{"zone":"UTC","days":["mon","tue","wed","thu","fri"],"from":"09:00","to":"17:00"}]},
 {"id":"everything","effect":"allow","agents":["root-bot"],"upstreams":["docs"],"prompts":["*"]},
 {"id":"tools","effect":"allow","agents":["*"],"upstreams":["docs"],"tools":["*"]},
 {"id":"reports","effect":"allow","agents":["*"],"upstreams":["docs"],"resources":["*"]}
]}`

func TestDecidePrompt(t *testing.T) {
	p, err := Parse([]byte(promptPolicy))
	if err != nil {
		t.Fatal(err)
	}
	reviewer := Subject{AgentID: "a", Scopes: []string{"prompts:review"}}
	other := Subject{AgentID: "b"}
	root := Subject{AgentID: "root-bot"}
	noon := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) // a Wednesday
	night := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	saturday := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		s          Subject
		up, name   string
		now        time.Time
		allowed    bool
		rule       string
		constraint string
		visible    bool
	}{
		{reviewer, "docs", "review_pr", noon, true, "review", "", true},
		{reviewer, "wiki", "review_pr", noon, false, DefaultDenyID, "", false},
		{reviewer, "docs", "review", noon, false, DefaultDenyID, "", false}, // the prefix has the underscore
		{other, "docs", "review_pr", noon, false, DefaultDenyID, "", false},
		{root, "docs", "review_pr", noon, true, "everything", "", true},
		{root, "docs", "admin_reset", noon, false, "no-admin", "", false}, // deny wins over any allow
		{root, "docs", "release_notes", noon, true, "everything", "", true},
		{root, "docs", "release_notes", night, false, "night-lock", "", true},
		{root, "docs", "release_notes", time.Time{}, false, "night-lock", "", true}, // unknown time fails closed
		{other, "docs", "standup", noon, true, "office", "", true},
		{other, "docs", "standup", saturday, false, DefaultDenyID, "office", true},
		// Tool and resource rules never match a prompt.
		{other, "docs", "anything", noon, false, DefaultDenyID, "", false},
	} {
		d := p.DecidePrompt(c.now, c.s, c.up, c.name)
		if d.Allowed != c.allowed || d.RuleID != c.rule || d.ConstraintRuleID != c.constraint {
			t.Errorf("%s %s/%s at %s: %+v", c.s.AgentID, c.up, c.name, c.now, d)
		}
		if d.Allowed && c.rule == "review" && d.Output == nil {
			t.Errorf("%s: the allowing rule's output guard is missing", c.name)
		}
		if v := p.PromptVisible(c.s, c.up, c.name); v != c.visible {
			t.Errorf("%s %s/%s: visible %v, want %v", c.s.AgentID, c.up, c.name, v, c.visible)
		}
	}
	// A prompt rule never matches a tool call or a resource.
	if d := p.Evaluate(Subject{AgentID: "nobody-else", Scopes: []string{"prompts:review"}}, "wiki", "review_pr", nil); d.Allowed {
		t.Fatalf("prompt rule matched a tool: %+v", d)
	}
	if p.Visible(Subject{AgentID: "x", Scopes: []string{"prompts:review"}}, "wiki", "review_pr") {
		t.Fatal("prompt rule made a tool visible")
	}
	if p.ResourceVisible(root, "wiki", "file:///x") {
		t.Fatal("prompt rule made a resource visible")
	}
}
