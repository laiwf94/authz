package mcp

import (
	"reflect"
	"testing"

	pcfg "github.com/laiwf94/authz/internal/platform/config"

	"github.com/laiwf94/authz/internal/agents/gateway"
)

// Approval webhooks are part of config.approvals: adding one, or changing
// one, takes a restart.
func TestRestartOnlyApprovalWebhooks(t *testing.T) {
	f := newFileSetup(t)
	sc := Schema(f.getenv)
	c, err := sc.Load(f.path, sc.Environ(f.getenv))
	if err != nil {
		t.Fatal(err)
	}
	s := pcfg.Get[Settings](c, SectionName)
	a, err := sectionConfig(s)
	if err != nil {
		t.Fatal(err)
	}
	ga, gb := *s.agents, *s.agents
	ga.Approvals.Webhooks = []gateway.WebhookConfig{{URL: "https://hooks.example.com/a", SecretEnv: "S"}}
	gb.Approvals.Webhooks = []gateway.WebhookConfig{{URL: "https://hooks.example.com/b", SecretEnv: "S"}}
	if got := restartOnly(a, a, &ga, &ga); len(got) != 0 {
		t.Fatalf("no change: %v", got)
	}
	for _, g := range []*gateway.Config{s.agents, &gb} {
		if got := restartOnly(a, a, &ga, g); !reflect.DeepEqual(got, []string{"config.approvals"}) {
			t.Fatalf("restart-only: %v", got)
		}
	}
}
