package gateway

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/mcp"
)

// A gateway that begins to stop releases the calls waiting for an approval
// with the pending answer, keeps the request for the next gateway, and lets
// later calls answer at once instead of waiting.
func TestEndWaitsReleasesWaitingCalls(t *testing.T) {
	e := newEnv(t, noToolLimit, func(c *Config) { c.Approvals.WaitSeconds = 30 })
	args := map[string]any{"text": "stop", "language": "fr"}
	const waiters = 3
	replies := make(chan reply, waiters)
	for range waiters {
		go func() { replies <- e.call(aliceKey, "fake.translate", args, lang("fr")) }()
	}
	// Every waiter is parked on the one request before the gateway stops.
	var id string
	deadline := time.Now().Add(10 * time.Second)
	for id == "" {
		if time.Now().After(deadline) {
			t.Fatal("no approval request was opened")
		}
		var list struct {
			Approvals []struct{ ID string } `json:"approvals"`
		}
		_ = json.Unmarshal([]byte(e.admin("GET", "/admin/approvals", "").raw), &list)
		if len(list.Approvals) == 1 {
			id = list.Approvals[0].ID
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	e.gw.EndWaits()
	for range waiters {
		select {
		case r := <-replies:
			if r.errCode() != mcp.CodeApprovalPending || r.errData()["approval_id"] != id {
				t.Fatalf("a waiting call when the gateway stopped: %s", r.raw)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a waiting call was not released when the gateway stopped")
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("waiting calls took %s to be released", d)
	}

	// The request is still open, and a call after the stop does not wait.
	if r := e.admin("GET", "/admin/approvals/"+id, ""); r.status != 200 || r.body["status"] != "pending" {
		t.Fatalf("the request after the stop: %s", r.raw)
	}
	start = time.Now()
	if r := e.call(aliceKey, "fake.translate", args, lang("fr")); r.errCode() != mcp.CodeApprovalPending || r.errData()["approval_id"] != id {
		t.Fatalf("a call after the stop: %s", r.raw)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a call after the stop waited %s", d)
	}
	// An approved call still runs: only waiting is cut short.
	if r := e.admin("POST", "/admin/approvals/"+id+"/approve", `{}`); r.status != 200 {
		t.Fatalf("approve: %s", r.raw)
	}
	if r := e.call(aliceKey, "fake.translate", args, lang("fr")); r.status != 200 || r.text() != "[fr] stop" {
		t.Fatalf("the approved call after the stop: %s", r.raw)
	}
	e.gw.EndWaits() // twice is harmless
}
