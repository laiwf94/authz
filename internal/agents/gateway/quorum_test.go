package gateway

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/enginetest"
	"github.com/laiwf94/authz/internal/platform/audit"
)

const quorumSchema = `definition user {}

definition group {
  relation member: user
}
`

const quorumPolicy = `{"version":1,"rules":[
 {"id":"echo-all","effect":"allow","agents":["*"],"upstreams":["fake"],"tools":["echo"]},
 {"id":"translate","effect":"allow","agents":["*"],"upstreams":["fake"],"tools":["translate"],"requires_approval":true,
  "approvals_required":2,"approvers":{"relationship":{"resource":"group:oncall","permission":"member"}}}
]}`

// A rule with approvals_required 2 lets a call through only after two
// different on-call approvers say yes. The agent is told how many it has;
// one approver cannot count twice; anyone else is refused; a denial after
// one approval ends it. Each approval is audited, and the log still
// verifies against the payload schemas.
func TestTwoPersonApprovalThroughTheGateway(t *testing.T) {
	f, err := enginetest.NewFake(quorumSchema, "group:oncall#member@user:carol", "group:oncall#member@user:dave")
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, noToolLimit, withAdmins)
	e.gw.opt.Engine = func(context.Context) (engine.Engine, error) { return f, nil }
	writePolicy(t, e, quorumPolicy)

	call := func(text string) reply {
		t.Helper()
		return e.call(aliceKey, "fake.translate", map[string]any{"text": text, "language": "de"}, lang("de"))
	}
	approve := func(token, id string, ttl int) reply {
		t.Helper()
		return e.adminAs(token, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":`+strconv.Itoa(ttl)+`}`)
	}
	r := call("ship it")
	if r.errCode() != mcp.CodeApprovalPending {
		t.Fatalf("first call: %s", r.raw)
	}
	d := r.errData()
	id := d["approval_id"].(string)
	if d["approvals_required"] != float64(2) || d["approvals"] != float64(0) || !strings.Contains(r.raw, "needs approval by 2 people") {
		t.Fatalf("pending data: %s", r.raw)
	}

	// erin is an approver, but not on call.
	if r := approve(erinAdminKey, id, 60); r.status != http.StatusForbidden {
		t.Fatalf("erin approved: %s", r.raw)
	}
	if r := approve(carolAdminKey, id, 120); r.status != http.StatusOK || r.body["status"] != "pending" ||
		len(r.body["approvals"].([]any)) != 1 || r.body["approvals_required"] != float64(2) {
		t.Fatalf("carol: %d %s", r.status, r.raw)
	}
	if r := approve(carolAdminKey, id, 60); r.status != http.StatusConflict || !strings.Contains(r.raw, "already approved") {
		t.Fatalf("carol twice: %d %s", r.status, r.raw)
	}
	// One approval is not enough, and the agent sees how far it got.
	r = call("ship it")
	if r.errCode() != mcp.CodeApprovalPending || r.errData()["approvals"] != float64(1) {
		t.Fatalf("after one approval: %s", r.raw)
	}
	if r := approve(daveAdminKey, id, 60); r.status != http.StatusOK || r.body["status"] != "approved" || r.body["decided_by"] != "dave" {
		t.Fatalf("dave: %d %s", r.status, r.raw)
	}
	if got, _ := e.gw.approvals.Get(id); got.ExpiresAt.Sub(got.DecidedAt) != time.Minute {
		t.Fatalf("grant lasts %v, want dave's shorter minute", got.ExpiresAt.Sub(got.DecidedAt))
	}
	if r := call("ship it"); r.body["error"] != nil {
		t.Fatalf("approved call: %s", r.raw)
	}
	if r := call("ship it"); r.errCode() != mcp.CodeApprovalPending {
		t.Fatalf("the grant was reused: %s", r.raw)
	}

	// A denial after one approval wins.
	id2 := call("roll back").errData()["approval_id"].(string)
	if r := approve(carolAdminKey, id2, 60); r.status != http.StatusOK {
		t.Fatalf("carol: %s", r.raw)
	}
	if r := e.adminAs(daveAdminKey, "POST", "/admin/approvals/"+id2+"/deny", `{"note":"not now"}`); r.status != http.StatusOK || r.body["status"] != "denied" {
		t.Fatalf("dave denies: %s", r.raw)
	}
	if r := call("roll back"); r.errCode() != mcp.CodeApprovalDenied {
		t.Fatalf("after the denial: %s", r.raw)
	}
	if r := approve(daveAdminKey, id2, 60); r.status != http.StatusConflict {
		t.Fatalf("approved after a denial: %s", r.raw)
	}

	var decided []string
	for _, rec := range e.auditRecords() {
		data := recordData(t, rec)
		switch rec.Event {
		case audit.EventApprovalRequested:
			if data["approvals_required"] != float64(2) {
				t.Errorf("approval_requested: %v", data)
			}
		case audit.EventApprovalDecided:
			decided = append(decided, data["by"].(string)+" "+data["decision"].(string)+" "+
				strconv.Itoa(int(data["approvals"].(float64)))+"/"+strconv.Itoa(int(data["approvals_required"].(float64))))
		}
	}
	want := "carol partially_approved 1/2,dave approved 2/2,carol partially_approved 1/2,dave denied 1/2"
	if strings.Join(decided, ",") != want {
		t.Errorf("approval_decided records:\n %s\nwant\n %s", strings.Join(decided, ","), want)
	}
	verifyAuditLog(t, e)
}

// Approvers race on one request: both on-call approvers approve at once
// while identical calls wait on it. Exactly one call runs.
func TestTwoPersonApprovalRace(t *testing.T) {
	f, err := enginetest.NewFake(quorumSchema, "group:oncall#member@user:carol", "group:oncall#member@user:dave")
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, noToolLimit, withAdmins, func(c *Config) { c.Approvals.WaitSeconds = 2 })
	e.gw.opt.Engine = func(context.Context) (engine.Engine, error) { return f, nil }
	writePolicy(t, e, quorumPolicy)
	args := map[string]any{"text": "race", "language": "de"}
	// The first call opens the request and gives up waiting.
	id := e.call(aliceKey, "fake.translate", args, lang("de")).errData()["approval_id"].(string)

	var wg sync.WaitGroup
	results := make(chan reply, 4)
	for range 4 {
		wg.Go(func() { results <- e.call(aliceKey, "fake.translate", args, lang("de")) })
	}
	statuses := make(chan int, 2)
	for _, tok := range []string{carolAdminKey, daveAdminKey} {
		wg.Go(func() {
			statuses <- e.adminAs(tok, "POST", "/admin/approvals/"+id+"/approve", `{"ttl_seconds":60}`).status
		})
	}
	wg.Wait()
	close(results)
	close(statuses)
	for s := range statuses {
		if s != http.StatusOK {
			t.Errorf("approval status %d", s)
		}
	}
	ran := 0
	for r := range results {
		if r.body["error"] == nil {
			ran++
		} else if r.errCode() != mcp.CodeApprovalPending {
			t.Errorf("waiting call: %s", r.raw)
		}
	}
	if ran != 1 {
		t.Fatalf("%d calls ran on one two-person approval", ran)
	}
}

func verifyAuditLog(t *testing.T, e *env) {
	t.Helper()
	f, err := os.Open(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := audit.VerifyWith(f, audit.Default()); err != nil {
		t.Fatalf("gateway records do not match the schemas: %v", err)
	}
}
