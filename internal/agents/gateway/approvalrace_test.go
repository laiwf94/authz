package gateway

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/mcp"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/enginetest"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// Two-person approvals race through the gateway against a denial, against
// the request lapsing and against the grant lapsing, while identical calls
// wait on the request and race to use the grant. Each round checks what
// the upstream saw against what the admin API accepted: one call at most
// for an approved request, none for a denied one, and nothing left of a
// request once its deadline has passed. Every accepted decision is audited
// exactly once and the log still verifies.
func TestApprovalRacesThroughTheGateway(t *testing.T) {
	f, err := enginetest.NewFake(quorumSchema, "group:oncall#member@user:carol", "group:oncall#member@user:dave")
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, noToolLimit, withAdmins, func(c *Config) {
		c.Approvals.WaitSeconds = 2
		c.Agents[0].Limits.DailyQuota = 0
	})
	e.gw.opt.Engine = func(context.Context) (engine.Engine, error) { return f, nil }
	writePolicy(t, e, quorumPolicy)

	const (
		bothApprove = iota // carol and dave approve at once
		approveDeny        // carol approves while dave denies
		requestLaps        // the request lapses while both approve
		grantLaps          // the grant lapses while calls race to use it
		kinds
	)
	const rounds = 2 * kinds
	pendingTTL := time.Duration(e.gw.cfg.Approvals.PendingTTLSeconds) * time.Second
	accepted := 0
	for round := range rounds {
		kind := round % kinds
		args := map[string]any{"text": fmt.Sprint("round ", round), "language": "de"}
		call := func() reply { return e.call(aliceKey, "fake.translate", args, lang("de")) }
		var reqID string
		decide := func(token, verb string) int {
			body := `{"ttl_seconds":60}`
			if verb == "deny" {
				body = `{"note":"no"}`
			}
			return e.adminAs(token, "POST", "/admin/approvals/"+reqID+"/"+verb, body).status
		}
		upstream := e.fake.Calls()

		var (
			wg         sync.WaitGroup
			results    = make(chan reply, 8)
			statuses   = make(chan int, 4)
			denyStatus int
		)
		// The first call opens the request and waits on it with the rest.
		wg.Go(func() { results <- call() })
		reqID = waitForRequest(t, e, round)
		for range 3 {
			wg.Go(func() { results <- call() })
		}
		switch kind {
		case bothApprove, requestLaps:
			for _, tok := range []string{carolAdminKey, daveAdminKey} {
				wg.Go(func() { statuses <- decide(tok, "approve") })
			}
			if kind == requestLaps {
				wg.Go(func() { e.clk.add(pendingTTL + time.Second) })
			}
		case approveDeny:
			wg.Go(func() { statuses <- decide(carolAdminKey, "approve") })
			wg.Go(func() { denyStatus = decide(daveAdminKey, "deny") })
		case grantLaps:
			for _, tok := range []string{carolAdminKey, daveAdminKey} {
				if s := decide(tok, "approve"); s != http.StatusOK {
					t.Fatalf("round %d: approval %d", round, s)
				}
				accepted++
			}
			wg.Go(func() { e.clk.add(61 * time.Second) })
		}
		wg.Wait()
		close(results)
		close(statuses)

		ok := map[int]int{}
		for s := range statuses {
			switch s {
			case http.StatusOK, http.StatusNotFound, http.StatusConflict:
				ok[s]++
			default:
				t.Errorf("round %d: decision status %d", round, s)
			}
		}
		accepted += ok[http.StatusOK]
		if denyStatus == http.StatusOK {
			accepted++
		}
		ran, denied := 0, 0
		for r := range results {
			switch {
			case r.body["error"] == nil:
				ran++
			case r.errCode() == mcp.CodeApprovalDenied:
				denied++
			case r.errCode() != mcp.CodeApprovalPending:
				t.Errorf("round %d: call: %s", round, r.raw)
			}
		}
		calls := int(e.fake.Calls() - upstream)
		if calls != ran {
			t.Errorf("round %d: the upstream saw %d calls, the agents were told %d ran", round, calls, ran)
		}
		switch kind {
		case bothApprove:
			if ok[http.StatusOK] != 2 || ran != 1 || denied != 0 {
				t.Errorf("round %d: %v accepted, %d ran, %d denied; want both approvals and one call", round, ok, ran, denied)
			}
		case approveDeny:
			// carol alone cannot approve it, so dave's denial always lands
			// and nothing runs; carol's approval counts only if it came
			// first.
			if denyStatus != http.StatusOK || ok[http.StatusNotFound] != 0 || ran != 0 {
				t.Errorf("round %d: denial %d, approval %v, %d ran; want the denial to win", round, denyStatus, ok, ran)
			}
			if r := call(); r.errCode() != mcp.CodeApprovalDenied {
				t.Errorf("round %d: after the denial: %s", round, r.raw)
			}
		case requestLaps:
			// Approvals that reached the store before it lapsed counted;
			// at most one call ran, and only if both did.
			if ran > 1 || ran == 1 && ok[http.StatusOK] != 2 || denied != 0 {
				t.Errorf("round %d: %v accepted, %d ran, %d denied", round, ok, ran, denied)
			}
		case grantLaps:
			if ran > 1 || denied != 0 {
				t.Errorf("round %d: %d ran on one grant, %d denied", round, ran, denied)
			}
		}
		if kind == requestLaps || kind == grantLaps {
			if r := e.adminAs(carolAdminKey, "GET", "/admin/approvals/"+reqID, ""); r.status != http.StatusNotFound {
				t.Errorf("round %d: request outlived its deadline: %d %s", round, r.status, r.raw)
			}
			if s := decide(daveAdminKey, "deny"); s != http.StatusNotFound {
				t.Errorf("round %d: decided a lapsed request: %d", round, s)
			}
		}
		// Let denials and anything else from this round lapse, so the
		// agent's open requests stay under its limit.
		e.clk.add(pendingTTL + time.Second)
	}

	decided := 0
	for _, rec := range e.auditRecords() {
		if rec.Event == audit.EventApprovalDecided {
			decided++
		}
	}
	if decided != accepted {
		t.Errorf("%d approval_decided records, %d decisions accepted", decided, accepted)
	}
	verifyAuditLog(t, e)
}

// waitForRequest waits until the round's first call has opened its
// request, the only pending one, and returns its id.
func waitForRequest(t *testing.T, e *env, round int) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, q := range e.gw.approvals.List() {
			if q.Status == approval.Pending {
				return q.ID
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("round %d: no request opened", round)
	return ""
}
