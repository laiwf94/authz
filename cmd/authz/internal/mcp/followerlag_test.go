package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readyz reads the admin /readyz of r: the status code and the body.
func readyz(t *testing.T, admin string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Get(admin + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var body map[string]any
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatalf("/readyz: %d %s", resp.StatusCode, b)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("/readyz Cache-Control %q", got)
	}
	return resp.StatusCode, body
}

// adminMetrics reads the admin /metrics of a gateway.
func adminMetrics(t *testing.T, admin string) string {
	t.Helper()
	req, _ := http.NewRequest("GET", admin+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics: %d %s", resp.StatusCode, b)
	}
	return string(b)
}

// gaugeValue is the value of the unlabelled series name in an exposition,
// or -1 without one.
func gaugeValue(exposition, name string) float64 {
	for _, line := range strings.Split(exposition, "\n") {
		if v, ok := strings.CutPrefix(line, name+" "); ok {
			var f float64
			if _, err := fmt.Sscan(v, &f); err == nil {
				return f
			}
		}
	}
	return -1
}

// An mcp follower with AUTHZ_MCP_FOLLOW_MAX_LAG reports its lag on the
// admin /readyz, beside the upstreams' breakers, and in the
// toolgate_replication_ gauges while it keeps up; once its leader is gone
// and it falls further behind than the limit, /readyz answers 503
// "replication lag", for HEAD as well. A follower without the limit
// stays ready, and a leader reports no lag.
func TestFollowerLagReadiness(t *testing.T) {
	s := newSetup(t)
	delete(s.env, "TOOLGATE_STATE_DIR")
	s.env["AUTHZ_MCP_DATA_DIR"] = filepath.Join(s.dir, "data")
	s.env["AUTHZ_MCP_REPLICATION_KEYS"] = replKey
	lead := s.start(t)
	leaderUp := true
	defer func() {
		if leaderUp {
			lead.stop(t)
		}
	}()

	limitedSetup := followerOf(s, lead.gw)
	limitedSetup.env["AUTHZ_MCP_FOLLOW_MAX_LAG"] = "2s"
	limited := limitedSetup.start(t)
	defer limited.stop(t)
	unlimitedSetup := followerOf(s, lead.gw)
	unlimitedSetup.env["TOOLGATE_AUDIT_LOG"] = filepath.Join(s.dir, "follower2-audit.jsonl")
	unlimited := unlimitedSetup.start(t)
	defer unlimited.stop(t)
	if !strings.Contains(limited.logs.String(), `"follow_max_lag":"2s"`) {
		t.Errorf("the follower does not log its limit:\n%s", limited.logs.String())
	}

	// Keeping up: ready, with the breakers, the lag and the limit.
	code, body := readyz(t, limited.admin)
	if code != 200 || body["status"] != "ready" || body["role"] != "follower" || body["leader"] != lead.gw ||
		body["lag_revisions"] != float64(0) || body["lag_seconds"].(float64) >= 2 || body["max_lag_seconds"] != float64(2) ||
		body["revision"].(float64) == 0 || body["leader_head"].(float64) < body["revision"].(float64) {
		t.Fatalf("/readyz of a follower keeping up: %d %v", code, body)
	}
	if ups, _ := body["upstreams"].(map[string]any); ups["fake"] == nil {
		t.Fatalf("/readyz of a follower lacks the breakers: %v", body)
	}
	if _, ok := body["error"]; ok {
		t.Errorf("/readyz of a ready follower has an error: %v", body)
	}
	if code, body := readyz(t, unlimited.admin); code != 200 || body["max_lag_seconds"] != nil || body["lag_seconds"] == nil {
		t.Fatalf("/readyz of a follower without a limit: %d %v", code, body)
	}
	if code, body := readyz(t, lead.admin); code != 200 || body["role"] != "leader" || body["epoch"] != float64(0) || body["lag_seconds"] != nil {
		t.Fatalf("/readyz of the leader: %d %v", code, body)
	}
	m := adminMetrics(t, limited.admin)
	for _, want := range []string{"toolgate_replication_lag_revisions 0\n", "# TYPE toolgate_replication_lag_seconds gauge\n"} {
		if !strings.Contains(m, want) {
			t.Errorf("the follower's metrics lack %q", want)
		}
	}
	// The leader keeps writing between the /readyz read and the scrape,
	// so the applied revision may have moved on, never back, and never
	// past the leader's head in the same scrape (#305).
	applied, head := gaugeValue(m, "toolgate_replication_applied_revision"), gaugeValue(m, "toolgate_replication_leader_head_revision")
	if applied < body["revision"].(float64) || applied > head {
		t.Errorf("toolgate_replication_applied_revision %v, want from %v (/readyz) to %v (the leader's head)", applied, body["revision"], head)
	}
	if strings.Contains(adminMetrics(t, lead.admin), "toolgate_replication_lag") {
		t.Error("the leader reports a replication lag")
	}

	// The leader goes: the limited follower turns unready past 2s.
	lead.stop(t)
	leaderUp = false
	deadline := time.Now().Add(15 * time.Second)
	for {
		code, body = readyz(t, limited.admin)
		if code == http.StatusServiceUnavailable {
			break
		}
		if code != 200 || time.Now().After(deadline) {
			t.Fatalf("/readyz with the leader gone: %d %v", code, body)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if body["status"] != "replication lag" || body["role"] != "follower" || body["lag_seconds"].(float64) <= 2 ||
		!strings.Contains(body["error"].(string), "more than 2s") || body["upstreams"] == nil {
		t.Fatalf("/readyz of a lagging follower: %v", body)
	}
	if resp, err := http.Head(limited.admin + "/readyz"); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("HEAD /readyz of a lagging follower: %v %v", resp, err)
	}
	if resp, err := http.Head(unlimited.admin + "/readyz"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD /readyz of a follower without a limit: %v %v", resp, err)
	}
	if code, body := readyz(t, unlimited.admin); code != 200 || body["lag_seconds"].(float64) <= 2 {
		t.Errorf("/readyz of a lagging follower without a limit: %d %v", code, body)
	}
	if v := gaugeValue(adminMetrics(t, limited.admin), "toolgate_replication_lag_seconds"); v <= 2 {
		t.Errorf("toolgate_replication_lag_seconds after the leader went: %v, want over 2", v)
	}
}
