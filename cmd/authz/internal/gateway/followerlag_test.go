package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// lagReady is the admin /readyz of a follower.
type lagReady struct {
	Status, Role, Leader, Error string
	Revision                    uint64   `json:"revision"`
	LeaderHead                  uint64   `json:"leader_head"`
	LagRevisions                *uint64  `json:"lag_revisions"`
	LagSeconds                  *float64 `json:"lag_seconds"`
	MaxLagSeconds               float64  `json:"max_lag_seconds"`
}

func readLagReady(t *testing.T, admin string) (int, lagReady, map[string]any) {
	t.Helper()
	resp, b := do(t, "GET", admin+"/readyz", "", nil)
	var r lagReady
	var raw map[string]any
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatalf("/readyz: %d %s", resp.StatusCode, b)
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("/readyz Cache-Control %q", got)
	}
	return resp.StatusCode, r, raw
}

// A follower with WICKET_FOLLOW_MAX_LAG reports its lag on /readyz and in
// the wicket_replication_ gauges while it keeps up, and once its leader
// is gone and it falls further behind than the limit its /readyz answers
// 503 "replication lag" while forward-auth goes on answering from its
// copy. A follower without the limit stays ready.
func TestFollowerLagReadiness(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	secrets := seedDataDir(t, data, "alice")
	var pemOut bytes.Buffer
	if err := subcommand("gensigningkey", &pemOut); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "sign.pem")
	if err := os.WriteFile(keyFile, pemOut.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	common := func(extra map[string]string) map[string]string {
		m := map[string]string{"WICKET_CONFIG": writeConfig(t, dir), "CORP_SECRET": "s", "WICKET_COOKIE_KEYS": cookieKey,
			"WICKET_SIGNING_KEYS": keyFile, "WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0",
			"WICKET_REPLICATION_KEYS": replKey}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	leader, err := startPart(t, common(map[string]string{"WICKET_DATA_DIR": data}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if leader != nil {
			leader.stop(t)
		}
	}()
	start := func(extra map[string]string) *runningGateway {
		t.Helper()
		g, err := startPart(t, common(extra), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { g.stop(t) })
		return g
	}
	limited := start(map[string]string{"WICKET_FOLLOW": leader.public, "WICKET_FOLLOW_MAX_LAG": "2s"})
	unlimited := start(map[string]string{"WICKET_FOLLOW": leader.public})
	if !strings.Contains(limited.log.String(), `"follow_max_lag":"2s"`) {
		t.Errorf("the follower does not log its limit:\n%s", limited.log.String())
	}

	// Keeping up: ready, with the lag and the limit.
	code, r, raw := readLagReady(t, limited.admin)
	if code != 200 || r.Status != "ready" || r.Role != "follower" || r.Leader != leader.public || r.Revision == 0 ||
		r.LagRevisions == nil || *r.LagRevisions != 0 || r.LagSeconds == nil || *r.LagSeconds >= 2 || r.MaxLagSeconds != 2 ||
		r.LeaderHead < r.Revision {
		t.Fatalf("/readyz of a follower keeping up: %d %v", code, raw)
	}
	if _, ok := raw["error"]; ok {
		t.Errorf("/readyz of a ready follower has an error: %v", raw)
	}
	code, _, raw = readLagReady(t, unlimited.admin)
	if _, ok := raw["max_lag_seconds"]; code != 200 || ok || raw["lag_seconds"] == nil {
		t.Fatalf("/readyz of a follower without a limit: %d %v", code, raw)
	}
	if v := metricValue(t, limited.admin, "wicket_replication_applied_revision"); v != float64(r.Revision) {
		t.Errorf("wicket_replication_applied_revision %v, want %d", v, r.Revision)
	}
	if v := metricValue(t, limited.admin, "wicket_replication_leader_head_revision"); v < float64(r.Revision) {
		t.Errorf("wicket_replication_leader_head_revision %v", v)
	}
	_, b := do(t, "GET", limited.admin+"/metrics", "", nil)
	for _, n := range []string{"wicket_replication_lag_revisions 0\n", "# TYPE wicket_replication_lag_seconds gauge\n"} {
		if !strings.Contains(string(b), n) {
			t.Errorf("the follower's metrics lack %q", n)
		}
	}
	_, b = do(t, "GET", leader.admin+"/metrics", "", nil)
	if strings.Contains(string(b), "wicket_replication_lag") {
		t.Error("the leader reports a replication lag")
	}

	// The leader goes: the limited follower turns unready past 2s.
	leader.stop(t)
	leader = nil
	deadline := time.Now().Add(15 * time.Second)
	for {
		code, r, raw = readLagReady(t, limited.admin)
		if code == http.StatusServiceUnavailable {
			break
		}
		if code != 200 || time.Now().After(deadline) {
			t.Fatalf("/readyz with the leader gone: %d %v", code, raw)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if r.Status != "replication lag" || r.Role != "follower" || r.LagSeconds == nil || *r.LagSeconds <= 2 ||
		!strings.Contains(r.Error, "more than 2s") || r.MaxLagSeconds != 2 {
		t.Fatalf("/readyz of a lagging follower: %v", raw)
	}
	if v := metricValue(t, limited.admin, "wicket_replication_lag_seconds"); v <= 2 {
		t.Errorf("wicket_replication_lag_seconds %v, want over 2", v)
	}
	if resp, _ := do(t, "HEAD", limited.admin+"/readyz", "", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("HEAD /readyz of a lagging follower: %d", resp.StatusCode)
	}
	// It still answers forward-auth from its copy, and the follower
	// without a limit stays ready.
	if code, _ := authStatus(t, limited, cookie(t, cookieKey, secrets[0])); code != 200 {
		t.Errorf("forward-auth on the lagging follower: %d", code)
	}
	if code, r, raw = readLagReady(t, unlimited.admin); code != 200 || r.LagSeconds == nil || *r.LagSeconds <= 2 {
		t.Errorf("/readyz of a lagging follower without a limit: %d %v", code, raw)
	}
}
