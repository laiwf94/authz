package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	"github.com/laiwf94/authz/internal/authn/session"
)

// runPromote runs "authz gateway promote" with vars and args, and returns
// its exit code, its JSON answer and what it wrote to standard error.
func runPromote(t *testing.T, vars map[string]string, args ...string) (int, map[string]any, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), append([]string{"promote"}, args...), env(vars), nil, &stdout, &stderr)
	var out map[string]any
	if stdout.Len() > 0 {
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("promote printed %q: %v", stdout.String(), err)
		}
	}
	return code, out, stderr.String()
}

// promoteSetup is a leader's configuration and its followers'.
type promoteSetup struct {
	dir, data string
	secrets   []string
	common    func(extra map[string]string) map[string]string
}

func newPromoteSetup(t *testing.T, users ...string) promoteSetup {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "leader")
	secrets := seedDataDir(t, data, users...)
	var pemOut bytes.Buffer
	if err := subcommand("gensigningkey", &pemOut); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "sign.pem")
	if err := os.WriteFile(keyFile, pemOut.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	config := writeConfig(t, dir)
	return promoteSetup{dir: dir, data: data, secrets: secrets, common: func(extra map[string]string) map[string]string {
		m := map[string]string{"WICKET_CONFIG": config, "CORP_SECRET": "s", "WICKET_COOKIE_KEYS": cookieKey,
			"WICKET_SIGNING_KEYS": keyFile, "WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0",
			"WICKET_REPLICATION_KEYS": replKey}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}}
}

// start starts a gateway with extra on top of the common settings.
func (s promoteSetup) start(t *testing.T, extra map[string]string) *runningGateway {
	t.Helper()
	g, err := startPart(t, s.common(extra), nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// readyz returns a gateway's admin /readyz.
func readyz(t *testing.T, g *runningGateway) (int, map[string]any) {
	t.Helper()
	resp, b := do(t, "GET", g.admin+"/readyz", "", nil)
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("/readyz: %d %s", resp.StatusCode, b)
	}
	return resp.StatusCode, out
}

// revoke ends the session of secret through g's admin API.
func revoke(t *testing.T, g *runningGateway, secret string) (int, string) {
	t.Helper()
	resp, b := do(t, "DELETE", g.admin+"/admin/sessions/"+session.IDFromSecret(secret), "", nil)
	return resp.StatusCode, string(b)
}

// TestGatewayPromote runs a leader with two followers that keep their
// copies on disk. One is restarted, streams on from its copy, and is then
// stopped and promoted while the old leader takes a revocation only the
// other follower sees. Promote fences the old leader: it refuses sign-in
// routes, touches and admin writes with 503 "fenced" and fails readiness,
// also after a restart, while forward-auth goes on answering. The
// gateway started on the promoted copy leads in epoch 1 with every
// revocation from before the promotion and none from after it. The other
// follower, pointed at the new leader, replaces its diverged copy with a
// checkpoint and follows the new leader's writes.
func TestGatewayPromote(t *testing.T) {
	s := newPromoteSetup(t, "alice", "bob", "carol")
	alice, bob, carol := cookie(t, cookieKey, s.secrets[0]), cookie(t, cookieKey, s.secrets[1]), cookie(t, cookieKey, s.secrets[2])
	old := s.start(t, map[string]string{"WICKET_DATA_DIR": s.data})
	defer func() {
		if old != nil {
			old.stop(t)
		}
	}()
	if code, r := readyz(t, old); code != 200 || r["role"] != "leader" || r["epoch"] != float64(0) || r["fenced_by"] != nil {
		t.Fatalf("leader /readyz: %d %v", code, r)
	}
	if !strings.Contains(old.log.String(), `"epoch":0`) {
		t.Errorf("the leader does not log its epoch:\n%s", old.log.String())
	}

	aDir, bDir := filepath.Join(s.dir, "a"), filepath.Join(s.dir, "b")
	aVars := map[string]string{"WICKET_FOLLOW": old.public, "WICKET_DATA_DIR": aDir}
	bVars := map[string]string{"WICKET_FOLLOW": old.public, "WICKET_DATA_DIR": bDir}
	a, b := s.start(t, aVars), s.start(t, bVars)
	defer func() {
		for _, g := range []*runningGateway{a, b} {
			if g != nil {
				g.stop(t)
			}
		}
	}()
	if !strings.Contains(a.log.String(), `"msg":"copy of the leader's sessions on disk"`) {
		t.Fatalf("the follower does not keep its copy on disk:\n%s", a.log.String())
	}
	for _, g := range []*runningGateway{a, b} {
		if code, _ := authStatus(t, g, bob); code != 200 {
			t.Fatalf("bob on a follower: %d", code)
		}
	}
	if code, body := revoke(t, old, s.secrets[1]); code != http.StatusNoContent {
		t.Fatalf("revoking bob: %d %s", code, body)
	}
	waitUntil(t, "bob's revocation to reach the followers", func() bool {
		ca, _ := authStatus(t, a, bob)
		cb, _ := authStatus(t, b, bob)
		return ca != 200 && cb != 200
	})

	// Restarted, a follower streams on from the revision its copy kept.
	a.stop(t)
	a = s.start(t, aVars)
	if !strings.Contains(a.log.String(), `"msg":"copy of the leader's sessions on disk"`) || strings.Contains(a.log.String(), `"revision":0,`) {
		t.Fatalf("the restarted follower does not start from its copy:\n%s", a.log.String())
	}
	if code, body := revoke(t, old, s.secrets[2]); code != http.StatusNoContent {
		t.Fatalf("revoking carol: %d %s", code, body)
	}
	waitUntil(t, "carol's revocation to reach the followers", func() bool {
		ca, _ := authStatus(t, a, carol)
		cb, _ := authStatus(t, b, carol)
		return ca != 200 && cb != 200
	})

	// A running follower is not promoted: its copy is in use.
	fullA := s.common(aVars)
	if code, out, stderr := runPromote(t, fullA); code != promotion.Fail || out != nil || !strings.Contains(stderr, "stop the follower") {
		t.Fatalf("promoting a running follower: %d %v %s", code, out, stderr)
	}
	a.stop(t)
	a = nil
	// The old leader takes a revocation the promoted copy will not have.
	if code, body := revoke(t, old, s.secrets[0]); code != http.StatusNoContent {
		t.Fatalf("revoking alice: %d %s", code, body)
	}
	waitUntil(t, "alice's revocation to reach the other follower", func() bool {
		cb, _ := authStatus(t, b, alice)
		return cb != 200
	})

	code, out, stderr := runPromote(t, fullA)
	if code != promotion.OK || out["epoch"] != float64(1) || out["old_leader_fenced"] != true || out["old_leader_fenced_by"] != float64(1) ||
		out["already_promoted"] != false || out["old_leader"] != old.public || out["data_dir"] != aDir || out["base"] == float64(0) {
		t.Fatalf("promote: %d %v %s", code, out, stderr)
	}
	if b, err := os.ReadFile(filepath.Join(aDir, promotion.File)); err != nil || string(b) != "1\n" {
		t.Fatalf("%s: %q %v", promotion.File, b, err)
	}

	// The old leader is fenced: forward-auth still answers from what it
	// holds, everything that writes is refused, and readiness fails.
	checkFenced := func(g *runningGateway) {
		t.Helper()
		if code, r := readyz(t, g); code != http.StatusServiceUnavailable || r["status"] != "fenced" || r["fenced_by"] != float64(1) || r["epoch"] != float64(0) {
			t.Fatalf("fenced /readyz: %d %v", code, r)
		}
		if code, body := revoke(t, g, s.secrets[0]); code != http.StatusServiceUnavailable || !strings.Contains(body, `"code":"fenced"`) {
			t.Fatalf("an admin write on the fenced leader: %d %s", code, body)
		}
		for _, tc := range []struct{ method, path string }{
			{"GET", "/login?rd=https%3A%2F%2Fapp.example.com%2F"},
			{"GET", "/callback/corp?code=x&state=y"},
			{"POST", "/logout"},
		} {
			resp, body := do(t, tc.method, g.public+tc.path, "", strings.NewReader("x=1"))
			if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), `"code":"fenced"`) {
				t.Errorf("%s %s on the fenced leader: %d %s", tc.method, tc.path, resp.StatusCode, body)
			}
		}
		for _, p := range []string{"/healthz", "/.well-known/jwks.json"} {
			if resp, _ := do(t, "GET", g.public+p, "", nil); resp.StatusCode != 200 {
				t.Errorf("GET %s on the fenced leader: %d", p, resp.StatusCode)
			}
		}
		if code, _ := authStatus(t, g, alice); code == 200 || code == http.StatusServiceUnavailable {
			t.Errorf("alice, revoked, on the fenced leader: %d", code)
		}
		body := `{"touches":[{"id":"` + session.IDFromSecret(s.secrets[0]) + `","at":"2000-01-01T00:00:00Z"}]}`
		resp, rb := do(t, "POST", g.public+TouchesPath, "", strings.NewReader(body), "Authorization", "Bearer "+replKey)
		if resp.StatusCode != 200 && (resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(rb), `"code":"fenced"`)) {
			t.Errorf("touches on the fenced leader: %d %s", resp.StatusCode, rb)
		}
		resp, rb = do(t, "GET", g.public+ReplicationPath+"?after=0", "", nil, "Authorization", "Bearer "+replKey)
		if resp.StatusCode == 200 {
			t.Errorf("the fenced leader serves its stream: %d %s", resp.StatusCode, rb)
		}
	}
	checkFenced(old)
	// The fence is in the store: a restart comes back fenced.
	old.stop(t)
	old = s.start(t, map[string]string{"WICKET_DATA_DIR": s.data})
	if !strings.Contains(old.log.String(), "fenced by a newer epoch") {
		t.Errorf("the restarted old leader does not say it is fenced:\n%s", old.log.String())
	}
	checkFenced(old)

	// The promoted copy leads in epoch 1: bob and carol stay revoked,
	// alice's revocation after the promotion is not there.
	led := s.start(t, map[string]string{"WICKET_DATA_DIR": aDir})
	defer func() {
		if led != nil {
			led.stop(t)
		}
	}()
	if !strings.Contains(led.log.String(), `"promoted_copy":true`) {
		t.Errorf("the new leader does not say it leads from a promoted copy:\n%s", led.log.String())
	}
	if code, r := readyz(t, led); code != 200 || r["epoch"] != float64(1) || r["status"] != "ready" {
		t.Fatalf("new leader /readyz: %d %v", code, r)
	}
	for name, want := range map[string]bool{"alice": true, "bob": false, "carol": false} {
		c := map[string]string{"alice": alice, "bob": bob, "carol": carol}[name]
		if code, _ := authStatus(t, led, c); (code == 200) != want {
			t.Errorf("%s on the new leader: %d", name, code)
		}
	}

	// The other follower, pointed at the new leader, took a batch from the
	// old leader after the promotion: it replaces its copy.
	b.stop(t)
	bVars["WICKET_FOLLOW"] = led.public
	b = s.start(t, bVars)
	if !strings.Contains(b.log.String(), `"msg":"restored a checkpoint from the leader"`) {
		t.Errorf("the diverged follower did not restore a checkpoint:\n%s", b.log.String())
	}
	if code, _ := authStatus(t, b, alice); code != 200 {
		t.Fatalf("alice on the follower of the new leader: %d", code)
	}
	if code, body := revoke(t, led, s.secrets[0]); code != http.StatusNoContent {
		t.Fatalf("revoking alice on the new leader: %d %s", code, body)
	}
	waitUntil(t, "the new leader's revocation to reach its follower", func() bool {
		code, _ := authStatus(t, b, alice)
		return code != 200
	})

	// Promote again: the copy is not promoted twice, and the fence
	// request is repeated.
	led.stop(t)
	led = nil
	// The old leader came back on a new address: -leader names it.
	code, out, stderr = runPromote(t, fullA, "-leader", old.public)
	if code != promotion.OK || out["epoch"] != float64(1) || out["already_promoted"] != true || out["old_leader_fenced"] != true {
		t.Fatalf("promote again: %d %v %s", code, out, stderr)
	}
	// A promoted copy is no follower's.
	if _, err := startPart(t, s.common(aVars), nil); err == nil || !strings.Contains(err.Error(), "was promoted (epoch 1)") {
		t.Fatalf("following with a promoted copy: %v", err)
	}
}

// TestGatewayPromoteUnfenced promotes a copy while the old leader is
// down: exit code 3 with the copy promoted. Run again once the old leader
// is back, promote repeats the fence request and fences it.
func TestGatewayPromoteUnfenced(t *testing.T) {
	s := newPromoteSetup(t, "alice")
	old := s.start(t, map[string]string{"WICKET_DATA_DIR": s.data})
	defer func() {
		if old != nil {
			old.stop(t)
		}
	}()
	fDir := filepath.Join(s.dir, "f")
	fVars := map[string]string{"WICKET_FOLLOW": old.public, "WICKET_DATA_DIR": fDir}
	f := s.start(t, fVars)
	f.stop(t)
	old.stop(t)
	old = nil

	code, out, stderr := runPromote(t, s.common(fVars))
	if code != promotion.Unfenced || out["epoch"] != float64(1) || out["old_leader_fenced"] != false || out["fence_error"] == nil ||
		!strings.Contains(stderr, "was not told") {
		t.Fatalf("promote with the old leader down: %d %v %s", code, out, stderr)
	}
	// Back, the old leader leads until it is told.
	old = s.start(t, map[string]string{"WICKET_DATA_DIR": s.data})
	if code, r := readyz(t, old); code != 200 {
		t.Fatalf("old leader /readyz before the fence: %d %v", code, r)
	}
	// -leader names it; its public URL differs from follow now.
	vars := s.common(fVars)
	vars["WICKET_FOLLOW"] = "http://127.0.0.1:1"
	code, out, stderr = runPromote(t, vars, "-leader", old.public+"/")
	if code != promotion.OK || out["already_promoted"] != true || out["old_leader_fenced"] != true || out["old_leader"] != old.public {
		t.Fatalf("promote again: %d %v %s", code, out, stderr)
	}
	if code, r := readyz(t, old); code != http.StatusServiceUnavailable || r["status"] != "fenced" {
		t.Fatalf("old leader /readyz after the fence: %d %v", code, r)
	}
}

// TestGatewayPromoteRefuses: promote needs a follower's configuration
// with a copy on disk, and the layouts of a leader and a follower are
// kept apart.
func TestGatewayPromoteRefuses(t *testing.T) {
	s := newPromoteSetup(t, "alice")
	fDir := filepath.Join(s.dir, "f")
	follower := s.common(map[string]string{"WICKET_FOLLOW": "http://127.0.0.1:1", "WICKET_DATA_DIR": fDir})
	without := func(k string) map[string]string {
		m := s.common(nil)
		for kk, v := range follower {
			if kk != k {
				m[kk] = v
			}
		}
		delete(m, k)
		return m
	}
	for _, tc := range []struct {
		vars map[string]string
		args []string
		code int
		want string
	}{
		{without("WICKET_FOLLOW"), nil, promotion.Usage, "follow is not set"},
		{without("WICKET_DATA_DIR"), nil, promotion.Usage, "data_dir is not set"},
		{follower, []string{"-leader", "ftp://x"}, promotion.Usage, "-leader"},
		{follower, []string{"extra"}, promotion.Usage, "unexpected argument"},
		{follower, []string{"-nope"}, promotion.Usage, "flag provided but not defined"},
		{s.common(map[string]string{"WICKET_COOKIE_KEYS": "short"}), nil, promotion.Usage, "WICKET_COOKIE_KEYS"},
		{follower, nil, promotion.Fail, "holds no follower's copy"},
		{follower, []string{"-config", filepath.Join(s.dir, "missing.json")}, promotion.Usage, "missing.json"},
	} {
		code, out, stderr := runPromote(t, tc.vars, tc.args...)
		if code != tc.code || out != nil || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v %v: %d %v %q, want %d and %q", tc.vars["WICKET_FOLLOW"], tc.args, code, out, stderr, tc.code, tc.want)
		}
	}
	if code, _, _ := runPromote(t, follower, "-h"); code != promotion.OK {
		t.Errorf("promote -h: %d", code)
	}

	// A follower refuses a leader's own store, and a leader a follower's
	// copy that was not promoted.
	if _, err := startPart(t, s.common(map[string]string{"WICKET_FOLLOW": "http://127.0.0.1:1", "WICKET_DATA_DIR": s.data}), nil); err == nil ||
		!strings.Contains(err.Error(), "holds a store of its own") {
		t.Fatalf("a follower on a leader's store: %v", err)
	}
	leader := s.start(t, map[string]string{"WICKET_DATA_DIR": s.data})
	f := s.start(t, map[string]string{"WICKET_FOLLOW": leader.public, "WICKET_DATA_DIR": fDir})
	f.stop(t)
	leader.stop(t)
	if _, err := startPart(t, s.common(map[string]string{"WICKET_DATA_DIR": fDir}), nil); err == nil ||
		!strings.Contains(err.Error(), fmt.Sprintf("promoted with %q", PromoteCommand)) {
		t.Fatalf("a leader on a follower's copy: %v", err)
	}
}

// TestGatewayPromoteConfigFile promotes a follower configured by the
// gateway section of a platform file.
func TestGatewayPromoteConfigFile(t *testing.T) {
	s := newPromoteSetup(t, "alice")
	old := s.start(t, map[string]string{"WICKET_DATA_DIR": s.data})
	defer old.stop(t)
	fDir := filepath.Join(s.dir, "f")
	f := s.start(t, map[string]string{"WICKET_FOLLOW": old.public, "WICKET_DATA_DIR": fDir})
	f.stop(t)

	c := s.common(nil)
	keyJSON, _ := json.Marshal(c["WICKET_SIGNING_KEYS"])
	dirJSON, _ := json.Marshal(fDir)
	secret := func(name, v string) string {
		p := filepath.Join(s.dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(p)
		return string(b)
	}
	doc := `{"version": 1, "gateway": {"cookie_keys": {"file": ` + secret("ck", cookieKey) + `}, "follow": "` + old.public + `", "data_dir": ` + string(dirJSON) +
		`, "replication_keys": {"file": ` + secret("rk", replKey) + `}, "signing_keys": [` + string(keyJSON) + `], ` + wicketDoc + `}}`
	path := filepath.Join(s.dir, "authz.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"CORP_SECRET": "s", ConfigEnv: path}
	code, out, stderr := runPromote(t, vars)
	if code != promotion.OK || out["epoch"] != float64(1) || out["old_leader_fenced"] != true {
		t.Fatalf("promote from a file: %d %v %s", code, out, stderr)
	}
	if code, r := readyz(t, old); code != http.StatusServiceUnavailable || r["fenced_by"] != float64(1) {
		t.Fatalf("old leader /readyz: %d %v", code, r)
	}
	// A file with no gateway section is refused.
	if err := os.WriteFile(path, []byte(`{"version": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runPromote(t, vars); code != promotion.Usage || !strings.Contains(stderr, "no gateway section") {
		t.Fatalf("a file without gateway: %d %s", code, stderr)
	}
}
