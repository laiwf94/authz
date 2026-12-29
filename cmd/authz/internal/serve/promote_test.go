package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/diskstore"
)

// runPromote runs "authz serve promote" with vars and args, and returns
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

// followerVars is the configuration of a follower of leader that keeps
// its copy in dir.
func followerVars(leader, dir string) map[string]string {
	return map[string]string{"GRANTD_ADDR": "127.0.0.1:0", "GRANTD_API_KEYS": storageKey, "GRANTD_TOKEN_KEY": key,
		"GRANTD_FOLLOW": "http://" + leader, "GRANTD_REPLICATION_KEYS": replKey, "GRANTD_DATA_DIR": dir, "GRANTD_STORAGE": "disk"}
}

// TestPromote runs a leader with two followers, one keeping its copy on
// disk. That one is stopped and promoted while the old leader takes a
// write only the other follower sees: promote fences the old leader,
// which then refuses writes and fails readiness, also after a restart;
// "authz serve" on the promoted copy leads in epoch 1 with every write
// from before the promotion and none from after it, and serves followers
// of its own. The other follower, pointed at the new leader, replaces its
// diverged copy with a checkpoint.
func TestPromote(t *testing.T) {
	oldDir := t.TempDir()
	oldVars := map[string]string{"GRANTD_REPLICATION_KEYS": replKey}
	old, stopOld := serveDisk(t, oldDir, oldVars)
	defer func() { stopOld() }()
	sb, _ := json.Marshal(map[string]string{"schema": "definition user {}\ndefinition doc {\n  relation viewer: user\n}"})
	if code, out := call(t, old, "PUT", "/v1/schema", string(sb)); code != 200 {
		t.Fatalf("schema: %d %v", code, out)
	}
	if _, h := call(t, old, "GET", "/readyz", ""); h["epoch"] != float64(0) || h["fenced_by"] != nil {
		t.Fatalf("leader readyz: %v", h)
	}
	for i := range 20 {
		written(t, old, fmt.Sprintf(`{"updates":[{"op":"touch","relationship":"doc:a%d#viewer@user:u"}]}`, i))
	}
	dir := t.TempDir()
	fvars := followerVars(old, dir)
	f1, _, stopF1 := serveFollower(t, old, map[string]string{"GRANTD_DATA_DIR": dir, "GRANTD_STORAGE": "disk"})
	f2Disk := map[string]string{"GRANTD_DATA_DIR": t.TempDir(), "GRANTD_STORAGE": "disk"}
	f2, _, stopF2 := serveFollower(t, old, f2Disk)
	defer func() { stopF2() }()
	waitRevision(t, f1, "21")
	waitRevision(t, f2, "21")

	// A running follower holds its copy.
	if code, _, stderr := runPromote(t, fvars); code != promoteFail || !strings.Contains(stderr, "stop the follower") {
		t.Fatalf("promoting a running follower: %d %s", code, stderr)
	}
	stopF1()
	// A write the old leader takes after the follower stopped: the other
	// follower has it, the promoted copy does not.
	written(t, old, `{"updates":[{"op":"touch","relationship":"doc:stale#viewer@user:u"}]}`)
	waitRevision(t, f2, "22")

	code, out, stderr := runPromote(t, fvars)
	if code != promoteOK || out["epoch"] != float64(1) || out["old_leader_fenced"] != true || out["old_leader_fenced_by"] != float64(1) ||
		out["already_promoted"] != false || out["old_leader"] != "http://"+old || out["data_dir"] != dir {
		t.Fatalf("promote: %d %v %s", code, out, stderr)
	}
	if b, err := os.ReadFile(filepath.Join(dir, PromotedFile)); err != nil || string(b) != "1\n" {
		t.Fatalf("%s: %q %v", PromotedFile, b, err)
	}

	// The old leader is fenced: writes are refused, readiness fails,
	// liveness does not, and reads are still answered.
	code, body := call(t, old, "POST", "/v1/relationships/write", `{"updates":[{"op":"touch","relationship":"doc:late#viewer@user:u"}]}`)
	if code != 503 || body["error"].(map[string]any)["code"] != "fenced" {
		t.Fatalf("a write to the fenced leader: %d %v", code, body)
	}
	if code, out := call(t, old, "PUT", "/v1/schema", string(sb)); code != 503 {
		t.Fatalf("a schema write to the fenced leader: %d %v", code, out)
	}
	if code, h := call(t, old, "GET", "/readyz", ""); code != 503 || h["status"] != "fenced" || h["epoch"] != float64(0) || h["fenced_by"] != float64(1) {
		t.Fatalf("fenced leader readyz: %d %v", code, h)
	}
	if code, h := call(t, old, "GET", "/healthz", ""); code != 200 || h["fenced_by"] != float64(1) {
		t.Fatalf("fenced leader healthz: %d %v", code, h)
	}
	if code, out := call(t, old, "POST", "/v1/check", `{"resource":"doc:a1","permission":"viewer","subject":"user:u"}`); code != 200 || out["allowed"] != true {
		t.Fatalf("a read on the fenced leader: %d %v", code, out)
	}

	// The promoted copy leads, with what it had before the promotion.
	newDir := dir
	lead, stopLead := serveDisk(t, newDir, oldVars)
	defer stopLead()
	if code, h := call(t, lead, "GET", "/readyz", ""); code != 200 || h["epoch"] != float64(1) || h["fenced_by"] != nil {
		t.Fatalf("new leader readyz: %d %v", code, h)
	}
	allowed := func(addr, doc, tok string) bool {
		t.Helper()
		consistency := ""
		if tok != "" {
			consistency = fmt.Sprintf(`,"consistency":{"mode":"at_least_as_fresh","token":%q}`, tok)
		}
		code, out := call(t, addr, "POST", "/v1/check", fmt.Sprintf(`{"resource":"doc:%s","permission":"viewer","subject":"user:u"%s}`, doc, consistency))
		if code != 200 {
			t.Fatalf("check doc:%s on %s: %d %v", doc, addr, code, out)
		}
		return out["allowed"] == true
	}
	if !allowed(lead, "a19", "") || allowed(lead, "stale", "") {
		t.Fatal("the new leader does not hold exactly what the copy had")
	}
	fresh := written(t, lead, `{"updates":[{"op":"touch","relationship":"doc:fresh#viewer@user:u"}]}`)

	// The other follower, pointed at the new leader, holds the stale
	// write the new leader never had: it starts again from a checkpoint.
	stopF2()
	f2, f2logs, stopF2b := serveFollower(t, lead, f2Disk)
	stopF2 = stopF2b
	if !allowed(f2, "fresh", fresh) || allowed(f2, "stale", fresh) || !allowed(f2, "a0", fresh) {
		t.Fatal("a follower of the new leader answers wrongly")
	}
	if !strings.Contains(f2logs.String(), `"msg":"restored a checkpoint from the leader"`) {
		t.Fatalf("the follower of the new leader took no checkpoint:\n%s", f2logs.String())
	}

	// The old leader comes back fenced.
	stopOld()
	old, stopOld = serveDisk(t, oldDir, oldVars)
	if code, h := call(t, old, "GET", "/readyz", ""); code != 503 || h["status"] != "fenced" || h["fenced_by"] != float64(1) {
		t.Fatalf("restarted old leader readyz: %d %v", code, h)
	}
	if code, _ := call(t, old, "POST", "/v1/relationships/write", `{"updates":[{"op":"touch","relationship":"doc:late#viewer@user:u"}]}`); code != 503 {
		t.Fatalf("a write to the restarted old leader: %d", code)
	}

	// Promoting again repeats the fence request, and promotes nothing.
	stopLead()
	fvars["GRANTD_FOLLOW"] = "http://" + old
	code, out, stderr = runPromote(t, fvars)
	if code != promoteOK || out["epoch"] != float64(1) || out["already_promoted"] != true || out["old_leader_fenced"] != true {
		t.Fatalf("promoting again: %d %v %s", code, out, stderr)
	}
	// A promoted copy is not followed.
	err := run(context.Background(), env(fvars), io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "was promoted (epoch 1)") {
		t.Fatalf("following with a promoted copy: %v", err)
	}
	// Nor opened as a write-ahead log.
	vars := followerVars(old, dir)
	delete(vars, "GRANTD_FOLLOW")
	delete(vars, "GRANTD_REPLICATION_KEYS")
	vars["GRANTD_STORAGE"] = "log"
	if err := run(context.Background(), env(vars), io.Discard, nil); err == nil || !strings.Contains(err.Error(), "promoted copy of a disk store") {
		t.Fatalf("a promoted copy as a log: %v", err)
	}
}

// TestPromoteUnfenced: when the old leader cannot be reached, the copy is
// still promoted and promote exits 3; running it again once the old
// leader is back fences it.
func TestPromoteUnfenced(t *testing.T) {
	oldDir := t.TempDir()
	repl := map[string]string{"GRANTD_REPLICATION_KEYS": replKey}
	old, stopOld := serveDisk(t, oldDir, repl)
	sb, _ := json.Marshal(map[string]string{"schema": "definition user {}"})
	if code, out := call(t, old, "PUT", "/v1/schema", string(sb)); code != 200 {
		t.Fatalf("schema: %d %v", code, out)
	}
	dir := t.TempDir()
	f, _, stopF := serveFollower(t, old, map[string]string{"GRANTD_DATA_DIR": dir, "GRANTD_STORAGE": "disk"})
	waitRevision(t, f, "1")
	stopF()
	stopOld()

	// Nothing listens at the old leader's address now.
	code, out, stderr := runPromote(t, followerVars(old, dir))
	if code != promoteUnfenced || out["epoch"] != float64(1) || out["old_leader_fenced"] != false || out["fence_error"] == "" ||
		!strings.Contains(stderr, "is fenced when the first follower of epoch 1 reaches it") {
		t.Fatalf("promote with the old leader down: %d %v %s", code, out, stderr)
	}

	old, stopOld = serveDisk(t, oldDir, repl)
	defer stopOld()
	if code, _ := call(t, old, "GET", "/readyz", ""); code != 200 {
		t.Fatalf("the old leader is fenced before it was told: %d", code)
	}
	// -leader names it where follow does not.
	vars := followerVars("127.0.0.1:1", dir)
	code, out, stderr = runPromote(t, vars, "-leader", "http://"+old)
	if code != promoteOK || out["already_promoted"] != true || out["old_leader_fenced"] != true || out["old_leader"] != "http://"+old {
		t.Fatalf("promote again: %d %v %s", code, out, stderr)
	}
	if code, h := call(t, old, "GET", "/readyz", ""); code != 503 || h["fenced_by"] != float64(1) {
		t.Fatalf("old leader readyz: %d %v", code, h)
	}

	// A leader already in the new epoch, another promotion's, is not
	// fenced by it: promote says so with exit code 3.
	stopOld()
	newer, stopNewer := serveDisk(t, dir, repl)
	defer stopNewer()
	other, stopOther := serveDisk(t, t.TempDir(), repl)
	defer stopOther()
	copyDir := t.TempDir()
	f, _, stopF = serveFollower(t, other, map[string]string{"GRANTD_DATA_DIR": copyDir, "GRANTD_STORAGE": "disk"})
	waitRevision(t, f, "0")
	stopF()
	code, out, stderr = runPromote(t, followerVars(other, copyDir), "-leader", "http://"+newer)
	if code != promoteUnfenced || out["epoch"] != float64(1) || out["old_leader_fenced"] != false ||
		!strings.Contains(fmt.Sprint(out["fence_error"]), "is in epoch 1 and fenced by epoch 0") {
		t.Fatalf("fencing a leader of the same epoch: %d %v %s", code, out, stderr)
	}
	if code, h := call(t, newer, "GET", "/readyz", ""); code != 200 || h["epoch"] != float64(1) {
		t.Fatalf("the leader of the same epoch: %d %v", code, h)
	}
}

// TestPromoteRefuses: promote needs a stopped follower's configuration and
// a copy on disk.
func TestPromoteRefuses(t *testing.T) {
	dir := t.TempDir()
	base := followerVars("127.0.0.1:1", dir)
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	memory := with("GRANTD_STORAGE", "")
	delete(memory, "GRANTD_DATA_DIR")
	noKeys := with("GRANTD_FOLLOW", "")
	delete(noKeys, "GRANTD_REPLICATION_KEYS")
	for _, c := range []struct {
		name string
		vars map[string]string
		args []string
		code int
		want string
	}{
		{"no follow", with("GRANTD_FOLLOW", ""), nil, promoteUsage, "follow is not set"},
		{"in memory", memory, nil, promoteUsage, "only a follower that keeps its copy on disk"},
		{"log storage", with("GRANTD_STORAGE", ""), nil, promoteUsage, "a follower keeps its copy of the leader's store in data_dir as a disk store"},
		{"no keys", noKeys, []string{"-leader", "http://127.0.0.1:1"}, promoteUsage, "replication_keys is not set"},
		{"bad leader", base, []string{"-leader", "ftp://x"}, promoteUsage, "-leader"},
		{"argument", base, []string{"now"}, promoteUsage, `unexpected argument "now"`},
		{"bad flag", base, []string{"-nope"}, promoteUsage, "flag provided but not defined"},
		{"no copy", base, nil, promoteFail, "holds no follower's copy"},
		{"bad config", base, []string{"-config", filepath.Join(dir, "missing.json")}, promoteUsage, "missing.json"},
	} {
		code, out, stderr := runPromote(t, c.vars, c.args...)
		if code != c.code || out != nil || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: %d %v %q", c.name, code, out, stderr)
		}
	}
	if code, _, stderr := runPromote(t, base, "-h"); code != promoteOK || !strings.Contains(stderr, "usage: authz serve promote") {
		t.Errorf("-h: %d %q", code, stderr)
	}
	// A leader's own store is not a follower's copy.
	ds, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ds.Close()
	if code, _, stderr := runPromote(t, base); code != promoteFail || !strings.Contains(stderr, "holds no follower's copy") {
		t.Errorf("a leader's store: %d %q", code, stderr)
	}
}

// TestPromoteConfigFile: promote reads the follower's serve section.
func TestPromoteConfigFile(t *testing.T) {
	old, stopOld := serveDisk(t, t.TempDir(), map[string]string{"GRANTD_REPLICATION_KEYS": replKey})
	defer stopOld()
	dir := t.TempDir()
	f, _, stopF := serveFollower(t, old, map[string]string{"GRANTD_DATA_DIR": dir, "GRANTD_STORAGE": "disk"})
	waitRevision(t, f, "0")
	stopF()
	cdir := t.TempDir()
	secret := func(name, v string) string {
		p := filepath.Join(cdir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	path := filepath.Join(cdir, "authz.json")
	doc := fmt.Sprintf(`{"version": 1, "serve": {"data_dir": %q, "storage": "disk", "api_keys": {"file": %q}, "token_key": {"file": %q},
  "follow": "http://%s", "replication_keys": {"file": %q}}}`, dir, secret("k", storageKey), secret("t", key), old, secret("r", replKey))
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{ConfigEnv: path}
	code, out, stderr := runPromote(t, vars)
	if code != promoteOK || out["epoch"] != float64(1) || out["old_leader_fenced"] != true {
		t.Fatalf("promote -config: %d %v %s", code, out, stderr)
	}
	// A file with no serve section is refused.
	if err := os.WriteFile(path, []byte(`{"version": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runPromote(t, vars); code != promoteUsage || !strings.Contains(stderr, "no serve section") {
		t.Fatalf("a file without serve: %d %s", code, stderr)
	}
}

// The fence request reaches a leader only with a replication key.
func TestFenceRequestNeedsAKey(t *testing.T) {
	old, stopOld := serveDisk(t, t.TempDir(), map[string]string{"GRANTD_REPLICATION_KEYS": replKey})
	defer stopOld()
	code, _ := call(t, old, "POST", ReplicationPath+"?fence=5", "")
	if code != 401 {
		t.Fatalf("a fence request with an API key: %d", code)
	}
	if code, h := call(t, old, "GET", "/readyz", ""); code != 200 || h["fenced_by"] != nil {
		t.Fatalf("readyz after a refused fence request: %d %v", code, h)
	}
}
