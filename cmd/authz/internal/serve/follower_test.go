package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	pcfg "github.com/laiwf94/authz/internal/platform/config"
)

const replKey = "replication-key-0123456"

// lockedBuffer is a log both the server and the test read.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// serveFollower runs authz serve as a follower of the leader at addr.
func serveFollower(t *testing.T, leader string, extra map[string]string) (string, *lockedBuffer, func() string) {
	t.Helper()
	vars := map[string]string{"GRANTD_ADDR": "127.0.0.1:0", "GRANTD_API_KEYS": storageKey, "GRANTD_TOKEN_KEY": key,
		"GRANTD_FOLLOW": "http://" + leader + "/", "GRANTD_REPLICATION_KEYS": replKey}
	for k, v := range extra {
		vars[k] = v
	}
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	done := make(chan error, 1)
	logs := &lockedBuffer{}
	go func() { done <- run(ctx, env(vars), logs, func(a string) { addrc <- a }) }()
	select {
	case addr := <-addrc:
		stopped := false
		return addr, logs, func() string {
			t.Helper()
			if !stopped {
				stopped = true
				cancel()
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("follower did not shut down")
				}
			}
			return logs.String()
		}
	case err := <-done:
		cancel()
		t.Fatalf("follower: %v\n%s", err, logs.String())
	case <-time.After(20 * time.Second):
		cancel()
		t.Fatalf("follower did not start\n%s", logs.String())
	}
	return "", nil, nil
}

// waitRevision waits until the follower at addr has applied rev.
func waitRevision(t *testing.T, addr, rev string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, h := call(t, addr, "GET", "/readyz", "")
		if h["revision"] == rev {
			return h
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower at %v, want %s", h["revision"], rev)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func written(t *testing.T, addr, body string) string {
	t.Helper()
	code, out := call(t, addr, "POST", "/v1/relationships/write", body)
	if code != 200 {
		t.Fatalf("write %s: %d %v", body, code, out)
	}
	return out["written_at"].(string)
}

// TestFollower runs a leader on a disk store and a follower of it: the
// follower starts behind the leader's retention window and restores a
// checkpoint, streams every later write, answers checks with the leader's
// tokens at the revisions it has applied, reports its revision in /readyz,
// redirects every write to the leader with 307, and the leader stops
// promptly with the follower still streaming.
func TestFollower(t *testing.T) {
	const schema = `definition user {}
definition doc {
  relation viewer: user
  relation banned: user
  permission view = viewer - banned
}`
	leader, stopLeader := serveDisk(t, t.TempDir(), map[string]string{"GRANTD_REPLICATION_KEYS": replKey + ",second-replication-key", "GRANTD_RETENTION": "20"})
	defer stopLeader()
	sb, _ := json.Marshal(map[string]string{"schema": schema})
	if code, out := call(t, leader, "PUT", "/v1/schema", string(sb)); code != 200 {
		t.Fatalf("schema: %d %v", code, out)
	}
	// Past the window: the leader compacts every 128 revisions.
	for i := range 300 {
		written(t, leader, fmt.Sprintf(`{"updates":[{"op":"touch","relationship":"doc:d%d#viewer@user:u%d"}]}`, i%10, i))
	}
	banned := written(t, leader, `{"updates":[{"op":"touch","relationship":"doc:d3#banned@user:u3"}]}`)

	follower, flogs, stopFollower := serveFollower(t, leader, nil)
	defer stopFollower()
	_, lh := call(t, leader, "GET", "/readyz", "")
	if lh["revision"] != "302" {
		t.Fatalf("leader at %v", lh["revision"])
	}
	fh := waitRevision(t, follower, "302")
	if fh["role"] != "follower" || fh["leader"] != "http://"+leader || fh["status"] != "ok" {
		t.Fatalf("follower readyz: %v", fh)
	}
	if lh["role"] != nil {
		t.Fatalf("leader readyz: %v", lh)
	}

	check := func(addr, rel, consistency string) bool {
		t.Helper()
		f := strings.Fields(rel)
		code, out := call(t, addr, "POST", "/v1/check", fmt.Sprintf(`{"resource":%q,"permission":%q,"subject":%q%s}`, f[0], f[1], f[2], consistency))
		if code != 200 {
			t.Fatalf("check %s on %s: %d %v", rel, addr, code, out)
		}
		return out["allowed"] == true
	}
	for i := 0; i < 300; i += 7 {
		rel := fmt.Sprintf("doc:d%d view user:u%d", i%10, i)
		if want := i != 3; check(follower, rel, "") != want {
			t.Errorf("%s on the follower: want %v", rel, want)
		}
	}
	if check(follower, "doc:d3 view user:u3", fmt.Sprintf(`,"consistency":{"mode":"at_exact_snapshot","token":%q}`, banned)) {
		t.Error("the leader's token does not name the ban on the follower")
	}

	// Writes after the follower caught up stream to it.
	for i := range 40 {
		written(t, leader, fmt.Sprintf(`{"updates":[{"op":"touch","relationship":"doc:n%d#viewer@user:x"}]}`, i))
	}
	unban := written(t, leader, `{"updates":[{"op":"delete","relationship":"doc:d3#banned@user:u3"}]}`)
	waitRevision(t, follower, "343")
	if !check(follower, "doc:d3 view user:u3", fmt.Sprintf(`,"consistency":{"mode":"at_least_as_fresh","token":%q}`, unban)) {
		t.Error("the unban did not reach the follower")
	}
	if !check(follower, "doc:n39 view user:x", `,"consistency":{"mode":"fully_consistent"}`) {
		t.Error("a streamed write is missing on the follower")
	}
	if code, out := call(t, follower, "GET", "/v1/schema", ""); code != 200 || !strings.Contains(fmt.Sprint(out["schema"]), "banned") {
		t.Fatalf("schema on the follower: %d %v", code, out)
	}

	// Writes are redirected to the same path on the leader.
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, w := range []struct{ method, path, body string }{
		{"PUT", "/v1/schema", string(sb)},
		{"PUT", "/v1/schema?dry_run=true", string(sb)},
		{"POST", "/v1/relationships/write", `{"updates":[{"op":"touch","relationship":"doc:z#viewer@user:z"}]}`},
		{"POST", "/v1/relationships/delete", `{"filter":{"resource_type":"doc"}}`},
	} {
		req, _ := http.NewRequest(w.method, "http://"+follower+w.path, strings.NewReader(w.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+storageKey)
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "http://"+leader+w.path ||
			!strings.Contains(string(b), `"code":"follower"`) {
			t.Errorf("%s %s on the follower: %d %q %s", w.method, w.path, resp.StatusCode, resp.Header.Get("Location"), b)
		}
	}
	// Without a key the follower says nothing about its leader.
	req, _ := http.NewRequest("POST", "http://"+follower+"/v1/relationships/write", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" {
		t.Errorf("unauthenticated write on the follower: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, h := call(t, follower, "GET", "/readyz", ""); h["revision"] != "343" {
		t.Fatalf("a redirected write moved the follower to %v", h["revision"])
	}
	// The follower serves no replication stream of its own.
	if code, _ := call(t, follower, "GET", ReplicationPath+"?after=0", ""); code != http.StatusNotFound {
		t.Errorf("replication on the follower: %d", code)
	}

	// The leader stops at once with the follower's stream open.
	start := time.Now()
	stopLeader()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the leader took %v to stop with a follower streaming", d)
	}
	// The follower keeps trying to reach it.
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(flogs.String(), "replication stream interrupted"); {
		if time.Now().After(deadline) {
			t.Fatalf("the follower did not notice its leader stop:\n%s", flogs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	logs := stopFollower()
	for _, want := range []string{`"msg":"restored a checkpoint from the leader"`, `"msg":"caught up with the leader"`,
		`"role":"follower"`, `"msg":"replication stream interrupted; reconnecting"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("follower logs lack %s:\n%s", want, logs)
		}
	}
}

// TestFollowerRefused: a follower whose key the leader refuses, or whose
// leader serves no replication, does not start.
func TestFollowerRefused(t *testing.T) {
	leader, stopLeader := serveDisk(t, t.TempDir(), map[string]string{"GRANTD_REPLICATION_KEYS": replKey})
	defer stopLeader()
	plain, stopPlain := serveDisk(t, t.TempDir(), nil)
	defer stopPlain()
	for name, c := range map[string]struct {
		leader, key, want string
	}{
		"wrong key":      {leader, "another-replication-key", "unauthenticated"},
		"no replication": {plain, replKey, "404"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := run(ctx, env(map[string]string{"GRANTD_ADDR": "127.0.0.1:0", "GRANTD_API_KEYS": storageKey, "GRANTD_TOKEN_KEY": key,
			"GRANTD_FOLLOW": "http://" + c.leader, "GRANTD_REPLICATION_KEYS": c.key}), io.Discard, nil)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "following http://"+c.leader) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReplicationConfig(t *testing.T) {
	base := map[string]string{"GRANTD_API_KEYS": storageKey}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	c, err := loadConfig(env(with("GRANTD_FOLLOW", "https://leader:8080/", "GRANTD_REPLICATION_KEYS", replKey+", other-key-0123456789", "GRANTD_TOKEN_KEY", key)))
	if err != nil || c.follow != "https://leader:8080/" || len(c.replKeys) != 2 || leaderURL(c.follow) != "https://leader:8080" {
		t.Fatalf("follower: %+v, %v", c, err)
	}
	if _, err := loadConfig(env(with("GRANTD_REPLICATION_KEYS", replKey, "GRANTD_STORAGE", "disk", "GRANTD_DATA_DIR", "/d", "GRANTD_TOKEN_KEY", key))); err != nil {
		t.Fatalf("leader: %v", err)
	}
	c, err = loadConfig(env(with("GRANTD_FOLLOW", "http://leader", "GRANTD_REPLICATION_KEYS", replKey, "GRANTD_TOKEN_KEY", key, "GRANTD_STORAGE", "disk", "GRANTD_DATA_DIR", "/d")))
	if err != nil || c.dataDir != "/d" || c.storage != StorageDisk {
		t.Fatalf("follower on disk: %+v, %v", c, err)
	}
	for want, e := range map[string]map[string]string{
		"GRANTD_REPLICATION_KEYS: key 1 is 5 characters":                                                                       {"GRANTD_REPLICATION_KEYS": "short", "GRANTD_STORAGE": "disk", "GRANTD_DATA_DIR": "/d", "GRANTD_TOKEN_KEY": key},
		`GRANTD_REPLICATION_KEYS: a leader serves its replication stream from a disk store`:                                    {"GRANTD_REPLICATION_KEYS": replKey},
		`GRANTD_FOLLOW: "ftp://x" must be an http or https URL`:                                                                {"GRANTD_FOLLOW": "ftp://x", "GRANTD_REPLICATION_KEYS": replKey, "GRANTD_TOKEN_KEY": key},
		`GRANTD_FOLLOW: "http://" has no host`:                                                                                 {"GRANTD_FOLLOW": "http://", "GRANTD_REPLICATION_KEYS": replKey, "GRANTD_TOKEN_KEY": key},
		`GRANTD_FOLLOW: "http://u:p@x" must not carry credentials`:                                                             {"GRANTD_FOLLOW": "http://u:p@x", "GRANTD_REPLICATION_KEYS": replKey, "GRANTD_TOKEN_KEY": key},
		`GRANTD_FOLLOW: "http://x/?a=b" must not have a query or fragment`:                                                     {"GRANTD_FOLLOW": "http://x/?a=b", "GRANTD_REPLICATION_KEYS": replKey, "GRANTD_TOKEN_KEY": key},
		"GRANTD_REPLICATION_KEYS: is required with follow":                                                                     {"GRANTD_FOLLOW": "http://x", "GRANTD_TOKEN_KEY": key},
		`GRANTD_STORAGE: a follower keeps its copy of the leader's store in data_dir as a disk store; it needs storage "disk"`: {"GRANTD_FOLLOW": "http://x", "GRANTD_REPLICATION_KEYS": replKey, "GRANTD_TOKEN_KEY": key, "GRANTD_DATA_DIR": "/d"},
		"GRANTD_TOKEN_KEY: is required with follow":                                                                            {"GRANTD_FOLLOW": "http://x", "GRANTD_REPLICATION_KEYS": replKey},
		"GRANTD_KEYS_FILE: a follower verifies the leader's consistency tokens":                                                {"GRANTD_FOLLOW": "http://x", "GRANTD_REPLICATION_KEYS": replKey, "GRANTD_KEYS_FILE": "/k"},
	} {
		if _, err := loadConfig(env(with(flatten(e)...))); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%v: %v, want %q", e, err, want)
		}
	}

	sc := pcfg.MustSchema(Section())
	tk := []string{"AUTHZ_SERVE_API_KEYS=" + sectionKey, "TK=" + key, "RK=" + replKey}
	for doc, want := range map[string]string{
		`{"follow": "http://leader:8080", "replication_keys": {"env": "RK"}, "token_key": {"env": "TK"}}`: "",
		`{"follow": "http://leader:8080", "replication_keys": {"env": "RK"}, "token_key": {"env": "TK"},
		  "events": {"subscriptions": [{"id": "s", "url": "https://hooks.example/x", "secret": {"env": "TK"}}]}}`: "$.serve.events: the leader delivers the event stream",
		`{"follow": "leader", "replication_keys": {"env": "RK"}, "token_key": {"env": "TK"}}`: `$.serve.follow: "leader" must be an http or https URL`,
		`{"follow": "http://leader", "token_key": {"env": "TK"}}`:                             "$.serve.replication_keys: is required with follow",
		`{"replication_keys": {"env": "RK"}}`:                                                 "$.serve.replication_keys: a leader serves its replication stream from a disk store",
		`{"follow": "http://leader", "replication_keys": {"env": "RK"}, "token_key": {"env": "TK"}, "data_dir": "` + filepath.ToSlash(t.TempDir()) + `", "storage": "disk"}`: "",
		`{"follow": "http://leader", "replication_keys": {"env": "RK"}, "token_key": {"env": "TK"}, "data_dir": "` + filepath.ToSlash(t.TempDir()) + `"}`:                    `$.serve.storage: a follower keeps its copy of the leader's store in data_dir as a disk store`,
	} {
		r := sc.Check([]byte(`{"version": 1, "serve": `+doc+`}`), tk)
		if got := fmt.Sprint(r.Problems.Err()); (want == "" && got != "<nil>") || (want != "" && !strings.Contains(got, want)) {
			t.Errorf("%s: %s, want %q", doc, got, want)
		}
	}
	// The section starts a follower as the variables with the same values do.
	r := sc.Check([]byte(`{"version": 1, "serve": {"follow": "http://leader:8080", "replication_keys": {"env": "RK"}, "token_key": {"env": "TK"}}}`), tk)
	if err := r.Problems.Err(); err != nil {
		t.Fatal(err)
	}
	got, err := settingsConfig(pcfg.Get[Settings](r.Config, SectionName))
	if err != nil {
		t.Fatal(err)
	}
	if got.follow != "http://leader:8080" || len(got.replKeys) != 1 || got.replKeys[0] != replKey {
		t.Fatalf("section: %+v", got)
	}
	moved := got
	moved.follow, moved.replKeys = "http://other:8080", []string{"x"}
	if r := restartOnly(got, moved); fmt.Sprint(r) != "[follow replication_keys]" {
		t.Fatalf("restart only: %v", r)
	}
}

func flatten(m map[string]string) []string {
	var out []string
	for k, v := range m {
		out = append(out, k, v)
	}
	return out
}

// TestFollowerOnDisk runs a follower whose copy is in data_dir: its first
// start restores a checkpoint there; a restart within the leader's window
// opens the copy at the revision it kept and streams on without another
// checkpoint, answering as before; a restart after the leader moved past
// its window restores a checkpoint into a new copy, and the directory
// keeps only the copy in use. A server of its own refuses the directory.
func TestFollowerOnDisk(t *testing.T) {
	leader, stopLeader := serveDisk(t, t.TempDir(), map[string]string{"GRANTD_REPLICATION_KEYS": replKey, "GRANTD_RETENTION": "20"})
	defer stopLeader()
	sb, _ := json.Marshal(map[string]string{"schema": "definition user {}\ndefinition doc {\n  relation viewer: user\n}"})
	if code, out := call(t, leader, "PUT", "/v1/schema", string(sb)); code != 200 {
		t.Fatalf("schema: %d %v", code, out)
	}
	writeN := func(prefix string, n int) string {
		var last string
		for i := range n {
			last = written(t, leader, fmt.Sprintf(`{"updates":[{"op":"touch","relationship":"doc:%s%d#viewer@user:u%d"}]}`, prefix, i%10, i))
		}
		return last
	}
	viewer := func(addr, doc, user, tok string) bool {
		t.Helper()
		code, out := call(t, addr, "POST", "/v1/check", fmt.Sprintf(`{"resource":"doc:%s","permission":"viewer","subject":"user:%s","consistency":{"mode":"at_least_as_fresh","token":%q}}`, doc, user, tok))
		if code != 200 {
			t.Fatalf("check on %s: %d %v", addr, code, out)
		}
		return out["allowed"] == true
	}
	dir := t.TempDir()
	onDisk := map[string]string{"GRANTD_DATA_DIR": dir, "GRANTD_STORAGE": "disk"}
	copies := func() []string {
		t.Helper()
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range ents {
			if e.IsDir() {
				out = append(out, e.Name())
			}
		}
		return out
	}
	restored := `"msg":"restored a checkpoint from the leader"`

	tok := writeN("a", 300)
	follower, _, stop := serveFollower(t, leader, onDisk)
	waitRevision(t, follower, "301")
	if !viewer(follower, "a9", "u299", tok) {
		t.Fatal("the first start does not answer")
	}
	logs := stop()
	if !strings.Contains(logs, restored) || !strings.Contains(logs, `"msg":"copy of the leader's store on disk"`) {
		t.Fatalf("first start:\n%s", logs)
	}
	first := copies()
	if len(first) != 1 {
		t.Fatalf("data_dir holds %v", first)
	}

	// Within the window: the copy opens where it stopped and streams on.
	tok = writeN("b", 5)
	follower, _, stop = serveFollower(t, leader, onDisk)
	waitRevision(t, follower, "306")
	if !viewer(follower, "b4", "u4", tok) || !viewer(follower, "a0", "u290", tok) || viewer(follower, "a0", "u291", tok) {
		t.Fatal("the restarted follower answers wrongly")
	}
	logs = stop()
	if strings.Contains(logs, restored) || !regexp.MustCompile(`"msg":"copy of the leader's store on disk".*"revision":[1-9]`).MatchString(logs) {
		t.Fatalf("a restart within the window:\n%s", logs)
	}
	if got := copies(); fmt.Sprint(got) != fmt.Sprint(first) {
		t.Fatalf("data_dir holds %v after a restart, had %v", got, first)
	}

	// Past the window: a checkpoint into a new copy, and the old one goes.
	tok = writeN("c", 300)
	follower, _, stop = serveFollower(t, leader, onDisk)
	waitRevision(t, follower, "606")
	if !viewer(follower, "c3", "u293", tok) || !viewer(follower, "b1", "u1", tok) {
		t.Fatal("the follower answers wrongly after a checkpoint")
	}
	logs = stop()
	if !strings.Contains(logs, restored) {
		t.Fatalf("a restart behind the window took no checkpoint:\n%s", logs)
	}
	if got := copies(); len(got) != 1 || got[0] == first[0] {
		t.Fatalf("data_dir holds %v, had %v", got, first)
	}

	// The directory is a follower's copy: a server of its own refuses it.
	err := run(context.Background(), env(map[string]string{"GRANTD_ADDR": "127.0.0.1:0", "GRANTD_API_KEYS": storageKey, "GRANTD_TOKEN_KEY": key,
		"GRANTD_DATA_DIR": dir, "GRANTD_STORAGE": "disk"}), io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "holds a follower's copy") {
		t.Fatalf("a leader on a follower's copy: %v", err)
	}
}
