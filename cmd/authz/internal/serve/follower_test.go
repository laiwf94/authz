package serve

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/api"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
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

// metric is the value of one series on addr's /metrics, or "" if it is
// not there.
func metric(t *testing.T, addr, series string) string {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+addr+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+storageKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			return v
		}
	}
	return ""
}

// newerToken is a consistency token for rev signed with the test's token
// key, as the leader would issue once it reached rev.
func newerToken(t *testing.T, rev store.Revision) string {
	t.Helper()
	k, _ := hex.DecodeString(key)
	tok, err := token.NewIssuer(k)
	if err != nil {
		t.Fatal(err)
	}
	return tok.Encode(rev)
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
	if !check(follower, "doc:n39 view user:x", fmt.Sprintf(`,"consistency":{"mode":"at_least_as_fresh","token":%q}`, unban)) {
		t.Error("a streamed write is missing on the follower")
	}
	// A read with the token of a write the follower may not have yet waits
	// for the stream to bring it, and is answered by the follower.
	for i := range 20 {
		tok := written(t, leader, fmt.Sprintf(`{"updates":[{"op":"touch","relationship":"doc:w%d#viewer@user:y"}]}`, i))
		if !check(follower, fmt.Sprintf("doc:w%d view user:y", i), fmt.Sprintf(`,"consistency":{"mode":"at_least_as_fresh","token":%q}`, tok)) {
			t.Fatalf("doc:w%d: the follower answered before it had the write", i)
		}
	}
	waitRevision(t, follower, "363")
	if got := metric(t, follower, `grantd_follower_token_reads_total{outcome="redirected"}`); got != "" && got != "0" {
		t.Errorf("token reads redirected to a leader that is streaming: %s", got)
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
	// A fully_consistent read needs the leader's newest revision, so it is
	// redirected there too, with the same path and body.
	req, _ := http.NewRequest("POST", "http://"+follower+"/v1/check?explain=0",
		strings.NewReader(`{"resource":"doc:d3","permission":"view","subject":"user:u3","consistency":{"mode":"fully_consistent"}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+storageKey)
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "http://"+leader+"/v1/check?explain=0" ||
		!strings.Contains(string(b), `"code":"follower_behind"`) {
		t.Errorf("fully_consistent check on the follower: %d %q %s", resp.StatusCode, resp.Header.Get("Location"), b)
	}
	// Without a key the follower says nothing about its leader.
	req, _ = http.NewRequest("POST", "http://"+follower+"/v1/relationships/write", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" {
		t.Errorf("unauthenticated write on the follower: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, h := call(t, follower, "GET", "/readyz", ""); h["revision"] != "363" {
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
	// With the leader gone, a read with a token past the follower's
	// revision waits out GRANTD_FOLLOW_WAIT (500ms by default) and is then
	// sent to the leader.
	future := newerToken(t, 364)
	start = time.Now()
	req, _ = http.NewRequest("POST", "http://"+follower+"/v1/check",
		strings.NewReader(fmt.Sprintf(`{"resource":"doc:d3","permission":"view","subject":"user:u3","consistency":{"mode":"at_least_as_fresh","token":%q}}`, future)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+storageKey)
	if resp, err = noFollow.Do(req); err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if d := time.Since(start); d < 500*time.Millisecond || d > 5*time.Second {
		t.Errorf("redirected after %v, want about the 500ms wait", d)
	}
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "http://"+leader+"/v1/check" ||
		!strings.Contains(string(b), `"code":"follower_behind"`) || !strings.Contains(string(b), "applied revision 363") {
		t.Errorf("read past the follower: %d %q %s", resp.StatusCode, resp.Header.Get("Location"), b)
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

// GRANTD_FOLLOW_WAIT and follow_wait set how long a follower holds a read
// for a newer revision: 500ms by default, 0s to redirect at once, at most
// 1m.
func TestFollowWaitConfig(t *testing.T) {
	base := func(kv ...string) map[string]string {
		e := map[string]string{"GRANTD_API_KEYS": storageKey, "GRANTD_TOKEN_KEY": key,
			"GRANTD_FOLLOW": "http://leader:8080", "GRANTD_REPLICATION_KEYS": replKey}
		for i := 0; i < len(kv); i += 2 {
			e[kv[i]] = kv[i+1]
		}
		return e
	}
	for _, c := range []struct {
		env  map[string]string
		want time.Duration
	}{
		{base(), api.DefaultFollowerWait},
		{base("GRANTD_FOLLOW_WAIT", "2s"), 2 * time.Second},
		{base("GRANTD_FOLLOW_WAIT", "0s"), 0},
		{base("GRANTD_FOLLOW_WAIT", "1m"), time.Minute},
	} {
		cfg, err := loadConfig(env(c.env))
		if err != nil || cfg.followWait != c.want {
			t.Errorf("%v: %v %v, want %v", c.env["GRANTD_FOLLOW_WAIT"], cfg.followWait, err, c.want)
		}
	}
	for _, v := range []string{"-1s", "61s", "soon", "5"} {
		e := base("GRANTD_FOLLOW_WAIT", v)
		const want = "GRANTD_FOLLOW_WAIT must be a duration from 0s to 1m0s"
		if _, err := loadConfig(env(e)); err == nil || err.Error() != want {
			t.Errorf("%q: err = %v", v, err)
		}
		if errs := Check(env(e)); len(errs) != 1 || errs[0].Error() != want {
			t.Errorf("Check %q: %v", v, errs)
		}
	}
	// The API's wait: 0s is a redirect at once, which the API spells as
	// a negative wait.
	if followerWait(0) >= 0 || followerWait(time.Second) != time.Second {
		t.Errorf("followerWait: %v %v", followerWait(0), followerWait(time.Second))
	}

	sc := pcfg.MustSchema(Section())
	const follow = `"follow": "http://leader:8080"`
	for doc, want := range map[string]string{
		`{` + follow + `}`:                             "",
		`{` + follow + `, "follow_wait": "0s"}`:        "",
		`{` + follow + `, "follow_wait": "1m"}`:        "",
		`{` + follow + `, "follow_wait": "-1s"}`:       "$.serve.follow_wait:",
		`{` + follow + `, "follow_wait": "90s"}`:       "$.serve.follow_wait: must be from 0s to 1m0s",
		`{` + follow + `, "follow_wait": "sometimes"}`: "$.serve.follow_wait:",
	} {
		r := sc.Check([]byte(`{"version": 1, "serve": `+doc+`}`), []string{"AUTHZ_SERVE_API_KEYS=" + sectionKey, "AUTHZ_SERVE_REPLICATION_KEYS=" + replKey, "AUTHZ_SERVE_TOKEN_KEY=" + key})
		if got := fmt.Sprint(r.Problems.Err()); (want == "" && got != "<nil>") || (want != "" && !strings.HasPrefix(got, want)) {
			t.Errorf("%s: %s, want %q", doc, got, want)
		}
	}
	// The section starts the server as the variable with the same value does.
	for doc, v := range map[string]string{`{` + follow + `}`: "", `{` + follow + `, "follow_wait": "3s"}`: "3s", `{` + follow + `, "follow_wait": "0s"}`: "0s"} {
		r := sc.Check([]byte(`{"version": 1, "serve": `+doc+`}`), []string{"AUTHZ_SERVE_API_KEYS=" + sectionKey, "AUTHZ_SERVE_REPLICATION_KEYS=" + replKey, "AUTHZ_SERVE_TOKEN_KEY=" + key})
		got, err := settingsConfig(pcfg.Get[Settings](r.Config, SectionName))
		if err != nil {
			t.Fatal(err)
		}
		want, err := loadConfig(env(map[string]string{"GRANTD_API_KEYS": sectionKey, "GRANTD_TOKEN_KEY": key, "GRANTD_FOLLOW": "http://leader:8080",
			"GRANTD_REPLICATION_KEYS": replKey, "GRANTD_FOLLOW_WAIT": v}))
		if err != nil {
			t.Fatal(err)
		}
		if got.followWait != want.followWait {
			t.Errorf("%s: file %v, vars %v", doc, got.followWait, want.followWait)
		}
	}

	a := config{followWait: time.Second}
	b := a
	b.followWait = 0
	if got := restartOnly(a, b); !reflect.DeepEqual(got, []string{"follow_wait"}) {
		t.Fatalf("restartOnly: %q", got)
	}
}

// TestFollowWaitZero: with GRANTD_FOLLOW_WAIT=0s a follower redirects a
// read for a revision it has not applied at once.
func TestFollowWaitZero(t *testing.T) {
	leader, stopLeader := serveDisk(t, t.TempDir(), map[string]string{"GRANTD_REPLICATION_KEYS": replKey})
	defer stopLeader()
	sb, _ := json.Marshal(map[string]string{"schema": "definition user {}\ndefinition doc { relation viewer: user\n permission view = viewer }"})
	if code, out := call(t, leader, "PUT", "/v1/schema", string(sb)); code != 200 {
		t.Fatalf("schema: %d %v", code, out)
	}
	follower, _, stopFollower := serveFollower(t, leader, map[string]string{"GRANTD_FOLLOW_WAIT": "0s"})
	defer stopFollower()
	_, h := call(t, follower, "GET", "/readyz", "")
	head, _ := strconv.ParseUint(fmt.Sprint(h["revision"]), 10, 64)
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("POST", "http://"+follower+"/v1/watch", strings.NewReader(fmt.Sprintf(`{"after":%q}`, newerToken(t, store.Revision(head+50)))))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+storageKey)
	start := time.Now()
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "http://"+leader+"/v1/watch" ||
		!strings.Contains(string(b), `"code":"follower_behind"`) {
		t.Errorf("watch past the follower: %d %q %s", resp.StatusCode, resp.Header.Get("Location"), b)
	}
	if d := time.Since(start); d > 400*time.Millisecond {
		t.Errorf("redirected after %v with a wait of 0s", d)
	}
}

// TestFollowerLag: a follower reports how far behind its leader it is on
// /readyz, /healthz and /metrics, and with GRANTD_FOLLOW_MAX_LAG its
// /readyz answers 503 once its leader has been gone for longer than that,
// while /healthz stays 200.
func TestFollowerLag(t *testing.T) {
	leader, stopLeader := serveDisk(t, t.TempDir(), map[string]string{"GRANTD_REPLICATION_KEYS": replKey})
	stopped := false
	defer func() {
		if !stopped {
			stopLeader()
		}
	}()
	sb, _ := json.Marshal(map[string]string{"schema": "definition user {}\ndefinition doc { relation viewer: user\n permission view = viewer }"})
	if code, out := call(t, leader, "PUT", "/v1/schema", string(sb)); code != 200 {
		t.Fatalf("schema: %d %v", code, out)
	}
	written(t, leader, `{"updates":[{"op":"touch","relationship":"doc:d#viewer@user:u"}]}`)
	_, lh := call(t, leader, "GET", "/readyz", "")
	if _, ok := lh["lag_seconds"]; ok {
		t.Fatalf("leader reports a lag: %v", lh)
	}
	if v := metric(t, leader, "grantd_replication_lag_seconds"); v != "" {
		t.Fatalf("leader has a lag gauge: %s", v)
	}
	follower, _, stopFollower := serveFollower(t, leader, map[string]string{"GRANTD_FOLLOW_MAX_LAG": "2s"})
	defer stopFollower()
	head := fmt.Sprint(lh["revision"])
	h := waitRevision(t, follower, head)
	if h["status"] != "ok" || h["lag_revisions"] != float64(0) || h["max_lag_seconds"] != float64(2) {
		t.Fatalf("follower readyz: %v", h)
	}
	if s, ok := h["lag_seconds"].(float64); !ok || s < 0 || s > 2 {
		t.Fatalf("follower readyz lag_seconds: %v", h)
	}
	// The gauges count the replicated log's revisions, of which a store
	// revision can take more than one.
	if got := metric(t, follower, "grantd_replication_lag_revisions"); got != "0" {
		t.Errorf("grantd_replication_lag_revisions = %q", got)
	}
	applied, lhead := metric(t, follower, "grantd_replication_applied_revision"), metric(t, follower, "grantd_replication_leader_head_revision")
	if n, err := strconv.Atoi(applied); err != nil || n < 2 || applied != lhead {
		t.Errorf("applied revision %q, leader head %q", applied, lhead)
	}
	if metric(t, follower, "grantd_replication_lag_seconds") == "" {
		t.Error("no grantd_replication_lag_seconds on the follower")
	}

	// The leader goes away: the follower keeps serving what it has, alive,
	// but once it has heard nothing for over 2s it is not ready.
	stopLeader()
	stopped = true
	deadline := time.Now().Add(15 * time.Second)
	for {
		code, h := call(t, follower, "GET", "/readyz", "")
		if code == http.StatusServiceUnavailable {
			if h["status"] != "replication lag" || !strings.Contains(fmt.Sprint(h["error"]), "more than 2s") || h["revision"] != head {
				t.Fatalf("follower readyz: %d %v", code, h)
			}
			if s, _ := h["lag_seconds"].(float64); s <= 2 {
				t.Fatalf("not ready at %vs of lag", s)
			}
			break
		}
		if code != 200 || time.Now().After(deadline) {
			t.Fatalf("follower readyz: %d %v", code, h)
		}
		time.Sleep(50 * time.Millisecond)
	}
	code, h := call(t, follower, "GET", "/healthz", "")
	if code != 200 || h["status"] != "ok" {
		t.Fatalf("follower healthz with its leader gone: %d %v", code, h)
	}
	if s, _ := h["lag_seconds"].(float64); s <= 2 {
		t.Fatalf("healthz lag_seconds: %v", h)
	}
	if code, _ := call(t, follower, "POST", "/v1/check", `{"resource":"doc:d","permission":"view","subject":"user:u"}`); code != 200 {
		t.Fatalf("check on a lagging follower: %d", code)
	}
}

// GRANTD_FOLLOW_MAX_LAG and follow_max_lag: 0s by default, otherwise at
// least 2s, and only with follow.
func TestFollowMaxLagConfig(t *testing.T) {
	base := func(kv ...string) map[string]string {
		e := map[string]string{"GRANTD_API_KEYS": storageKey, "GRANTD_TOKEN_KEY": key,
			"GRANTD_FOLLOW": "http://leader:8080", "GRANTD_REPLICATION_KEYS": replKey}
		for i := 0; i < len(kv); i += 2 {
			e[kv[i]] = kv[i+1]
		}
		return e
	}
	for v, want := range map[string]time.Duration{"": 0, "0s": 0, "2s": 2 * time.Second, "1m": time.Minute} {
		cfg, err := loadConfig(env(base("GRANTD_FOLLOW_MAX_LAG", v)))
		if err != nil || cfg.followMaxLag != want {
			t.Errorf("%q: %v %v, want %v", v, cfg.followMaxLag, err, want)
		}
	}
	for v, want := range map[string]string{
		"-1s":  "GRANTD_FOLLOW_MAX_LAG must be a duration: 0s for no limit, or at least 2s",
		"soon": "GRANTD_FOLLOW_MAX_LAG must be a duration: 0s for no limit, or at least 2s",
		"1s":   "GRANTD_FOLLOW_MAX_LAG: must be 0s (no limit) or at least 2s, twice the leader's heartbeat",
	} {
		e := base("GRANTD_FOLLOW_MAX_LAG", v)
		if _, err := loadConfig(env(e)); err == nil || err.Error() != want {
			t.Errorf("%q: err = %v", v, err)
		}
		if errs := Check(env(e)); len(errs) != 1 || errs[0].Error() != want {
			t.Errorf("Check %q: %v", v, errs)
		}
	}
	leaderEnv := map[string]string{"GRANTD_API_KEYS": storageKey, "GRANTD_FOLLOW_MAX_LAG": "5s"}
	const leaderWant = "GRANTD_FOLLOW_MAX_LAG: only a follower lags behind a leader; it needs follow"
	if _, err := loadConfig(env(leaderEnv)); err == nil || err.Error() != leaderWant {
		t.Errorf("without follow: %v", err)
	}

	sc := pcfg.MustSchema(Section())
	const follow = `"follow": "http://leader:8080"`
	for doc, want := range map[string]string{
		`{` + follow + `, "follow_max_lag": "0s"}`:  "",
		`{` + follow + `, "follow_max_lag": "10s"}`: "",
		`{` + follow + `, "follow_max_lag": "1s"}`:  "$.serve.follow_max_lag: must be 0s (no limit) or at least 2s",
		`{` + follow + `, "follow_max_lag": "-3s"}`: "$.serve.follow_max_lag: ",
		`{"follow_max_lag": "10s"}`:                 "$.serve.follow_max_lag: only a follower lags behind a leader",
	} {
		r := sc.Check([]byte(`{"version": 1, "serve": `+doc+`}`), []string{"AUTHZ_SERVE_API_KEYS=" + sectionKey, "AUTHZ_SERVE_REPLICATION_KEYS=" + replKey, "AUTHZ_SERVE_TOKEN_KEY=" + key})
		if got := fmt.Sprint(r.Problems.Err()); (want == "" && got != "<nil>") || (want != "" && !strings.Contains(got, want)) {
			t.Errorf("%s: %s, want %q", doc, got, want)
		}
	}
	r := sc.Check([]byte(`{"version": 1, "serve": {`+follow+`, "follow_max_lag": "7s"}}`), []string{"AUTHZ_SERVE_API_KEYS=" + sectionKey, "AUTHZ_SERVE_REPLICATION_KEYS=" + replKey, "AUTHZ_SERVE_TOKEN_KEY=" + key})
	got, err := settingsConfig(pcfg.Get[Settings](r.Config, SectionName))
	if err != nil || got.followMaxLag != 7*time.Second {
		t.Fatalf("section: %v %v", got.followMaxLag, err)
	}

	a := config{followMaxLag: time.Second}
	b := a
	b.followMaxLag = 0
	if got := restartOnly(a, b); !reflect.DeepEqual(got, []string{"follow_max_lag"}) {
		t.Fatalf("restartOnly: %q", got)
	}
}
