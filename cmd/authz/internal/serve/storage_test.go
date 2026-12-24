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
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/diskstore"
)

const storageKey = "storage-test-key-0123"

func TestLoadConfigStorage(t *testing.T) {
	c, err := loadConfig(env(map[string]string{"GRANTD_API_KEYS": "k"}))
	if err != nil || c.storage != StorageLog {
		t.Fatalf("default: %q, %v", c.storage, err)
	}
	for _, v := range []string{StorageLog, StorageDisk} {
		c, err := loadConfig(env(map[string]string{"GRANTD_API_KEYS": "k", "GRANTD_DATA_DIR": "/d", "GRANTD_TOKEN_KEY": key, "GRANTD_STORAGE": v}))
		if err != nil || c.storage != v {
			t.Fatalf("%s: %q, %v", v, c.storage, err)
		}
	}
	for want, e := range map[string]map[string]string{
		`GRANTD_STORAGE must be "log" or "disk", not "lsm"`: {"GRANTD_API_KEYS": "k", "GRANTD_STORAGE": "lsm"},
		"GRANTD_STORAGE=disk needs GRANTD_DATA_DIR":         {"GRANTD_API_KEYS": "k", "GRANTD_STORAGE": "disk"},
	} {
		if _, err := loadConfig(env(e)); err == nil || err.Error() != want {
			t.Errorf("%v: %v, want %q", e, err, want)
		}
	}
}

func TestSectionStorage(t *testing.T) {
	sc := pcfg.MustSchema(Section())
	tk := []string{"AUTHZ_SERVE_API_KEYS=" + sectionKey, "TK=" + key}
	logDir, diskDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(logDir, "grantd.wal"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(diskDir, "MANIFEST"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for doc, want := range map[string]string{
		`{"storage": "lsm"}`:  `$.serve.storage: must be "log" or "disk", not "lsm"`,
		`{"storage": "disk"}`: `$.serve.storage: "disk" needs data_dir`,
		`{"storage": "disk", "data_dir": "` + logDir + `", "token_key": {"env": "TK"}}`:  "$.serve.data_dir: " + logDir + " holds a write-ahead log, not a disk store",
		`{"data_dir": "` + diskDir + `", "token_key": {"env": "TK"}}`:                    "$.serve.data_dir: " + diskDir + ` holds a disk store, not a write-ahead log; it needs storage "disk"`,
		`{"storage": "log", "data_dir": "` + logDir + `", "token_key": {"env": "TK"}}`:   "",
		`{"storage": "disk", "data_dir": "` + diskDir + `", "token_key": {"env": "TK"}}`: "",
	} {
		r := sc.Check([]byte(`{"version": 1, "serve": `+doc+`}`), tk)
		if got := fmt.Sprint(r.Problems.Err()); (want == "" && got != "<nil>") || (want != "" && !strings.HasPrefix(got, want)) {
			t.Errorf("%s: %s, want %q", doc, got, want)
		}
	}

	// The section starts the server as the variables with the same values do.
	r := sc.Check([]byte(`{"version": 1, "serve": {"storage": "disk", "data_dir": "/d", "token_key": {"env": "TK"}}}`), tk)
	if err := r.Problems.Err(); err != nil {
		t.Fatal(err)
	}
	got, err := settingsConfig(pcfg.Get[Settings](r.Config, SectionName))
	if err != nil {
		t.Fatal(err)
	}
	want, err := loadConfig(env(map[string]string{"GRANTD_API_KEYS": sectionKey, "GRANTD_DATA_DIR": "/d", "GRANTD_TOKEN_KEY": key, "GRANTD_STORAGE": "disk"}))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("file %+v\nvars %+v", got, want)
	}
	logged := want
	logged.storage = StorageLog
	if got := restartOnly(want, logged); !reflect.DeepEqual(got, []string{"storage"}) {
		t.Fatalf("restart only: %q", got)
	}
}

func TestCheckLayout(t *testing.T) {
	for _, storage := range []string{StorageLog, StorageDisk} {
		if err := checkLayout(t.TempDir(), storage, false); err != nil {
			t.Errorf("an empty directory as %s: %v", storage, err)
		}
		if err := checkLayout(filepath.Join(t.TempDir(), "new"), storage, false); err != nil {
			t.Errorf("a missing directory as %s: %v", storage, err)
		}
	}
	logDir := t.TempDir()
	st, err := store.Open(store.Options{Dir: logDir})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	diskDir := t.TempDir()
	ds, err := diskstore.Open(diskDir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ds.Close()
	if err := checkLayout(logDir, StorageLog, false); err != nil {
		t.Errorf("a log as log: %v", err)
	}
	if err := checkLayout(diskDir, StorageDisk, false); err != nil {
		t.Errorf("a disk store as disk: %v", err)
	}
	if err := checkLayout(logDir, StorageDisk, false); err == nil || !strings.Contains(err.Error(), "holds a write-ahead log") {
		t.Errorf("a log as disk: %v", err)
	}
	if err := checkLayout(diskDir, StorageLog, false); err == nil || !strings.Contains(err.Error(), "holds a disk store") {
		t.Errorf("a disk store as log: %v", err)
	}
	// A follower's copy is a replica: a follower takes a new directory or
	// its own replica, and nothing else; a server of its own takes no
	// replica.
	replicaDir := t.TempDir()
	r, rs, err := diskstore.OpenReplica(replicaDir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rs.Close()
	r.Close()
	for _, dir := range []string{t.TempDir(), filepath.Join(t.TempDir(), "new"), replicaDir} {
		if err := checkLayout(dir, StorageDisk, true); err != nil {
			t.Errorf("%s for a follower: %v", dir, err)
		}
	}
	for _, dir := range []string{logDir, diskDir} {
		if err := checkLayout(dir, StorageDisk, true); err == nil || !strings.Contains(err.Error(), "holds a store of its own") {
			t.Errorf("%s for a follower: %v", dir, err)
		}
	}
	for _, storage := range []string{StorageLog, StorageDisk} {
		if err := checkLayout(replicaDir, storage, false); err == nil || !strings.Contains(err.Error(), "holds a follower's copy") {
			t.Errorf("a replica as %s: %v", storage, err)
		}
	}

	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, follower := range []bool{false, true} {
		if err := checkLayout(filepath.Join(file, "x"), StorageDisk, follower); err == nil {
			t.Errorf("a path through a file (follower %v): no error", follower)
		}
	}

	// authz check -serve reports the wrong kind without starting.
	errs := Check(env(map[string]string{"GRANTD_API_KEYS": storageKey, "GRANTD_DATA_DIR": diskDir, "GRANTD_TOKEN_KEY": key}))
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "GRANTD_DATA_DIR: "+diskDir+" holds a disk store") {
		t.Fatalf("check: %v", errs)
	}
	if errs := Check(env(map[string]string{"GRANTD_API_KEYS": storageKey, "GRANTD_DATA_DIR": diskDir, "GRANTD_TOKEN_KEY": key,
		"GRANTD_STORAGE": "disk"})); len(errs) != 0 {
		t.Fatalf("check as disk: %v", errs)
	}
}

// serveDisk runs authz serve with GRANTD_STORAGE=disk over dir until the
// returned function stops it and returns its logs. Calling it again
// returns the same logs.
func serveDisk(t *testing.T, dir string, extra map[string]string) (string, func() string) {
	t.Helper()
	vars := map[string]string{"GRANTD_ADDR": "127.0.0.1:0", "GRANTD_API_KEYS": storageKey, "GRANTD_DATA_DIR": dir,
		"GRANTD_TOKEN_KEY": key, "GRANTD_STORAGE": "disk"}
	for k, v := range extra {
		vars[k] = v
	}
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	done := make(chan error, 1)
	var logs bytes.Buffer
	go func() { done <- run(ctx, env(vars), &logs, func(a string) { addrc <- a }) }()
	select {
	case addr := <-addrc:
		stopped := false
		return addr, func() string {
			t.Helper()
			if stopped {
				return logs.String()
			}
			stopped = true
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("server did not shut down")
			}
			return logs.String()
		}
	case err := <-done:
		cancel()
		t.Fatalf("serve: %v\n%s", err, logs.String())
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("server did not start")
	}
	return "", nil
}

func call(t *testing.T, addr, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+storageKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(b) > 0 && b[0] == '{' {
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, b)
		}
	}
	return resp.StatusCode, out
}

// A disk store keeps every write across restarts, with its history for
// snapshot reads, and refuses to be opened as a log.
func TestServeOnDisk(t *testing.T) {
	dir := t.TempDir()
	const schema = `definition user {}
definition doc {
  relation owner: user
  relation viewer: user
  relation banned: user
  permission view = (viewer + owner) - banned
}`
	addr, stop := serveDisk(t, dir, nil)
	sb, _ := json.Marshal(map[string]string{"schema": schema})
	if code, _ := call(t, addr, "PUT", "/v1/schema", string(sb)); code != 200 {
		t.Fatalf("schema: %d", code)
	}
	// 3,000 relationships in three writes, so the restart reads more than
	// one batch.
	for w := range 3 {
		var ups []string
		for i := range 1000 {
			n := w*1000 + i
			ups = append(ups, fmt.Sprintf(`{"op":"touch","relationship":"doc:d%d#viewer@user:u%d"}`, n%100, n))
		}
		if code, out := call(t, addr, "POST", "/v1/relationships/write", `{"updates":[`+strings.Join(ups, ",")+`]}`); code != 200 {
			t.Fatalf("write %d: %d %v", w, code, out)
		}
	}
	code, out := call(t, addr, "POST", "/v1/relationships/write", `{"updates":[{"op":"touch","relationship":"doc:d7#banned@user:u7"}]}`)
	if code != 200 {
		t.Fatalf("ban: %d %v", code, out)
	}
	before, _ := out["written_at"].(string)
	if before == "" {
		t.Fatalf("no written_at: %v", out)
	}
	if code, out := call(t, addr, "POST", "/v1/relationships/write", `{"updates":[{"op":"delete","relationship":"doc:d8#viewer@user:u8"}]}`); code != 200 {
		t.Fatalf("delete: %d %v", code, out)
	}
	_, health := call(t, addr, "GET", "/readyz", "")
	logs := stop()
	if !strings.Contains(logs, `"msg":"store on disk"`) {
		t.Fatalf("no store line: %s", logs)
	}
	if ok, err := diskstore.Holds(dir); !ok || err != nil {
		t.Fatalf("no disk store in the data directory: %v, %v", ok, err)
	}
	if ok, err := store.HasLog(dir); ok || err != nil {
		t.Fatalf("a log in the data directory: %v, %v", ok, err)
	}

	addr, stop = serveDisk(t, dir, nil)
	defer stop()
	if _, h := call(t, addr, "GET", "/readyz", ""); h["revision"] != health["revision"] || h["revision"] != "6" {
		t.Fatalf("revision after the restart %v, before %v", h["revision"], health["revision"])
	}
	check := func(rel string, consistency string) bool {
		t.Helper()
		f := strings.Fields(rel)
		code, out := call(t, addr, "POST", "/v1/check", fmt.Sprintf(`{"resource":%q,"permission":%q,"subject":%q%s}`, f[0], f[1], f[2], consistency))
		if code != 200 {
			t.Fatalf("check %s: %d %v", rel, code, out)
		}
		return out["allowed"] == true
	}
	for i := 0; i < 3000; i += 37 {
		rel := fmt.Sprintf("doc:d%d view user:u%d", i%100, i)
		if want := i != 7 && i != 8; check(rel, "") != want {
			t.Errorf("%s after the restart: want %v", rel, want)
		}
	}
	if check("doc:d7 view user:u7", fmt.Sprintf(`,"consistency":{"mode":"at_exact_snapshot","token":%q}`, before)) {
		t.Error("the ban is not in its snapshot")
	}
	if !check("doc:d8 view user:u8", fmt.Sprintf(`,"consistency":{"mode":"at_exact_snapshot","token":%q}`, before)) {
		t.Error("history before the delete is gone after the restart")
	}
	if check("doc:d8 view user:u8", "") {
		t.Error("the delete is lost")
	}
	if code, out := call(t, addr, "POST", "/v1/relationships/write", `{"updates":[{"op":"touch","relationship":"doc:d8#owner@user:u8"}]}`); code != 200 {
		t.Fatalf("write after the restart: %d %v", code, out)
	}
	if !check("doc:d8 view user:u8", `,"consistency":{"mode":"fully_consistent"}`) {
		t.Error("a write after the restart is not read")
	}
	stop()

	// Opened as a log, the directory is refused instead of looking empty.
	err := run(context.Background(), env(map[string]string{"GRANTD_ADDR": "127.0.0.1:0", "GRANTD_API_KEYS": storageKey,
		"GRANTD_DATA_DIR": dir, "GRANTD_TOKEN_KEY": key}), io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), `holds a disk store, not a write-ahead log; it needs storage "disk"`) {
		t.Fatalf("opened as a log: %v", err)
	}
	// And a log directory is refused as a disk store.
	logDir := t.TempDir()
	st, err := store.Open(store.Options{Dir: logDir})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	err = run(context.Background(), env(map[string]string{"GRANTD_ADDR": "127.0.0.1:0", "GRANTD_API_KEYS": storageKey,
		"GRANTD_DATA_DIR": logDir, "GRANTD_TOKEN_KEY": key, "GRANTD_STORAGE": "disk"}), io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "holds a write-ahead log, not a disk store") {
		t.Fatalf("a log opened as disk: %v", err)
	}
}

// A second server on the same disk store is refused while the first runs.
func TestServeOnDiskLocked(t *testing.T) {
	dir := t.TempDir()
	_, stop := serveDisk(t, dir, nil)
	defer stop()
	err := run(context.Background(), env(map[string]string{"GRANTD_ADDR": "127.0.0.1:0", "GRANTD_API_KEYS": storageKey,
		"GRANTD_DATA_DIR": dir, "GRANTD_TOKEN_KEY": key, "GRANTD_STORAGE": "disk"}), io.Discard, nil)
	if err == nil || !strings.HasPrefix(err.Error(), "opening store: ") {
		t.Fatalf("a second server: %v", err)
	}
}

// The retention applies to a disk store as to the log: history older than
// it is not readable after a restart.
func TestServeOnDiskRetention(t *testing.T) {
	dir := t.TempDir()
	addr, stop := serveDisk(t, dir, map[string]string{"GRANTD_RETENTION": "2"})
	if code, _ := call(t, addr, "PUT", "/v1/schema", `{"schema":"definition user {}\ndefinition doc { relation viewer: user }"}`); code != 200 {
		t.Fatal("schema")
	}
	var first string
	for i := range 5 {
		code, out := call(t, addr, "POST", "/v1/relationships/write", fmt.Sprintf(`{"updates":[{"op":"touch","relationship":"doc:d#viewer@user:u%d"}]}`, i))
		if code != 200 {
			t.Fatalf("write: %d %v", code, out)
		}
		if i == 0 {
			first, _ = out["written_at"].(string)
		}
	}
	stop()
	addr, stop = serveDisk(t, dir, map[string]string{"GRANTD_RETENTION": "2"})
	defer stop()
	code, out := call(t, addr, "POST", "/v1/check", fmt.Sprintf(`{"resource":"doc:d","permission":"viewer","subject":"user:u0","consistency":{"mode":"at_exact_snapshot","token":%q}}`, first))
	if code == 200 {
		t.Fatalf("a snapshot outside the retention was read: %v", out)
	}
	if code, out := call(t, addr, "POST", "/v1/check", `{"resource":"doc:d","permission":"viewer","subject":"user:u4","consistency":{"mode":"fully_consistent"}}`); code != 200 || out["allowed"] != true {
		t.Fatalf("the newest write: %d %v", code, out)
	}
}
