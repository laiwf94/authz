package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/pins"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

const replKey = "mcp-replication-key-0123456789"

// follow streams the leader's store at base into memory until it has
// caught up, and stops when the test ends.
func follow(t *testing.T, base, key string) *replication.Follower {
	t.Helper()
	c := &replication.Client{URL: base + ReplicationPath, Token: key}
	f := replication.NewFollower(c, memstore.New(), func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
		return memstore.Restore(rev, items)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := f.Start(ctx, replication.StartOptions{})
	if err != nil {
		t.Fatalf("follow %s: %v", base, err)
	}
	t.Cleanup(r.Stop)
	return f
}

// pinRows returns the pins of the default tenant in m, by row name.
func pinRows(t *testing.T, m storage.MVCC) map[string]pins.Pin {
	t.Helper()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpacePins, storage.SpaceApprovals}})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]pins.Pin{}
	if err := ts.View(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpacePins, nil, func(parts []string, v []byte) bool {
			var p pins.Pin
			if err := json.Unmarshal(v, &p); err != nil {
				t.Fatal(err)
			}
			out[strings.Join(parts, "/")] = p
			return true
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// approvalRows returns the IDs of the approval requests of the default
// tenant in m.
func approvalRows(t *testing.T, m storage.MVCC) []string {
	t.Helper()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpacePins, storage.SpaceApprovals}})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	if err := ts.View(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceApprovals, nil, func(parts []string, _ []byte) bool {
			out = append(out, parts[len(parts)-1])
			return true
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// waitFor polls cond for up to five seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A gateway given a data directory moves state_dir's pins and approvals
// into it, keeps them there across a restart, and, with replication keys,
// serves the store at /v1/replication on its agent listener: a follower's
// copy holds the moved pins and request and takes in a quarantine the
// leader writes later.
func TestDataDirMovesStateAndReplicates(t *testing.T) {
	s := newSetup(t)
	state := s.env["TOOLGATE_STATE_DIR"]
	r := s.start(t)
	res := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "fake.read_file", "arguments": map[string]any{"path": "notes/a.txt"}})
	if !strings.Contains(fmt.Sprint(res["result"]), "hello") {
		t.Fatalf("call: %v", res)
	}
	r.stop(t)
	// A request still pending in the old approval log.
	al, err := approval.Open(filepath.Join(state, "approvals.wal"), approval.Config{PendingTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	q, out, err := al.Begin(approval.Binding{AgentID: "demo-bot", Owner: "alice", Tool: "fake.echo", ArgsHash: "h1",
		Arguments: json.RawMessage(`{"text":"hi"}`), RuleID: "files"})
	if err != nil || out != approval.OutcomeOpened {
		t.Fatalf("begin: %v %v", out, err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}

	data := filepath.Join(s.dir, "data")
	s.env["AUTHZ_MCP_DATA_DIR"] = data
	s.env["AUTHZ_MCP_REPLICATION_KEYS"] = "other-replication-key-000, " + replKey
	s.env["TOOLGATE_LOG_LEVEL"] = "info"
	r = s.start(t)
	for _, f := range []string{"pins.json", "approvals.wal"} {
		if _, err := os.Stat(filepath.Join(state, f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still in the state directory: %v", f, err)
		}
		if _, err := os.Stat(filepath.Join(state, f+importedSuffix)); err != nil {
			t.Errorf("%s was not renamed: %v", f, err)
		}
	}
	for _, want := range []string{`"msg":"moved pins from the state directory into the data directory"`,
		`"msg":"moved approvals from the state directory into the data directory"`, `"role":"leader"`, `"replication":"/v1/replication"`} {
		if !strings.Contains(r.logs.String(), want) {
			t.Errorf("the log lacks %s:\n%s", want, r.logs.String())
		}
	}
	if !strings.Contains(fmt.Sprint(adminGet(t, r.admin, "/admin/approvals")), q.ID) {
		t.Fatalf("the moved request is not listed: %v", adminGet(t, r.admin, "/admin/approvals"))
	}
	tools := fmt.Sprint(adminGet(t, r.admin, "/admin/tools"))
	if !strings.Contains(tools, "fake.read_file") || strings.Contains(tools, "quarantined") {
		t.Fatalf("the moved pins: %v", tools)
	}

	// The stream: refused without a key, served with the second.
	for _, key := range []string{"", "wrong-replication-key-0000"} {
		req, _ := http.NewRequest("GET", r.gw+ReplicationPath+"?after=0", nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("key %q: status %d, want 401", key, resp.StatusCode)
		}
	}
	f := follow(t, r.gw, replKey)
	copied := pinRows(t, f.Store())
	if p, ok := copied["/fake.read_file"]; !ok || p.Quarantined() {
		t.Fatalf("the follower's pins: %+v", copied)
	}
	if ids := approvalRows(t, f.Store()); len(ids) != 1 || ids[0] != q.ID {
		t.Fatalf("the follower's requests: %v, want %s", ids, q.ID)
	}
	// The agent listener still serves agents.
	if res := mcpCall(t, r.gw, agentKey, "tools/list", map[string]any{}); !strings.Contains(fmt.Sprint(res["result"]), "fake.read_file") {
		t.Fatalf("list through the leader's agent listener: %v", res)
	}
	r.stop(t)
	if _, err := os.Stat(filepath.Join(state, "pins.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a pin file was written to the state directory: %v", err)
	}

	// Across a restart the store keeps the pins: a changed definition is
	// quarantined, on the leader and in a new follower's copy.
	s.fake.SetRugPull(true)
	s.env["TOOLGATE_LOG_LEVEL"] = "warn"
	r = s.start(t)
	defer r.stop(t)
	waitFor(t, "the quarantine", func() bool {
		return strings.Contains(fmt.Sprint(adminGet(t, r.admin, "/admin/tools")), "quarantined")
	})
	f = follow(t, r.gw, "other-replication-key-000")
	waitFor(t, "the quarantine on the follower", func() bool {
		for _, p := range pinRows(t, f.Store()) {
			if p.Quarantined() {
				return true
			}
		}
		return false
	})
	if !strings.Contains(fmt.Sprint(adminGet(t, r.admin, "/admin/approvals")), q.ID) {
		t.Fatal("the moved request did not survive the restart")
	}
}

// A data directory without replication keys keeps the pins but serves no
// stream, and a gateway with neither stays as it was.
func TestDataDirWithoutReplication(t *testing.T) {
	s := newSetup(t)
	delete(s.env, "TOOLGATE_STATE_DIR")
	s.env["AUTHZ_MCP_DATA_DIR"] = filepath.Join(s.dir, "data")
	s.env["TOOLGATE_LOG_LEVEL"] = "info"
	r := s.start(t)
	res := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "fake.read_file", "arguments": map[string]any{"path": "notes/a.txt"}})
	if !strings.Contains(fmt.Sprint(res["result"]), "hello") {
		t.Fatalf("call: %v", res)
	}
	req, _ := http.NewRequest("GET", r.gw+ReplicationPath, nil)
	req.Header.Set("Authorization", "Bearer "+replKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("stream without replication keys: %d, want 404", resp.StatusCode)
	}
	logs := r.logs.String()
	if strings.Contains(logs, "state_dir not set") || strings.Contains(logs, "STATE_DIR not set") {
		t.Fatalf("warned about the state directory with a data directory:\n%s", logs)
	}
	if !strings.Contains(logs, `"msg":"pins and approvals on disk"`) || strings.Contains(logs, `"role":"leader"`) {
		t.Fatalf("log:\n%s", logs)
	}
	r.stop(t)
	r = s.start(t)
	defer r.stop(t)
	if tools := fmt.Sprint(adminGet(t, r.admin, "/admin/tools")); !strings.Contains(tools, "fake.read_file") {
		t.Fatalf("the pins did not survive a restart: %v", tools)
	}
}

// A data directory that already holds pins and approvals is not
// overwritten by files left in state_dir; the files are renamed all the
// same, so they are not read again.
func TestDataDirKeepsWhatItHolds(t *testing.T) {
	dir := t.TempDir()
	state, data := filepath.Join(dir, "state"), filepath.Join(dir, "data")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	def := func(desc string) []byte {
		return []byte(`{"description":"` + desc + `","inputSchema":{"type":"object"},"name":"echo"}`)
	}
	acfg := approval.Config{PendingTTL: time.Hour}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ds, err := openDataStore(data, "", acfg, log)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ds.pins.Observe("a.echo", def("new")); err != nil {
		t.Fatal(err)
	}
	newer, _, _ := ds.approvals.Begin(approval.Binding{AgentID: "a", Tool: "a.echo", ArgsHash: "new", Arguments: json.RawMessage(`{}`)})
	if err := ds.close(); err != nil {
		t.Fatal(err)
	}

	old, err := pins.Open(filepath.Join(state, "pins.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := old.Observe("a.echo", def("old")); err != nil {
		t.Fatal(err)
	}
	old.Close()
	al, err := approval.Open(filepath.Join(state, "approvals.wal"), acfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := al.Begin(approval.Binding{AgentID: "a", Tool: "a.echo", ArgsHash: "old", Arguments: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	al.Close()

	var buf syncBuffer
	ds, err = openDataStore(data, state, acfg, slog.New(slog.NewJSONHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.close()
	if !ds.pins.Trusted("a.echo", pins.Hash(def("new"))) || ds.pins.Trusted("a.echo", pins.Hash(def("old"))) {
		t.Fatal("the pin file overwrote the data directory's pin")
	}
	if l := ds.approvals.List(); len(l) != 1 || l[0].ID != newer.ID {
		t.Fatalf("requests: %+v", l)
	}
	for _, f := range []string{"pins.json", "approvals.wal"} {
		if _, err := os.Stat(filepath.Join(state, f+importedSuffix)); err != nil {
			t.Errorf("%s was not renamed: %v", f, err)
		}
	}
	if n := strings.Count(buf.String(), "was not copied; it is no longer read"); n != 2 {
		t.Fatalf("%d warnings about files not copied, want 2:\n%s", n, buf.String())
	}
}

// A state_dir file that cannot be read stops the start, and is left where
// it was so the next start tries again; so does a data directory that
// cannot be opened.
func TestDataDirFailures(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	acfg := approval.Config{PendingTTL: time.Hour}
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(state, "pins.json")
	if err := os.WriteFile(bad, []byte("not a pin log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openDataStore(filepath.Join(dir, "data"), state, acfg, log); err == nil || !strings.Contains(err.Error(), "moving "+bad) {
		t.Fatalf("damaged pin file: %v", err)
	}
	if _, err := os.Stat(bad); err != nil {
		t.Fatalf("the damaged pin file was moved: %v", err)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	badLog := filepath.Join(state, "approvals.wal")
	// A directory where the log should be cannot be opened as one.
	if err := os.Mkdir(badLog, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := openDataStore(filepath.Join(dir, "data"), state, acfg, log); err == nil || !strings.Contains(err.Error(), "moving "+badLog) {
		t.Fatalf("damaged approval log: %v", err)
	}
	if _, err := os.Stat(badLog); err != nil {
		t.Fatalf("the damaged approval log was moved: %v", err)
	}

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openDataStore(file, "", acfg, log); err == nil || !strings.Contains(err.Error(), "data directory") {
		t.Fatalf("a file as the data directory: %v", err)
	}
}

// The replication settings from the environment: keys need a data
// directory and at least 16 characters, may come from a file, and the data
// directory is not the state directory.
func TestLoadConfigReplication(t *testing.T) {
	s := newSetup(t)
	keyFile := filepath.Join(s.dir, "repl-keys")
	if err := os.WriteFile(keyFile, []byte(replKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		err  string
		keys []string
	}{
		{name: "keys without data", env: map[string]string{"AUTHZ_MCP_REPLICATION_KEYS": replKey},
			err: "AUTHZ_MCP_REPLICATION_KEYS: a leader serves the disk store holding its pins and approvals to followers; it needs AUTHZ_MCP_DATA_DIR"},
		{name: "short key", env: map[string]string{"AUTHZ_MCP_DATA_DIR": "/d", "AUTHZ_MCP_REPLICATION_KEYS": replKey + ",short"},
			err: "AUTHZ_MCP_REPLICATION_KEYS: key 2 is 5 characters; each key must be at least 16"},
		{name: "same directory", env: map[string]string{"AUTHZ_MCP_DATA_DIR": s.env["TOOLGATE_STATE_DIR"] + "/"},
			err: "AUTHZ_MCP_DATA_DIR must not be TOOLGATE_STATE_DIR"},
		{name: "both key spellings", env: map[string]string{"AUTHZ_MCP_DATA_DIR": "/d", "AUTHZ_MCP_REPLICATION_KEYS": replKey,
			"AUTHZ_MCP_REPLICATION_KEYS_FILE": keyFile}, err: "set by both"},
		{name: "keys from a file", env: map[string]string{"AUTHZ_MCP_DATA_DIR": "/d", "AUTHZ_MCP_REPLICATION_KEYS_FILE": keyFile},
			keys: []string{replKey}},
		{name: "data only", env: map[string]string{"AUTHZ_MCP_DATA_DIR": "/d"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := func(k string) string {
				if v, ok := tc.env[k]; ok {
					return v
				}
				return s.env[k]
			}
			c, err := loadConfig(env)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.dataDir != "/d" || fmt.Sprint(c.replKeys) != fmt.Sprint(tc.keys) {
				t.Fatalf("data %q keys %q", c.dataDir, c.replKeys)
			}
		})
	}
}

// The section's rules for data_dir and replication_keys.
func TestSectionReplication(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		extra map[string]any
		path  string
		msg   string
	}{
		{"file as data_dir", map[string]any{"data_dir": file}, "$.mcp.data_dir", file + " exists and is not a directory"},
		{"data_dir stat", map[string]any{"data_dir": file + "/sub"}, "$.mcp.data_dir", "not a directory"},
		{"data_dir is state_dir", map[string]any{"data_dir": dir, "state_dir": dir + "/"}, "$.mcp.data_dir", "must not be state_dir"},
		{"keys without data_dir", map[string]any{"replication_keys": map[string]string{"env": "RK"}}, "$.mcp.replication_keys", "a leader serves the disk store"},
		{"short key", map[string]any{"data_dir": filepath.Join(dir, "d"), "replication_keys": map[string]string{"env": "RKS"}},
			"$.mcp.replication_keys", "key 1 is 3 characters; each key must be at least 16"},
		{"max lag on a leader", map[string]any{"follow_max_lag": "30s"}, "$.mcp.follow_max_lag", "only a follower lags behind a leader"},
		{"max lag too short", map[string]any{"follow": "http://leader:8080", "replication_keys": map[string]string{"env": "RK"}, "follow_max_lag": "1s"},
			"$.mcp.follow_max_lag", "must be 0s (no limit) or at least 2s"},
	} {
		r := mcpSchema(t, upstreamEnv).Check(goodSection(t, tc.extra), append(goodEnviron, "RK="+replKey, "RKS=abc"))
		if r.Problems.Count(pcfg.SeverityError) != 1 || r.Problems[0].Path != tc.path || !strings.Contains(r.Problems[0].Message, tc.msg) {
			t.Errorf("%s: %v, want %s: %s", tc.name, r.Problems, tc.path, tc.msg)
		}
	}
	r := mcpSchema(t, upstreamEnv).Check(goodSection(t, map[string]any{"data_dir": filepath.Join(dir, "d")}),
		append(goodEnviron, "AUTHZ_MCP_REPLICATION_KEYS="+replKey+", "+replKey+"x"))
	if len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	}
	st := pcfg.Get[Settings](r.Config, SectionName)
	c, err := sectionConfig(st)
	if err != nil {
		t.Fatal(err)
	}
	if c.dataDir != filepath.Join(dir, "d") || len(c.replKeys) != 2 || c.replKeys[1] != replKey+"x" {
		t.Fatalf("config: %q %q", c.dataDir, c.replKeys)
	}
	// Both are read only at start, as is follow_max_lag.
	b := c
	b.dataDir, b.replKeys, b.maxLag = "", nil, time.Minute
	if got := fmt.Sprint(restartOnly(c, b, st.agents, st.agents)); got != "[data_dir replication_keys follow_max_lag]" {
		t.Fatalf("restart-only changes: %s", got)
	}
	r = mcpSchema(t, upstreamEnv).Check(goodSection(t, map[string]any{"follow": "http://leader:8080", "replication_keys": map[string]string{"env": "RK"},
		"follow_max_lag": "45s"}), append(goodEnviron, "RK="+replKey))
	if len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	}
	if c, err := sectionConfig(pcfg.Get[Settings](r.Config, SectionName)); err != nil || c.maxLag != 45*time.Second || c.follow != "http://leader:8080" {
		t.Fatalf("a follower's section: %v %q, %v", c.maxLag, c.follow, err)
	}
}
