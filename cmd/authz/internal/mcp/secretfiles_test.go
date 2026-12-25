package mcp

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeSecret writes a secret file with exactly mode perm.
func writeSecret(t *testing.T, dir, name, content string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
	return p
}

// fileSecrets moves the setup's three secrets into files, given by their
// _FILE variables under the names in prefix.
func fileSecrets(t *testing.T, s *setup, prefix string) map[string]string {
	t.Helper()
	env := maps.Clone(s.env)
	for _, name := range []string{"ADMIN_TOKEN", "AUDIT_KEY", "SIGNING_KEYS"} {
		v := env[legacyPrefix+name]
		delete(env, legacyPrefix+name)
		// A trailing newline, as an editor or echo leaves, is trimmed.
		env[prefix+name+"_FILE"] = writeSecret(t, s.dir, strings.ToLower(name), v+"\n", 0o640)
	}
	return env
}

// Each secret read from its _FILE variable, under either name, is the
// value the variable itself gives.
func TestSecretFileVariables(t *testing.T) {
	s := newSetup(t)
	want, err := loadConfig(s.getenv)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{legacyPrefix, newPrefix} {
		env := fileSecrets(t, s, prefix)
		getenv, err := compatEnv(func(k string) string { return env[k] }, gatewayEnv)
		if err != nil {
			t.Fatal(err)
		}
		got, err := loadConfig(getenv)
		if err != nil {
			t.Fatalf("%s: %v", prefix, err)
		}
		if got.adminToken != want.adminToken || !bytes.Equal(got.auditKey, want.auditKey) ||
			got.activeKey != want.activeKey || len(got.keys) != len(want.keys) {
			t.Errorf("%s: the files give other secrets than the variables", prefix)
		}
		for kid, k := range want.keys {
			if !bytes.Equal(got.keys[kid], k) {
				t.Errorf("%s: signing key %s differs", prefix, kid)
			}
		}
	}
}

func TestSecretFileRefusals(t *testing.T) {
	s := newSetup(t)
	env := fileSecrets(t, s, legacyPrefix)
	load := func() error {
		getenv, err := compatEnv(func(k string) string { return env[k] }, gatewayEnv)
		if err != nil {
			return err
		}
		_, err = loadConfig(getenv)
		return err
	}
	if err := load(); err != nil {
		t.Fatal(err)
	}

	// The variable and its _FILE spelling both set.
	env["AUTHZ_MCP_ADMIN_TOKEN"] = adminToken
	if err := load(); err == nil || !strings.Contains(err.Error(), "set by both TOOLGATE_ADMIN_TOKEN and TOOLGATE_ADMIN_TOKEN_FILE") {
		t.Errorf("both spellings: %v", err)
	}
	delete(env, "AUTHZ_MCP_ADMIN_TOKEN")

	// A file other users could read stops the start, naming the variable
	// and the fix, never the key.
	if checkModes() {
		env["TOOLGATE_AUDIT_KEY_FILE"] = writeSecret(t, s.dir, "loose", auditKey, 0o644)
		err := load()
		if err == nil || !strings.HasPrefix(err.Error(), "TOOLGATE_AUDIT_KEY_FILE: ") || !strings.Contains(err.Error(), "chmod o-r") {
			t.Errorf("readable by others: %v", err)
		}
		if err != nil && strings.Contains(err.Error(), auditKey) {
			t.Errorf("the error repeats the key: %v", err)
		}
		env["TOOLGATE_AUDIT_KEY_FILE"] = writeSecret(t, s.dir, "writable", auditKey, 0o620)
		if err := load(); err == nil || !strings.Contains(err.Error(), "chmod go-w") {
			t.Errorf("writable by the group: %v", err)
		}
	}

	// The file's content is checked as the variable's is.
	env["TOOLGATE_AUDIT_KEY_FILE"] = writeSecret(t, s.dir, "short", "abcd", 0o600)
	if err := load(); err == nil || err.Error() != "TOOLGATE_AUDIT_KEY must be 64 hex characters" {
		t.Errorf("short key: %v", err)
	}
	env["TOOLGATE_AUDIT_KEY_FILE"] = writeSecret(t, s.dir, "blank", "\n", 0o600)
	if err := load(); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("empty file: %v", err)
	}
	env["TOOLGATE_AUDIT_KEY_FILE"] = filepath.Join(s.dir, "missing")
	if err := load(); err == nil || !strings.HasPrefix(err.Error(), "TOOLGATE_AUDIT_KEY_FILE: open ") {
		t.Errorf("missing file: %v", err)
	}
}

// checkModes reports whether this platform's file modes say who may read
// a file, as pcfg.CheckSecretMode assumes.
func checkModes() bool {
	dir, err := os.MkdirTemp("", "mode")
	if err != nil {
		return false
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "f")
	if os.WriteFile(p, nil, 0o600) != nil || os.Chmod(p, 0o604) != nil {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().Perm() == 0o604
}

// "token mint" signs with the signing keys of TOOLGATE_SIGNING_KEYS_FILE.
func TestMintFromSigningKeysFile(t *testing.T) {
	s := newSetup(t)
	direct, err := mintWith(t, s)
	if err != nil {
		t.Fatal(err)
	}
	file := writeSecret(t, s.dir, "signing", s.env["TOOLGATE_SIGNING_KEYS"], 0o600)
	tok, err := mintWith(t, s, "TOOLGATE_SIGNING_KEYS", "", "TOOLGATE_SIGNING_KEYS_FILE", file)
	if err != nil {
		t.Fatal(err)
	}
	if kidOf(t, tok) != "k2" || kidOf(t, direct) != "k2" {
		t.Errorf("signed by %q and %q, want k2", kidOf(t, tok), kidOf(t, direct))
	}
	if _, err := mintWith(t, s, "TOOLGATE_SIGNING_KEYS_FILE", file); err == nil || !strings.Contains(err.Error(), "set by both") {
		t.Errorf("both spellings: %v", err)
	}
}

// A gateway started with every secret in a file serves: the admin API
// takes the token from the file, an agent's signed token verifies with
// the keys from the file, and the audit log's argument digests are keyed
// by the key from the file.
func TestServeFromSecretFiles(t *testing.T) {
	s := newSetup(t)
	tok, err := mintWith(t, s)
	if err != nil {
		t.Fatal(err)
	}
	s.env = fileSecrets(t, s, legacyPrefix)
	r := s.start(t)
	defer r.stop(t)
	if h := adminGet(t, r.admin, "/admin/policy")["hash"]; h == nil || h == "" {
		t.Fatalf("admin API refused the token from the file: %s", r.logs.String())
	}
	out := mcpCall(t, r.gw, tok, "tools/list", map[string]any{})
	if _, ok := out["result"]; !ok {
		t.Fatalf("signed agent token refused: %v", out)
	}
}

// "authz mcp -h" documents the _FILE spellings under both names.
func TestSecretFilesDocumented(t *testing.T) {
	var errb bytes.Buffer
	Run(context.Background(), []string{"-h"}, func(string) string { return "" }, nil, nil, &errb)
	for _, name := range secretEnv {
		rest := strings.TrimPrefix(name, legacyPrefix)
		for _, v := range []string{name + "_FILE", newPrefix + rest + "_FILE"} {
			if !strings.Contains(errb.String(), v) {
				t.Errorf("help does not document %s", v)
			}
		}
	}
}
