package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// WICKET_ADMIN_TOKEN, WICKET_COOKIE_KEYS and WICKET_REPLICATION_KEYS can be
// read from their _FILE variables, which must name files other users can
// neither read nor change.
func TestSecretFileVariables(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, perm os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, perm); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const admin = "admin-token-0123456789"
	m := map[string]string{
		"WICKET_CONFIG":           "/c.json",
		"WICKET_COOKIE_KEYS_FILE": write("cookie", cookieKey+"\n", 0o600),
		"WICKET_ADMIN_TOKEN_FILE": write("admin", admin, 0o440),
	}
	s, err := loadSettings(env(m))
	if err != nil {
		t.Fatal(err)
	}
	want, err := loadSettings(env(map[string]string{"WICKET_CONFIG": "/c.json", "WICKET_COOKIE_KEYS": cookieKey, "WICKET_ADMIN_TOKEN": admin}))
	if err != nil {
		t.Fatal(err)
	}
	if s.adminToken != want.adminToken || len(s.cookieKeys) != 1 || string(s.cookieKeys[0]) != string(want.cookieKeys[0]) {
		t.Errorf("the files give other secrets than the variables")
	}

	m["WICKET_COOKIE_KEYS"] = cookieKey
	if _, err := loadSettings(env(m)); err == nil || err.Error() != "WICKET_COOKIE_KEYS: set by both WICKET_COOKIE_KEYS and WICKET_COOKIE_KEYS_FILE; unset one" {
		t.Errorf("both spellings: %v", err)
	}
	delete(m, "WICKET_COOKIE_KEYS")
	m["WICKET_DATA_DIR"] = dir
	m["WICKET_REPLICATION_KEYS_FILE"] = write("repl", "replication-key-0123456789,second-key-0123456789\n", 0o600)
	if s, err := loadSettings(env(m)); err != nil || len(s.replKeys) != 2 || s.replKeys[0] != "replication-key-0123456789" {
		t.Errorf("replication keys from a file: %v %v", s.replKeys, err)
	}
	delete(m, "WICKET_DATA_DIR")
	delete(m, "WICKET_REPLICATION_KEYS_FILE")
	m["WICKET_ADMIN_TOKEN_FILE"] = write("loose", admin, 0o664)
	if _, err := loadSettings(env(m)); err == nil || !strings.HasPrefix(err.Error(), "WICKET_ADMIN_TOKEN_FILE: ") ||
		!strings.Contains(err.Error(), "chmod go-w") || strings.Contains(err.Error(), admin) {
		t.Errorf("writable by the group: %v", err)
	}
}
