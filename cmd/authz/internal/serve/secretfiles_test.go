package serve

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// GRANTD_API_KEYS, GRANTD_TOKEN_KEY and GRANTD_REPLICATION_KEYS can be read
// from their _FILE variables, which must name files other users can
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
	const apiKeys = "k1-aaaaaaaaaaaaaaaa,k2-bbbbbbbbbbbbbbbb"
	want, err := loadConfig(env(map[string]string{"GRANTD_API_KEYS": apiKeys, "GRANTD_DATA_DIR": dir, "GRANTD_TOKEN_KEY": key}))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{
		"GRANTD_API_KEYS_FILE":  write("api-keys", apiKeys+"\n", 0o640),
		"GRANTD_DATA_DIR":       dir,
		"GRANTD_TOKEN_KEY_FILE": write("token-key", key, 0o400),
	}
	got, err := loadConfig(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.apiKeys, want.apiKeys) || len(got.tokenKey) == 0 || !bytes.Equal(got.tokenKey, want.tokenKey) {
		t.Errorf("the files give other secrets than the variables")
	}

	m["GRANTD_API_KEYS"] = apiKeys
	if _, err := loadConfig(env(m)); err == nil || err.Error() != "GRANTD_API_KEYS: set by both GRANTD_API_KEYS and GRANTD_API_KEYS_FILE; unset one" {
		t.Errorf("both spellings: %v", err)
	}
	delete(m, "GRANTD_API_KEYS")
	m["GRANTD_REPLICATION_KEYS_FILE"] = write("repl", "replication-key-0123456789", 0o644)
	if _, err := loadConfig(env(m)); err == nil || !strings.HasPrefix(err.Error(), "GRANTD_REPLICATION_KEYS_FILE: ") ||
		!strings.Contains(err.Error(), "lets every user read the secret") || strings.Contains(err.Error(), "replication-key") {
		t.Errorf("readable by others: %v", err)
	}
}
