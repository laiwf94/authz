package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// secretAt writes content to dir/name with exactly mode perm, whatever the
// umask.
func secretAt(t *testing.T, dir, name, content string, perm os.FileMode) string {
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

func skipWithoutModes(t *testing.T) {
	t.Helper()
	if !checkModes {
		t.Skip("file modes do not say who may read a file here")
	}
}

// The mode check accepts files only the owner, or the owner and the group,
// can read and only the owner can change, and refuses the rest with an
// error that names the file, its mode and the fix but not the secret.
func TestCheckSecretMode(t *testing.T) {
	skipWithoutModes(t)
	dir := t.TempDir()
	const value = "s3cret-value-not-in-errors"
	for _, tc := range []struct {
		perm os.FileMode
		want string // empty: accepted
	}{
		{0o600, ""},
		{0o400, ""},
		{0o640, ""},
		{0o440, ""},
		{0o700, ""}, // executable bits say nothing about who reads it
		{0o644, "lets every user read the secret; chmod o-r"},
		{0o604, "lets every user read the secret"},
		{0o444, "lets every user read the secret"},
		{0o660, "lets others than its owner change the secret; chmod go-w"},
		{0o620, "lets others than its owner change the secret"},
		{0o602, "lets others than its owner change the secret"},
		{0o666, "lets others than its owner change the secret"}, // writing is the worse of the two
	} {
		// A file per mode: a read-only one cannot be written again unless
		// the test runs as root.
		p := secretAt(t, dir, "s"+octal(tc.perm), value, tc.perm)
		got, err := ReadSecretFile(p, 0)
		if tc.want == "" {
			if err != nil || got != value {
				t.Errorf("mode %04o: %q, %v", tc.perm, got, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("mode %04o was accepted", tc.perm)
			continue
		}
		msg := err.Error()
		for _, w := range []string{p, tc.want} {
			if !strings.Contains(msg, w) {
				t.Errorf("mode %04o: %q does not say %q", tc.perm, msg, w)
			}
		}
		if !strings.Contains(msg, "mode 0"+octal(tc.perm)) {
			t.Errorf("mode %04o: %q does not give the mode", tc.perm, msg)
		}
		if strings.Contains(msg, value) {
			t.Errorf("mode %04o: %q repeats the secret", tc.perm, msg)
		}
	}
}

func octal(m os.FileMode) string {
	const digits = "01234567"
	p := uint32(m.Perm())
	return string([]byte{digits[p>>6&7], digits[p>>3&7], digits[p&7]})
}

// A symbolic link is followed, as Kubernetes mounts secrets through links
// into a timestamped directory, and the file it reaches is checked.
func TestCheckSecretModeFollowsLinks(t *testing.T) {
	skipWithoutModes(t)
	dir := t.TempDir()
	tight := secretAt(t, dir, "tight", "a", 0o600)
	loose := secretAt(t, dir, "loose", "b", 0o644)
	for target, ok := range map[string]bool{tight: true, loose: false} {
		link := filepath.Join(dir, "link-"+filepath.Base(target))
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := ReadSecretFile(link, 0)
		if (err == nil) != ok {
			t.Errorf("link to %s: %v", filepath.Base(target), err)
		}
	}
}

// Only a regular file holds a secret: a directory is refused.
func TestSecretFileNotRegular(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "dir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(sub, 0); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory: %v", err)
	}
}

func TestReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	if v, err := ReadSecretFile(secretAt(t, dir, "trim", "  key\n", 0o600), 0); err != nil || v != "key" {
		t.Errorf("trimmed: %q, %v", v, err)
	}
	empty := secretAt(t, dir, "empty", " \n\t", 0o600)
	if _, err := ReadSecretFile(empty, 0); err == nil || err.Error() != empty+" is empty" {
		t.Errorf("empty: %v", err)
	}
	if _, err := ReadSecretFile(secretAt(t, dir, "five", "12345", 0o600), 4); err == nil || !strings.Contains(err.Error(), "larger than 4 bytes") {
		t.Errorf("over the limit: %v", err)
	}
	big := secretAt(t, dir, "big", strings.Repeat("x", MaxSecretBytes+1), 0o600)
	if _, err := ReadSecretFile(big, MaxSecretBytes*4); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a limit above MaxSecretBytes is not MaxSecretBytes: %v", err)
	}
	if _, err := ReadSecretFile(filepath.Join(dir, "missing"), 0); !os.IsNotExist(err) {
		t.Errorf("missing: %v", err)
	}
}

func TestSecretFileEnv(t *testing.T) {
	dir := t.TempDir()
	tokenFile := secretAt(t, dir, "token", "from-file\n", 0o640)
	env := map[string]string{
		"APP_TOKEN_FILE": tokenFile,
		"APP_KEYS":       "direct",
		"APP_OTHER_FILE": "/not/read", // not a listed secret: passes through
	}
	getenv := func(k string) string { return env[k] }
	got, err := SecretFileEnv(getenv, "APP_TOKEN", "APP_KEYS", "APP_UNSET")
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"APP_TOKEN":      "from-file",
		"APP_TOKEN_FILE": tokenFile,
		"APP_KEYS":       "direct",
		"APP_UNSET":      "",
		"APP_OTHER_FILE": "/not/read",
	} {
		if v := got(k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	// Nothing to read: getenv itself.
	if _, err := SecretFileEnv(getenv, "APP_KEYS"); err != nil {
		t.Error(err)
	}

	env["APP_KEYS_FILE"] = tokenFile
	if _, err := SecretFileEnv(getenv, "APP_KEYS"); err == nil ||
		err.Error() != "APP_KEYS: set by both APP_KEYS and APP_KEYS_FILE; unset one" {
		t.Errorf("both spellings: %v", err)
	}
	delete(env, "APP_KEYS_FILE")

	env["APP_TOKEN_FILE"] = filepath.Join(dir, "missing")
	if _, err := SecretFileEnv(getenv, "APP_TOKEN"); err == nil || !strings.HasPrefix(err.Error(), "APP_TOKEN_FILE: ") {
		t.Errorf("missing file: %v", err)
	}
	if checkModes {
		env["APP_TOKEN_FILE"] = secretAt(t, dir, "loose", "leaky-value", 0o644)
		_, err := SecretFileEnv(getenv, "APP_TOKEN")
		if err == nil || !strings.HasPrefix(err.Error(), "APP_TOKEN_FILE: ") || !strings.Contains(err.Error(), "chmod o-r") {
			t.Errorf("readable by others: %v", err)
		}
		if err != nil && strings.Contains(err.Error(), "leaky-value") {
			t.Errorf("error repeats the secret: %v", err)
		}
	}
}

// A {"file": ...} secret in the configuration file, and the _FILE
// override of one, are read with the mode check, and the refusal is a
// problem at the secret's path or variable.
func TestConfigSecretFileMode(t *testing.T) {
	skipWithoutModes(t)
	dir := t.TempDir()
	loose := secretAt(t, dir, "loose", "key-material", 0o644)
	tight := secretAt(t, dir, "tight", "key-material", 0o600)
	sc := testSchema(t)

	r := sc.Check([]byte(`{"version": 1, "serve": {"api_keys": {"file": "`+loose+`"}}}`), nil)
	got := lines(r.Problems)
	if len(got) != 1 || !strings.Contains(got[0], "error $.serve.api_keys: "+loose+": mode 0644 lets every user read the secret") {
		t.Errorf("file reference: %q", got)
	}
	r = sc.Check([]byte(`{"version": 1, "serve": {"api_keys": {"file": "`+tight+`"}}}`), nil)
	if len(r.Problems) != 0 {
		t.Errorf("0600 file: %q", lines(r.Problems))
	}
	if s := Get[serveSection](r.Config, "serve"); s == nil || s.APIKeys.Value() != "key-material" {
		t.Error("0600 file was not read")
	}

	r = sc.Check([]byte(`{"version": 1}`), []string{"AUTHZ_SERVE_API_KEYS_FILE=" + loose})
	got = lines(r.Problems)
	if len(got) != 1 || !strings.Contains(got[0], "(AUTHZ_SERVE_API_KEYS_FILE)") || !strings.Contains(got[0], "mode 0644") {
		t.Errorf("_FILE override: %q", got)
	}
	for _, l := range got {
		if strings.Contains(l, "key-material") {
			t.Errorf("problem repeats the secret: %q", l)
		}
	}
}
