package gateway

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// TestOpenDirectory: with a data directory the gateway keeps the
// directory, its passwords and the failure counters in the registry's
// store, and they survive a restart; the session log alone and a
// follower have none.
func TestOpenDirectory(t *testing.T) {
	dir := t.TempDir()
	plain := tenancyConfig(t, nil)
	ss, err := openSessionStorage(settings{sessionFile: filepath.Join(dir, "s.log")}, plain, nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.openDirectory(false, time.Now, config.Passwords{}); err != nil || ss.directory != nil {
		t.Fatalf("session log: %+v %v", ss.directory, err)
	}
	ss.close()

	st := settings{dataDir: filepath.Join(dir, "d")}
	ss, err = openSessionStorage(st, plain, nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.openDirectory(true, time.Now, config.Passwords{}); err != nil || ss.directory != nil {
		t.Fatalf("follower: %+v %v", ss.directory, err)
	}
	if err := ss.openDirectory(false, time.Now, config.Passwords{}); err != nil || ss.directory == nil {
		t.Fatalf("data directory: %+v %v", ss.directory, err)
	}
	d := ss.directory
	if _, err := d.Users.CreateUser(tenant.Default, directory.User{ID: "u1", Username: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := d.Passwords.Set(context.Background(), tenant.Default, "u1", "a long enough passphrase"); err != nil {
		t.Fatal(err)
	}
	pol := lockout.Policy{UserFailures: 1}
	if st, err := d.Lockout.Fail(tenant.Default, lockout.Attempt{Username: "alice"}, pol); err != nil || !st.Locked {
		t.Fatalf("lockout: %+v %v", st, err)
	}
	ss.close()

	ss, err = openSessionStorage(st, plain, nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.close()
	if err := ss.openDirectory(false, time.Now, config.Passwords{}); err != nil {
		t.Fatal(err)
	}
	d = ss.directory
	if _, err := d.Passwords.Verify(context.Background(), tenant.Default, "u1", "a long enough passphrase"); err != nil {
		t.Fatalf("password after a restart: %v", err)
	}
	if st, err := d.Lockout.Check(tenant.Default, lockout.Attempt{Username: "alice"}, pol); err != nil || !st.Locked {
		t.Fatalf("lock after a restart: %+v %v", st, err)
	}
}

// TestOpenDirectoryPasswordSettings: passwords.argon2id is the default
// tenant's parameters, and a reload that changes it or the hashing
// concurrency says they apply on restart.
func TestOpenDirectoryPasswordSettings(t *testing.T) {
	plain := tenancyConfig(t, nil)
	st := settings{dataDir: t.TempDir()}
	ss, err := openSessionStorage(st, plain, nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.close()
	pw := config.Passwords{Argon2id: config.Argon2id{Time: 5, MemoryKiB: password.MinMemoryKiB, Threads: 1}, MaxConcurrentHashes: 2}
	if err := ss.openDirectory(false, time.Now, pw); err != nil {
		t.Fatal(err)
	}
	if p, err := ss.directory.Passwords.Params(tenant.Default); err != nil || p != pw.Argon2id.Params() {
		t.Fatalf("parameters %s, %v; want %s", p, err, pw.Argon2id.Params())
	}

	next := *plain
	if got := tenancyChanges(plain, &next); len(got) != 0 {
		t.Fatalf("unchanged: %v", got)
	}
	next.Passwords.Argon2id.Time = 6
	next.Passwords.MaxConcurrentHashes = 4
	if got := tenancyChanges(plain, &next); !slices.Equal(got, []string{"passwords.argon2id", "passwords.max_concurrent_hashes"}) {
		t.Fatalf("changes %v", got)
	}
}

// TestOpenDirectoryPasswordPolicy: passwords.policy is the tenants'
// default password policy and passwords.breach the breached-password
// check it applies, its file held open until the storage closes; a
// reload that changes either says it applies on restart.
func TestOpenDirectoryPasswordPolicy(t *testing.T) {
	dir := t.TempDir()
	sum := sha1.Sum([]byte("leaked passphrase"))
	file := filepath.Join(dir, "pwned.txt")
	if err := os.WriteFile(file, []byte(strings.ToUpper(hex.EncodeToString(sum[:]))+":12\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := tenancyConfig(t, nil)
	ss, err := openSessionStorage(settings{dataDir: filepath.Join(dir, "d")}, plain, nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.close()
	for name, pw := range map[string]config.Passwords{
		"missing breach file": {Breach: config.Breach{File: filepath.Join(dir, "none.txt")}},
		"bad policy":          {Breach: config.Breach{File: file}, Policy: config.Policy{History: 99}},
	} {
		if err := ss.openDirectory(false, time.Now, pw); err == nil || ss.directory != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	pw := config.Passwords{Policy: config.Policy{MinLength: 12, History: 2}, Breach: config.Breach{File: file}}
	if err := ss.openDirectory(false, time.Now, pw); err != nil {
		t.Fatal(err)
	}
	d := ss.directory
	if tp, err := d.Passwords.Policy(tenant.Default); err != nil || tp.Own || tp.Policy != pw.Policy.Policy().Resolved() {
		t.Fatalf("policy %+v, %v", tp, err)
	}
	if _, err := d.Users.CreateUser(tenant.Default, directory.User{ID: "u1", Username: "alice"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for pw, want := range map[string]string{
		"too short":         password.ReasonTooShort,
		"leaked passphrase": password.ReasonBreached,
	} {
		var pe *password.PolicyError
		if _, err := d.Passwords.Change(ctx, tenant.Default, "u1", pw); !errors.As(err, &pe) || pe.Reason != want {
			t.Errorf("%q: %v, want %s", pw, err, want)
		}
	}
	if ch, err := d.Passwords.Change(ctx, tenant.Default, "u1", "a long enough passphrase"); err != nil || !ch.Breach.Checked {
		t.Fatalf("clean password: %+v %v", ch, err)
	}

	next := *plain
	next.Passwords.Policy.History = 3
	next.Passwords.Breach.URL = "https://ranges.example.com/range/"
	if got := tenancyChanges(plain, &next); !slices.Equal(got, []string{"passwords.policy", "passwords.breach"}) {
		t.Fatalf("changes %v", got)
	}
}
