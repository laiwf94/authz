package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/lockout"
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
	if err := ss.openDirectory(false, time.Now); err != nil || ss.directory != nil {
		t.Fatalf("session log: %+v %v", ss.directory, err)
	}
	ss.close()

	st := settings{dataDir: filepath.Join(dir, "d")}
	ss, err = openSessionStorage(st, plain, nil, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.openDirectory(true, time.Now); err != nil || ss.directory != nil {
		t.Fatalf("follower: %+v %v", ss.directory, err)
	}
	if err := ss.openDirectory(false, time.Now); err != nil || ss.directory == nil {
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
	if err := ss.openDirectory(false, time.Now); err != nil {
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
