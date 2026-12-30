package config

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/password"
)

func withPasswords(section string) string {
	return strings.Replace(goodDoc, `"public_url": "https://auth.example.com",`,
		`"public_url": "https://auth.example.com", "passwords": `+section+`,`, 1)
}

func pwnedLine(pw string, n int) string {
	sum := sha1.Sum([]byte(pw))
	return fmt.Sprintf("%s:%d\n", strings.ToUpper(hex.EncodeToString(sum[:])), n)
}

// TestPasswordsBreachOffByDefault: without the section, or with one that
// names no source, nothing is checked.
func TestPasswordsBreachOffByDefault(t *testing.T) {
	r := Check([]byte(goodDoc), getenvSecret)
	expect(t, r.Problems)
	b := r.Config.Passwords.Breach
	if b.Enabled() {
		t.Fatal("breach check enabled without a section")
	}
	ck, closer, err := b.Open(nil)
	if err != nil || ck != nil || ck.Enabled() {
		t.Fatalf("Open without a source: %v %v", ck, err)
	}
	if res, err := ck.Check(context.Background(), "password"); err != nil || res.Checked {
		t.Fatalf("off check: %+v %v", res, err)
	}
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}

	r = Check([]byte(withPasswords(`{"breach": {"min_count": 5}}`)), getenvSecret)
	expect(t, r.Problems, want{"$.passwords.breach", SeverityWarning, "breached passwords are not checked"})
	if r.Config.Passwords.Breach.Enabled() {
		t.Fatal("enabled without a source")
	}
}

func TestPasswordsBreachSection(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pwned.txt")
	// A hash file is in hash order.
	lines := []string{pwnedLine("password", 52), pwnedLine("hunter2", 3)}
	if lines[0] > lines[1] {
		lines[0], lines[1] = lines[1], lines[0]
	}
	if err := os.WriteFile(file, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	ranges := filepath.Join(dir, "ranges")
	if err := os.Mkdir(ranges, 0o700); err != nil {
		t.Fatal(err)
	}
	p, s := breach.Hash("password")
	if err := os.WriteFile(filepath.Join(ranges, p+".txt"), []byte(s+":52\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The fresh passphrase's range holds other hashes only.
	fp, _ := breach.Hash("a long and unusual passphrase")
	if err := os.WriteFile(filepath.Join(ranges, fp+".txt"), []byte(strings.Repeat("0", 35)+":7\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/range/"+p {
			fmt.Fprintf(w, "%s:52\r\n", s)
			return
		}
		fmt.Fprintf(w, "%s:0\r\n", strings.Repeat("0", 35))
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name, section string
		minRefused    bool // refuses "password" (seen 52 times)
	}{
		{"file", `{"breach": {"file": "` + file + `"}}`, true},
		{"dir", `{"breach": {"dir": "` + ranges + `", "min_count": 10, "timeout": "500ms"}}`, true},
		{"url", `{"breach": {"url": "` + srv.URL + `/range/", "on_error": "refuse"}}`, true},
		{"above the count", `{"breach": {"file": "` + file + `", "min_count": 100}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Check([]byte(withPasswords(tc.section)), getenvSecret)
			expect(t, r.Problems)
			b := r.Config.Passwords.Breach
			if !b.Enabled() {
				t.Fatal("not enabled")
			}
			ck, closer, err := b.Open(srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			defer closer.Close()
			_, err = ck.Check(context.Background(), "password")
			if got := errors.Is(err, breach.ErrBreached); got != tc.minRefused {
				t.Fatalf("password refused %v: %v", got, err)
			}
			if res, err := ck.Check(context.Background(), "a long and unusual passphrase"); err != nil || !res.Checked {
				t.Fatalf("fresh password: %+v %v", res, err)
			}
		})
	}

	// on_error decides what an unreadable source does.
	srv.Close()
	for onErr, refuse := range map[string]bool{"": false, "allow": false, "refuse": true} {
		b := Breach{URL: srv.URL + "/range/", OnError: onErr, Timeout: Duration(100e6)}
		ck, _, err := b.Open(srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		res, err := ck.Check(context.Background(), "password")
		if refuse != errors.Is(err, breach.ErrUnavailable) || (!refuse && !errors.Is(res.Err, breach.ErrUnavailable)) {
			t.Fatalf("on_error %q: %+v %v", onErr, res, err)
		}
	}

	// Sources that cannot be opened fail Open, not Check.
	for _, b := range []Breach{
		{File: filepath.Join(dir, "missing.txt")},
		{File: ranges},
		{Dir: filepath.Join(dir, "missing")},
		{URL: "http://insecure.example/range/"},
		{File: file, MinCount: -1},
	} {
		ck, closer, err := b.Open(nil)
		if err == nil || ck != nil || !strings.HasPrefix(err.Error(), "passwords.breach: ") {
			t.Errorf("Open(%+v) = %v, %v", b, ck, err)
		}
		if err := closer.Close(); err != nil {
			t.Errorf("closer of a failed Open: %v", err)
		}
	}
}

func TestPasswordsBreachInvalid(t *testing.T) {
	for _, tc := range []struct {
		section string
		wants   []want
	}{
		{`{"breach": {"file": "/a", "url": "https://x.example/range/"}}`,
			[]want{{"$.passwords.breach", SeverityError, "only one of file, dir and url"}}},
		{`{"breach": {"file": "/a", "dir": "/b", "url": "https://x.example/range/"}}`,
			[]want{{"$.passwords.breach", SeverityError, "only one of file, dir and url"}}},
		{`{"breach": {"url": "http://x.example/range/"}}`,
			[]want{{"$.passwords.breach.url", SeverityError, "absolute https URL"}}},
		{`{"breach": {"url": "https://x.example/range"}}`,
			[]want{{"$.passwords.breach.url", SeverityError, `ends in "/"`}}},
		{`{"breach": {"url": "https://x.example/range/?k=1"}}`,
			[]want{{"$.passwords.breach.url", SeverityError, "without user info, query or fragment"}}},
		{`{"breach": {"file": "/a", "min_count": -1}}`,
			[]want{{"$.passwords.breach.min_count", SeverityError, "between 0 and 1000000"}}},
		{`{"breach": {"file": "/a", "min_count": 1000001}}`,
			[]want{{"$.passwords.breach.min_count", SeverityError, "between 0 and 1000000"}}},
		{`{"breach": {"file": "/a", "timeout": "31s"}}`,
			[]want{{"$.passwords.breach.timeout", SeverityError, "at most 30s"}}},
		{`{"breach": {"file": "/a", "timeout": "1ms"}}`,
			[]want{{"$.passwords.breach.timeout", SeverityError, "at least 10ms"}}},
		{`{"breach": {"file": "/a", "on_error": "ignore"}}`,
			[]want{{"$.passwords.breach.on_error", SeverityError, `must be "allow" or "refuse", not "ignore"`}}},
		{`{"breach": {"file": "/a", "minimum": 3}}`,
			[]want{{"$.passwords.breach.minimum", SeverityError, "unknown field"}}},
		{`{"breach": {"file": "/a", "min_count": "3"}}`,
			[]want{{"$.passwords.breach.min_count", SeverityError, "must be a whole number"}}},
		{`{"breaches": {}}`,
			[]want{{"$.passwords.breaches", SeverityError, `unknown field (did you mean "breach"?)`}}},
	} {
		t.Run(tc.section, func(t *testing.T) {
			r := Check([]byte(withPasswords(tc.section)), getenvSecret)
			expect(t, r.Problems, tc.wants...)
		})
	}
}

// passwordDoc has a password provider beside the OpenID Connect one.
func passwordDoc(provider string) string {
	return strings.Replace(strings.Replace(goodDoc,
		`"client_secret_env": "SECRET"}`, `"client_secret_env": "SECRET"},
    `+provider, 1),
		`"providers": ["corp"]`, `"providers": ["corp", "local"]`, 1)
}

func TestPasswordProvider(t *testing.T) {
	r := Check([]byte(passwordDoc(`{"id": "local", "type": "password", "display_name": "Example"}`)), getenvSecret)
	expect(t, r.Problems)
	if p := r.Config.Providers[1]; p.Type != ProviderPassword || p.DisplayName != "Example" {
		t.Fatalf("%+v", p)
	}
	r = Check([]byte(passwordDoc(`{"id": "local", "type": "password"}`)), getenvSecret)
	expect(t, r.Problems)
	if r.Config.Providers[1].DisplayName != "local" {
		t.Fatalf("display name defaults to the id: %q", r.Config.Providers[1].DisplayName)
	}
	// Every identity provider setting is refused, by its path.
	r = Check([]byte(passwordDoc(`{"id": "local", "type": "password", "issuer": "https://idp.example.com", "scopes": ["openid"],
      "idp_metadata_file": "m.xml", "sign_requests": true, "revalidate": {"interval": "5m"}, "idp_metadata_refresh": "1h"}`)), getenvSecret)
	const msg = "identity provider setting on a password provider"
	expect(t, r.Problems,
		want{"$.providers[1].issuer", SeverityError, msg},
		want{"$.providers[1].scopes", SeverityError, msg},
		want{"$.providers[1].idp_metadata_file", SeverityError, msg},
		want{"$.providers[1].sign_requests", SeverityError, msg},
		want{"$.providers[1].revalidate", SeverityError, msg},
		want{"$.providers[1].idp_metadata_refresh", SeverityError, msg})
	r = Check([]byte(passwordDoc(`{"id": "local", "type": "ldap"}`)), getenvSecret)
	expect(t, r.Problems, want{"$.providers[1].type", SeverityError, `or "password" for the directory's users`})
}

func TestPasswordsLockout(t *testing.T) {
	r := Check([]byte(goodDoc), getenvSecret)
	if p := r.Config.Passwords.Lockout.Policy(); p != (lockout.Policy{}) {
		t.Fatalf("lockout without a section: %+v", p)
	}
	r = Check([]byte(withPasswords(`{"lockout": {"user_failures": 5, "address_failures": 50, "window": "30m", "lock": "30s", "max_lock": "2h"}}`)), getenvSecret)
	expect(t, r.Problems)
	wantPolicy := lockout.Policy{UserFailures: 5, AddrFailures: 50, Window: 30 * time.Minute, BaseLock: 30 * time.Second, MaxLock: 2 * time.Hour}
	if p := r.Config.Passwords.Lockout.Policy(); p != wantPolicy {
		t.Fatalf("policy %+v, want %+v", p, wantPolicy)
	}
	for _, tc := range []struct{ section, path, msg string }{
		{`{"user_failures": 101}`, "user_failures", "between 1 and 100"},
		{`{"user_failures": -1}`, "user_failures", "between 1 and 100"},
		{`{"address_failures": 100001}`, "address_failures", "between 1 and 100000"},
		{`{"window": "10s"}`, "window", "between 1m0s and 168h0m0s"},
		{`{"window": "200h"}`, "window", "between 1m0s and 168h0m0s"},
		{`{"lock": "500ms"}`, "lock", "between 1s and 24h0m0s"},
		{`{"max_lock": "25h"}`, "max_lock", "between 1s and 24h0m0s"},
		{`{"lock": "2h", "max_lock": "1h"}`, "max_lock", "must be at least lock"},
		{`{"lock": "2h"}`, "max_lock", "must be at least lock"},
		{`{"max_lock": "30s"}`, "max_lock", "must be at least lock (1m0s by default)"},
	} {
		r := Check([]byte(withPasswords(`{"lockout": `+tc.section+`}`)), getenvSecret)
		expect(t, r.Problems, want{"$.passwords.lockout." + tc.path, SeverityError, tc.msg})
	}
}

func TestPasswordsArgon2id(t *testing.T) {
	r := Check([]byte(goodDoc), getenvSecret)
	if o := r.Config.Passwords.StoreOptions(); o != (password.Options{}) {
		t.Fatalf("store options without a section: %+v", o)
	}
	r = Check([]byte(withPasswords(`{"argon2id": {"time": 4, "memory_kib": 131072, "threads": 2}, "max_concurrent_hashes": 8}`)), getenvSecret)
	expect(t, r.Problems)
	wantOpts := password.Options{Defaults: password.Params{Time: 4, MemoryKiB: 128 * 1024, Threads: 2}, MaxConcurrent: 8}
	if o := r.Config.Passwords.StoreOptions(); o != wantOpts {
		t.Fatalf("store options %+v, want %+v", o, wantOpts)
	}
	for _, tc := range []struct{ section, path, msg string }{
		{`{"argon2id": {"time": 0, "memory_kib": 65536, "threads": 1}}`, "argon2id.time", "between 1 and 16"},
		{`{"argon2id": {"time": 17, "memory_kib": 65536, "threads": 1}}`, "argon2id.time", "between 1 and 16"},
		{`{"argon2id": {"time": 3, "memory_kib": 4096, "threads": 1}}`, "argon2id.memory_kib", "between 7168 and 1048576"},
		{`{"argon2id": {"time": 3, "memory_kib": 2097152, "threads": 1}}`, "argon2id.memory_kib", "between 7168 and 1048576"},
		{`{"argon2id": {"time": 3, "memory_kib": 65536}}`, "argon2id.threads", "set time, memory_kib and threads together"},
		{`{"argon2id": {"time": 3, "memory_kib": 65536, "threads": 17}}`, "argon2id.threads", "between 1 and 16"},
		{`{"argon2id": {"time": 1, "memory_kib": 19456, "threads": 1}}`, "argon2id.time", "at least 35840"},
		{`{"max_concurrent_hashes": -1}`, "max_concurrent_hashes", "between 0 and 1024"},
		{`{"max_concurrent_hashes": 1025}`, "max_concurrent_hashes", "between 0 and 1024"},
	} {
		r := Check([]byte(withPasswords(tc.section)), getenvSecret)
		expect(t, r.Problems, want{"$.passwords." + tc.path, SeverityError, tc.msg})
	}
}

func TestPasswordsPolicy(t *testing.T) {
	r := Check([]byte(goodDoc), getenvSecret)
	if p := r.Config.Passwords.StoreOptions().Policy; p != (password.Policy{}) {
		t.Fatalf("policy without a section: %+v", p)
	}
	r = Check([]byte(withPasswords(`{"policy": {"min_length": 15, "max_length": 64, "history": 5}}`)), getenvSecret)
	expect(t, r.Problems)
	if p := r.Config.Passwords.StoreOptions().Policy; p != (password.Policy{MinLength: 15, MaxLength: 64, History: 5}) {
		t.Fatalf("policy %+v", p)
	}
	if err := r.Config.Passwords.StoreOptions().Policy.Validate(); err != nil {
		t.Fatalf("a policy the configuration accepts fails password.Policy.Validate: %v", err)
	}
	for _, tc := range []struct{ section, path, msg string }{
		{`{"min_length": -1}`, "min_length", "between 1 and 256"},
		{`{"min_length": 257, "max_length": 256}`, "min_length", "between 1 and 256"},
		{`{"max_length": 32}`, "max_length", "between 64 and 256"},
		{`{"max_length": 300}`, "max_length", "between 64 and 256"},
		{`{"min_length": 129}`, "min_length", "must not be above max_length (128)"},
		{`{"min_length": 100, "max_length": 80}`, "min_length", "must not be above max_length (80)"},
		{`{"history": -1}`, "history", "between 0 and 24"},
		{`{"history": 25}`, "history", "between 0 and 24"},
	} {
		r := Check([]byte(withPasswords(`{"policy": `+tc.section+`}`)), getenvSecret)
		expect(t, r.Problems, want{"$.passwords.policy." + tc.path, SeverityError, tc.msg})
	}
}
