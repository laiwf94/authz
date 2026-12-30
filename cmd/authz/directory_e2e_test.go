package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// TestDirectoryEndToEnd runs the user directory through the built binary
// (#94): "authz gateway" with a data directory and a password provider,
// users and nested groups made through the admin API, one with a
// password and one with a bcrypt hash brought from another system,
// both signing in on the hosted page and passing forward-auth with the
// groups they were given. The imported hash is replaced by argon2id at
// its first sign-in; users, groups and the new hash survive a restart;
// and new argon2id parameters in the configuration move a user's hash to
// them at the next sign-in.
func TestDirectoryEndToEnd(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gateway.json")
	breachFile := filepath.Join(dir, "pwned.txt")
	leaked := sha1.Sum([]byte("correct horse battery staple"))
	if err := os.WriteFile(breachFile, []byte(strings.ToUpper(hex.EncodeToString(leaked[:]))+":3730471\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeCfg := func(passes int) {
		t.Helper()
		cfg := map[string]any{
			"public_url": tnPublic,
			// The cheapest parameters the gateway accepts, so the test
			// hashes quickly; the defaults are tuned to 250 ms.
			// The password policy every password set is held to, with a
			// local breached-password file.
			"passwords": map[string]any{"argon2id": map[string]any{"time": passes, "memory_kib": 7168, "threads": 1},
				"policy": map[string]any{"min_length": 12, "history": 2}, "breach": map[string]any{"file": breachFile}},
			"providers": []any{map[string]any{"id": "local", "type": "password", "display_name": "Example"}},
			"apps": []any{map[string]any{"id": "wiki", "hosts": []string{"wiki.example.com"}, "providers": []string{"local"},
				"allow": map[string]any{"groups": []string{"eng"}}}},
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg(5)
	check := exec.Command(os.Args[0], "-test.run=^$")
	check.Env = append(os.Environ(), "AUTHZ_TEST_MAIN_ARGS=gateway check "+cfgPath)
	if out, err := check.CombinedOutput(); err != nil || !strings.Contains(string(out), ": ok, 1 provider and 1 app") {
		t.Fatalf("gateway check: %v\n%s", err, out)
	}

	var (
		gw            *exec.Cmd
		public, admin string
		logMu         sync.Mutex
		logged        []map[string]any
	)
	start := func() {
		t.Helper()
		var logs <-chan map[string]any
		gw, logs = startChild(t, "authz", "gateway", false, "WICKET_CONFIG="+cfgPath,
			"WICKET_COOKIE_KEYS="+gatewayCookieKey, "WICKET_ADDR=127.0.0.1:0", "WICKET_ADMIN_ADDR=127.0.0.1:0",
			"WICKET_DATA_DIR="+filepath.Join(dir, "data"), "WICKET_SIGNING_KEYS=", "WICKET_ADMIN_TOKEN="+tnAdminToken)
		l := waitLog(t, logs, "msg", "listening")
		public, admin = l["addr"].(string), l["admin_addr"].(string)
		go func() {
			for m := range logs {
				logMu.Lock()
				logged = append(logged, m)
				logMu.Unlock()
			}
		}()
	}
	stop := func() {
		t.Helper()
		if err := gw.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := waitExit(t, gw); err != nil {
			t.Fatalf("gateway exited with %v, want a clean exit 0", err)
		}
	}
	// logs waits for a log line with every one of fields.
	logs := func(fields map[string]any) map[string]any {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			logMu.Lock()
		next:
			for _, m := range logged {
				for k, v := range fields {
					if m[k] != v {
						continue next
					}
				}
				logMu.Unlock()
				return m
			}
			logMu.Unlock()
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("no log line with %v", fields)
		return nil
	}
	api := func(method, path, body string, want int) map[string]any {
		t.Helper()
		code, out := tnAdmin(t, admin, method, "/admin/tenants/default"+path, body)
		if code != want {
			t.Fatalf("%s %s: %d %v, want %d", method, path, code, out, want)
		}
		return out
	}
	// signIn fills in the hosted form at a new browser and returns the
	// status of the post and the browser's cookies.
	signIn := func(user, password string) (int, string) {
		t.Helper()
		b := &tnBrowser{t: t, gateway: public, idp: http.DefaultClient, cookies: map[string]string{}}
		resp, body := b.get(tnPublic + "/login?app=wiki&rd=" + "https://wiki.example.com/")
		// runForm reads the action of a form that starts <form method=.
		action, form := runForm(strings.Replace(body, `<form class="login" method="post"`, `<form method="post"`, 1))
		if resp.StatusCode != http.StatusOK || action != tnPublic+"/login/password/local" || form.Get("state") == "" {
			t.Fatalf("sign-in page: %d %q %v\n%.500s", resp.StatusCode, action, form, body)
		}
		form.Set("username", user)
		form.Set("password", password)
		resp, _ = b.do("POST", action, form)
		var parts []string
		for k, v := range b.cookies {
			parts = append(parts, k+"="+v)
		}
		return resp.StatusCode, strings.Join(parts, "; ")
	}
	// passes signs user in and checks forward-auth lets them into the
	// wiki as id.
	passes := func(user, password, id string) {
		t.Helper()
		code, cookie := signIn(user, password)
		if code != http.StatusSeeOther {
			t.Fatalf("%s: sign-in answered %d", user, code)
		}
		if code, who := tnAuth(t, public, tnPublic, "/", cookie); code != http.StatusOK || who != id {
			t.Fatalf("%s at the wiki: %d as %q, want 200 as %s", user, code, who, id)
		}
	}
	password := func(id string) map[string]any {
		t.Helper()
		p, _ := api("GET", "/users/"+id, "", http.StatusOK)["password"].(map[string]any)
		return p
	}

	start()

	// eng holds devs; alice is in devs, bob in eng directly; mallory in
	// neither.
	api("POST", "/groups", `{"id":"eng","display_name":"Engineering"}`, http.StatusCreated)
	api("POST", "/groups", `{"id":"devs"}`, http.StatusCreated)
	api("PUT", "/groups/eng/members/group/devs", "", http.StatusNoContent)
	api("POST", "/users", `{"id":"u-alice","username":"alice","email":"alice@example.com","email_verified":true,"password":"alice's passphrase"}`, http.StatusCreated)
	hash, err := bcrypt.GenerateFromPassword([]byte("bob's old passphrase"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	out := api("POST", "/users", `{"id":"u-bob","username":"bob","password_hash":"`+string(hash)+`"}`, http.StatusCreated)
	if p, _ := out["password"].(map[string]any); p["algorithm"] != "bcrypt" || p["imported"] != true || p["current"] != false {
		t.Fatalf("bob's imported hash: %v", out)
	}
	api("POST", "/users", `{"id":"u-mallory","username":"mallory","password":"mallory's passphrase"}`, http.StatusCreated)
	api("PUT", "/groups/devs/members/user/u-alice", "", http.StatusNoContent)
	api("PUT", "/groups/eng/members/user/u-bob", "", http.StatusNoContent)
	if g := api("GET", "/users/u-alice", "", http.StatusOK)["groups"]; len(g.([]any)) != 2 {
		t.Fatalf("alice's groups: %v", g)
	}
	logs(map[string]any{"event": "directory_written", "kind": "password", "op": "import", "algorithm": "bcrypt"})

	// The configuration's password policy holds every password the API
	// sets, each refusal saying why; a refused create leaves no user.
	for body, reason := range map[string]string{
		`{"id":"u-eve","username":"eve","password":"eleven char"}`:                               "password_too_short",
		`{"id":"u-eve","username":"eve.example.org","password":"EVE.EXAMPLE.ORG"}`:               "password_matches_user",
		`{"id":"u-eve","username":"eve","password":"correct horse battery staple"}`:              "password_breached",
		`{"id":"u-eve","username":"eve","email":"eve@example.com","password":"Eve@Example.com"}`: "password_matches_user",
	} {
		if out := api("POST", "/users", body, http.StatusBadRequest); dirField(out, "error", "code") != reason {
			t.Fatalf("create %s: %v, want %s", body, out, reason)
		}
		logs(map[string]any{"event": "directory_request_rejected", "reason": reason})
	}
	api("GET", "/users/u-eve", "", http.StatusNotFound)
	if out := api("PUT", "/users/u-alice/password", `{"password":"alice's passphrase"}`, http.StatusBadRequest); dirField(out, "error", "code") != "password_reused" {
		t.Fatalf("alice's current password again: %v", out)
	}
	// A tenant's own policy replaces the configuration's, and survives a
	// restart.
	if out := api("PUT", "/password-policy", `{"min_length":20}`, http.StatusOK); dirField(out, "source") != "tenant" {
		t.Fatalf("tenant policy: %v", out)
	}
	if out := api("PUT", "/users/u-mallory/password", `{"password":"mallory passphrase!"}`, http.StatusBadRequest); dirField(out, "error", "code") != "password_too_short" {
		t.Fatalf("20 characters for mallory: %v", out)
	}

	// alice signs in with her address, through devs into eng.
	passes("alice@example.com", "alice's passphrase", "u-alice")
	// A wrong password, and a user outside eng, are kept out.
	if code, _ := signIn("alice", "not alice's passphrase"); code != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", code)
	}
	logs(map[string]any{"event": "login_failed", "reason": "bad_credentials"})
	code, cookie := signIn("mallory", "mallory's passphrase")
	if code != http.StatusSeeOther {
		t.Fatalf("mallory: %d", code)
	}
	if code, _ := tnAuth(t, public, tnPublic, "/", cookie); code != http.StatusForbidden {
		t.Fatalf("mallory at the wiki: %d, want 403", code)
	}

	// bob's bcrypt hash checks, and is replaced at once.
	passes("bob", "bob's old passphrase", "u-bob")
	logs(map[string]any{"msg": "password rehashed with the tenant's parameters", "user": "u-bob"})
	if p := password("u-bob"); p["algorithm"] != "argon2id" || p["imported"] != false || p["current"] != true {
		t.Fatalf("bob after his first sign-in: %v", p)
	}

	// Everything survives a restart, and bob's hash is no longer bcrypt.
	stop()
	start()
	if p := password("u-bob"); p["algorithm"] != "argon2id" || p["current"] != true {
		t.Fatalf("bob after a restart: %v", p)
	}
	if out := api("GET", "/password-policy", "", http.StatusOK); dirField(out, "policy", "min_length") != 20.0 {
		t.Fatalf("tenant policy after a restart: %v", out)
	}
	api("DELETE", "/password-policy", "", http.StatusOK)
	api("PUT", "/users/u-mallory/password", `{"password":"mallory's new passphrase"}`, http.StatusOK)
	passes("bob", "bob's old passphrase", "u-bob")
	passes("alice", "alice's passphrase", "u-alice")

	// Stronger parameters, which apply on restart: alice's hash is out
	// of date until she signs in.
	stop()
	writeCfg(6)
	start()
	if p := password("u-mallory"); p["algorithm"] != "argon2id" || p["current"] != false {
		t.Fatalf("mallory under new parameters: %v", p)
	}
	passes("alice", "alice's passphrase", "u-alice")
	if p := password("u-alice"); p["current"] != true {
		t.Fatalf("alice after signing in under new parameters: %v", p)
	}

	// Deleted, bob can no longer sign in.
	api("DELETE", "/users/u-bob", "", http.StatusNoContent)
	if code, _ := signIn("bob", "bob's old passphrase"); code != http.StatusUnauthorized {
		t.Fatalf("deleted bob: %d", code)
	}
	stop()

	logMu.Lock()
	defer logMu.Unlock()
	for _, m := range logged {
		b, _ := json.Marshal(m)
		for _, secret := range []string{"alice's passphrase", "bob's old passphrase", string(hash), "correct horse battery staple", "eleven char"} {
			if strings.Contains(string(b), secret) {
				t.Fatalf("the log holds a password or hash: %s", b)
			}
		}
	}
}

// dirField is the member of an admin API answer at path.
func dirField(out map[string]any, path ...string) any {
	var v any = out
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	return v
}
