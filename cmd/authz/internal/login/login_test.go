package login

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/devlogin"
	"github.com/laiwf94/authz/internal/authn/fakeidp"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t      *testing.T
	idp    *fakeidp.IdP
	srv    *httptest.Server
	clk    *clock
	ca     string
	dir    string
	vars   map[string]string
	d      deps
	opened []string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, clk: &clock{t: time.Now()}, dir: t.TempDir()}
	e.srv = httptest.NewUnstartedServer(nil)
	idp, err := fakeidp.New(fakeidp.Config{Issuer: "https://" + e.srv.Listener.Addr().String(), Now: e.clk.Now, Clients: []fakeidp.Client{
		{ID: "authz-cli", RedirectURIs: []string{"http://127.0.0.1/callback"}},
		{ID: "conf", Secret: "conf-secret", RedirectURIs: []string{"http://127.0.0.1/callback"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	e.idp = idp
	e.srv.Config.Handler = idp
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	e.ca = filepath.Join(e.dir, "ca.pem")
	os.WriteFile(e.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.srv.Certificate().Raw}), 0o600)
	e.vars = map[string]string{"AUTHZ_LOGIN_DIR": filepath.Join(e.dir, "logins"), "DISPLAY": ":0", "HOME": e.dir}
	e.d = deps{goos: "linux", lookPath: func(string) (string, error) { return "", errors.New("none") },
		run: func(context.Context, []byte, string, ...string) ([]byte, int, error) {
			t.Error("no keychain tool should run")
			return nil, 1, nil
		},
		open: func(_, u string) error { e.opened = append(e.opened, u); return e.browse(u, "alice", "alice-pass") },
		now:  e.clk.Now,
		sleep: func(_ context.Context, d time.Duration) error {
			e.approve("dave")
			e.clk.Add(d)
			return nil
		}}
	return e
}

func (e *env) getenv(k string) string { return e.vars[k] }

// browse signs in at the authorization URL and follows the redirect to
// the loopback listener, as the person in the browser does.
func (e *env) browse(authURL, user, pass string) error {
	u, _ := url.Parse(authURL)
	form := u.Query()
	form.Set("username", user)
	form.Set("password", pass)
	c := e.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.PostForm(e.idp.Issuer()+"/authorize", form)
	if err != nil {
		return err
	}
	resp.Body.Close()
	cb, err := http.Get(resp.Header.Get("Location"))
	if err != nil {
		return err
	}
	cb.Body.Close()
	return nil
}

// approve answers every open device request as carol would.
func (e *env) approve(string) {
	for _, code := range e.idp.DevicePolls() {
		resp, err := e.srv.Client().PostForm(e.idp.Issuer()+"/device", url.Values{"user_code": {code}, "username": {"carol"},
			"password": {"carol-pass"}, "action": {"approve"}})
		if err != nil {
			e.t.Error(err)
			return
		}
		resp.Body.Close()
	}
}

func (e *env) run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, e.getenv, &stdout, &stderr, e.d)
	return code, stdout.String(), stderr.String()
}

func (e *env) login(extra ...string) (int, string) {
	args := append([]string{"-issuer", e.idp.Issuer(), "-client-id", "authz-cli", "-ca-file", e.ca}, extra...)
	code, _, stderr := e.run(args...)
	return code, stderr
}

func (e *env) stored(profile string) *devlogin.Token {
	e.t.Helper()
	tok, err := devlogin.FileStore{Dir: e.vars["AUTHZ_LOGIN_DIR"]}.Load(profile)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func TestLoopbackLoginTokenStatusLogout(t *testing.T) {
	e := newEnv(t)
	code, stderr := e.login()
	if code != OK || !strings.Contains(stderr, "Logged in to "+e.idp.Issuer()+" as alice (alice@example.org) (profile default)") ||
		!strings.Contains(stderr, "redirect_uri=http%3A%2F%2F127.0.0.1%3A") || len(e.opened) != 1 {
		t.Fatalf("login: %d %s", code, stderr)
	}
	tok := e.stored("default")
	if tok.Subject != "alice" || tok.CAFile != e.ca || tok.ClientID != "authz-cli" || tok.RefreshToken == "" {
		t.Fatalf("stored login: %s", tok.Subject)
	}
	info, _ := os.Stat(filepath.Join(e.vars["AUTHZ_LOGIN_DIR"], "default.json"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}

	// token prints the access token as it is while it is good.
	code, out, _ := e.run("token")
	if code != OK || out != tok.AccessToken+"\n" {
		t.Fatalf("token: %d", code)
	}
	code, out, _ = e.run("status")
	for _, want := range []string{"profile:  default", "subject:  alice (alice@example.org)", "client:   authz-cli",
		"renews:   yes", "store:    file " + e.vars["AUTHZ_LOGIN_DIR"], "(in 5m0s)"} {
		if code != OK || !strings.Contains(out, want) {
			t.Fatalf("status lacks %q: %s", want, out)
		}
	}

	// Within -min-valid of expiry it is renewed first, and kept.
	e.clk.Add(4*time.Minute + 30*time.Second)
	code, out, _ = e.run("token")
	renewed := e.stored("default")
	if code != OK || out == tok.AccessToken+"\n" || out != renewed.AccessToken+"\n" || renewed.RefreshToken == tok.RefreshToken {
		t.Fatalf("renewal: %d", code)
	}
	if !e.idp.AccessTokenActive(renewed.AccessToken) {
		t.Fatal("renewed token is not active")
	}
	// -min-valid 0 takes it as it is.
	e.clk.Add(4 * time.Minute)
	if code, out, _ := e.run("token", "-min-valid", "0"); code != OK || out != renewed.AccessToken+"\n" {
		t.Fatal("-min-valid 0")
	}
	e.clk.Add(2 * time.Minute)
	if _, out, _ := e.run("status"); !strings.Contains(out, "(expired)") {
		t.Fatalf("expired status: %s", out)
	}

	// logout revokes both tokens and forgets the login.
	before := e.idp.Revocations()
	code, _, stderr = e.run("logout")
	if code != OK || e.idp.Revocations()-before != 2 || !strings.Contains(stderr, "revoked and forgotten") {
		t.Fatalf("logout: %d %d %s", code, e.idp.Revocations()-before, stderr)
	}
	if len(e.idp.RefreshTokens("alice")) != 0 {
		t.Fatal("refresh token outlived logout")
	}
	for _, cmd := range []string{"token", "status", "logout"} {
		if code, _, stderr := e.run(cmd); code != NotLoggedIn || !strings.Contains(stderr, "not logged in") {
			t.Errorf("%s after logout: %d %s", cmd, code, stderr)
		}
	}
}

func TestDeviceLoginOverSSH(t *testing.T) {
	e := newEnv(t)
	e.vars["SSH_CONNECTION"] = "10.0.0.1 22 10.0.0.2 50000"
	code, stderr := e.login("-profile", "remote", "-resource", "https://api.example/")
	if code != OK || len(e.opened) != 0 || !strings.Contains(stderr, "and enter the code") || !strings.Contains(stderr, "as carol") ||
		!strings.Contains(stderr, "The code expires in 10m0s") {
		t.Fatalf("device login: %d %s", code, stderr)
	}
	if tok := e.stored("remote"); tok.Subject != "carol" || len(tok.Resources) != 1 {
		t.Fatalf("stored: %+v", tok.Resources)
	}
	// AUTHZ_PROFILE picks the profile.
	e.vars["AUTHZ_PROFILE"] = "remote"
	if code, out, _ := e.run("status"); code != OK || !strings.Contains(out, "subject:  carol") {
		t.Fatalf("status by AUTHZ_PROFILE: %s", out)
	}
}

func TestConfidentialClientAndEnvironment(t *testing.T) {
	e := newEnv(t)
	e.vars["AUTHZ_LOGIN_ISSUER"] = e.idp.Issuer()
	e.vars["AUTHZ_LOGIN_CLIENT_ID"] = "conf"
	e.vars["CONF_SECRET"] = "conf-secret"
	rel, _ := filepath.Rel(mustGetwd(t), e.ca)
	code, _, stderr := e.run("-client-secret-env", "CONF_SECRET", "-ca-file", rel, "-flow", "loopback")
	if code != OK {
		t.Fatalf("login: %s", stderr)
	}
	tok := e.stored("default")
	if tok.ClientSecretEnv != "CONF_SECRET" || tok.CAFile != e.ca {
		t.Fatalf("stored %q %q", tok.ClientSecretEnv, tok.CAFile)
	}
	raw, _ := os.ReadFile(filepath.Join(e.vars["AUTHZ_LOGIN_DIR"], "default.json"))
	if bytes.Contains(raw, []byte("conf-secret")) {
		t.Fatal("the client secret was stored")
	}
	// Renewal reads the secret again; without it, it fails.
	e.clk.Add(5 * time.Minute)
	delete(e.vars, "CONF_SECRET")
	if code, _, stderr := e.run("token"); code != Failed || !strings.Contains(stderr, "CONF_SECRET is empty") {
		t.Fatalf("missing secret: %d %s", code, stderr)
	}
	e.vars["CONF_SECRET"] = "conf-secret"
	if code, _, _ := e.run("token"); code != OK {
		t.Fatal("renewal with the secret")
	}
	// Logout reports a revocation it could not make, and still forgets.
	delete(e.vars, "CONF_SECRET")
	if code, _, stderr := e.run("logout"); code != Failed || !strings.Contains(stderr, "not revoked") {
		t.Fatalf("logout without the secret: %d %s", code, stderr)
	}
	if code, _, _ := e.run("status"); code != NotLoggedIn {
		t.Fatal("login kept after a failed revocation")
	}
}

func mustGetwd(t *testing.T) string {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

func TestRefreshRefusedAndRace(t *testing.T) {
	e := newEnv(t)
	if code, stderr := e.login(); code != OK {
		t.Fatal(stderr)
	}
	first := e.stored("default")
	e.clk.Add(5 * time.Minute)

	// Another "authz login token" renewed first: the refresh token this
	// one read was rotated away, and the login that one stored is used.
	store := devlogin.FileStore{Dir: e.vars["AUTHZ_LOGIN_DIR"]}
	if code, _, _ := e.run("token"); code != OK {
		t.Fatal("first renewal")
	}
	winner := e.stored("default")
	store.Save("default", first) // this process read the old login
	var stdout, stderr bytes.Buffer
	code := doToken(context.Background(), "default", time.Minute, raceStore{FileStore: store, next: winner}, e.getenv, &stdout, &stderr, e.d)
	if code != OK || stdout.String() != winner.AccessToken+"\n" {
		t.Fatalf("race: %d %s", code, stderr.String())
	}

	// The provider ended the login: exit 3, run authz login again.
	e.idp.EndSessions("alice")
	e.clk.Add(10 * time.Minute)
	if code, _, stderr := e.run("token"); code != NotLoggedIn || !strings.Contains(stderr, "run authz login again") {
		t.Fatalf("ended login: %d %s", code, stderr)
	}
	// The provider is down: exit 1.
	e.idp.SetTokenEndpointDown(true)
	if code, _, stderr := e.run("token"); code != Failed || !strings.Contains(stderr, "renewing") {
		t.Fatalf("outage: %d %s", code, stderr)
	}
	e.idp.SetTokenEndpointDown(false)
	// A login without a refresh token can't renew.
	noRefresh := e.stored("default")
	noRefresh.RefreshToken = ""
	store.Save("default", noRefresh)
	if code, _, stderr := e.run("token"); code != Failed || !strings.Contains(stderr, "no refresh token") {
		t.Fatalf("no refresh token: %d %s", code, stderr)
	}
	if _, out, _ := e.run("status"); !strings.Contains(out, "renews:   no") {
		t.Fatal(out)
	}
	// A provider that has gone away.
	gone := e.stored("default")
	gone.Issuer = "https://127.0.0.1:1"
	store.Save("default", gone)
	if code, _, _ := e.run("token"); code != Failed {
		t.Fatal("unreachable provider")
	}
	if code, _, stderr := e.run("logout"); code != Failed || !strings.Contains(stderr, "not revoked") {
		t.Fatalf("logout from an unreachable provider: %s", stderr)
	}
}

// raceStore returns the login another process saved on the second load,
// as a store shared by two "authz login token" runs does.
type raceStore struct {
	devlogin.FileStore
	next *devlogin.Token
}

func (s raceStore) Load(profile string) (*devlogin.Token, error) {
	t, err := s.FileStore.Load(profile)
	if err != nil {
		return nil, err
	}
	if t.RefreshToken != s.next.RefreshToken {
		// After this load, the other process's login is what is stored.
		s.FileStore.Save(profile, s.next)
	}
	return t, nil
}

func TestKeychainStore(t *testing.T) {
	e := newEnv(t)
	items := map[string]string{}
	var calls []string
	e.d.lookPath = func(n string) (string, error) {
		if n == "secret-tool" {
			return "/usr/bin/secret-tool", nil
		}
		return "", errors.New("none")
	}
	e.d.run = func(_ context.Context, stdin []byte, name string, args ...string) ([]byte, int, error) {
		calls = append(calls, name+" "+args[0])
		switch args[0] {
		case "store":
			items[args[len(args)-1]] = string(stdin)
		case "lookup":
			v, ok := items[args[len(args)-1]]
			if !ok {
				return nil, 1, nil
			}
			return []byte(v), 0, nil
		case "clear":
			delete(items, args[len(args)-1])
		}
		return nil, 0, nil
	}
	e.vars["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/run/bus"
	if code, stderr := e.login(); code != OK {
		t.Fatal(stderr)
	}
	if len(items) != 1 || items["default"] == "" {
		t.Fatalf("keychain items: %v", calls)
	}
	if _, err := os.Stat(filepath.Join(e.vars["AUTHZ_LOGIN_DIR"], "default.json")); err == nil {
		t.Fatal("a login in the keychain was also written to the file")
	}
	if code, out, _ := e.run("status"); code != OK || !strings.Contains(out, "store:    Secret Service keyring") {
		t.Fatalf("status: %s", out)
	}
	if code, out, _ := e.run("token", "-store", "keychain"); code != OK || out == "" {
		t.Fatal("token from the keychain")
	}
	if code, _, _ := e.run("token", "-store", "file"); code != NotLoggedIn {
		t.Fatal("the file store has no login")
	}
	if code, _, _ := e.run("logout"); code != OK || len(items) != 0 {
		t.Fatal("logout left the keychain item")
	}

	// A keychain that refuses: the file takes the login, and says so.
	e.d.run = func(context.Context, []byte, string, ...string) ([]byte, int, error) { return nil, 1, nil }
	code, stderr := e.login()
	if code != OK || !strings.Contains(stderr, "the keychain did not take the login") {
		t.Fatalf("fallback: %d %s", code, stderr)
	}
	e.stored("default")
	// -store keychain does not fall back.
	if code, stderr := e.login("-store", "keychain"); code != Failed || !strings.Contains(stderr, "keeping the login") {
		t.Fatalf("keychain only: %d %s", code, stderr)
	}
}

func TestUsage(t *testing.T) {
	e := newEnv(t)
	cases := map[string][]string{
		"unknown command":  {"whoami"},
		"bad flag":         {"-nope"},
		"extra argument":   {"token", "extra"},
		"bad profile":      {"status", "-profile", "../x"},
		"bad store":        {"status", "-store", "cloud"},
		"no issuer":        {"-client-id", "x"},
		"no client":        {"-issuer", "https://idp.example"},
		"bad flow":         {"-issuer", e.idp.Issuer(), "-client-id", "authz-cli", "-ca-file", e.ca, "-flow", "carrier-pigeon"},
		"zero timeout":     {"-issuer", "https://idp.example", "-client-id", "x", "-timeout", "0"},
		"keychain missing": {"status", "-store", "keychain"},
	}
	for name, args := range cases {
		if code, _, stderr := e.run(args...); code != Usage || stderr == "" {
			t.Errorf("%s: %d %s", name, code, stderr)
		}
	}
	if code, _, stderr := e.run("-h"); code != OK || !strings.Contains(stderr, "authz login token") {
		t.Fatalf("help: %d", code)
	}
	if code, _, stderr := e.run("token", "-h"); code != OK || !strings.Contains(stderr, "-min-valid") {
		t.Fatalf("token help: %d", code)
	}
	// Failures before any sign-in: an unreadable CA file, a CA file with
	// no certificates, and a provider that is not there.
	empty := filepath.Join(e.dir, "empty.pem")
	os.WriteFile(empty, []byte("nothing"), 0o600)
	for name, args := range map[string][]string{
		"missing ca": {"-issuer", e.idp.Issuer(), "-client-id", "authz-cli", "-ca-file", filepath.Join(e.dir, "missing.pem")},
		"empty ca":   {"-issuer", e.idp.Issuer(), "-client-id", "authz-cli", "-ca-file", empty},
		"no idp":     {"-issuer", "https://127.0.0.1:1", "-client-id", "authz-cli"},
		"secret env": {"-issuer", e.idp.Issuer(), "-client-id", "conf", "-client-secret-env", "UNSET"},
	} {
		if code, _, stderr := e.run(args...); code != Failed || stderr == "" {
			t.Errorf("%s: %d %s", name, code, stderr)
		}
	}
	// The browser hands back a refusal.
	e.d.open = func(_, u string) error {
		pu, _ := url.Parse(u)
		q := pu.Query()
		cb, _ := http.Get(q.Get("redirect_uri") + "?state=" + q.Get("state") + "&error=access_denied")
		if cb != nil {
			io.Copy(io.Discard, cb.Body)
			cb.Body.Close()
		}
		return nil
	}
	if code, stderr := e.login(); code != Failed || !strings.Contains(stderr, "access_denied") {
		t.Fatalf("refused sign-in: %d %s", code, stderr)
	}
	// -no-browser with a display: the loopback flow without opening one.
	e.d.open = func(string, string) error { t.Error("browser opened with -no-browser"); return nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	o := loginOptions{issuer: e.idp.Issuer(), clientID: "authz-cli", caFile: e.ca, flow: "loopback", noBrowser: true, scope: "openid", timeout: time.Minute}
	if code := doLogin(ctx, o, "default", devlogin.FileStore{Dir: e.dir}, e.getenv, &stderr, e.d); code != Failed {
		t.Fatalf("cancelled loopback: %d %s", code, stderr.String())
	}
}

func TestSaveFailure(t *testing.T) {
	e := newEnv(t)
	blocker := filepath.Join(e.dir, "blocker")
	os.WriteFile(blocker, nil, 0o600)
	e.vars["AUTHZ_LOGIN_DIR"] = filepath.Join(blocker, "logins")
	if code, stderr := e.login("-store", "file"); code != Failed || !strings.Contains(stderr, "keeping the login") {
		t.Fatalf("unwritable store: %d %s", code, stderr)
	}
	if code, _, stderr := e.run("status", "-store", "file"); code != Failed || stderr == "" {
		t.Fatalf("unreadable store: %d", code)
	}
	// A renewal that can't be kept is an error, not a token.
	e = newEnv(t)
	e.login()
	dir := e.vars["AUTHZ_LOGIN_DIR"]
	e.clk.Add(5 * time.Minute)
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if os.Getuid() != 0 {
		if code, out, stderr := e.run("token"); code != Failed || out != "" || !strings.Contains(stderr, "keeping the renewed login") {
			t.Fatalf("unsaved renewal: %d %s", code, stderr)
		}
	}
	// A store that can't forget.
	os.Chmod(dir, 0o700)
	os.Chmod(dir, 0o500)
	if os.Getuid() != 0 {
		if code, _, stderr := e.run("logout"); code != Failed || !strings.Contains(stderr, "forgetting") {
			t.Fatalf("undeletable login: %d %s", code, stderr)
		}
	}
}

func TestChooseFlow(t *testing.T) {
	p := newEnv(t)
	hc, _ := httpClient(p.ca)
	both, err := devlogin.New(context.Background(), devlogin.Config{Issuer: p.idp.Issuer(), ClientID: "authz-cli", HTTPClient: hc})
	if err != nil {
		t.Fatal(err)
	}
	vars := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for name, c := range map[string]struct {
		flow      string
		noBrowser bool
		goos      string
		getenv    func(string) string
		want      string
	}{
		"desktop linux":  {"auto", false, "linux", vars("DISPLAY", ":0"), "loopback"},
		"wayland":        {"auto", false, "linux", vars("WAYLAND_DISPLAY", "wayland-0"), "loopback"},
		"no display":     {"auto", false, "linux", vars(), "device"},
		"macos":          {"auto", false, "darwin", vars(), "loopback"},
		"windows":        {"auto", false, "windows", vars(), "loopback"},
		"ssh":            {"auto", false, "darwin", vars("SSH_CONNECTION", "x"), "device"},
		"ssh tty":        {"auto", false, "darwin", vars("SSH_TTY", "/dev/pts/1"), "device"},
		"no browser":     {"auto", true, "darwin", vars(), "device"},
		"forced":         {"loopback", true, "linux", vars(), "loopback"},
		"forced device":  {"device", false, "darwin", vars(), "device"},
		"unknown flow":   {"x", false, "darwin", vars(), ""},
		"desktop + bsd":  {"auto", false, "freebsd", vars("DISPLAY", ":0"), "loopback"},
		"headless + bsd": {"auto", false, "openbsd", vars(), "device"},
	} {
		got, err := chooseFlow(c.flow, c.noBrowser, c.goos, c.getenv, both)
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

func TestConfigDir(t *testing.T) {
	vars := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for name, c := range map[string]struct {
		goos   string
		getenv func(string) string
		want   string
	}{
		"xdg":          {"linux", vars("XDG_CONFIG_HOME", "/x", "HOME", "/h"), "/x"},
		"relative xdg": {"linux", vars("XDG_CONFIG_HOME", "rel", "HOME", "/h"), "/h/.config"},
		"home":         {"linux", vars("HOME", "/h"), "/h/.config"},
		"macos":        {"darwin", vars("HOME", "/Users/d"), "/Users/d/Library/Application Support"},
		"windows":      {"windows", vars("AppData", `C:\Users\d\AppData\Roaming`), `C:\Users\d\AppData\Roaming`},
		"nothing":      {"linux", vars(), ""},
		"macos none":   {"darwin", vars(), ""},
	} {
		got, err := configDir(c.goos, c.getenv)
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	// Without AUTHZ_LOGIN_DIR the file store is under the config dir.
	e := newEnv(t)
	delete(e.vars, "AUTHZ_LOGIN_DIR")
	e.vars["XDG_CONFIG_HOME"] = filepath.Join(e.dir, "cfg")
	if code, _ := e.login(); code != OK {
		t.Fatal("login")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "cfg", "authz", "logins", "default.json")); err != nil {
		t.Fatal(err)
	}
	delete(e.vars, "XDG_CONFIG_HOME")
	delete(e.vars, "HOME")
	if code, _, stderr := e.run("status"); code != Usage || !strings.Contains(stderr, "AUTHZ_LOGIN_DIR") {
		t.Fatalf("no config dir: %d %s", code, stderr)
	}
}

func TestRunHelp(t *testing.T) {
	var stderr bytes.Buffer
	if code := Run(context.Background(), []string{"-h"}, func(string) string { return "" }, nil, io.Discard, &stderr); code != OK ||
		!strings.Contains(stderr.String(), "usage: authz login") {
		t.Fatalf("help: %d", code)
	}
}

// openBrowser runs the platform's opener with the URL as one argument and
// no shell: stand-in openers on PATH record what they were given.
func TestOpenBrowser(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"open", "xdg-open", "rundll32"} {
		script := "#!/bin/sh\nprintf '%s|' \"$@\" > \"$0.args\"\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	u := "https://idp.example/authorize?a=1&b=$(touch pwned);c"
	want := map[string]string{"darwin": "open", "linux": "xdg-open", "windows": "rundll32"}
	for goos := range want {
		if err := openBrowser(goos, u); err != nil {
			t.Fatal(err)
		}
	}
	for goos, name := range want {
		expect := u + "|"
		if goos == "windows" {
			expect = "url.dll,FileProtocolHandler|" + expect
		}
		var got string
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			b, _ := os.ReadFile(filepath.Join(dir, name+".args"))
			if got = string(b); got == expect {
				break
			}
		}
		if got != expect {
			t.Errorf("%s ran %s with %q, want %q", goos, name, got, expect)
		}
	}
	if _, err := os.Stat("pwned"); err == nil {
		os.Remove("pwned")
		t.Fatal("the URL went through a shell")
	}
	t.Setenv("PATH", t.TempDir())
	if err := openBrowser("linux", u); err == nil {
		t.Fatal("missing opener")
	}
}

func TestStatusShapes(t *testing.T) {
	e := newEnv(t)
	store := devlogin.FileStore{Dir: e.vars["AUTHZ_LOGIN_DIR"]}
	store.Save("bare", &devlogin.Token{Issuer: "https://idp.example", ClientID: "c", AccessToken: "a", Subject: "s", Scope: "openid api"})
	code, out, _ := e.run("status", "-profile", "bare", "-store", "file")
	for _, want := range []string{"subject:  s\n", "scope:    openid api", "expires:  not stated", "renews:   no"} {
		if code != OK || !strings.Contains(out, want) {
			t.Fatalf("status lacks %q: %s", want, out)
		}
	}
	// A token without expiry is printed as it is.
	if code, out, _ := e.run("token", "-profile", "bare"); code != OK || out != "a\n" {
		t.Fatalf("token: %d %q", code, out)
	}
}
