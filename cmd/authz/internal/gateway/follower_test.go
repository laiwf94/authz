package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/authn/session"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

const replKey = "replication-key-0123456789"

// seedDataDir signs users in to the default tenant of a gateway data
// directory, as a running leader would have, and returns their cookie
// secrets.
func seedDataDir(t *testing.T, dir string, users ...string) []string {
	t.Helper()
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceConfig, storage.SpaceMembers}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	st, err := session.Open(session.Options{Storage: ts, Scope: tenant.In(tenant.Default)})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var out []string
	for _, u := range users {
		sec, _, err := st.Create(policy.Identity{Provider: "corp", Subject: u}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, sec)
	}
	return out
}

// runningGateway is a gateway started by startPart.
type runningGateway struct {
	public, admin string
	log           *syncBuf
	cancel        context.CancelFunc
	done          chan error
}

func startPart(t *testing.T, vars map[string]string, now func() time.Time) (*runningGateway, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	g := &runningGateway{log: &syncBuf{}, cancel: cancel, done: make(chan error, 1)}
	addrs := make(chan [2]string, 1)
	go func() {
		g.done <- serveIn(ctx, part.Host{}, env(vars), "", g.log, make(chan os.Signal), func(p, a string) { addrs <- [2]string{p, a} }, now)
	}()
	select {
	case a := <-addrs:
		g.public, g.admin = "http://"+a[0], "http://"+a[1]
		return g, nil
	case err := <-g.done:
		cancel()
		return nil, err
	}
}

func (g *runningGateway) stop(t *testing.T) {
	t.Helper()
	g.cancel()
	if err := <-g.done; err != nil {
		t.Fatalf("gateway stopped with %v; log:\n%s", err, g.log.String())
	}
}

var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Timeout: 10 * time.Second}

func do(t *testing.T, method, url, cookie string, body io.Reader, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := noRedirects.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// authStatus asks gateway g whether cookie may reach the app.
func authStatus(t *testing.T, g *runningGateway, cookie string) (int, string) {
	t.Helper()
	resp, _ := do(t, "GET", g.public+"/auth", cookie, nil, "X-Forwarded-Host", "app.example.com", "X-Forwarded-Uri", "/")
	return resp.StatusCode, resp.Header.Get("X-Auth-Token")
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func listedSessions(t *testing.T, admin string) map[string]time.Time {
	t.Helper()
	resp, b := do(t, "GET", admin+"/admin/sessions", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("GET /admin/sessions: %d %s", resp.StatusCode, b)
	}
	var doc struct {
		Sessions []session.Session `json:"sessions"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]time.Time{}
	for _, s := range doc.Sessions {
		out[s.ID] = s.LastSeen
	}
	return out
}

func metricValue(t *testing.T, admin, name string) float64 {
	t.Helper()
	_, b := do(t, "GET", admin+"/metrics", "", nil)
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, name+" "); ok {
			var f float64
			fmt.Sscan(v, &f)
			return f
		}
	}
	return 0
}

// A leader gateway with data_dir and replication_keys and a follower of
// it: the follower answers forward-auth from the leader's sessions with
// upstream tokens signed by the leader's keys, a revocation on the leader
// reaches it, its lookups' touches reach the leader, sign-in, logout and
// the other public writes are redirected to the leader, admin writes are
// refused, /readyz reports what it has applied, and both stop cleanly.
func TestFollower(t *testing.T) {
	defer func(d time.Duration) { touchEvery = d }(touchEvery)
	touchEvery = 20 * time.Millisecond
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	secrets := seedDataDir(t, data, "alice", "bob")
	var pemOut bytes.Buffer
	if err := subcommand("gensigningkey", &pemOut); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "sign.pem")
	if err := os.WriteFile(keyFile, pemOut.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	common := func(extra map[string]string) map[string]string {
		m := map[string]string{"WICKET_CONFIG": writeConfig(t, dir), "CORP_SECRET": "s", "WICKET_COOKIE_KEYS": cookieKey,
			"WICKET_SIGNING_KEYS": keyFile, "WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0",
			"WICKET_REPLICATION_KEYS": "other-key-0123456789," + replKey}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	leader, err := startPart(t, common(map[string]string{"WICKET_DATA_DIR": data}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if leader != nil {
			leader.stop(t)
		}
	}()
	if !strings.Contains(leader.log.String(), `"role":"leader"`) {
		t.Fatalf("the leader does not say so:\n%s", leader.log.String())
	}

	before := listedSessions(t, leader.admin)
	if len(before) != 2 {
		t.Fatalf("the leader lists %d sessions", len(before))
	}

	// The follower's clock runs 90 seconds ahead, so its first lookup of
	// each session is a touch to send.
	ahead := func() time.Time { return time.Now().Add(90 * time.Second) }
	fvars := common(map[string]string{"WICKET_FOLLOW": leader.public + "/", "WICKET_REPLICATION_KEYS": replKey})
	follower, err := startPart(t, fvars, ahead)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if follower != nil {
			follower.stop(t)
		}
	}()
	for _, want := range []string{`"msg":"caught up with the leader"`, `"role":"follower"`} {
		if !strings.Contains(follower.log.String(), want) {
			t.Fatalf("the follower's log lacks %s:\n%s", want, follower.log.String())
		}
	}

	alice, bob := cookie(t, cookieKey, secrets[0]), cookie(t, cookieKey, secrets[1])
	ks, _, err := (&keysGateway{public: strings.TrimPrefix(leader.public, "http://")}).jwks(http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]string{"alice": alice, "bob": bob} {
		code, tok := authStatus(t, follower, c)
		if code != 200 || !verifies(ks, tok) {
			t.Fatalf("%s on the follower: %d, token verifies against the leader's keys: %v", name, code, verifies(ks, tok))
		}
	}
	lcode, _ := authStatus(t, leader, "")
	if fcode, _ := authStatus(t, follower, ""); fcode != lcode {
		t.Fatalf("without a cookie: follower %d, leader %d", fcode, lcode)
	}

	// The follower's lookups reach the leader as touches.
	waitUntil(t, "the touches to reach the leader", func() bool {
		after := listedSessions(t, leader.admin)
		for id, seen := range before {
			if !after[id].After(seen) {
				return false
			}
		}
		return true
	})
	if n := metricValue(t, leader.admin, "wicket_follower_touches_stored_total"); n < 2 {
		t.Fatalf("the leader stored %v touches", n)
	}
	// The follower counts a send once the leader's answer is back, which
	// can be after the leader stored the touches the test saw.
	waitUntil(t, "the follower to count the touches it sent", func() bool {
		return metricValue(t, follower.admin, "wicket_follower_touches_sent_total") >= 2
	})

	// A revocation on the leader reaches the follower.
	bobID := session.IDFromSecret(secrets[1])
	if resp, b := do(t, "DELETE", leader.admin+"/admin/sessions/"+bobID, "", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoking on the leader: %d %s", resp.StatusCode, b)
	}
	waitUntil(t, "the revocation to reach the follower", func() bool {
		code, _ := authStatus(t, follower, bob)
		return code != 200
	})
	if code, _ := authStatus(t, follower, alice); code != 200 {
		t.Fatalf("alice after bob's revocation: %d", code)
	}
	if l := listedSessions(t, follower.admin); len(l) != 1 {
		t.Fatalf("the follower lists %d sessions", len(l))
	}

	// Public writes go to the leader; reads stay.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/login?rd=https%3A%2F%2Fapp.example.com%2F"},
		{"GET", "/callback/corp?code=x&state=y"},
		{"POST", "/logout"},
		{"GET", "/logout"},
		{"POST", "/sessions/end"},
		{"POST", "/saml/corp/acs"},
		{"POST", "/backchannel-logout/corp"},
		{"GET", "/invitation?token=x"},
		{"GET", "/v1/replication?after=0"},
	} {
		resp, _ := do(t, tc.method, follower.public+tc.path, alice, strings.NewReader("x=1"))
		if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != leader.public+tc.path {
			t.Errorf("%s %s on the follower: %d to %q, want 307 to the leader", tc.method, tc.path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	for _, p := range []string{"/healthz", "/.well-known/jwks.json", "/jwks/client"} {
		if resp, _ := do(t, "GET", follower.public+p, "", nil); resp.StatusCode == http.StatusTemporaryRedirect {
			t.Errorf("GET %s on the follower was redirected", p)
		}
	}
	if n := metricValue(t, follower.admin, "wicket_follower_redirects_total"); n != 9 {
		t.Errorf("the follower counted %v redirects, want 9", n)
	}
	// Admin writes are refused; reads, explain and reload are answered.
	resp, b := do(t, "DELETE", follower.admin+"/admin/sessions/"+session.IDFromSecret(secrets[0]), "", nil)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(b), `"code":"follower"`) {
		t.Fatalf("an admin write on the follower: %d %s", resp.StatusCode, b)
	}
	if code, _ := authStatus(t, follower, alice); code != 200 {
		t.Fatal("the refused admin write ended the session")
	}
	if resp, b := do(t, "POST", follower.admin+"/admin/reload", "", nil); resp.StatusCode != 200 {
		t.Fatalf("reload on the follower: %d %s", resp.StatusCode, b)
	}

	// Readiness says what the follower has applied.
	resp, b = do(t, "GET", follower.admin+"/readyz", "", nil)
	var ready struct {
		Status, Role, Leader string
		Revision             uint64
	}
	if err := json.Unmarshal(b, &ready); err != nil || resp.StatusCode != 200 || ready.Role != "follower" ||
		ready.Leader != leader.public || ready.Revision == 0 {
		t.Fatalf("/readyz: %d %s", resp.StatusCode, b)
	}

	// The leader takes touches only with a replication key and a
	// well-formed body.
	for _, tc := range []struct {
		key, body string
		want      int
	}{
		{"", `{"touches":[]}`, 401},
		{"wrong-key-0123456789", `{"touches":[]}`, 401},
		{replKey, `{"touches":`, 400},
		{replKey, `{"touches":[],"more":1}`, 400},
		{replKey, `{"touches":[{"id":"` + session.IDFromSecret(secrets[0]) + `","at":"2000-01-01T00:00:00Z"}]}`, 200},
	} {
		var hdr []string
		if tc.key != "" {
			hdr = []string{"Authorization", "Bearer " + tc.key}
		}
		if resp, b := do(t, "POST", leader.public+TouchesPath, "", strings.NewReader(tc.body), hdr...); resp.StatusCode != tc.want {
			t.Errorf("POST %s with key %q and %s: %d %s, want %d", TouchesPath, tc.key, tc.body, resp.StatusCode, b, tc.want)
		}
	}
	if resp, _ := do(t, "GET", leader.public+TouchesPath, "", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET %s: %d", TouchesPath, resp.StatusCode)
	}

	follower.stop(t)
	follower = nil
	leader.stop(t)
	leader = nil
}

// A follower that cannot follow does not start: a leader that refuses its
// key, and a gateway that serves no replication.
func TestFollowerRefused(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	seedDataDir(t, data, "alice")
	var pemOut bytes.Buffer
	subcommand("gensigningkey", &pemOut)
	keyFile := filepath.Join(dir, "sign.pem")
	os.WriteFile(keyFile, pemOut.Bytes(), 0o600)
	base := map[string]string{"WICKET_CONFIG": writeConfig(t, dir), "CORP_SECRET": "s", "WICKET_COOKIE_KEYS": cookieKey,
		"WICKET_SIGNING_KEYS": keyFile, "WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0"}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	leader, err := startPart(t, with(map[string]string{"WICKET_DATA_DIR": data, "WICKET_REPLICATION_KEYS": replKey}), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer leader.stop(t)
	if _, err := startPart(t, with(map[string]string{"WICKET_FOLLOW": leader.public, "WICKET_REPLICATION_KEYS": "wrong-key-0123456789"}), nil); err == nil ||
		!strings.Contains(err.Error(), "valid replication token is required") {
		t.Fatalf("a refused key: %v", err)
	}
	plain, err := startPart(t, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.stop(t)
	if _, err := startPart(t, with(map[string]string{"WICKET_FOLLOW": plain.public, "WICKET_REPLICATION_KEYS": replKey}), nil); err == nil ||
		!strings.Contains(err.Error(), "following "+plain.public) {
		t.Fatalf("a gateway that serves no replication: %v", err)
	}
}

// The replication variables and the section members follow the same
// rules.
func TestReplicationSettings(t *testing.T) {
	dir := t.TempDir()
	var pemOut bytes.Buffer
	subcommand("gensigningkey", &pemOut)
	keyFile := filepath.Join(dir, "sign.pem")
	os.WriteFile(keyFile, pemOut.Bytes(), 0o600)
	base := map[string]string{"WICKET_CONFIG": "/c.json", "WICKET_COOKIE_KEYS": cookieKey}
	for _, tc := range []struct {
		vars map[string]string
		want string // "" is accepted
	}{
		{map[string]string{"WICKET_REPLICATION_KEYS": replKey, "WICKET_DATA_DIR": dir}, ""},
		{map[string]string{"WICKET_REPLICATION_KEYS": replKey}, "WICKET_REPLICATION_KEYS: a leader serves the disk store"},
		{map[string]string{"WICKET_REPLICATION_KEYS": "short", "WICKET_DATA_DIR": dir}, "WICKET_REPLICATION_KEYS: key 1 is 5 characters"},
		{map[string]string{"WICKET_FOLLOW": "https://leader:4180", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile}, ""},
		{map[string]string{"WICKET_FOLLOW": "https://leader:4180", "WICKET_SIGNING_KEYS": keyFile}, "WICKET_REPLICATION_KEYS: is required with follow"},
		{map[string]string{"WICKET_FOLLOW": "ftp://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile}, "WICKET_FOLLOW: \"ftp://leader\" must be an http or https URL"},
		{map[string]string{"WICKET_FOLLOW": "https://u:p@leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile}, "must not carry credentials"},
		{map[string]string{"WICKET_FOLLOW": "https://leader?x=1", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile}, "must not have a query"},
		{map[string]string{"WICKET_FOLLOW": "https://", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile}, "has no host"},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey}, "WICKET_SIGNING_KEYS: is required with follow"},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile, "WICKET_DATA_DIR": dir}, ""},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile, "WICKET_DATA_DIR": dir, "WICKET_SESSION_FILE": filepath.Join(dir, "s.log")}, "not both"},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile, "WICKET_SESSION_FILE": "/s.log"}, "WICKET_SESSION_FILE: a follower reads"},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_KEYS_FILE": filepath.Join(dir, "k.json")}, "WICKET_KEYS_FILE: a follower seals cookies"},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile, "WICKET_FOLLOW_MAX_LAG": "30s"}, ""},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile, "WICKET_FOLLOW_MAX_LAG": "0s"}, ""},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile, "WICKET_FOLLOW_MAX_LAG": "1s"}, "WICKET_FOLLOW_MAX_LAG: must be 0s (no limit) or at least 2s"},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile, "WICKET_FOLLOW_MAX_LAG": "soon"}, "WICKET_FOLLOW_MAX_LAG must be a duration"},
		{map[string]string{"WICKET_FOLLOW": "https://leader", "WICKET_REPLICATION_KEYS": replKey, "WICKET_SIGNING_KEYS": keyFile, "WICKET_FOLLOW_MAX_LAG": "-5s"}, "WICKET_FOLLOW_MAX_LAG must be a duration"},
		{map[string]string{"WICKET_FOLLOW_MAX_LAG": "30s"}, "WICKET_FOLLOW_MAX_LAG: only a follower lags"},
	} {
		vars := map[string]string{}
		for k, v := range base {
			vars[k] = v
		}
		for k, v := range tc.vars {
			vars[k] = v
		}
		st, err := loadSettings(env(vars))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%v: %v", tc.vars, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%v: %v, want %q", tc.vars, err, tc.want)
		case tc.want == "" && st.follow != strings.TrimSpace(vars["WICKET_FOLLOW"]):
			t.Errorf("%v: follow %q", tc.vars, st.follow)
		case tc.want == "" && vars["WICKET_FOLLOW_MAX_LAG"] == "30s" && st.maxLag != 30*time.Second:
			t.Errorf("%v: max lag %v", tc.vars, st.maxLag)
		}
	}

	// The section: the same settings, and the same problems at their
	// members.
	keyJSON, _ := json.Marshal(keyFile)
	environ := []string{"CK=" + cookieKey, "RK=" + replKey, "SHORT=short"}
	check := func(members string) []pcfg.Problem {
		doc := `{"version": 1, "gateway": {"cookie_keys": {"env": "CK"}, ` + members + `, ` + wicketDoc + `}}`
		return Schema(env(map[string]string{"CORP_SECRET": "s"})).Check([]byte(doc), environ).Problems
	}
	good := `"follow": "https://leader:4180", "replication_keys": {"env": "RK"}, "signing_keys": [` + string(keyJSON) + `]`
	doc := `{"version": 1, "gateway": {"cookie_keys": {"env": "CK"}, ` + good + `, ` + wicketDoc + `}}`
	r := Schema(env(map[string]string{"CORP_SECRET": "s"})).Check([]byte(doc), environ)
	if len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	}
	// A follower keeps its copy on disk in data_dir.
	if ps := check(good + `, "data_dir": "` + dir + `"`); len(ps) != 0 {
		t.Fatalf("a follower with data_dir: %v", ps)
	}
	// A follower takes a tenancy section: the leader's, which it serves
	// from its copy.
	if ps := check(good + `, "tenancy": {"host_suffix": "auth.example.com"}`); len(ps) != 0 {
		t.Fatalf("a follower with tenancy: %v", ps)
	}
	st, err := sectionSettings(pcfg.Get[Settings](r.Config, SectionName))
	if err != nil || st.follow != "https://leader:4180" || len(st.replKeys) != 1 || st.replKeys[0] != replKey {
		t.Fatalf("section settings: %+v, %v", st, err)
	}
	doc = `{"version": 1, "gateway": {"cookie_keys": {"env": "CK"}, ` + good + `, "follow_max_lag": "45s", ` + wicketDoc + `}}`
	if r := Schema(env(map[string]string{"CORP_SECRET": "s"})).Check([]byte(doc), environ); len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	} else if st, err := sectionSettings(pcfg.Get[Settings](r.Config, SectionName)); err != nil || st.maxLag != 45*time.Second {
		t.Fatalf("section follow_max_lag: %v, %v", st.maxLag, err)
	}
	for members, want := range map[string]string{
		`"follow": "https://leader:4180", "signing_keys": [` + string(keyJSON) + `]`:                                              "$.gateway.replication_keys",
		`"follow": "https://leader:4180", "replication_keys": {"env": "RK"}`:                                                      "$.gateway.signing_keys",
		`"replication_keys": {"env": "RK"}`:                                                                                       "$.gateway.replication_keys",
		`"follow": "nope", "replication_keys": {"env": "RK"}, "signing_keys": [` + string(keyJSON) + `]`:                          "$.gateway.follow",
		`"follow": "https://leader:4180", "replication_keys": {"env": "SHORT"}, "signing_keys": [` + string(keyJSON) + `]`:        "$.gateway.replication_keys",
		`"follow": "https://leader:4180", "replication_keys": {"env": "RK"}, "keys_file": "` + filepath.Join(dir, "k.json") + `"`: "$.gateway.keys_file",
		good + `, "follow_max_lag": "1500ms"`:                                                                                     "$.gateway.follow_max_lag",
		`"follow_max_lag": "30s"`:                                                                                                 "$.gateway.follow_max_lag",
	} {
		ps := check(members)
		found := false
		for _, p := range ps {
			if p.Path == want && p.Severity == pcfg.SeverityError {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: problems %v, want an error at %s", members, ps, want)
		}
	}

	// follow and replication_keys apply on restart.
	a, b := settings{follow: "https://a"}, settings{follow: "https://b", replKeys: []string{replKey}}
	if got := restartOnly(a, b); !strings.Contains(strings.Join(got, ","), "follow") || !strings.Contains(strings.Join(got, ","), "replication_keys") {
		t.Fatalf("restartOnly: %v", got)
	}
	if got := restartOnly(settings{maxLag: 0}, settings{maxLag: 30 * time.Second}); !slices.Equal(got, []string{"follow_max_lag"}) {
		t.Fatalf("restartOnly of follow_max_lag: %v", got)
	}
}
