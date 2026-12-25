package mcp

import (
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/gateway"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
)

const previousAdminTok = "previous-admin-token-0123456789abcdef"

// adminStatus is the status of GET path on the admin API with token.
func adminStatus(t *testing.T, url, token, path string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", url+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestPreviousAdminTokenVariables: the previous admin token and its end
// come in pairs, under either name or from a file, and each mistake names
// its variable.
func TestPreviousAdminTokenVariables(t *testing.T) {
	s := newSetup(t)
	until := "2027-01-08T09:00:00+09:00"
	load := func(kv ...string) (config, error) {
		env := map[string]string{}
		for k, v := range s.env {
			env[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			env[kv[i]] = kv[i+1]
		}
		getenv, err := compatEnv(func(k string) string { return env[k] }, gatewayEnv)
		if err != nil {
			return config{}, err
		}
		return loadConfig(getenv)
	}
	for _, tc := range []struct {
		kv   []string
		want string
	}{
		{[]string{"TOOLGATE_ADMIN_PREVIOUS_TOKEN", previousAdminTok}, "TOOLGATE_ADMIN_PREVIOUS_UNTIL is required with the previous admin token"},
		{[]string{"AUTHZ_MCP_ADMIN_PREVIOUS_UNTIL", until}, "TOOLGATE_ADMIN_PREVIOUS_UNTIL needs the previous admin token"},
		{[]string{"TOOLGATE_ADMIN_PREVIOUS_TOKEN", "short", "TOOLGATE_ADMIN_PREVIOUS_UNTIL", until}, "TOOLGATE_ADMIN_PREVIOUS_TOKEN must be at least 32 characters"},
		{[]string{"TOOLGATE_ADMIN_PREVIOUS_TOKEN", adminToken, "TOOLGATE_ADMIN_PREVIOUS_UNTIL", until}, "TOOLGATE_ADMIN_PREVIOUS_TOKEN is the admin token"},
		{[]string{"TOOLGATE_ADMIN_PREVIOUS_TOKEN", previousAdminTok, "TOOLGATE_ADMIN_PREVIOUS_UNTIL", "next week"}, `TOOLGATE_ADMIN_PREVIOUS_UNTIL "next week" is not an RFC 3339 time`},
		{[]string{"TOOLGATE_ADMIN_PREVIOUS_TOKEN", previousAdminTok, "AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN", previousAdminTok + "x"}, "set to different values"},
	} {
		if _, err := load(tc.kv...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.kv, err, tc.want)
		}
	}
	want, _ := time.Parse(time.RFC3339, until)
	c, err := load("AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN", previousAdminTok, "TOOLGATE_ADMIN_PREVIOUS_UNTIL", until)
	if err != nil {
		t.Fatal(err)
	}
	if tok := c.adminTokens(); tok.Token != adminToken || tok.Previous != previousAdminTok || !tok.PreviousUntil.Equal(want) {
		t.Fatalf("admin tokens: %+v", tok)
	}
	// From a file, which must be private like every secret file.
	file := filepath.Join(t.TempDir(), "previous")
	if err := os.WriteFile(file, []byte(previousAdminTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = load("AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN_FILE", file, "TOOLGATE_ADMIN_PREVIOUS_UNTIL", until); err != nil || c.adminPrevious != previousAdminTok {
		t.Fatalf("from a file: %q, %v", c.adminPrevious, err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = load("TOOLGATE_ADMIN_PREVIOUS_TOKEN_FILE", file, "TOOLGATE_ADMIN_PREVIOUS_UNTIL", until); err == nil ||
		!strings.Contains(err.Error(), "TOOLGATE_ADMIN_PREVIOUS_TOKEN_FILE") {
		t.Fatalf("a world-readable file: %v", err)
	}
}

// The running gateway takes both break-glass tokens until the overlap
// ends, and only the new one after it; a start with an overlap already
// over warns that the previous token is refused.
func TestPreviousAdminTokenServes(t *testing.T) {
	s := newSetup(t)
	s.env["TOOLGATE_ADMIN_PREVIOUS_TOKEN"] = previousAdminTok
	s.env["TOOLGATE_ADMIN_PREVIOUS_UNTIL"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	s.env["TOOLGATE_LOG_LEVEL"] = "info"
	r := s.start(t)
	for _, tok := range []string{adminToken, previousAdminTok} {
		if got := adminStatus(t, r.admin, tok, "/admin/audit/head"); got != http.StatusOK {
			t.Errorf("during the overlap: %d", got)
		}
	}
	if !strings.Contains(r.logs.String(), "previous admin token accepted until") {
		t.Errorf("the start does not log the overlap: %s", r.logs.String())
	}
	r.stop(t)

	s.env["TOOLGATE_ADMIN_PREVIOUS_UNTIL"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	r = s.start(t)
	defer r.stop(t)
	if got := adminStatus(t, r.admin, previousAdminTok, "/admin/audit/head"); got != http.StatusUnauthorized {
		t.Errorf("previous token after the overlap: %d", got)
	}
	if got := adminStatus(t, r.admin, adminToken, "/admin/audit/head"); got != http.StatusOK {
		t.Errorf("current token after the overlap: %d", got)
	}
	if !strings.Contains(r.logs.String(), "the previous admin token's overlap has ended") {
		t.Errorf("the start does not warn about an ended overlap: %s", r.logs.String())
	}
}

// The section's admin_previous_token and admin_previous_until are the
// variables', checked alike, and a change to them applies on restart.
func TestPreviousAdminTokenSection(t *testing.T) {
	until := "2027-01-08T00:00:00Z"
	r := mcpSchema(t, upstreamEnv).Check(goodSection(t, map[string]any{
		"admin_previous_token": map[string]string{"env": "PT"}, "admin_previous_until": until}), append(goodEnviron, "PT="+previousAdminTok))
	if len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	}
	c, err := sectionConfig(pcfg.Get[Settings](r.Config, SectionName))
	if err != nil {
		t.Fatal(err)
	}
	if c.adminPrevious != previousAdminTok || c.adminPrevUntil.Format(time.RFC3339) != until {
		t.Fatalf("section config: %q %v", c.adminPrevious, c.adminPrevUntil)
	}
	for name, tc := range map[string]struct {
		extra   map[string]any
		environ []string
		path    string
		msg     string
	}{
		"no until":  {map[string]any{"admin_previous_token": map[string]string{"env": "PT"}}, append(goodEnviron, "PT="+previousAdminTok), "$.mcp.admin_previous_until", "is required with the previous admin token"},
		"no token":  {map[string]any{"admin_previous_until": until}, goodEnviron, "$.mcp.admin_previous_until", "needs the previous admin token"},
		"short":     {map[string]any{"admin_previous_until": until}, append(goodEnviron, "AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN=short"), "$.mcp.admin_previous_token", "at least 32 characters"},
		"same":      {map[string]any{"admin_previous_token": map[string]string{"env": "AT"}, "admin_previous_until": until}, goodEnviron, "$.mcp.admin_previous_token", "is the admin token"},
		"bad time":  {map[string]any{"admin_previous_until": "2027-01-08"}, append(goodEnviron, "AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN="+previousAdminTok), "$.mcp.admin_previous_until", "not an RFC 3339 time"},
		"env until": {nil, append(goodEnviron, "AUTHZ_MCP_ADMIN_PREVIOUS_UNTIL=soon", "AUTHZ_MCP_ADMIN_PREVIOUS_TOKEN="+previousAdminTok), "$.mcp.admin_previous_until", `"soon"`},
	} {
		r := mcpSchema(t, upstreamEnv).Check(goodSection(t, tc.extra), tc.environ)
		if r.Problems.Count(pcfg.SeverityError) != 1 || r.Problems[0].Path != tc.path || !strings.Contains(r.Problems[0].Message, tc.msg) {
			t.Errorf("%s: %v, want %s: %s", name, r.Problems, tc.path, tc.msg)
		}
	}

	// The members match the variables, and a change is for a restart.
	f := newFileSetup(t)
	f.writeDoc(t, map[string]any{"admin_previous_token": map[string]string{"env": "PT"}, "admin_previous_until": until})
	f.env["TOOLGATE_ADMIN_PREVIOUS_TOKEN"], f.env["TOOLGATE_ADMIN_PREVIOUS_UNTIL"] = previousAdminTok, until
	want, err := loadConfig(f.getenv)
	if err != nil {
		t.Fatal(err)
	}
	sc := Schema(f.getenv)
	loaded, err := sc.Load(f.path, append(sc.Environ(f.getenv), "PT="+previousAdminTok))
	if err != nil {
		t.Fatal(err)
	}
	got, err := sectionConfig(pcfg.Get[Settings](loaded, SectionName))
	if err != nil {
		t.Fatal(err)
	}
	if got.adminPrevious != want.adminPrevious || !got.adminPrevUntil.Equal(want.adminPrevUntil) {
		t.Fatalf("section %q %v, environment %q %v", got.adminPrevious, got.adminPrevUntil, want.adminPrevious, want.adminPrevUntil)
	}
	later := got
	later.adminPrevUntil = later.adminPrevUntil.Add(time.Hour)
	later.adminPrevious = ""
	gc := &gateway.Config{}
	if ch := restartOnly(got, later, gc, gc); !reflect.DeepEqual(ch, []string{"admin_previous_token", "admin_previous_until"}) {
		t.Fatalf("restart-only changes: %v", ch)
	}
}
