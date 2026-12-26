package gateway

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/policy"
)

// TestTenancyDoc keeps docs/TENANCY.md true to the gateway (#91): its
// configuration passes "authz gateway check" with no warnings and serves
// the tenants and organizations it describes, the admin call it shows
// goes to the admin listener's default address, and it names the
// refusal reasons an operator meets, as the code spells them.
func TestTenancyDoc(t *testing.T) {
	doc, err := os.ReadFile("../../../../docs/TENANCY.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)```json\n(.*?)```").FindAllStringSubmatch(string(doc), -1)
	if len(blocks) != 1 {
		t.Fatalf("%d configurations in docs/TENANCY.md, want 1", len(blocks))
	}
	p := filepath.Join(t.TempDir(), "gateway.json")
	if err := os.WriteFile(p, []byte(blocks[0][1]), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := env(map[string]string{"STAFF_SECRET": "s", "ACME_SECRET": "s", "GLOBEX_SECRET": "s"})
	var out, errOut bytes.Buffer
	if code := runCheck(context.Background(), []string{p}, getenv, &out, &errOut); code != checkOK ||
		!strings.HasSuffix(out.String(), ": ok, 1 provider and 1 app, 0 warnings (offline checks)\n") {
		t.Fatalf("check: %d %s%s", code, out.String(), errOut.String())
	}
	cfg, err := config.Parse([]byte(blocks[0][1]), getenv)
	if err != nil {
		t.Fatal(err)
	}
	ten := cfg.Tenancy
	if ten.PathPrefix != "/t" || len(ten.Tenants) != 2 || ten.Tenants[0].ID != "acme" || ten.Tenants[1].ID != "globex" ||
		len(ten.Tenants[0].Organizations) != 1 || ten.Tenants[0].Organizations[0].ID != "eng" {
		t.Fatalf("tenancy %+v", ten)
	}
	var usage, usageErr bytes.Buffer
	Run(context.Background(), []string{"-h"}, func(string) string { return "" }, nil, &usage, &usageErr)
	m := regexp.MustCompile(`WICKET_ADMIN_ADDR .*\(default "([^"]+)"\)`).FindStringSubmatch(usageErr.String())
	if m == nil {
		t.Fatalf("authz gateway -h gives no default admin address:\n%s", usageErr.String())
	}
	if !strings.Contains(string(doc), "http://"+m[1]+"/admin/tenants/acme/orgs/eng/invitations") {
		t.Errorf("the invitation example does not call the admin listener's default address, %s", m[1])
	}
	for _, reason := range []string{policy.DeniedNoOrg, policy.DeniedNotMember, policy.DeniedOrgRole,
		"tenant_not_found", "tenant_disabled", "tenant_unavailable", "tenant_required", "invalid_config",
		"invalid_token", "expired", "revoked", "already_accepted", "wrong_user", "csrf_token_invalid", "not_signed_in"} {
		if !strings.Contains(string(doc), "`"+reason+"`") {
			t.Errorf("docs/TENANCY.md does not name %s", reason)
		}
	}
}
