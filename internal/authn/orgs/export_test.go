package orgs

import (
	"encoding/json"
	"testing"

	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// PurposeInvite is the seal purpose of invitation links, for tests that
// make their own.
const PurposeInvite = purposeInvite

// Retarget returns tok sealed again naming organization sc instead of the
// one it names, with the same invitation ID and secret.
func Retarget(t testing.TB, kr *seal.Keyring, tok string, sc tenant.Scope) string {
	t.Helper()
	b, err := kr.Open(purposeInvite, tok)
	if err != nil {
		t.Fatal(err)
	}
	var tk token
	if err := json.Unmarshal(b, &tk); err != nil {
		t.Fatal(err)
	}
	tk.Tenant, tk.Org = sc.Tenant, sc.Org
	if b, err = json.Marshal(tk); err != nil {
		t.Fatal(err)
	}
	return kr.Seal(purposeInvite, b)
}
