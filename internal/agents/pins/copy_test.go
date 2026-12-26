package pins

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// A pin file copied into a disk store comes back whole from OpenStorage:
// trusted and quarantined tools and prompts, byte for byte. A second copy
// writes nothing, so pins changed in the store since are kept.
func TestCopyToMovesAPinFile(t *testing.T) {
	src, err := Open(filepath.Join(t.TempDir(), "pins.json"), now)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if ok, _, err := src.Observe("a.echo", defA); !ok || err != nil {
		t.Fatalf("first use: %v %v", ok, err)
	}
	if ok, q, err := src.Observe("a.echo", defB); ok || !q || err != nil {
		t.Fatalf("changed definition: %v %v %v", ok, q, err)
	}
	if ok, _, err := src.Observe("b.echo", defC); !ok || err != nil {
		t.Fatalf("second tool: %v %v", ok, err)
	}
	if ok, _, err := src.Prompts().Observe("b.echo", defA); !ok || err != nil {
		t.Fatalf("prompt: %v %v", ok, err)
	}

	dir := t.TempDir()
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts := tenants(t, m)
	if n, err := src.CopyTo(ts, dflt); n != 3 || err != nil {
		t.Fatalf("copy: %d %v, want 3 pins", n, err)
	}
	s, err := OpenStorage(ts, dflt, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []Kind{KindTool, KindPrompt} {
		if got, want := s.Of(k).List(), src.Of(k).List(); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s pins after the copy:\n%+v\nwant\n%+v", k, got, want)
		}
	}
	if s.QuarantinedCount() != 1 {
		t.Fatalf("%d quarantined after the copy, want 1", s.QuarantinedCount())
	}
	// Approving the quarantined definition in the store, then copying
	// again, must not bring the old state back.
	if _, err := s.Approve("a.echo", Hash(defB)); err != nil {
		t.Fatal(err)
	}
	if n, err := src.CopyTo(ts, dflt); n != 0 || err != nil {
		t.Fatalf("second copy: %d %v, want nothing written", n, err)
	}
	rows := storedIn(t, ts, dflt)
	if len(rows) != 3 {
		t.Fatalf("%d rows after the second copy, want 3", len(rows))
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	// Across a restart of the disk store.
	m, err = diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s2, err := OpenStorage(tenants(t, m), dflt, now)
	if err != nil {
		t.Fatal(err)
	}
	if !s2.Trusted("a.echo", Hash(defB)) || s2.QuarantinedCount() != 0 {
		t.Fatal("the approval made after the copy was lost")
	}
	if !s2.Prompts().Trusted("b.echo", Hash(defA)) {
		t.Fatal("the copied prompt pin is not trusted")
	}
}

// An empty store copies nothing, and a copy into a scope that cannot be
// written fails and writes nothing.
func TestCopyToEmptyAndRefused(t *testing.T) {
	src, err := Open("", now)
	if err != nil {
		t.Fatal(err)
	}
	m := memstore.New()
	ts := tenants(t, m)
	if n, err := src.CopyTo(ts, dflt); n != 0 || err != nil {
		t.Fatalf("empty copy: %d %v", n, err)
	}
	if _, _, err := src.Observe("a.echo", defA); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if n, err := src.CopyTo(ts, tenant.In("acme")); n != 0 || !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("copy into a disabled tenant: %d %v", n, err)
	}
	if n, err := src.CopyTo(ts, tenant.In("nobody")); n != 0 || !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("copy into a missing tenant: %d %v", n, err)
	}
	if got := storedIn(t, ts, dflt); len(got) != 0 {
		t.Fatalf("the default tenant has %d rows", len(got))
	}
}
