package approval

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// An approval log copied into a disk store comes back whole from
// OpenStorage: pending, approved, denied and half-approved requests, with
// a used grant left behind. A second copy writes nothing, so a grant used
// in the store since cannot come back.
func TestCopyToMovesAnApprovalLog(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	src := openLog(t, filepath.Join(t.TempDir(), "approvals.wal"), c)
	defer src.Close()
	pend, _, _ := src.Begin(bind("alice", "pending"))
	appr, _, _ := src.Begin(bind("alice", "approved"))
	used, _, _ := src.Begin(bind("alice", "used"))
	deny, _, _ := src.Begin(bind("bob", "denied"))
	half, _, _ := src.Begin(bindN("carol", "deploy", 2))
	for _, id := range []string{appr.ID, used.ID} {
		if _, err := src.Decide(id, true, 5*time.Minute, "ok"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := src.Decide(deny.ID, false, 0, "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := src.DecideAs(half.ID, "dave", true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	if !src.Consume(used.ID) {
		t.Fatal("consume")
	}

	dir := t.TempDir()
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts := tenants(t, m)
	if n, err := src.CopyTo(ts, dflt); n != 4 || err != nil {
		t.Fatalf("copy: %d %v, want the 4 live requests", n, err)
	}
	s, err := OpenStorage(ts, dflt, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	want, got := src.List(), s.List()
	if len(got) != len(want) {
		t.Fatalf("%d requests after the copy, want %d", len(got), len(want))
	}
	for i := range want {
		a, _ := json.Marshal(got[i])
		b, _ := json.Marshal(want[i])
		if !bytes.Equal(a, b) {
			t.Fatalf("request %d changed in the copy:\n%s\n%s", i, b, a)
		}
	}
	if r, out, _ := s.Begin(bind("alice", "pending")); out != OutcomePending || r.ID != pend.ID {
		t.Fatalf("pending request: %v %+v", out, r)
	}
	if _, err := s.DecideAs(half.ID, "dave", true, time.Minute, ""); !errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("dave's approval was not copied: %v", err)
	}
	if !s.Consume(appr.ID) {
		t.Fatal("the copied grant cannot be used")
	}
	if n, err := src.CopyTo(ts, dflt); n != 0 || err != nil {
		t.Fatalf("second copy: %d %v, want nothing written", n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	m, err = diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s2, err := OpenStorage(tenants(t, m), dflt, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	if s2.Consume(appr.ID) {
		t.Fatal("a grant used after the copy came back")
	}
	if _, out, _ := s2.Begin(bind("bob", "denied")); out != OutcomeDenied {
		t.Fatalf("denial: %v", out)
	}
}

// An empty store copies nothing, and a copy into a scope that cannot be
// written fails and writes nothing.
func TestCopyToEmptyAndRefused(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	src := New(logConfig(c))
	m := memstore.New()
	ts := tenants(t, m)
	if n, err := src.CopyTo(ts, dflt); n != 0 || err != nil {
		t.Fatalf("empty copy: %d %v", n, err)
	}
	if _, _, err := src.Begin(bind("alice", "x")); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if n, err := src.CopyTo(ts, tenant.In("acme")); n != 0 || !errors.Is(err, ErrUnavailable) || !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("copy into a disabled tenant: %d %v", n, err)
	}
	if got := stored(t, m); len(got) != 0 {
		t.Fatalf("the default tenant has %d requests", len(got))
	}
}
