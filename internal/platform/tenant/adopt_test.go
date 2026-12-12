package tenant_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// legacy writes unscoped rows, the layout of a space before tenancy.
func legacy(t *testing.T, m storage.MVCC, sp storage.Space, rows map[string][]string) {
	t.Helper()
	var b storage.Batch
	for v, parts := range rows {
		b.Put(sp.Key(parts...), []byte(v))
	}
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}
}

// scoped returns the rows of space sp in scope as "part/part=value".
func scoped(t *testing.T, s *tenant.Store, sc tenant.Scope, sp storage.Space) []string {
	t.Helper()
	var out []string
	if err := s.View(sc, func(tx *tenant.Tx) error {
		return tx.Scan(sp, nil, func(parts []string, v []byte) bool {
			out = append(out, strings.Join(parts, "/")+"="+string(v))
			return true
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// Rows written before tenancy move into the default tenant on the first
// New, with their parts and values; spaces the store does not scope and
// other meta rows stay as they were; and a later New moves nothing, even
// rows whose first part looks like a tenant.
func TestAdopt(t *testing.T) {
	m := memstore.New()
	legacy(t, m, storage.SpaceApprovals, map[string][]string{
		"r1": {"request", "apr_1"},
		"r2": {"request", "apr_2"},
		"zz": {"default", "", "x"}, // looks scoped, is not
	})
	legacy(t, m, storage.SpaceSessions, map[string][]string{"s": {"s1"}})
	legacy(t, m, storage.SpaceSchemas, map[string][]string{"schema": {"schema"}})
	if _, err := m.Commit(new(storage.Batch).Put(storage.SpaceMeta.Key("other"), []byte("x"))); err != nil {
		t.Fatal(err)
	}

	s := newStore(t, m)
	if n := s.Adopted(storage.SpaceApprovals); n != 3 {
		t.Errorf("Adopted(approvals) = %d, want 3", n)
	}
	if n := s.Adopted(storage.SpaceSessions); n != 1 {
		t.Errorf("Adopted(sessions) = %d, want 1", n)
	}
	if n := s.Adopted(storage.SpaceRelationships); n != 0 {
		t.Errorf("Adopted(relationships) = %d, want 0", n)
	}
	d := tenant.In(tenant.Default)
	if got, want := scoped(t, s, d, storage.SpaceApprovals), []string{"default//x=zz", "request/apr_1=r1", "request/apr_2=r2"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("approvals in the default tenant = %q, want %q", got, want)
	}
	if got := scoped(t, s, d, storage.SpaceSessions); fmt.Sprint(got) != "[s1=s]" {
		t.Errorf("sessions in the default tenant = %q", got)
	}
	if tn, err := s.Tenant(tenant.Default); err != nil || tn.Created.IsZero() {
		t.Errorf("default tenant = %+v, %v", tn, err)
	}

	r, _ := m.Snapshot(m.Head())
	for _, k := range [][]byte{storage.SpaceApprovals.Key("request", "apr_1"), storage.SpaceSessions.Key("s1")} {
		if _, ok, _ := r.Get(k); ok {
			t.Errorf("unscoped key %q is still there", k)
		}
	}
	for _, k := range [][]byte{storage.SpaceSchemas.Key("schema"), storage.SpaceMeta.Key("other")} {
		if _, ok, _ := r.Get(k); !ok {
			t.Errorf("key %q of a space the store does not scope is gone", k)
		}
	}

	// A tenant whose ID is a legacy row's first part, and rows written
	// through transactions, stay where they are on the next New.
	mustTenant(t, s, "request")
	if _, err := s.Update(tenant.In("request"), func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceApprovals, []byte("t"), "request", "apr_3")
	}); err != nil {
		t.Fatal(err)
	}
	head := m.Head()
	s2 := newStore(t, m)
	if n := s2.Adopted(storage.SpaceApprovals); n != 0 {
		t.Errorf("second New adopted %d rows", n)
	}
	if m.Head() != head {
		t.Errorf("second New wrote: head %d, was %d", m.Head(), head)
	}
	if got := scoped(t, s2, tenant.In("request"), storage.SpaceApprovals); fmt.Sprint(got) != "[request/apr_3=t]" {
		t.Errorf("rows of tenant request = %q", got)
	}
	if got := scoped(t, s2, d, storage.SpaceApprovals); len(got) != 3 {
		t.Errorf("rows of the default tenant after the second New = %q", got)
	}

	// A store over more spaces adopts only the new one.
	legacy(t, m, storage.SpaceDirectory, map[string][]string{"u": {"user", "u1"}})
	s3, err := tenant.New(m, tenant.Options{Spaces: append([]storage.Space{storage.SpaceDirectory}, spaces...)})
	if err != nil {
		t.Fatal(err)
	}
	if s3.Adopted(storage.SpaceDirectory) != 1 || s3.Adopted(storage.SpaceApprovals) != 0 {
		t.Errorf("Adopted = %d directory, %d approvals", s3.Adopted(storage.SpaceDirectory), s3.Adopted(storage.SpaceApprovals))
	}
}

// An empty space is marked without creating the default tenant, and a
// default tenant that exists is kept as it is, disabled or not.
func TestAdoptDefaultTenant(t *testing.T) {
	m := memstore.New()
	s := newStore(t, m)
	if _, err := s.Tenant(tenant.Default); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("an empty store created the default tenant: %v", err)
	}

	m2 := memstore.New()
	s0, err := tenant.New(m2, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s0.CreateTenant(tenant.Tenant{ID: tenant.Default, DisplayName: "Main", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	legacy(t, m2, storage.SpaceApprovals, map[string][]string{"r": {"request", "a"}})
	s2 := newStore(t, m2)
	tn, err := s2.Tenant(tenant.Default)
	if err != nil || tn.DisplayName != "Main" || !tn.Disabled {
		t.Errorf("default tenant = %+v, %v", tn, err)
	}
	if s2.Adopted(storage.SpaceApprovals) != 1 {
		t.Errorf("Adopted = %d", s2.Adopted(storage.SpaceApprovals))
	}
}

// A row that would be too long once scoped stops New, and nothing in its
// space moves.
func TestAdoptKeyTooLong(t *testing.T) {
	m := memstore.New()
	long := strings.Repeat("k", storage.MaxKeySize-4)
	legacy(t, m, storage.SpaceApprovals, map[string][]string{"a": {"a"}, "long": {long}})
	if _, err := tenant.New(m, tenant.Options{Spaces: spaces}); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("New = %v", err)
	}
	r, _ := m.Snapshot(m.Head())
	for _, k := range [][]byte{storage.SpaceApprovals.Key("a"), storage.SpaceApprovals.Key(long)} {
		if _, ok, _ := r.Get(k); !ok {
			t.Errorf("a failed adoption moved %.20q", k)
		}
	}
	if _, ok, _ := r.Get(storage.SpaceMeta.Key("tenancy", "approvals")); ok {
		t.Error("a failed adoption marked its space")
	}
}

// Many New calls at once over one MVCC move each row exactly once.
func TestAdoptConcurrent(t *testing.T) {
	m := memstore.New()
	rows := map[string][]string{}
	for i := range 200 {
		rows[fmt.Sprint(i)] = []string{"request", fmt.Sprintf("apr_%03d", i)}
	}
	legacy(t, m, storage.SpaceApprovals, rows)
	var wg sync.WaitGroup
	total := make(chan int, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := tenant.New(m, tenant.Options{Spaces: spaces, Retries: 100})
			if err != nil {
				t.Error(err)
				return
			}
			total <- s.Adopted(storage.SpaceApprovals)
		}()
	}
	wg.Wait()
	close(total)
	sum := 0
	for n := range total {
		sum += n
	}
	if sum != 200 {
		t.Errorf("rows moved %d times in all, want 200", sum)
	}
	if got := scoped(t, newStore(t, m), tenant.In(tenant.Default), storage.SpaceApprovals); len(got) != 200 {
		t.Errorf("%d rows in the default tenant", len(got))
	}
	r, _ := m.Snapshot(m.Head())
	n := 0
	r.Scan(storage.SpaceApprovals.Range(), func(it storage.Item) bool {
		if !bytes.HasPrefix(it.Key, storage.SpaceApprovals.Key(tenant.Default, "")) {
			t.Errorf("key %q is not in the default tenant", it.Key)
		}
		n++
		return true
	})
	if n != 200 {
		t.Errorf("%d keys in the space", n)
	}
}

// A New that loses the race reads again and finds the space adopted; with
// no retries it returns the conflict. Read and commit failures are
// returned.
func TestAdoptFailures(t *testing.T) {
	m := memstore.New()
	legacy(t, m, storage.SpaceApprovals, map[string][]string{"r": {"request", "a"}})
	h := &hooked{MVCC: m}
	h.before = func() {
		if _, err := tenant.New(m, tenant.Options{Spaces: spaces}); err != nil {
			t.Error(err)
		}
	}
	s, err := tenant.New(h, tenant.Options{Spaces: spaces})
	if err != nil {
		t.Fatal(err)
	}
	if s.Adopted(storage.SpaceApprovals) != 0 {
		t.Error("the loser of the race moved rows again")
	}

	m = memstore.New()
	legacy(t, m, storage.SpaceApprovals, map[string][]string{"r": {"request", "a"}})
	h = &hooked{MVCC: m}
	h.before = func() { tenant.New(m, tenant.Options{Spaces: spaces}) }
	if _, err := tenant.New(h, tenant.Options{Spaces: spaces, Retries: -1}); !errors.Is(err, storage.ErrConflict) {
		t.Errorf("New without retries that lost the race = %v", err)
	}

	boom := errors.New("disk full")
	m = memstore.New()
	legacy(t, m, storage.SpaceApprovals, map[string][]string{"r": {"request", "a"}})
	h = &hooked{MVCC: m, fail: func(*storage.Batch) error { return boom }}
	if _, err := tenant.New(h, tenant.Options{Spaces: spaces}); err != boom {
		t.Errorf("New on a failing commit = %v", err)
	}
	for left := range 4 {
		f := &failingMVCC{MVCC: m, left: left}
		if _, err := tenant.New(f, tenant.Options{Spaces: spaces}); !errors.Is(err, errRead) {
			t.Errorf("New with %d reads = %v", left, err)
		}
	}
	m.Close()
	if _, err := tenant.New(m, tenant.Options{Spaces: spaces}); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("New on a closed store = %v", err)
	}
}

func TestEnsureTenant(t *testing.T) {
	s := newStore(t, nil)
	a, err := s.EnsureTenant(tenant.Default)
	if err != nil || a.ID != tenant.Default {
		t.Fatalf("EnsureTenant = %+v, %v", a, err)
	}
	if _, err := s.UpdateTenant(tenant.Default, func(t *tenant.Tenant) error { t.DisplayName = "Main"; return nil }); err != nil {
		t.Fatal(err)
	}
	b, err := s.EnsureTenant(tenant.Default)
	if err != nil || b.DisplayName != "Main" || !b.Created.Equal(a.Created) {
		t.Errorf("EnsureTenant of an existing tenant = %+v, %v", b, err)
	}
	if _, err := s.EnsureTenant("Not valid"); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("EnsureTenant of an invalid ID = %v", err)
	}

	// A tenant created by someone else between the read and the create
	// is returned as it is.
	m := memstore.New()
	h := &hooked{MVCC: m}
	hs := newStore(t, h)
	h.before = func() {
		if _, err := newStore(t, m).CreateTenant(tenant.Tenant{ID: "acme", DisplayName: "Theirs"}); err != nil {
			t.Error(err)
		}
	}
	if got, err := hs.EnsureTenant("acme"); err != nil || got.DisplayName != "Theirs" {
		t.Errorf("EnsureTenant that lost the race = %+v, %v", got, err)
	}
	m.Close()
	if _, err := hs.EnsureTenant("other"); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("EnsureTenant on a closed store = %v", err)
	}
}
