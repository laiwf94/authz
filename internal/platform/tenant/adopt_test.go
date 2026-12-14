package tenant_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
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

// marker returns the tenancy marker of space sp.
func marker(t *testing.T, m storage.MVCC, sp storage.Space) (string, bool) {
	t.Helper()
	r, err := m.Snapshot(m.Head())
	if err != nil {
		t.Fatal(err)
	}
	it, ok, err := r.Get(storage.SpaceMeta.Key("tenancy", sp.String()))
	if err != nil {
		t.Fatal(err)
	}
	return string(it.Value), ok
}

func sorted(s []string) []string { slices.Sort(s); return s }

// legacyRows writes n unscoped approval rows, and some under the default
// tenant's prefix, in commits of 500, and returns what the default tenant
// must hold afterwards.
func legacyRows(t *testing.T, m storage.MVCC, n, underDefault int) []string {
	t.Helper()
	var want []string
	var b storage.Batch
	flush := func() {
		if b.Len() > 0 {
			if _, err := m.Commit(&b); err != nil {
				t.Fatal(err)
			}
			b.Reset()
		}
	}
	for i := range n {
		k := fmt.Sprintf("apr_%05d", i)
		b.Put(storage.SpaceApprovals.Key("request", k), []byte("v"+k))
		want = append(want, "request/"+k+"=v"+k)
		if b.Len() == 500 {
			flush()
		}
	}
	for i := range underDefault {
		k := fmt.Sprint(i)
		b.Put(storage.SpaceApprovals.Key(tenant.Default, "", k), []byte("d"+k))
		want = append(want, "default//"+k+"=d"+k)
	}
	flush()
	slices.Sort(want)
	return want
}

// A space larger than a batch moves in several commits, each recorded in
// the marker, with every row moved exactly once, rows under the default
// tenant's prefix included.
func TestAdoptBatches(t *testing.T) {
	for _, c := range []struct{ rows, underDefault, batch int }{
		{1000, 0, 7}, {1000, 5, 100}, {10, 25, 3}, {0, 4, 4}, {9, 0, 3}, {1, 0, 1},
	} {
		t.Run(fmt.Sprintf("%d+%d/%d", c.rows, c.underDefault, c.batch), func(t *testing.T) {
			m := memstore.New()
			want := legacyRows(t, m, c.rows, c.underDefault)
			var markers []string
			h := &hooked{MVCC: m}
			h.fail = func(b *storage.Batch) error {
				for _, mu := range b.Mutations() {
					if bytes.Equal(mu.Key, storage.SpaceMeta.Key("tenancy", "approvals")) {
						markers = append(markers, string(mu.Value))
					}
				}
				return nil
			}
			s, err := tenant.New(h, tenant.Options{Spaces: spaces, AdoptBatch: c.batch})
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Adopted(storage.SpaceApprovals); got != len(want) {
				t.Errorf("Adopted = %d, want %d", got, len(want))
			}
			if got := sorted(scoped(t, s, tenant.In(tenant.Default), storage.SpaceApprovals)); !slices.Equal(got, want) {
				t.Errorf("default tenant holds %q, want %q", got, want)
			}
			// The rows under the prefix move in the first commit; after
			// that each commit moves a batch.
			commits := 1
			if first := max(0, c.batch-c.underDefault); c.rows > first {
				commits += (c.rows - first + c.batch - 1) / c.batch
			}
			if len(markers) != commits || markers[len(markers)-1] != "1" {
				t.Errorf("markers %q, want %d commits ending in \"1\"", markers, commits)
			}
			for _, mk := range markers[:len(markers)-1] {
				if mk[0] != '0' {
					t.Errorf("marker %q of a move under way", mk)
				}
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
			if n != len(want) {
				t.Errorf("%d keys in the space, want %d", n, len(want))
			}
		})
	}
}

// A New that stops part way through a move (a failed write) leaves the
// rows it moved recorded, and the next New carries on from there.
func TestAdoptResumes(t *testing.T) {
	for stop := 1; stop <= 6; stop++ {
		m := memstore.New()
		want := legacyRows(t, m, 50, 3)
		commits := 0
		boom := errors.New("disk full")
		h := &hooked{MVCC: m, fail: func(b *storage.Batch) error {
			if !bytes.HasPrefix(b.Mutations()[0].Key, []byte{byte(storage.SpaceApprovals)}) {
				return nil // another space's marker
			}
			commits++
			if commits == stop {
				return boom
			}
			return nil
		}}
		if _, err := tenant.New(h, tenant.Options{Spaces: spaces, AdoptBatch: 10}); err != boom {
			t.Fatalf("stop %d: New = %v", stop, err)
		}
		mk, ok := marker(t, m, storage.SpaceApprovals)
		if (stop == 1) == ok || (ok && mk[0] != '0') {
			t.Fatalf("stop %d: marker %q %v", stop, mk, ok)
		}
		s, err := tenant.New(m, tenant.Options{Spaces: spaces, AdoptBatch: 10})
		if err != nil {
			t.Fatal(err)
		}
		moved := 3 + 10*(stop-1) - 3*min(1, stop-1) // the first commit moves the 3 under the prefix and 7 more
		if stop == 1 {
			moved = 0
		}
		if got := s.Adopted(storage.SpaceApprovals); got != len(want)-moved {
			t.Errorf("stop %d: second New moved %d, want %d", stop, got, len(want)-moved)
		}
		if got := sorted(scoped(t, s, tenant.In(tenant.Default), storage.SpaceApprovals)); !slices.Equal(got, want) {
			t.Errorf("stop %d: default tenant = %q", stop, got)
		}
		if mk, _ := marker(t, m, storage.SpaceApprovals); mk != "1" {
			t.Errorf("stop %d: marker %q", stop, mk)
		}
	}
}

// Many New calls with small batches share a large move without moving a
// row twice; a damaged marker stops New; and a row too long once scoped
// stops it before the first batch, wherever the row is.
func TestAdoptBatchesShared(t *testing.T) {
	m := memstore.New()
	want := legacyRows(t, m, 700, 2)
	var wg sync.WaitGroup
	total := make(chan int, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := tenant.New(m, tenant.Options{Spaces: spaces, Retries: 1000, AdoptBatch: 13})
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
	if sum != len(want) {
		t.Errorf("rows moved %d times in all, want %d", sum, len(want))
	}
	if got := sorted(scoped(t, newStore(t, m), tenant.In(tenant.Default), storage.SpaceApprovals)); !slices.Equal(got, want) {
		t.Errorf("default tenant holds %d rows", len(got))
	}

	for _, v := range []string{"", "0", "2", "x1"} {
		m := memstore.New()
		legacyRows(t, m, 3, 0)
		if _, err := m.Commit(new(storage.Batch).Put(storage.SpaceMeta.Key("tenancy", "approvals"), []byte(v))); err != nil {
			t.Fatal(err)
		}
		if _, err := tenant.New(m, tenant.Options{Spaces: spaces}); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("New with marker %q = %v", v, err)
		}
	}

	m = memstore.New()
	legacyRows(t, m, 30, 0)
	legacy(t, m, storage.SpaceApprovals, map[string][]string{"long": {"z" + strings.Repeat("k", storage.MaxKeySize-5)}})
	head := m.Head()
	if _, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceApprovals}, AdoptBatch: 2}); !errors.Is(err, storage.ErrInvalid) {
		t.Fatalf("New = %v", err)
	}
	if m.Head() != head {
		t.Error("a move that cannot finish wrote")
	}
}

// BenchmarkAdopt moves 100,000 unscoped rows into the default tenant in
// batches of DefaultAdoptBatch; it reports the time per row.
func BenchmarkAdopt(b *testing.B) {
	const rows = 100000
	for b.Loop() {
		b.StopTimer()
		m := memstore.New()
		var batch storage.Batch
		for i := range rows {
			batch.Put(storage.SpaceRelationships.Key("doc", fmt.Sprintf("d%06d", i), "viewer", "user", fmt.Sprint(i%977), ""), nil)
		}
		if _, err := m.Commit(&batch); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		s, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceRelationships}})
		if err != nil || s.Adopted(storage.SpaceRelationships) != rows {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*rows), "ns/row")
}

// ScopedSince is the revision of the commit that finished a space's
// adoption, or that marked an empty space scoped; Scopes says which spaces
// a store scopes.
func TestScopedSince(t *testing.T) {
	m := memstore.New()
	rows := map[string][]string{}
	for i := range 5 {
		rows[fmt.Sprint(i)] = []string{"request", fmt.Sprintf("apr_%d", i)}
	}
	legacy(t, m, storage.SpaceApprovals, rows)
	s, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceApprovals, storage.SpaceSessions}, AdoptBatch: 2})
	if err != nil {
		t.Fatal(err)
	}
	apr, err := s.ScopedSince(storage.SpaceApprovals)
	if err != nil {
		t.Fatal(err)
	}
	ses, err := s.ScopedSince(storage.SpaceSessions)
	if err != nil {
		t.Fatal(err)
	}
	// Spaces adopt in the order of their bytes: the empty sessions space
	// is marked by the commit after the old rows, then three commits move
	// the five approvals two at a time.
	if ses != 2 || apr != 5 || m.Head() != 5 {
		t.Fatalf("approvals scoped since %d, sessions since %d, head %d", apr, ses, m.Head())
	}
	// Before apr the default tenant reads only the rows moved so far;
	// from it on, all of them.
	for rev, want := range map[storage.Revision]int{apr - 1: 4, apr: 5} {
		n := 0
		if err := s.ViewAt(tenant.In(tenant.Default), rev, func(tx *tenant.Tx) error {
			return tx.Scan(storage.SpaceApprovals, nil, func([]string, []byte) bool { n++; return true })
		}); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("revision %d reads %d adopted rows, want %d", rev, n, want)
		}
	}
	// A later New writes nothing and reports the same revisions.
	s2, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceApprovals, storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s2.ScopedSince(storage.SpaceApprovals); err != nil || got != apr || m.Head() != 5 {
		t.Fatalf("again: %d %v at head %d", got, err, m.Head())
	}
	if _, err := s.ScopedSince(storage.SpacePins); !errors.Is(err, tenant.ErrInvalid) {
		t.Fatalf("a space the store does not scope: %v", err)
	}
	if !s.Scopes(storage.SpaceApprovals) || !s.Scopes(storage.SpaceSessions) || s.Scopes(storage.SpacePins) || s.Scopes(storage.SpaceTenants) {
		t.Fatal("Scopes disagrees with Options.Spaces")
	}
	// A marker another version wrote is refused.
	if _, err := m.Commit(new(storage.Batch).Put(storage.SpaceMeta.Key("tenancy", storage.SpaceSessions.String()), []byte("2"))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScopedSince(storage.SpaceSessions); !errors.Is(err, tenant.ErrInvalid) {
		t.Fatalf("an unknown marker: %v", err)
	}
	m.Close()
	if _, err := s.ScopedSince(storage.SpaceApprovals); err == nil {
		t.Fatal("ScopedSince on a closed store")
	}
}
