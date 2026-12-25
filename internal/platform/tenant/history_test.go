package tenant_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// write is one row write of the history tests: a put, or a delete when
// del is set, committed at rev.
type write struct {
	rev   storage.Revision
	scope tenant.Scope
	space storage.Space
	parts []string
	val   string
	del   bool
}

func (w write) key() string { return strings.Join(w.parts, "\x1f") }

// history makes random multi-row commits over look-alike scopes, some of
// them in the registry and in a space the store does not scope, and
// returns the scopes and every row write in commit order.
func history(t *testing.T, m storage.MVCC, s *tenant.Store, steps int) ([]tenant.Scope, []write) {
	t.Helper()
	tenants := []string{"a", "ab", "a-b", "default"}
	mustTenant(t, s, tenants...)
	var scopes []tenant.Scope
	for _, tn := range tenants {
		scopes = append(scopes, tenant.In(tn))
		for _, o := range []string{"a", "default"} {
			mustOrg(t, s, tn, o)
			scopes = append(scopes, tenant.InOrg(tn, o))
		}
	}
	rng := rand.New(rand.NewPCG(3, 17))
	alphabet := []string{"", "a", "ab", "default", "\x00", "\x00\x01", "\xff", "a\x00\x01ab"}
	var log []write
	for step := 0; step < steps; step++ {
		switch rng.IntN(10) {
		case 0: // a commit of no scope's rows
			if _, err := m.Commit(new(storage.Batch).Put(storage.SpaceSchemas.Key("x", fmt.Sprint(step)), []byte("x"))); err != nil {
				t.Fatal(err)
			}
			continue
		case 1:
			if _, err := s.UpdateTenant("ab", func(tn *tenant.Tenant) error { tn.DisplayName = fmt.Sprint(step); return nil }); err != nil {
				t.Fatal(err)
			}
			continue
		}
		sc := scopes[rng.IntN(len(scopes))]
		var ws []write
		for range 1 + rng.IntN(3) {
			n := 1 + rng.IntN(3)
			parts := make([]string, n)
			for i := range parts {
				parts[i] = alphabet[rng.IntN(len(alphabet))] + alphabet[rng.IntN(len(alphabet))]
			}
			ws = append(ws, write{scope: sc, space: spaces[rng.IntN(len(spaces))], parts: parts, val: fmt.Sprintf("%s|%d", sc, step), del: rng.IntN(4) == 0})
		}
		rev, err := s.Update(sc, func(tx *tenant.Tx) error {
			for _, w := range ws {
				var err error
				if w.del {
					err = tx.Delete(w.space, w.parts...)
				} else {
					err = tx.Put(w.space, []byte(w.val), w.parts...)
				}
				if err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range ws {
			w.rev = rev
			log = append(log, w)
		}
	}
	return scopes, log
}

// rowAt is a row's value and last writing revision in the model.
type rowAt struct {
	val string
	rev storage.Revision
}

// stateAt replays log up to rev for one scope and space.
func stateAt(log []write, sc tenant.Scope, sp storage.Space, rev storage.Revision) map[string]rowAt {
	out := map[string]rowAt{}
	for _, w := range log {
		if w.rev > rev {
			break
		}
		if w.scope != sc || w.space != sp {
			continue
		}
		if w.del {
			delete(out, w.key())
		} else {
			out[w.key()] = rowAt{w.val, w.rev}
		}
	}
	return out
}

// A transaction at a past revision reads exactly the scope's rows after
// that revision, with the revisions that wrote them, on both stores.
func TestViewAt(t *testing.T) {
	for _, name := range []string{"memstore", "diskstore"} {
		t.Run(name, func(t *testing.T) {
			var m storage.MVCC = memstore.New()
			if name == "diskstore" {
				d, err := diskstore.Open(t.TempDir(), diskstore.Options{MemtableSize: 4 << 10})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { d.Close() })
				m = d
			}
			s := newStore(t, m)
			scopes, log := history(t, m, s, 400)
			for rev := m.MinRevision(); rev <= m.Head(); rev += 1 + rev%7 {
				for _, sc := range scopes {
					if err := s.ViewAt(sc, rev, func(tx *tenant.Tx) error {
						if tx.Revision() != rev {
							t.Fatalf("tx at %d reads %d", rev, tx.Revision())
						}
						for _, sp := range spaces {
							want := stateAt(log, sc, sp, rev)
							got := map[string]rowAt{}
							if err := tx.ScanRevision(sp, nil, func(p []string, v []byte, r storage.Revision) bool {
								got[strings.Join(p, "\x1f")] = rowAt{string(v), r}
								return true
							}); err != nil {
								return err
							}
							if fmt.Sprint(got) != fmt.Sprint(want) {
								t.Fatalf("%s %s at %d = %v, want %v", sc, sp, rev, got, want)
							}
							for k, w := range want {
								v, r, ok, err := tx.GetRevision(sp, strings.Split(k, "\x1f")...)
								if err != nil || !ok || string(v) != w.val || r != w.rev {
									t.Fatalf("%s GetRevision %q at %d = %q %d %v %v, want %v", sc, k, rev, v, r, ok, err, w)
								}
							}
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestViewAtErrors(t *testing.T) {
	m := memstore.New()
	s := newStore(t, m)
	mustTenant(t, s, "acme")
	before := m.Head()
	mustTenant(t, s, "late")
	if _, err := s.Update(tenant.In("late"), func(tx *tenant.Tx) error { return tx.Put(storage.SpaceSessions, []byte("v"), "k") }); err != nil {
		t.Fatal(err)
	}
	rev := m.Head()

	// A scope that did not exist at rev reads no rows there.
	if err := s.ViewAt(tenant.In("late"), before, func(tx *tenant.Tx) error {
		if _, ok, err := tx.Get(storage.SpaceSessions, "k"); ok || err != nil {
			t.Errorf("row before the tenant existed: %v %v", ok, err)
		}
		if err := tx.Put(storage.SpaceSessions, nil, "k"); !errors.Is(err, tenant.ErrReadOnly) {
			t.Errorf("Put in ViewAt = %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var kept *tenant.Tx
	if err := s.ViewAt(tenant.In("late"), rev, func(tx *tenant.Tx) error { kept = tx; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := kept.GetRevision(storage.SpaceSessions, "k"); !errors.Is(err, tenant.ErrFinished) {
		t.Errorf("GetRevision after ViewAt returned = %v", err)
	}
	if err := kept.ScanRevision(storage.SpaceSessions, nil, func([]string, []byte, storage.Revision) bool { return true }); !errors.Is(err, tenant.ErrFinished) {
		t.Errorf("ScanRevision after ViewAt returned = %v", err)
	}

	none := func(*tenant.Tx) error { t.Error("fn ran"); return nil }
	if err := s.ViewAt(tenant.In("acme"), m.Head()+1, none); !errors.Is(err, storage.ErrFutureRevision) {
		t.Errorf("ViewAt after the head = %v", err)
	}
	if err := s.ViewAt(tenant.In("nope"), rev, none); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("ViewAt of a missing tenant = %v", err)
	}
	if err := s.ViewAt(tenant.In("Bad"), rev, none); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("ViewAt of a bad scope = %v", err)
	}
	// Disabling refuses reads of the past too.
	if _, err := s.UpdateTenant("late", func(tn *tenant.Tenant) error { tn.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.ViewAt(tenant.In("late"), rev, none); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("ViewAt of a disabled tenant = %v", err)
	}
	if err := m.Compact(rev); err != nil {
		t.Fatal(err)
	}
	if err := s.ViewAt(tenant.In("acme"), before, none); !errors.Is(err, storage.ErrCompacted) {
		t.Errorf("ViewAt of a compacted revision = %v", err)
	}
	f := &failingMVCC{MVCC: m, left: 100}
	sf := mustNew(t, f)
	f.left = 1 // the tenant record, then the snapshot's read fails
	if err := sf.ViewAt(tenant.In("acme"), rev, func(tx *tenant.Tx) error {
		_, _, _, err := tx.GetRevision(storage.SpaceSessions, "k")
		return err
	}); !errors.Is(err, errRead) {
		t.Errorf("ViewAt with failing reads = %v", err)
	}
	m.Close()
	if err := s.ViewAt(tenant.In("acme"), rev, none); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("ViewAt on a closed store = %v", err)
	}
}

// mustNew is tenant.New over m for a store whose spaces are adopted already.
func mustNew(t *testing.T, m storage.MVCC) *tenant.Store {
	t.Helper()
	s, err := tenant.New(m, tenant.Options{Spaces: spaces})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// In an Update, rows the transaction wrote report revision zero, the rest
// the revision that wrote them.
func TestRevisionOfOwnWrites(t *testing.T) {
	s := newStore(t, nil)
	mustTenant(t, s, "acme")
	r1, err := s.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		for _, k := range []string{"a", "b", "c"} {
			if err := tx.Put(storage.SpaceSessions, []byte(k), k); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(tenant.In("acme"), func(tx *tenant.Tx) error {
		if err := tx.Put(storage.SpaceSessions, []byte("B"), "b"); err != nil {
			return err
		}
		if err := tx.Put(storage.SpaceSessions, []byte("d"), "d"); err != nil {
			return err
		}
		if err := tx.Delete(storage.SpaceSessions, "c"); err != nil {
			return err
		}
		var got []string
		if err := tx.ScanRevision(storage.SpaceSessions, nil, func(p []string, v []byte, r storage.Revision) bool {
			got = append(got, fmt.Sprintf("%s=%s@%d", p[0], v, r))
			return true
		}); err != nil {
			return err
		}
		if want := []string{fmt.Sprintf("a=a@%d", r1), "b=B@0", "d=d@0"}; !slices.Equal(got, want) {
			t.Errorf("scan = %q, want %q", got, want)
		}
		if v, r, ok, err := tx.GetRevision(storage.SpaceSessions, "b"); string(v) != "B" || r != 0 || !ok || err != nil {
			t.Errorf("GetRevision(b) = %q %d %v %v", v, r, ok, err)
		}
		if v, r, ok, err := tx.GetRevision(storage.SpaceSessions, "a"); string(v) != "a" || r != r1 || !ok || err != nil {
			t.Errorf("GetRevision(a) = %q %d %v %v", v, r, ok, err)
		}
		if _, _, ok, err := tx.GetRevision(storage.SpaceSessions, "c"); ok || err != nil {
			t.Errorf("GetRevision(c) = %v %v", ok, err)
		}
		if _, _, ok, err := tx.GetRevision(storage.SpaceSessions, "e"); ok || err != nil {
			t.Errorf("GetRevision(e) = %v %v", ok, err)
		}
		if _, _, _, err := tx.GetRevision(storage.SpaceSchemas, "e"); !errors.Is(err, tenant.ErrInvalid) {
			t.Errorf("GetRevision in an unscoped space = %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The change feed of each scope, read in pages of every size, is exactly
// the scope's writes in commit order, with no other scope's rows, and
// replaying it gives the scope's rows at the head.
func TestChanges(t *testing.T) {
	m := memstore.New()
	s := newStore(t, m)
	scopes, log := history(t, m, s, 300)
	head := m.Head()
	for _, sc := range scopes {
		for _, sp := range spaces {
			var want []string
			for _, w := range log {
				if w.scope == sc && w.space == sp {
					val := w.val
					if w.del {
						val = "" // a delete carries no value
					}
					want = append(want, fmt.Sprintf("%08d %q %s %v", w.rev, w.parts, val, w.del))
				}
			}
			// The feed is in key order within a batch, the log in
			// write order, and a batch's last write of a row wins.
			want = lastWins(want)
			for _, limit := range []int{0, 1, 2, 5, 1000} {
				var got []string
				after := storage.Revision(0)
				for page := 0; ; page++ {
					cs, next, err := s.Changes(sc, sp, after, limit)
					if err != nil {
						t.Fatal(err)
					}
					if next < after || next > head {
						t.Fatalf("next %d after %d, head %d", next, after, head)
					}
					rows := 0
					for i, c := range cs {
						if c.Revision <= after || c.Revision > next || (i > 0 && c.Revision <= cs[i-1].Revision) {
							t.Fatalf("batch at %d out of order (after %d, next %d)", c.Revision, after, next)
						}
						if limit > 0 && i > 0 && rows >= limit {
							t.Fatalf("limit %d: a batch started after %d rows", limit, rows)
						}
						rows += len(c.Rows)
						for _, r := range c.Rows {
							got = append(got, fmt.Sprintf("%08d %q %s %v", c.Revision, r.Parts, r.Value, r.Delete))
						}
					}
					if next == head {
						break
					}
					if len(cs) == 0 {
						t.Fatalf("an empty page stopped at %d before the head %d", next, head)
					}
					after = next
				}
				slices.Sort(got)
				if !slices.Equal(got, want) {
					t.Fatalf("%s %s limit %d: feed\n%q\nwant\n%q", sc, sp, limit, got, want)
				}
			}
		}
	}
}

func TestChangesErrors(t *testing.T) {
	m := memstore.New()
	s := newStore(t, m)
	mustTenant(t, s, "acme", "off")
	if _, err := s.Update(tenant.In("acme"), func(tx *tenant.Tx) error { return tx.Put(storage.SpaceSessions, []byte("v"), "k") }); err != nil {
		t.Fatal(err)
	}
	if cs, next, err := s.Changes(tenant.In("acme"), storage.SpaceSessions, m.Head(), 0); err != nil || len(cs) != 0 || next != m.Head() {
		t.Errorf("Changes at the head = %v %d %v", cs, next, err)
	}
	if _, _, err := s.Changes(tenant.In("acme"), storage.SpaceSessions, m.Head()+1, 0); !errors.Is(err, storage.ErrFutureRevision) {
		t.Errorf("Changes after the head = %v", err)
	}
	if _, _, err := s.Changes(tenant.In("acme"), storage.SpaceSchemas, 0, 0); !errors.Is(err, tenant.ErrInvalid) {
		t.Errorf("Changes of an unscoped space = %v", err)
	}
	if _, _, err := s.Changes(tenant.In("nope"), storage.SpaceSessions, 0, 0); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("Changes of a missing tenant = %v", err)
	}
	if _, err := s.UpdateTenant("off", func(tn *tenant.Tenant) error { tn.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Changes(tenant.In("off"), storage.SpaceSessions, 0, 0); !errors.Is(err, tenant.ErrDisabled) {
		t.Errorf("Changes of a disabled tenant = %v", err)
	}
	// A damaged row key in the scope is reported.
	bad := append(storage.SpaceSessions.Key("acme", ""), 'x', 0, 0x07)
	if _, err := m.Commit(new(storage.Batch).Put(bad, nil)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Changes(tenant.In("acme"), storage.SpaceSessions, 0, 0); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("Changes over a damaged key = %v", err)
	}
	if err := m.Compact(m.Head()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Changes(tenant.In("acme"), storage.SpaceSessions, 0, 0); !errors.Is(err, storage.ErrCompacted) {
		t.Errorf("Changes from a compacted revision = %v", err)
	}
	if _, _, err := mustNew(t, &emptyChanges{m}).Changes(tenant.In("acme"), storage.SpaceSessions, 0, 0); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("Changes over a store that lost its history = %v", err)
	}
}

// lastWins keeps, of entries "revision parts value del" in write order,
// the last for each revision and parts, sorted.
func lastWins(entries []string) []string {
	last := map[string]string{}
	for _, e := range entries {
		i := strings.Index(e, "] ")
		last[e[:i+1]] = e
	}
	var out []string
	for _, e := range last {
		out = append(out, e)
	}
	slices.Sort(out)
	return out
}

// emptyChanges is an MVCC whose change history is missing.
type emptyChanges struct{ storage.MVCC }

func (emptyChanges) Changes(storage.Revision, int) ([]storage.Change, error) { return nil, nil }

// ScopesIn names exactly the scopes each committed batch wrote rows of
// in a space, over look-alike scopes and batches of other spaces and of
// the registry, and refuses a key of the space that is not a row key.
func TestScopesIn(t *testing.T) {
	m := memstore.New()
	s := newStore(t, m)
	_, log := history(t, m, s, 300)
	want := map[storage.Revision]map[storage.Space][]tenant.Scope{}
	for _, w := range log {
		if want[w.rev] == nil {
			want[w.rev] = map[storage.Space][]tenant.Scope{}
		}
		if !slices.Contains(want[w.rev][w.space], w.scope) {
			want[w.rev][w.space] = append(want[w.rev][w.space], w.scope)
		}
	}
	var batches []storage.Change
	for after := storage.Revision(0); after < m.Head(); {
		page, err := m.Changes(after, 64)
		if err != nil || len(page) == 0 {
			t.Fatalf("Changes(%d) = %d batches, %v", after, len(page), err)
		}
		batches = append(batches, page...)
		after = page[len(page)-1].Revision
	}
	seen := 0
	for _, b := range batches {
		for _, sp := range append(slices.Clone(spaces), storage.SpaceConfig) {
			got, err := tenant.ScopesIn(b, sp)
			if err != nil {
				t.Fatalf("ScopesIn(%d, %s): %v", b.Revision, sp, err)
			}
			// One transaction is one scope.
			if len(got) > 1 {
				t.Fatalf("ScopesIn(%d, %s) = %v: one transaction wrote more than one scope", b.Revision, sp, got)
			}
			w := want[b.Revision][sp]
			if fmt.Sprint(got) != fmt.Sprint(w) {
				t.Fatalf("ScopesIn(%d, %s) = %v, want %v", b.Revision, sp, got, w)
			}
			seen += len(got)
		}
	}
	if seen == 0 {
		t.Fatal("no scoped batches")
	}

	// A batch with rows of two scopes names both, once each, in order.
	two := storage.Change{Revision: 9, Mutations: []storage.Mutation{
		{Key: rowKey(storage.SpaceConfig, "b", "o", "x")},
		{Key: rowKey(storage.SpaceSessions, "c", "", "x")},
		{Key: rowKey(storage.SpaceConfig, "a", "", "x"), Delete: true},
		{Key: rowKey(storage.SpaceConfig, "b", "o", "y")},
	}}
	if got, err := tenant.ScopesIn(two, storage.SpaceConfig); err != nil ||
		!slices.Equal(got, []tenant.Scope{tenant.InOrg("b", "o"), tenant.In("a")}) {
		t.Errorf("ScopesIn(two) = %v, %v", got, err)
	}
	bad := storage.Change{Revision: 10, Mutations: []storage.Mutation{{Key: []byte{byte(storage.SpaceConfig), 'x'}}}}
	if _, err := tenant.ScopesIn(bad, storage.SpaceConfig); !errors.Is(err, storage.ErrInvalid) {
		t.Errorf("ScopesIn(bad) = %v, want ErrInvalid", err)
	}
	if got, err := tenant.ScopesIn(bad, storage.SpaceSessions); err != nil || len(got) != 0 {
		t.Errorf("ScopesIn(bad, another space) = %v, %v", got, err)
	}
}

// rowKey is the key of a scoped row as package tenant lays it out.
func rowKey(sp storage.Space, tn, org string, parts ...string) []byte {
	k := storage.AppendString(storage.AppendString([]byte{byte(sp)}, tn), org)
	for _, p := range parts {
		k = storage.AppendString(k, p)
	}
	return k
}
