package tenant_test

import (
	"errors"
	"testing"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Enqueue numbers a transaction's commit and leaves the wait for it to
// the caller, on an MVCC that pipelines commits; on one that does not it
// commits at once. Require conditions the commit on a row's revision
// judged after the commits numbered before it, in flight or not.
func TestEnqueueAndRequire(t *testing.T) {
	d, err := diskstore.Open(t.TempDir(), diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for name, m := range map[string]storage.MVCC{"memstore": memstore.New(), "diskstore": d} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t, m)
			mustTenant(t, s, "acme")
			sc := tenant.In("acme")
			put := func(v string) func(*tenant.Tx) error {
				return func(tx *tenant.Tx) error { return tx.Put(storage.SpaceSessions, []byte(v), "row") }
			}
			rev1, wait1, err := s.Enqueue(sc, put("1"))
			if err != nil {
				t.Fatal(err)
			}
			// A second commit conditioned on the first, enqueued before
			// waiting for it.
			rev2, wait2, err := s.Enqueue(sc, func(tx *tenant.Tx) error {
				if err := tx.Require(storage.SpaceSessions, rev1, "row"); err != nil {
					return err
				}
				return tx.Put(storage.SpaceSessions, []byte("2"), "row")
			})
			if err != nil || rev2 != rev1+1 {
				t.Fatalf("enqueue conditioned on an earlier commit: %d, %v", rev2, err)
			}
			if err := wait1(); err != nil {
				t.Fatal(err)
			}
			if err := wait2(); err != nil {
				t.Fatal(err)
			}
			// A condition on a revision that no longer wrote the row.
			_, _, err = s.Enqueue(sc, func(tx *tenant.Tx) error {
				if err := tx.Require(storage.SpaceSessions, rev1, "row"); err != nil {
					return err
				}
				return tx.Put(storage.SpaceSessions, []byte("x"), "row")
			})
			if !errors.Is(err, storage.ErrConflict) {
				t.Fatalf("stale Require: %v, want ErrConflict", err)
			}
			// Zero requires the row not to exist.
			if _, err := s.Update(sc, func(tx *tenant.Tx) error {
				if err := tx.Require(storage.SpaceSessions, 0, "other"); err != nil {
					return err
				}
				return tx.Put(storage.SpaceSessions, []byte("o"), "other")
			}); err != nil {
				t.Fatal(err)
			}
			// Nothing written: the revision read, and nothing to wait for.
			rev, wait, err := s.Enqueue(sc, func(*tenant.Tx) error { return nil })
			if err != nil || rev != m.Head() || wait() != nil {
				t.Fatalf("empty enqueue: %d, %v, head %d", rev, err, m.Head())
			}
			err = s.View(sc, func(tx *tenant.Tx) error {
				v, ok, err := tx.Get(storage.SpaceSessions, "row")
				if err != nil || !ok || string(v) != "2" {
					t.Fatalf("row %q %v %v", v, ok, err)
				}
				return tx.Require(storage.SpaceSessions, 0, "row")
			})
			if !errors.Is(err, tenant.ErrReadOnly) {
				t.Fatalf("Require in a view: %v, want ErrReadOnly", err)
			}
			if _, _, err := s.Enqueue(sc, func(tx *tenant.Tx) error { return tx.Require(storage.SpaceMeta, 0, "row") }); !errors.Is(err, tenant.ErrInvalid) {
				t.Fatalf("Require on an unscoped space: %v, want ErrInvalid", err)
			}
			if _, _, err := s.Enqueue(tenant.In("nobody"), put("1")); !errors.Is(err, tenant.ErrNotFound) {
				t.Fatalf("enqueue on a missing tenant: %v, want ErrNotFound", err)
			}
		})
	}
}
