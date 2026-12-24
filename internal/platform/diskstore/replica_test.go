package diskstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
)

func openReplica(t testing.TB, dir string) (*Replica, storage.MVCC) {
	t.Helper()
	r, s, err := OpenReplica(dir, Options{})
	if err != nil {
		t.Fatalf("OpenReplica: %v", err)
	}
	return r, s
}

// replicaEntries lists dir's entries other than the lock.
func replicaEntries(t testing.TB, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.Name() != replicaLock {
			out = append(out, e.Name())
		}
	}
	return out
}

func readCurrent(t testing.TB, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, replicaCurrent))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// TestReplicaKeepsItsCopy applies commits to a new replica's copy, closes
// it and opens it again: the copy and its history are there, and commits
// carry on from its head.
func TestReplicaKeepsItsCopy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "replica")
	r, s := openReplica(t, dir)
	if s.Head() != 0 {
		t.Fatalf("a new replica's copy is at %d", s.Head())
	}
	for i := range 20 {
		commit(t, s, fmt.Sprintf("k%02d", i%7), fmt.Sprint(i))
	}
	want := map[storage.Revision]string{}
	for rev := storage.Revision(1); rev <= s.Head(); rev++ {
		want[rev] = dump(t, s, rev)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if got := replicaEntries(t, dir); !slices.Equal(got, []string{replicaCurrent, copyName(1)}) {
		t.Fatalf("replica holds %v", got)
	}
	if held, err := Holds(dir); err != nil || held {
		t.Fatalf("Holds(replica) = %v, %v", held, err)
	}
	if held, err := HoldsReplica(dir); err != nil || !held {
		t.Fatalf("HoldsReplica = %v, %v", held, err)
	}

	r, s = openReplica(t, dir)
	defer r.Close()
	defer s.Close()
	if s.Head() != 20 {
		t.Fatalf("reopened copy is at %d, want 20", s.Head())
	}
	for rev, w := range want {
		if got := dump(t, s, rev); got != w {
			t.Fatalf("revision %d: %s, want %s", rev, got, w)
		}
	}
	if rev := commit(t, s, "k99", "x"); rev != 21 {
		t.Fatalf("commit after reopening got %d", rev)
	}
	if got := r.Dir(); got != filepath.Join(dir, copyName(1)) {
		t.Fatalf("Dir = %s", got)
	}
}

// TestReplicaRestore restores a checkpoint into a replica in use: the old
// copy reads on until it is closed and is then removed, the new copy is
// the leader's state and is the one a restart opens; a second restore
// replaces it in turn.
func TestReplicaRestore(t *testing.T) {
	dir := t.TempDir()
	r, old := openReplica(t, dir)
	defer r.Close()
	commit(t, old, "a", "1")
	commit(t, old, "b", "2")

	src, items := restoreSource(t, 300)
	fresh, err := r.Restore(src.Head(), seqOf(nil, items...))
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got := readCurrent(t, dir); got != copyName(2) {
		t.Fatalf("CURRENT names %s after the restore", got)
	}
	if got := dump(t, old, 2); got != "a=1@1 b=2@2 " {
		t.Fatalf("the old copy reads %q before it is closed", got)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, copyName(1))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the replaced copy is still there: %v", err)
	}
	sameItems(t, scanItems(t, fresh, fresh.Head()), items)
	head := fresh.Head()
	commit(t, fresh, "after", "restore")
	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, copyName(2))); err != nil {
		t.Fatalf("closing the copy in use removed it: %v", err)
	}
	r.Close()

	r, s := openReplica(t, dir)
	if s.Head() != head+1 || s.MinRevision() != head {
		t.Fatalf("reopened at head %d min %d, want %d and %d", s.Head(), s.MinRevision(), head+1, head)
	}
	sameItems(t, scanItems(t, s, head), items)

	// A second restore, closing the old copy first this time.
	_, items2 := restoreSource(t, 90)
	s.Close()
	fresh, err = r.Restore(storage.Revision(500), seqOf(nil, items2...))
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	sameItems(t, scanItems(t, fresh, 500), items2)
	if got := replicaEntries(t, dir); !slices.Equal(got, []string{replicaCurrent, copyName(3)}) {
		t.Fatalf("replica holds %v after the second restore", got)
	}
	r.Close()
}

// TestReplicaRestoreFails: a restore whose checkpoint fails, or that
// cannot name its copy at any of the steps of writing CURRENT, leaves the
// copy in use as it was and nothing of the new one; a restart opens the
// old copy. When only the directory sync after the rename fails, CURRENT
// names the new copy and both are kept until a restart opens the new one.
func TestReplicaRestoreFails(t *testing.T) {
	boom := errors.New("boom")
	steps := []string{"items", "create", "rename", "sync"}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			r, old := openReplica(t, dir)
			commit(t, old, "a", "1")
			_, items := restoreSource(t, 60)
			var ierr error
			oc, or, osync := createFile, renameFile, syncDir
			defer func() { createFile, renameFile, syncDir = oc, or, osync }()
			switch step {
			case "items":
				ierr = boom
			case "create":
				createFile = func(p string) (*os.File, error) {
					if filepath.Base(p) == replicaCurrent+".tmp" {
						return nil, boom
					}
					return oc(p)
				}
			case "rename":
				renameFile = func(a, b string) error {
					if filepath.Base(b) == replicaCurrent {
						return boom
					}
					return or(a, b)
				}
			case "sync":
				syncDir = func(d string) error {
					if d == dir {
						return boom
					}
					return osync(d)
				}
			}
			s, err := r.Restore(90, seqOf(ierr, items...))
			if !errors.Is(err, boom) || s != nil {
				t.Fatalf("Restore = %v, %v; want boom", s, err)
			}
			createFile, renameFile, syncDir = oc, or, osync
			want := []string{replicaCurrent, copyName(1)}
			if step == "sync" {
				want = append(want, copyName(2))
			}
			if got := dump(t, old, 1); got != "a=1@1 " {
				t.Fatalf("old copy reads %q", got)
			}
			old.Close()
			if got := replicaEntries(t, dir); !slices.Equal(got, want) {
				t.Fatalf("after a failed restore the replica holds %v, want %v", got, want)
			}
			r.Close()
			r, s = openReplica(t, dir)
			defer r.Close()
			defer s.Close()
			if step == "sync" {
				sameItems(t, scanItems(t, s, 90), items)
				if got := replicaEntries(t, dir); !slices.Equal(got, []string{replicaCurrent, copyName(2)}) {
					t.Fatalf("reopened replica holds %v", got)
				}
				return
			}
			if got := dump(t, s, s.Head()); s.Head() != 1 || got != "a=1@1 " {
				t.Fatalf("reopened at %d with %q", s.Head(), got)
			}
		})
	}
}

// TestReplicaCrashLeftovers opens replicas as a crash during a restore
// leaves them: a restored copy CURRENT does not yet name and a
// half-written CURRENT.tmp are removed; once CURRENT names the new copy
// the old one is removed instead.
func TestReplicaCrashLeftovers(t *testing.T) {
	_, items := restoreSource(t, 120)
	for _, renamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("renamed=%v", renamed), func(t *testing.T) {
			dir := t.TempDir()
			r, s := openReplica(t, dir)
			commit(t, s, "old", "copy")
			s.Close()
			r.Close()
			// What a crash after the restore leaves: the new copy whole, and
			// CURRENT either still old (with the temporary file) or renamed.
			restored, err := Restore(filepath.Join(dir, copyName(2)), Options{}, 200, seqOf(nil, items...))
			if err != nil {
				t.Fatal(err)
			}
			restored.Close()
			if renamed {
				if err := os.WriteFile(filepath.Join(dir, replicaCurrent), []byte(copyName(2)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(filepath.Join(dir, replicaCurrent+".tmp"), []byte("copy-0"), 0o600); err != nil {
				t.Fatal(err)
			}
			// A copy a restore had only begun, without a manifest.
			if err := os.MkdirAll(filepath.Join(dir, copyName(7)), 0o700); err != nil {
				t.Fatal(err)
			}

			r, s = openReplica(t, dir)
			defer r.Close()
			defer s.Close()
			want := copyName(1)
			if renamed {
				want = copyName(2)
				sameItems(t, scanItems(t, s, 200), items)
			} else if got := dump(t, s, s.Head()); got != "old=copy@1 " {
				t.Fatalf("reopened copy reads %q", got)
			}
			if got := replicaEntries(t, dir); !slices.Equal(got, []string{replicaCurrent, want}) {
				t.Fatalf("replica holds %v, want CURRENT and %s", got, want)
			}
			// The next copy is numbered past every one seen.
			fresh, err := r.Restore(300, seqOf(nil, items...))
			if err != nil {
				t.Fatal(err)
			}
			defer fresh.Close()
			if got := readCurrent(t, dir); got != copyName(8) {
				t.Fatalf("next copy is %s, want %s", got, copyName(8))
			}
		})
	}
}

// TestOpenReplicaRefuses: a directory holding a store, a CURRENT naming
// something else or a copy that is not there, and a replica open in
// another Replica.
func TestOpenReplicaRefuses(t *testing.T) {
	t.Run("store", func(t *testing.T) {
		dir := t.TempDir()
		mustOpen(t, dir, Options{}).Close()
		if _, _, err := OpenReplica(dir, Options{}); err == nil || !strings.Contains(err.Error(), "holds a store") {
			t.Fatalf("OpenReplica over a store: %v", err)
		}
		if held, err := HoldsReplica(dir); err != nil || held {
			t.Fatalf("HoldsReplica(store) = %v, %v", held, err)
		}
	})
	for name, current := range map[string]string{"bad name": "../elsewhere", "missing copy": copyName(4)} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, replicaCurrent), []byte(current+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := OpenReplica(dir, Options{}); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("OpenReplica: %v, want ErrCorrupt", err)
			}
		})
	}
	t.Run("in use", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no flock")
		}
		dir := t.TempDir()
		r, s := openReplica(t, dir)
		defer r.Close()
		defer s.Close()
		if _, _, err := OpenReplica(dir, Options{}); !errors.Is(err, ErrLocked) {
			t.Fatalf("a second OpenReplica: %v, want ErrLocked", err)
		}
	})
	t.Run("missing", func(t *testing.T) {
		if held, err := HoldsReplica(filepath.Join(t.TempDir(), "none")); err != nil || held {
			t.Fatalf("HoldsReplica(missing) = %v, %v", held, err)
		}
	})
}
