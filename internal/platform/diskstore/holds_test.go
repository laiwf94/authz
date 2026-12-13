package diskstore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
)

func TestHolds(t *testing.T) {
	if ok, err := Holds(filepath.Join(t.TempDir(), "missing")); ok || err != nil {
		t.Fatalf("a missing directory: %v, %v", ok, err)
	}
	foreign := t.TempDir()
	for _, name := range []string{"grantd.wal", "README", "x.seg", "0000000000000000000a.seg", "00000000000000000001.txt", "00000000000000000001"} {
		if err := os.WriteFile(filepath.Join(foreign, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := Holds(foreign); ok || err != nil {
		t.Fatalf("other files only: %v, %v", ok, err)
	}
	for _, name := range []string{"LOCK", manifestName, segName(7), logName(3)} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if ok, err := Holds(dir); !ok || err != nil {
			t.Errorf("%s: %v, %v", name, ok, err)
		}
	}

	// A store that was opened, written, flushed and closed.
	dir := t.TempDir()
	s, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(new(storage.Batch).Put(storage.SpaceSchemas.Key("k"), []byte("v"))); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if ok, err := Holds(dir); !ok || err != nil {
		t.Fatalf("a closed store: %v, %v", ok, err)
	}

	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Holds(file); err == nil {
		t.Fatal("a file instead of a directory: no error")
	}
}
