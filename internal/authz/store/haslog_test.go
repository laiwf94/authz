package store

import (
	"os"
	"path/filepath"
	"testing"
)

// HasLog is about the JSON log, which only the parent process's Open
// writes.
func TestHasLog(t *testing.T) {
	inChild(t)
	if ok, err := HasLog(filepath.Join(t.TempDir(), "missing")); ok || err != nil {
		t.Fatalf("a missing directory: %v, %v", ok, err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := HasLog(dir); ok || err != nil {
		t.Fatalf("no log: %v, %v", ok, err)
	}
	if err := os.WriteFile(filepath.Join(dir, walName+".tmp"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := HasLog(dir); !ok || err != nil {
		t.Fatalf("a checkpoint's temporary file: %v, %v", ok, err)
	}

	// A store that wrote its log.
	dir = t.TempDir()
	s, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteSchema("definition user {}"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if ok, err := HasLog(dir); !ok || err != nil {
		t.Fatalf("a closed store: %v, %v", ok, err)
	}

	// A path through a file cannot be read.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := HasLog(filepath.Join(file, "dir")); err == nil {
		t.Fatal("a path through a file: no error")
	}
}
