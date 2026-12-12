package pins

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// logOnly lists the package's tests that cannot run on storage, and why.
// Their storage counterparts are the tests in this file and the disk
// store's own crash, fault and corruption tests.
var logOnly = map[string]string{
	"TestMemoryOnlyAndLoadErrors":      "opens damaged pin files and a directory",
	"TestPersistFailureFailsClosed":    "removes the pin log's directory",
	"TestRenameFailureFailsClosed":     "blocks the pin log's rename",
	"TestToolRecordsHaveNoKind":        "reads the pin log",
	"TestUnknownKindRefused":           "writes a pin log",
	"TestSnapshotKeepsKinds":           "removes and reads the pin log",
	"TestOldFileIsConverted":           "converts an old pins file",
	"TestFailedConversionKeepsOldFile": "fails an old pins file's conversion",
	"TestPinLogClosed":                 "closes the pin log",
	"TestPinLogCutAtEveryByte":         "cuts the pin log",
	"TestPinLogDamage":                 "damages the pin log",
	"TestPinLogCompacts":               "counts the pin log's records",
	"TestPinLogReplacedUnderneath":     "replaces the pin log",
	"TestPinLogResyncsAfterFailure":    "removes the pin log's directory",
}

func inChild(t *testing.T) {
	if os.Getenv(storageEnv) != "" {
		t.Skip("runs in the parent test process")
	}
}

// TestOnStorage runs every other test of the package again, unchanged, in
// a child process whose Open keeps pins in a memory store.
func TestOnStorage(t *testing.T) {
	inChild(t)
	if testing.Short() {
		t.Skip("runs the whole package again")
	}
	skip := []string{"TestOnStorage"}
	for name := range logOnly {
		skip = append(skip, name)
	}
	sort.Strings(skip)
	cmd := exec.Command(os.Args[0], "-test.count=1", "-test.v", "-test.skip", "^("+strings.Join(skip, "|")+")$")
	cmd.Env = append(os.Environ(), storageEnv+"=memstore")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	passed := strings.Count(string(out), "\n--- PASS: ")
	if passed < 7 {
		t.Fatalf("only %d tests passed on memstore:\n%s", passed, out)
	}
	t.Logf("%d tests passed on memstore", passed)
}

// Every test in logOnly still exists, so the list cannot outlive them.
func TestLogOnlyTestsExist(t *testing.T) {
	inChild(t)
	src := ""
	for _, f := range []string{"pins_test.go", "kinds_test.go", "log_test.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src += string(b)
	}
	for name := range logOnly {
		if !strings.Contains(src, "\nfunc "+name+"(t *testing.T) {") {
			t.Errorf("%s is listed in logOnly but no longer exists", name)
		}
	}
}

// stored returns the values in m's pins key space, by key.
func stored(t *testing.T, m storage.MVCC) map[string][]byte {
	t.Helper()
	r, err := m.Snapshot(m.Head())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	if err := r.Scan(storage.SpacePins.Range(), func(it storage.Item) bool {
		out[string(it.Key)] = it.Value
		return true
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// Pins of both kinds, a quarantine and an approval come back from a disk
// store; each pin is one key holding exactly what a pin log record holds,
// and other key spaces in the same store are left alone.
func TestStorageSurvivesRestartOnDisk(t *testing.T) {
	dir := t.TempDir()
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Commit(new(storage.Batch).Put(storage.SpaceApprovals.Key("request", "apr_x"), []byte("x"))); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStorage(m, now)
	if err != nil {
		t.Fatal(err)
	}
	s.Observe("fake.echo", defA)
	s.Observe("fake.echo", defB) // quarantined
	s.Prompts().Observe("fake.echo", promptA)
	s.Observe("fake.other", defA)
	s.Observe("fake.other", defC)
	if _, err := s.Approve("fake.other", Hash(defC)); err != nil {
		t.Fatal(err)
	}
	got := stored(t, m)
	if len(got) != 3 {
		t.Fatalf("%d keys for 3 pins", len(got))
	}
	tool, _ := s.Get("fake.echo")
	want, _ := codec{}.Marshal(tool)
	if v := got[string(pinKey(key{KindTool, "fake.echo"}))]; !bytes.Equal(v, want) || bytes.Contains(v, []byte(`"kind"`)) {
		t.Fatalf("stored tool pin %s, want %s", v, want)
	}
	if !bytes.Contains(want, []byte(`<text> &`)) {
		t.Fatalf("a definition was escaped: %s", want)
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
	s2, err := OpenStorage(m, now)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := s2.Get("fake.echo"); !p.Quarantined() || !bytes.Equal(p.Definition, defA) || !bytes.Equal(p.PendingDefinition, defB) {
		t.Fatalf("tool after restart: %+v", p)
	}
	if ok, _, _ := s2.Observe("fake.echo", defB); ok {
		t.Fatal("restart reset trust")
	}
	if p, _ := s2.Prompts().Get("fake.echo"); p.Kind != KindPrompt || !bytes.Equal(p.Definition, promptA) {
		t.Fatalf("prompt after restart: %+v", p)
	}
	if p, _ := s2.Get("fake.other"); p.ApprovedBy != "admin" || p.Hash != Hash(defC) {
		t.Fatalf("approval after restart: %+v", p)
	}
	r, _ := m.Snapshot(m.Head())
	if _, ok, _ := r.Get(storage.SpaceApprovals.Key("request", "apr_x")); !ok {
		t.Fatal("a key of another space is gone")
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Commit(new(storage.Batch).Put(storage.SpaceMeta.Key("x"), nil)); err != nil {
		t.Fatalf("the store closed its MVCC: %v", err)
	}
}

// failing is an MVCC whose commits fail on demand.
type failing struct {
	storage.MVCC
	fail atomic.Bool
}

func (f *failing) Commit(b *storage.Batch, conds ...storage.Condition) (storage.Revision, error) {
	if f.fail.Load() {
		return 0, errors.New("injected commit failure")
	}
	return f.MVCC.Commit(b, conds...)
}

// A failed commit fails closed: a new tool is not trusted or kept, an
// approval does not lift the quarantine, a revert is not trusted, and a
// quarantine holds in memory and reaches the store with the next commit.
func TestStorageCommitFailures(t *testing.T) {
	m := &failing{MVCC: memstore.New()}
	s, err := OpenStorage(m, now)
	if err != nil {
		t.Fatal(err)
	}
	s.Observe("a.x", defA)
	s.Observe("a.y", defA)
	s.Observe("a.y", defB) // quarantined while the store works

	m.fail.Store(true)
	if ok, _, err := s.Observe("a.new", defA); ok || err == nil {
		t.Fatal("an unsaved new tool was trusted")
	}
	if _, ok := s.Get("a.new"); ok {
		t.Fatal("an unsaved pin was kept")
	}
	if _, err := s.Approve("a.y", Hash(defB)); err == nil || !strings.Contains(err.Error(), "pins:") {
		t.Fatalf("an unsaved approval: %v", err)
	}
	if p, _ := s.Get("a.y"); !p.Quarantined() {
		t.Fatal("a failed approval lifted the quarantine")
	}
	if ok, _, err := s.Observe("a.y", defA); ok || err == nil {
		t.Fatal("an unsaved revert was trusted")
	}
	if ok, q, err := s.Observe("a.x", defC); ok || !q || err == nil {
		t.Fatalf("the quarantine must hold when it cannot be saved: %v %v %v", ok, q, err)
	}

	m.fail.Store(false)
	if ok, _, err := s.Observe("a.z", defA); !ok || err != nil {
		t.Fatal(err)
	}
	s2, err := OpenStorage(m, now)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := s2.Get("a.x"); !p.Quarantined() || p.PendingHash != Hash(defC) {
		t.Fatalf("the quarantine was lost: %+v", p)
	}
	if p, _ := s2.Get("a.y"); !p.Quarantined() || p.PendingHash != Hash(defB) {
		t.Fatalf("a.y: %+v", p)
	}
	if _, ok := s2.Get("a.new"); ok {
		t.Fatal("a pin whose write failed was saved later")
	}
	if _, ok := s2.Get("a.z"); !ok {
		t.Fatal("the new pin was lost")
	}
}

// A damaged pins key space is refused, whatever the damage; a store that
// owns its MVCC closes it then.
func TestStorageDamage(t *testing.T) {
	good, _ := codec{}.Marshal(Pin{Tool: "a.x", Hash: Hash(defA), Definition: defA, FirstSeen: now().UTC(), ApprovedAt: now().UTC(), ApprovedBy: "first-use"})
	prompt, _ := codec{}.Marshal(Pin{Kind: KindPrompt, Tool: "a.x", Hash: Hash(promptA), Definition: promptA})
	unknown := bytes.Replace(prompt, []byte(`"prompt"`), []byte(`"resource"`), 1)
	bad := map[string]struct {
		key, value []byte
	}{
		"not json":       {pinKey(key{KindTool, "a.x"}), []byte("nope")},
		"unknown field":  {pinKey(key{KindTool, "a.x"}), bytes.Replace(good, []byte(`{`), []byte(`{"extra":1,`), 1)},
		"trailing data":  {pinKey(key{KindTool, "a.x"}), append(bytes.Clone(good), " {}"...)},
		"hash mismatch":  {pinKey(key{KindTool, "a.x"}), bytes.Replace(good, []byte(`Echo <text>`), []byte(`Echo [text]`), 1)},
		"unknown kind":   {storage.SpacePins.Key("resource", "a.x"), unknown},
		"wrong name":     {pinKey(key{KindTool, "a.y"}), good},
		"wrong kind":     {pinKey(key{KindTool, "a.x"}), prompt},
		"key of another": {storage.SpacePins.Key("", "a.x", "more"), good},
	}
	for name, kv := range bad {
		t.Run(name, func(t *testing.T) {
			m := memstore.New()
			if _, err := m.Commit(new(storage.Batch).Put(kv.key, kv.value)); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenStorage(m, now); err == nil || !strings.Contains(err.Error(), "damaged") {
				t.Fatalf("open: %v", err)
			}
			if _, err := openStorage(m, now, true); err == nil {
				t.Fatal("accepted")
			}
			if _, err := m.Commit(new(storage.Batch).Put([]byte{1}, nil)); !errors.Is(err, storage.ErrClosed) {
				t.Fatalf("an owned store was left open: %v", err)
			}
		})
	}
	m := memstore.New()
	if _, err := m.Commit(new(storage.Batch).Put(pinKey(key{KindTool, "a.x"}), good).Put(pinKey(key{KindPrompt, "a.x"}), prompt)); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStorage(m, nil)
	if err != nil || len(s.List()) != 1 || len(s.Prompts().List()) != 1 {
		t.Fatalf("undamaged pins: %v", err)
	}
	m.Close()
	if _, err := OpenStorage(m, now); err == nil || !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("open on a closed store: %v", err)
	}
}

// Concurrent observations and approvals of many pins on a disk store that
// flushes and compacts underneath keep the store equal to memory.
func TestStorageConcurrent(t *testing.T) {
	dir := t.TempDir()
	opts := diskstore.Options{MemtableSize: 16 << 10, L0Trigger: 2, TargetFileSize: 16 << 10, BaseLevelSize: 64 << 10}
	m, err := diskstore.Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenStorage(m, now)
	if err != nil {
		t.Fatal(err)
	}
	defs := [][]byte{defA, defB, defC}
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			v := s.Of([]Kind{KindTool, KindPrompt}[w%2])
			for i := range 60 {
				name := filepath.Join("srv", string(rune('a'+w)), string(rune('a'+i%12)))
				if _, _, err := v.Observe(name, defs[i%3]); err != nil {
					t.Error(err)
					return
				}
				if p, ok := v.Get(name); ok && p.Quarantined() && i%2 == 0 {
					v.Approve(name, p.PendingHash)
				}
			}
		})
	}
	wg.Wait()
	want := append(s.List(), s.Prompts().List()...)
	s.Close()
	m.Close()
	m, err = diskstore.Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s2, err := OpenStorage(m, now)
	if err != nil {
		t.Fatal(err)
	}
	got := append(s2.List(), s2.Prompts().List()...)
	if len(got) != len(want) || len(want) != 8*12 {
		t.Fatalf("%d pins after the restart, %d before", len(got), len(want))
	}
	for i := range want {
		a, _ := codec{}.Marshal(want[i])
		b, _ := codec{}.Marshal(got[i])
		if !bytes.Equal(a, b) {
			t.Fatalf("pin %d:\n%s\nwant\n%s", i, b, a)
		}
	}
}

// The seam the child process uses: Open takes its storage from it, a path
// keeps its memory store across opens and writes no file, and a failing
// seam fails Open.
func TestTestStorageSeam(t *testing.T) {
	inChild(t)
	if useTestStorage("") {
		t.Fatal("an empty kind set a storage")
	}
	defer func() { testStorage = nil }()
	if !useTestStorage("memstore") {
		t.Fatal("memstore")
	}
	if s, err := Open("", now); err != nil || s.kv == nil || !s.ownKV {
		t.Fatalf("Open(\"\") did not take the seam's storage: %v", err)
	}
	path := filepath.Join(t.TempDir(), "pins.json")
	s, err := Open(path, now)
	if err != nil {
		t.Fatal(err)
	}
	s.Observe("a.x", defA)
	s.Close()
	s2, _ := Open(path, now)
	if _, ok := s2.Get("a.x"); !ok {
		t.Fatal("the seam lost a path's pins")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a pin log was written: %v", err)
	}
	testStorage = func(string) (storage.MVCC, error) { return nil, errors.New("injected") }
	if _, err := Open(path, now); err == nil {
		t.Fatal("a failing seam opened")
	}
}
