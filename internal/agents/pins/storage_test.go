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
	"github.com/laiwf94/authz/internal/platform/tenant"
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

// tenants returns a tenant store over m scoping the pins key space, with
// the default tenant.
func tenants(t *testing.T, m storage.MVCC) *tenant.Store {
	t.Helper()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpacePins}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	return ts
}

var dflt = tenant.In(tenant.Default)

// openOn opens a store in the default tenant of m.
func openOn(t *testing.T, m storage.MVCC) (*Store, error) {
	t.Helper()
	return OpenStorage(tenants(t, m), dflt, now)
}

// rowName is the name stored returns for the pin row of k.
func rowName(k key) string { return strings.Join(pinParts(k), "/") }

// stored returns the values of the pin rows of the default tenant in m,
// by row name.
func stored(t *testing.T, m storage.MVCC) map[string][]byte {
	t.Helper()
	return storedIn(t, tenants(t, m), dflt)
}

func storedIn(t *testing.T, ts *tenant.Store, sc tenant.Scope) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	if err := ts.View(sc, func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpacePins, nil, func(parts []string, v []byte) bool {
			out[strings.Join(parts, "/")] = bytes.Clone(v)
			return true
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// plant writes value to the pin row parts of the default tenant in m.
func plant(t *testing.T, m storage.MVCC, value []byte, parts ...string) {
	t.Helper()
	if _, err := tenants(t, m).Update(dflt, func(tx *tenant.Tx) error {
		return tx.Put(storage.SpacePins, value, parts...)
	}); err != nil {
		t.Fatal(err)
	}
}

// Pins of both kinds, a quarantine and an approval come back from a disk
// store; each pin is one row of the tenant holding exactly what a pin log
// record holds, and other key spaces in the same store are left alone.
func TestStorageSurvivesRestartOnDisk(t *testing.T) {
	dir := t.TempDir()
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Commit(new(storage.Batch).Put(storage.SpaceApprovals.Key("request", "apr_x"), []byte("x"))); err != nil {
		t.Fatal(err)
	}
	s, err := openOn(t, m)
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
		t.Fatalf("%d rows for 3 pins", len(got))
	}
	tool, _ := s.Get("fake.echo")
	want, _ := codec{}.Marshal(tool)
	if v := got[rowName(key{KindTool, "fake.echo"})]; !bytes.Equal(v, want) || bytes.Contains(v, []byte(`"kind"`)) {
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
	s2, err := openOn(t, m)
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
	s, err := openOn(t, m)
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
	s2, err := openOn(t, m)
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
	tool := pinParts(key{KindTool, "a.x"})
	bad := map[string]struct {
		parts []string
		value []byte
	}{
		"not json":       {tool, []byte("nope")},
		"unknown field":  {tool, bytes.Replace(good, []byte(`{`), []byte(`{"extra":1,`), 1)},
		"trailing data":  {tool, append(bytes.Clone(good), " {}"...)},
		"hash mismatch":  {tool, bytes.Replace(good, []byte(`Echo <text>`), []byte(`Echo [text]`), 1)},
		"unknown kind":   {[]string{"resource", "a.x"}, unknown},
		"wrong name":     {pinParts(key{KindTool, "a.y"}), good},
		"wrong kind":     {tool, prompt},
		"row of another": {[]string{"", "a.x", "more"}, good},
		"short row":      {[]string{""}, good},
	}
	for name, kv := range bad {
		t.Run(name, func(t *testing.T) {
			m := memstore.New()
			plant(t, m, kv.value, kv.parts...)
			if _, err := openOn(t, m); err == nil || !strings.Contains(err.Error(), "damaged") {
				t.Fatalf("open: %v", err)
			}
			if _, err := openOwned(m, now); err == nil {
				t.Fatal("accepted")
			}
			if _, err := m.Commit(new(storage.Batch).Put([]byte{1}, nil)); !errors.Is(err, storage.ErrClosed) {
				t.Fatalf("an owned store was left open: %v", err)
			}
		})
	}
	m := memstore.New()
	plant(t, m, good, tool...)
	plant(t, m, prompt, pinParts(key{KindPrompt, "a.x"})...)
	ts := tenants(t, m)
	s, err := OpenStorage(ts, dflt, nil)
	if err != nil || len(s.List()) != 1 || len(s.Prompts().List()) != 1 {
		t.Fatalf("undamaged pins: %v", err)
	}
	m.Close()
	if _, err := OpenStorage(ts, dflt, now); err == nil || !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("open on a closed store: %v", err)
	}
	if _, err := openOwned(memstore.New(), now); err != nil {
		t.Fatalf("openOwned on an empty store: %v", err)
	}
	m = memstore.New()
	m.Close()
	if _, err := openOwned(m, now); !errors.Is(err, storage.ErrClosed) {
		t.Fatalf("openOwned on a closed store: %v", err)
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
	s, err := openOn(t, m)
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
	s2, err := openOn(t, m)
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

// Pins written before tenancy, one unscoped key per pin, load as the
// default tenant's after the first tenant store opens the MVCC, with their
// exact bytes, and the unscoped keys are gone.
func TestStorageAdoptsUnscopedPins(t *testing.T) {
	m := memstore.New()
	tool, _ := codec{}.Marshal(Pin{Tool: "a.x", Hash: Hash(defA), Definition: defA, FirstSeen: now().UTC(), ApprovedAt: now().UTC(), ApprovedBy: "first-use"})
	prompt, _ := codec{}.Marshal(Pin{Kind: KindPrompt, Tool: "a.x", Hash: Hash(promptA), Definition: promptA})
	var b storage.Batch
	b.Put(storage.SpacePins.Key("", "a.x"), tool)
	b.Put(storage.SpacePins.Key("prompt", "a.x"), prompt)
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}
	s, err := openOn(t, m)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := s.Get("a.x"); !ok || !bytes.Equal(p.Definition, defA) {
		t.Fatalf("tool pin: %+v %v", p, ok)
	}
	if p, ok := s.Prompts().Get("a.x"); !ok || !bytes.Equal(p.Definition, promptA) {
		t.Fatalf("prompt pin: %+v %v", p, ok)
	}
	if ok, _, _ := s.Observe("a.x", defB); ok {
		t.Fatal("an adopted pin did not hold")
	}
	got := stored(t, m)
	if p, _ := s.Get("a.x"); len(got) != 2 || !bytes.Equal(got["prompt/a.x"], prompt) {
		t.Fatalf("stored after adoption: %d rows, %+v", len(got), p)
	}
	r, _ := m.Snapshot(m.Head())
	for _, k := range [][]byte{storage.SpacePins.Key("", "a.x"), storage.SpacePins.Key("prompt", "a.x")} {
		if _, ok, _ := r.Get(k); ok {
			t.Errorf("unscoped key %q is still there", k)
		}
	}
}

// Stores of two tenants and an organization over one MVCC each see their
// own pins only: one tool name trusted with three definitions stays three
// separate pins, across a restart; a disabled tenant's store fails closed.
func TestStorageTenantsAreSeparate(t *testing.T) {
	m := memstore.New()
	ts := tenants(t, m)
	if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "eng"}); err != nil {
		t.Fatal(err)
	}
	scopes := []tenant.Scope{dflt, tenant.In("acme"), tenant.InOrg("acme", "eng")}
	defs := [][]byte{defA, defB, defC}
	for i, sc := range scopes {
		s, err := OpenStorage(ts, sc, now)
		if err != nil {
			t.Fatal(err)
		}
		if ok, _, err := s.Observe("a.x", defs[i]); !ok || err != nil {
			t.Fatalf("%s: first use: %v %v", sc, ok, err)
		}
	}
	for i, sc := range scopes {
		s, err := OpenStorage(ts, sc, now)
		if err != nil {
			t.Fatal(err)
		}
		if l := s.List(); len(l) != 1 || l[0].Hash != Hash(defs[i]) {
			t.Fatalf("%s holds %+v", sc, l)
		}
		if ok, q, _ := s.Observe("a.x", defs[(i+1)%3]); ok || !q {
			t.Fatalf("%s trusted another tenant's definition", sc)
		}
		if got := storedIn(t, ts, sc); len(got) != 1 {
			t.Fatalf("%s has %d rows", sc, len(got))
		}
	}

	s, err := OpenStorage(ts, tenant.In("acme"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := s.Observe("a.new", defA); ok || !errors.Is(err, tenant.ErrDisabled) {
		t.Fatalf("a new tool in a disabled tenant: %v %v", ok, err)
	}
	for _, sc := range scopes[1:] {
		if _, err := OpenStorage(ts, sc, now); !errors.Is(err, tenant.ErrDisabled) {
			t.Errorf("open %s of a disabled tenant: %v", sc, err)
		}
	}
	if _, err := OpenStorage(ts, tenant.In("nobody"), now); !errors.Is(err, tenant.ErrNotFound) {
		t.Errorf("open of a missing tenant: %v", err)
	}
	if got := storedIn(t, ts, dflt); len(got) != 1 {
		t.Errorf("the default tenant has %d rows", len(got))
	}
}
