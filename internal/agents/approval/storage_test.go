package approval

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// logOnly lists the package's tests that cannot run on storage, and why.
// Their storage counterparts are the tests in this file and the disk
// store's own crash, fault and corruption tests.
var logOnly = map[string]string{
	"TestOpenCompactsToTheLiveRequests":  "reads the log's records",
	"TestOpenSyncsTheDirectoryOfANewLog": "fails the log directory's fsync",
	"TestOpenSnapshotFailure":            "fails the log's snapshot",
	"TestLogCutAtEveryByte":              "cuts the log",
	"TestLogDamage":                      "damages the log",
	"TestLogWriteFailures":               "injects faults into the log's file",
	"TestLogCompacts":                    "counts the log's records",
}

func inChild(t *testing.T) {
	if os.Getenv(storageEnv) != "" {
		t.Skip("runs in the parent test process")
	}
}

// TestOnStorage runs every other test of the package again, unchanged, in
// a child process whose New and Open keep requests in a memory store.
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
	if passed < 41 {
		t.Fatalf("only %d tests passed on memstore:\n%s", passed, out)
	}
	t.Logf("%d tests passed on memstore", passed)
}

// Every test in logOnly still exists, so the list cannot outlive them.
func TestLogOnlyTestsExist(t *testing.T) {
	inChild(t)
	src := ""
	for _, f := range []string{"durable_test.go", "log_test.go"} {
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

// tenants returns a tenant store over m scoping the approvals key space,
// with the default tenant.
func tenants(t *testing.T, m storage.MVCC) *tenant.Store {
	t.Helper()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceApprovals}})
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
func openOn(t *testing.T, m storage.MVCC, cfg Config) (*Store, error) {
	t.Helper()
	return OpenStorage(tenants(t, m), dflt, cfg)
}

// stored returns the requests of the default tenant in m, by ID.
func stored(t *testing.T, m storage.MVCC) map[string]Request {
	t.Helper()
	return storedIn(t, tenants(t, m), dflt)
}

func storedIn(t *testing.T, ts *tenant.Store, sc tenant.Scope) map[string]Request {
	t.Helper()
	out := map[string]Request{}
	if err := ts.View(sc, func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceApprovals, nil, func(parts []string, v []byte) bool {
			q, err := decodeRequest(parts, v)
			if err != nil {
				t.Fatal(err)
			}
			out[q.ID] = q
			return true
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// plant writes value to the approvals row parts of the default tenant in
// m, as a writer other than the store could.
func plant(t *testing.T, m storage.MVCC, value []byte, parts ...string) {
	t.Helper()
	if _, err := tenants(t, m).Update(dflt, func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceApprovals, value, parts...)
	}); err != nil {
		t.Fatal(err)
	}
}

// Every state a request can be in comes back from a disk store, a used
// grant does not, the store holds exactly the live requests, and other key
// spaces in the same store are left alone.
func TestStorageSurvivesRestartOnDisk(t *testing.T) {
	dir := t.TempDir()
	c := &clock{t: time.Unix(1000, 0)}
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var other storage.Batch
	other.Put(storage.SpacePins.Key("", "fake.echo"), []byte("x"))
	other.Put(storage.SpaceSessions.Key("s1"), []byte("y"))
	if _, err := m.Commit(&other); err != nil {
		t.Fatal(err)
	}
	s, err := openOn(t, m, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	pend, _, _ := s.Begin(bind("alice", "pending"))
	appr, _, _ := s.Begin(bind("alice", "approved"))
	used, _, _ := s.Begin(bind("alice", "used"))
	deny, _, _ := s.Begin(bind("bob", "denied"))
	half, _, _ := s.Begin(bindN("carol", "deploy", 2))
	for _, id := range []string{appr.ID, used.ID} {
		if _, err := s.Decide(id, true, 5*time.Minute, "ok"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Decide(deny.ID, false, 0, "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DecideAs(half.ID, "dave", true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	if !s.Consume(used.ID) {
		t.Fatal("consume")
	}
	before := s.List()
	if got := stored(t, m); len(got) != 4 {
		t.Fatalf("the store holds %d requests, want the 4 live ones", len(got))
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
	s2, err := openOn(t, m, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	after := s2.List()
	if len(after) != len(before) {
		t.Fatalf("%d requests before the restart, %d after", len(before), len(after))
	}
	for i := range before {
		b, _ := json.Marshal(before[i])
		a, _ := json.Marshal(after[i])
		if !bytes.Equal(a, b) {
			t.Fatalf("request %d changed across the restart:\n%s\n%s", i, b, a)
		}
	}
	if r, out, _ := s2.Begin(bind("alice", "pending")); out != OutcomePending || r.ID != pend.ID {
		t.Fatalf("pending request: %v %+v", out, r)
	}
	if _, out, _ := s2.Begin(bind("bob", "denied")); out != OutcomeDenied {
		t.Fatalf("denial: %v", out)
	}
	if r, out, _ := s2.Begin(bind("alice", "used")); out != OutcomeOpened || r.ID == used.ID {
		t.Fatalf("a used grant came back: %v %+v", out, r)
	}
	if _, err := s2.DecideAs(half.ID, "dave", true, time.Minute, ""); !errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("dave's approval was forgotten: %v", err)
	}
	if !s2.Consume(appr.ID) || s2.Consume(appr.ID) {
		t.Fatal("the grant is not single use after the restart")
	}
	r, _ := m.Snapshot(m.Head())
	for _, k := range [][]byte{storage.SpacePins.Key("", "fake.echo"), storage.SpaceSessions.Key("s1")} {
		if _, ok, err := r.Get(k); !ok || err != nil {
			t.Fatalf("key %q of another space is gone: %v", k, err)
		}
	}
	// The store does not close an MVCC it was given.
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Commit(new(storage.Batch).Put(storage.SpaceMeta.Key("x"), nil)); err != nil {
		t.Fatalf("the store closed its MVCC: %v", err)
	}
}

// Requests that expired while the store was closed are not loaded, and
// their keys are deleted when it opens; the ones that expire while it runs
// are deleted by the next commit.
func TestStorageDropsExpired(t *testing.T) {
	m := memstore.New()
	c := &clock{t: time.Unix(1000, 0)}
	s, _ := openOn(t, m, logConfig(c))
	short, _, _ := s.Begin(bind("alice", "a"))
	long, _, _ := s.Begin(bind("alice", "b"))
	s.Decide(long.ID, true, 5*time.Minute, "")
	c.add(2 * time.Minute) // past the pending TTL, inside the grant
	s2, err := openOn(t, m, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Get(short.ID); ok {
		t.Fatal("an expired request was loaded")
	}
	if got := stored(t, m); len(got) != 1 || got[long.ID].ID == "" {
		t.Fatalf("stored after open: %v", got)
	}
	c.add(10 * time.Minute) // the grant lapses too
	if _, _, err := s2.Begin(bind("alice", "c")); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, m); len(got) != 1 || got[long.ID].ID != "" {
		t.Fatalf("stored after the grant lapsed: %v", got)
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

// A failed commit never lets a call through and never loses an
// acknowledged state: Begin opens nothing, Decide decides nothing, Consume
// uses up the grant without the call running, and the next commit deletes
// it from the store.
func TestStorageCommitFailures(t *testing.T) {
	m := &failing{MVCC: memstore.New()}
	c := &clock{t: time.Unix(1000, 0)}
	s, err := openOn(t, m, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	a, _, _ := s.Begin(bind("alice", "a"))
	b, _, _ := s.Begin(bind("alice", "b"))
	s.Decide(b.ID, true, time.Minute, "")

	m.fail.Store(true)
	if _, _, err := s.Begin(bind("alice", "c")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("begin: %v", err)
	}
	if _, _, err := s.Begin(bind("alice", "c")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("begin again: %v", err) // nothing was left open
	}
	if _, err := s.Decide(a.ID, true, time.Minute, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("decide: %v", err)
	}
	if q, _ := s.Get(a.ID); q.Status != Pending {
		t.Fatalf("a failed decision took effect: %+v", q)
	}
	if s.Consume(b.ID) {
		t.Fatal("a grant whose use was not saved let the call run")
	}
	if s.Consume(b.ID) {
		t.Fatal("a grant was usable after a failed use")
	}
	if got := stored(t, m); len(got) != 2 || got[b.ID].Status != Approved {
		t.Fatalf("stored while failing: %v", got)
	}

	m.fail.Store(false)
	if _, _, err := s.Begin(bind("alice", "c")); err != nil {
		t.Fatal(err)
	}
	got := stored(t, m)
	if len(got) != 2 || got[b.ID].ID != "" || got[a.ID].Status != Pending {
		t.Fatalf("stored after recovery: %v", got)
	}
	s2, _ := openOn(t, m, logConfig(c))
	if _, out, _ := s2.Begin(bind("alice", "b")); out != OutcomeOpened {
		t.Fatalf("the used grant came back: %v", out)
	}
}

// Expired requests whose deletion fails on open do not stop the store from
// opening, and the next commit deletes them.
func TestStorageOpenDeleteFailure(t *testing.T) {
	m := &failing{MVCC: memstore.New()}
	c := &clock{t: time.Unix(1000, 0)}
	s, _ := openOn(t, m, logConfig(c))
	old, _, _ := s.Begin(bind("alice", "a"))
	c.add(2 * time.Minute)
	m.fail.Store(true)
	s2, err := openOn(t, m, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stored(t, m)[old.ID]; !ok {
		t.Fatal("the failed delete deleted")
	}
	m.fail.Store(false)
	if _, _, err := s2.Begin(bind("alice", "b")); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored(t, m)[old.ID]; ok {
		t.Fatal("the next commit did not delete the expired request")
	}
}

// Two live requests for one binding (which only a writer other than the
// store could leave) load as the newer one; the older is deleted.
func TestStorageDuplicateBinding(t *testing.T) {
	m := memstore.New()
	c := &clock{t: time.Unix(1000, 0)}
	s, _ := openOn(t, m, logConfig(c))
	first, _, _ := s.Begin(bind("alice", "a"))
	c.add(time.Second)
	second := first
	second.ID, second.CreatedAt = "apr_second", c.now()
	v, _ := json.Marshal(second)
	plant(t, m, v, requestParts(second.ID)...)
	// An older request whose key sorts after the newer one is not loaded.
	third := first
	third.ID, third.CreatedAt = "apr_zthird", c.now().Add(-time.Hour)
	v, _ = json.Marshal(third)
	plant(t, m, v, requestParts(third.ID)...)
	s2, err := openOn(t, m, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	if l := s2.List(); len(l) != 1 || l[0].ID != second.ID {
		t.Fatalf("loaded %+v", l)
	}
	if _, _, err := s2.Begin(bind("bob", "x")); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, m); len(got) != 2 || got[second.ID].ID == "" {
		t.Fatalf("stored: %v", got)
	}
}

// A damaged approvals key space is refused, whatever the damage; a store
// that owns its MVCC closes it then.
func TestStorageDamage(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	good := Request{ID: "apr_x", Status: Pending, AgentID: "a", Tool: "t", ArgsHash: "h",
		Arguments: json.RawMessage(`{}`), CreatedAt: c.now(), ExpiresAt: c.now().Add(time.Minute)}
	gv, _ := json.Marshal(good)
	x := requestParts("apr_x")
	bad := map[string]struct {
		parts []string
		value []byte
	}{
		"not json":       {x, []byte("nope")},
		"unknown field":  {x, bytes.Replace(gv, []byte(`{`), []byte(`{"extra":1,`), 1)},
		"trailing data":  {x, append(bytes.Clone(gv), " {}"...)},
		"bad status":     {x, bytes.Replace(gv, []byte(`"pending"`), []byte(`"maybe"`), 1)},
		"no id":          {requestParts(""), bytes.Replace(gv, []byte(`"apr_x"`), []byte(`""`), 1)},
		"bad votes":      {x, bytes.Replace(gv, []byte(`"rule_id"`), []byte(`"approvals_required":1,"rule_id"`), 1)},
		"wrong row":      {requestParts("apr_y"), gv},
		"row of another": {[]string{"request", "apr_x", "more"}, gv},
		"not a request":  {[]string{"grant", "apr_x"}, gv},
	}
	for name, kv := range bad {
		t.Run(name, func(t *testing.T) {
			m := memstore.New()
			plant(t, m, kv.value, kv.parts...)
			if _, err := openOn(t, m, logConfig(c)); err == nil || !strings.Contains(err.Error(), "damaged") {
				t.Fatalf("open: %v", err)
			}
			if _, err := openOwned(m, logConfig(c)); err == nil {
				t.Fatal("accepted")
			}
			if _, err := m.Commit(new(storage.Batch).Put([]byte{1}, nil)); !errors.Is(err, storage.ErrClosed) {
				t.Fatalf("an owned store was left open: %v", err)
			}
		})
	}
	m := memstore.New()
	plant(t, m, gv, requestParts(good.ID)...)
	ts := tenants(t, m)
	if s, err := OpenStorage(ts, dflt, logConfig(c)); err != nil || len(s.List()) != 1 {
		t.Fatalf("the undamaged request: %v", err)
	}
	m.Close()
	if _, err := OpenStorage(ts, dflt, logConfig(c)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open on a closed store: %v", err)
	}
	m = memstore.New()
	m.Close()
	if _, err := openOwned(m, logConfig(c)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("openOwned on a closed store: %v", err)
	}
}

// A store that owns its MVCC closes it once; writes after that fail
// closed.
func TestStorageOwnedClose(t *testing.T) {
	m := memstore.New()
	c := &clock{t: time.Unix(1000, 0)}
	s, err := openOwned(m, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	r, _, _ := s.Begin(bind("alice", "a"))
	s.Decide(r.ID, true, time.Minute, "")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if s.Consume(r.ID) {
		t.Fatal("a grant was used through a closed store")
	}
	if _, _, err := s.Begin(bind("alice", "b")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("begin on a closed store: %v", err)
	}
}

// The seam the child process uses: New and Open take their storage from
// it, a path keeps its memory store across opens, and a failing seam fails
// Open.
func TestTestStorageSeam(t *testing.T) {
	inChild(t)
	if useTestStorage("") {
		t.Fatal("an empty kind set a storage")
	}
	defer func() { testStorage = nil }()
	if !useTestStorage("memstore") {
		t.Fatal("memstore")
	}
	c := &clock{t: time.Unix(1000, 0)}
	if s := New(logConfig(c)); s.kv == nil || !s.ownKV {
		t.Fatal("New did not take the seam's storage")
	}
	path := t.TempDir() + "/approvals.wal"
	s, err := Open(path, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	r, _, _ := s.Begin(bind("alice", "a"))
	s.Close()
	s2, _ := Open(path, logConfig(c))
	if _, ok := s2.Get(r.ID); !ok {
		t.Fatal("the seam lost a path's requests")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a log was written: %v", err)
	}
	testStorage = func(string) (storage.MVCC, error) { return nil, errors.New("injected") }
	if _, err := Open(path, logConfig(c)); err == nil {
		t.Fatal("a failing seam opened")
	}
}

// Requests written before tenancy, one unscoped key each, load as the
// default tenant's after the first tenant store opens the MVCC: a pending
// request is still pending and a grant is still single use.
func TestStorageAdoptsUnscopedRequests(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	m := memstore.New()
	pend := Request{ID: "apr_p", Status: Pending, AgentID: "alice", Owner: "o", Tool: "ops.deploy", ArgsHash: "h-p",
		Arguments: json.RawMessage(`{"a":"p"}`), RuleID: "deploy", CreatedAt: c.now(), ExpiresAt: c.now().Add(time.Minute)}
	grant := pend
	grant.ID, grant.ArgsHash, grant.Arguments, grant.Status = "apr_g", "h-g", json.RawMessage(`{"a":"g"}`), Approved
	grant.DecidedAt, grant.ExpiresAt = c.now(), c.now().Add(5*time.Minute)
	var b storage.Batch
	for _, q := range []Request{pend, grant} {
		v, _ := json.Marshal(q)
		b.Put(storage.SpaceApprovals.Key("request", q.ID), v)
	}
	if _, err := m.Commit(&b); err != nil {
		t.Fatal(err)
	}
	s, err := openOn(t, m, logConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	if r, out, _ := s.Begin(bind("alice", "p")); out != OutcomePending || r.ID != pend.ID {
		t.Fatalf("adopted pending request: %v %+v", out, r)
	}
	if !s.Consume(grant.ID) || s.Consume(grant.ID) {
		t.Fatal("the adopted grant is not single use")
	}
	if got := stored(t, m); len(got) != 1 || got[pend.ID].ID == "" {
		t.Fatalf("stored after adoption: %v", got)
	}
	r, _ := m.Snapshot(m.Head())
	n := 0
	r.Scan(storage.SpaceApprovals.Range("request"), func(storage.Item) bool { n++; return true })
	if n != 0 {
		t.Fatalf("%d unscoped keys are still there", n)
	}
}

// Stores of two tenants and an organization over one MVCC each see their
// own requests only: the same binding is a separate request in each, a
// grant in one is not usable in another, and a disabled tenant's store
// fails closed.
func TestStorageTenantsAreSeparate(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	m := memstore.New()
	ts := tenants(t, m)
	if _, err := ts.CreateTenant(tenant.Tenant{ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.CreateOrg(tenant.Organization{Tenant: "acme", ID: "eng"}); err != nil {
		t.Fatal(err)
	}
	scopes := []tenant.Scope{dflt, tenant.In("acme"), tenant.InOrg("acme", "eng")}
	stores := make([]*Store, len(scopes))
	ids := make([]string, len(scopes))
	for i, sc := range scopes {
		s, err := OpenStorage(ts, sc, logConfig(c))
		if err != nil {
			t.Fatal(err)
		}
		r, out, err := s.Begin(bind("alice", "x"))
		if out != OutcomeOpened || err != nil {
			t.Fatalf("%s: %v %v", sc, out, err)
		}
		stores[i], ids[i] = s, r.ID
	}
	if _, err := stores[1].Decide(ids[1], true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	for i, sc := range scopes {
		s, err := OpenStorage(ts, sc, logConfig(c))
		if err != nil {
			t.Fatal(err)
		}
		got := storedIn(t, ts, sc)
		if len(got) != 1 || got[ids[i]].ID == "" {
			t.Fatalf("%s holds %v", sc, got)
		}
		for j, id := range ids {
			if _, ok := s.Get(id); ok != (i == j) {
				t.Fatalf("%s sees request %s of %s: %v", sc, id, scopes[j], ok)
			}
		}
	}
	if stores[0].Consume(ids[1]) || stores[2].Consume(ids[1]) {
		t.Fatal("another tenant's grant was used")
	}
	if _, out, _ := stores[2].Begin(bind("alice", "x")); out != OutcomePending {
		t.Fatalf("the organization's request: %v", out)
	}

	if _, err := ts.UpdateTenant("acme", func(t *tenant.Tenant) error { t.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if stores[1].Consume(ids[1]) {
		t.Fatal("a grant was used in a disabled tenant")
	}
	if _, _, err := stores[2].Begin(bind("bob", "y")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("begin in a disabled tenant: %v", err)
	}
	for _, sc := range scopes[1:] {
		if _, err := OpenStorage(ts, sc, logConfig(c)); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "disabled") {
			t.Errorf("open %s of a disabled tenant: %v", sc, err)
		}
	}
	if _, _, err := stores[0].Begin(bind("bob", "y")); err != nil {
		t.Fatalf("the default tenant stopped with acme: %v", err)
	}
}
