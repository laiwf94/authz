package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// indexOnly lists the package's tests that cannot run on an MVCC, and why:
// they read the JSON log's bytes or files, damage them, inject faults into
// its writes, or look inside the in-memory index. Their storage
// counterparts are the disk store's own crash, fault and corruption tests
// and the tests in this file.
var indexOnly = map[string]string{
	"TestBadCaveatRecordsAreRefused":             "writes bad JSON log records",
	"TestBadExpiringCheckpointIsRefused":         "writes bad JSON log checkpoints",
	"TestBadIdempotencyRecordsAreRefused":        "writes bad JSON log records",
	"TestBrokenLogRefusesWrites":                 "closes the log file under the store",
	"TestCaveatRecovery":                         "reads the JSON log",
	"TestConcurrentWritesUnderFaults":            "injects faults into the JSON log's writes",
	"TestCorruptionInTheMiddleIsFatal":           "damages the JSON log",
	"TestCrashAtEveryByte":                       "cuts the JSON log",
	"TestDeleteByFilterCrashAtEveryByte":         "cuts the JSON log",
	"TestDeleteByFilterLogAndRecovery":           "reads the JSON log",
	"TestDeleteByFilterOnBrokenLog":              "closes the log file under the store",
	"TestExpiredVersionsAreCollected":            "looks inside the in-memory index",
	"TestExpiryRecovery":                         "reads the JSON log",
	"TestFailedGroupTakesBackInflightWrites":     "holds and fails the JSON log's fsyncs",
	"TestGarbageCollection":                      "looks inside the in-memory index",
	"TestJudgedAfterInflightWrites":              "holds the JSON log's fsyncs",
	"TestOpenFailsWhenCheckpointCannotBeWritten": "blocks the JSON log's checkpoint",
	"TestRecovery":                               "expects a restart to checkpoint away history, which an MVCC keeps",
	"TestRetryWaitsForInflightAttempt":           "holds and fails the JSON log's fsyncs",
	"TestSchemaWriteWaitsForInflightWrites":      "holds the JSON log's fsyncs",
	"TestTornTailIsDropped":                      "cuts the JSON log",
	"TestWriteFaultsLeaveRecoverableLog":         "injects faults into the JSON log's writes",
	"TestWritesShareFsyncs":                      "holds the JSON log's fsyncs",
}

func inChild(t *testing.T) {
	if os.Getenv(storageEnv) != "" {
		t.Skip("runs in the parent test process")
	}
}

// TestOnStorage runs every other test of the package again, unchanged, on
// a memory store and on a disk store, in a child process whose Open uses
// them in place of the in-memory index.
func TestOnStorage(t *testing.T) {
	inChild(t)
	if testing.Short() {
		t.Skip("runs the whole package twice")
	}
	skip := make([]string, 0, len(indexOnly))
	for name := range indexOnly {
		skip = append(skip, name)
	}
	sort.Strings(skip)
	for _, kind := range []string{"memstore", "diskstore"} {
		t.Run(kind, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.count=1", "-test.v",
				"-test.skip", "^(TestOnStorage|"+strings.Join(skip, "|")+")$")
			cmd.Env = append(os.Environ(), storageEnv+"="+kind)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			passed := strings.Count(string(out), "\n--- PASS: ")
			if passed < 37 {
				t.Fatalf("only %d tests passed on %s:\n%s", passed, kind, out)
			}
			t.Logf("%d tests passed on %s", passed, kind)
		})
	}
}

// Every test in indexOnly still exists, so the list cannot outlive them.
func TestIndexOnlyTestsExist(t *testing.T) {
	inChild(t)
	src := ""
	for _, f := range []string{"caveat_test.go", "delete_test.go", "expiry_test.go", "fault_test.go", "group_test.go", "idempotency_test.go", "store_test.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src += string(b)
	}
	for name := range indexOnly {
		if !strings.Contains(src, "\nfunc "+name+"(t *testing.T) {") {
			t.Errorf("%s is listed in indexOnly but no longer exists", name)
		}
	}
}

func TestVersionEncoding(t *testing.T) {
	cq, err := normalizeCaveat(&Caveat{Name: "quota", Context: map[string]any{"limit": 5, "big": "12345678901234567890"}})
	if err != nil {
		t.Fatal(err)
	}
	cn, _ := normalizeCaveat(&Caveat{Name: "ip_allowed"})
	exp := t0.Add(time.Hour).UnixNano()
	for _, v := range []version{{}, {expires: exp}, {caveat: cq}, {caveat: cn}, {expires: exp, caveat: cq}} {
		b := encodeVersion(v.expires, v.caveat)
		got, err := decodeVersion(b)
		if err != nil {
			t.Fatalf("%x: %v", b, err)
		}
		if got.expires != v.expires || got.caveat.id() != v.caveat.id() || !reflect.DeepEqual(got.caveat.caveat(), v.caveat.caveat()) {
			t.Fatalf("round trip of %+v gave %+v", v, got)
		}
	}
	if b := encodeVersion(0, nil); len(b) != 0 {
		t.Fatalf("a plain relationship is stored as %x", b)
	}
	exp8 := binary.BigEndian.AppendUint64(nil, uint64(exp))
	for name, b := range map[string][]byte{
		"no flags":           {0},
		"unknown flag":       {4},
		"cut expiry":         append([]byte{flagExpires}, exp8[:5]...),
		"zero expiry":        append([]byte{flagExpires}, make([]byte, 8)...),
		"negative expiry":    {flagExpires, 0x80, 0, 0, 0, 0, 0, 0, 1},
		"bytes after expiry": append(append([]byte{flagExpires}, exp8...), 'x'),
		"caveat without NUL": append([]byte{flagCaveat}, "quota"...),
		"bad caveat name":    append([]byte{flagCaveat}, "Quota\x00null"...),
		"bad context":        append([]byte{flagCaveat}, "quota\x00{"...),
		"context not object": append([]byte{flagCaveat}, "quota\x00[1]"...),
		"empty context":      append([]byte{flagCaveat}, "quota\x00{}"...),
	} {
		if _, err := decodeVersion(b); err == nil {
			t.Errorf("%s: %x decoded", name, b)
		}
	}
	r := mustRel(t, "doc:a#viewer@group:g#member")
	parts := relParts(r)
	for i := range len(parts) + 1 {
		if got, err := relFromParts(parts[:i], parts[i:]); err != nil || got != r {
			t.Fatalf("row round trip split at %d: %v %v", i, got, err)
		}
	}
	for name, p := range map[string][]string{
		"empty":       nil,
		"short tuple": {"doc", "a", "viewer", "user", "x"},
		"long tuple":  {"doc", "a", "viewer", "user", "x", "", "y"},
	} {
		if _, err := relFromParts(nil, p); err == nil {
			t.Errorf("%s: %q decoded", name, p)
		}
	}
}

// tenants is a tenant store for a Store over m.
func tenants(t testing.TB, m storage.MVCC) *tenant.Store {
	t.Helper()
	ts, err := NewTenants(m)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func kvStore(t *testing.T, m storage.MVCC, c clock.Clock, retention Revision) *Store {
	t.Helper()
	s, err := Open(Options{Storage: tenants(t, m), Clock: c, Retention: retention})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStorageOptions(t *testing.T) {
	inChild(t)
	m := memstore.New()
	if _, err := Open(Options{Storage: tenants(t, m), Dir: t.TempDir()}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a log directory and a storage: %v", err)
	}
	if _, err := Open(Options{Storage: tenants(t, m), Scope: tenant.In("Bad")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a malformed scope: %v", err)
	}
	if _, err := Open(Options{Storage: tenants(t, m), Scope: tenant.In("acme")}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, tenant.ErrNotFound) {
		t.Fatalf("a tenant that does not exist: %v", err)
	}
	other, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceRelationships}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Storage: other}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a tenant store without the schemas space: %v", err)
	}
	s := kvStore(t, m, nil, 0)
	withSchema(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The caller owns the storage: closing the store leaves it open.
	if _, err := m.Snapshot(m.Head()); err != nil {
		t.Fatalf("Close closed the storage: %v", err)
	}
	s = kvStore(t, m, nil, 0)
	if sc, src := s.Schema(); sc == nil || src == "" {
		t.Fatal("schema not loaded from the storage")
	}

	// Another writer moves the storage's head under the store: the
	// store's next revision comes after it, and the revision in between
	// reads as the one before.
	before := s.Head()
	var b storage.Batch
	if _, err := m.Commit(b.Put(storage.SpaceSessions.Key("x"), nil)); err != nil {
		t.Fatal(err)
	}
	rev, err := s.Write([]Update{{Op: OpTouch, Relationship: mustRel(t, "doc:a#viewer@user:x")}}, nil)
	if err != nil || rev != before+2 {
		t.Fatalf("write after another writer: %d %v, head was %d", rev, err, before)
	}
	if got := direct(t, s, before+1, "doc", "a", "viewer"); len(got) != 0 {
		t.Fatalf("the other writer's revision reads %v", got)
	}
	if at1, _ := s.RevisionTime(before); !at1.Equal(mustTime(t, s, before+1)) {
		t.Fatal("the other writer's revision has a commit time of its own")
	}
	if ch, err := s.Changes(before, 0); err != nil || len(ch) != 1 || ch[0].Revision != rev {
		t.Fatalf("changes across the gap: %v %v", ch, err)
	}

	// A closed storage makes reads and writes unavailable.
	s = kvStore(t, m, nil, 0)
	m.Close()
	if _, err := s.Write([]Update{{Op: OpTouch, Relationship: mustRel(t, "doc:a#viewer@user:x")}}, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("write on a closed storage: %v", err)
	}
	if _, err := s.WriteSchema(testSchema); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("schema on a closed storage: %v", err)
	}
	for name, read := range map[string]func() error{
		"ReadDirect":         func() error { _, err := s.ReadDirect(s.Head(), "doc", "a", "viewer"); return err },
		"ReadDirectCaveated": func() error { _, err := s.ReadDirectCaveated(s.Head(), "doc", "a", "viewer"); return err },
		"Read":               func() error { _, _, err := s.Read(s.Head(), Filter{ResourceType: "doc"}, "", 10); return err },
		"ObjectIDs":          func() error { _, err := s.ObjectIDs(s.Head(), "doc"); return err },
		"Changes":            func() error { _, err := s.Changes(0, 0); return err },
		"DryRunSchema":       func() error { _, err := s.DryRunSchema(testSchema, 0); return err },
		"DeleteByFilter": func() error {
			_, err := s.DeleteByFilter(DeleteRequest{Filter: Filter{ResourceType: "doc"}})
			return err
		},
		"Precondition": func() error {
			_, err := s.Write([]Update{{Op: OpDelete, Relationship: mustRel(t, "doc:a#viewer@user:x")}},
				[]Precondition{{MustExist: true, Filter: Filter{ResourceType: "doc"}}})
			return err
		},
	} {
		if err := read(); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s on a closed storage: %v", name, err)
		}
	}
	if _, err := Open(Options{Storage: s.ts}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open on a closed storage: %v", err)
	}
	if _, err := NewTenants(m); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("tenants on a closed storage: %v", err)
	}
}

func mustTime(t *testing.T, s *Store, rev Revision) time.Time {
	t.Helper()
	at, err := s.RevisionTime(rev)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// TestStorageKeepsHistoryAcrossRestart reopens a disk store and finds every
// revision as it was: relationships with their expiry and caveat, commit
// times, the change history and the schema.
func TestStorageKeepsHistoryAcrossRestart(t *testing.T) {
	inChild(t)
	dir := t.TempDir()
	c := &skewClock{Fake: clock.NewFake(t0)}
	m, err := diskstore.Open(dir, smallDisk)
	if err != nil {
		t.Fatal(err)
	}
	s := kvStore(t, m, c, 0)
	if _, err := s.WriteSchema(caveatRelSchema); err != nil {
		t.Fatal(err)
	}
	quota := &Caveat{Name: "quota", Context: map[string]any{"limit": 3}}
	for i := range 40 {
		c.Advance(time.Second)
		u := []Update{
			{Op: OpTouch, Relationship: mustRel(t, fmt.Sprintf("doc:d%d#viewer@user:u%d", i%7, i%3)), ExpiresAt: c.Now().Add(time.Duration(i%5) * time.Second)},
			{Op: OpTouch, Relationship: mustRel(t, fmt.Sprintf("group:g%d#member@user:u%d", i%4, i%5)), Caveat: quota},
		}
		if i%6 == 5 {
			u = append(u, Update{Op: OpDelete, Relationship: mustRel(t, fmt.Sprintf("doc:d%d#viewer@user:u%d", (i+1)%7, (i+1)%3))})
		}
		if _, err := s.Write(u, nil); err != nil {
			t.Fatal(err)
		}
	}
	type state struct {
		at   time.Time
		docs []Caveated
		grp  []Caveated
		ids  []string
	}
	snap := func(s *Store) ([]state, []Change) {
		var out []state
		for rev := s.MinRevision(); rev <= s.Head(); rev++ {
			var st state
			var err error
			if st.at, err = s.RevisionTime(rev); err != nil {
				t.Fatal(err)
			}
			for i := range 7 {
				d, err := s.ReadDirectCaveated(rev, "doc", fmt.Sprintf("d%d", i), "viewer")
				if err != nil {
					t.Fatal(err)
				}
				st.docs = append(st.docs, d...)
			}
			if st.grp, err = s.ReadDirectCaveated(rev, "group", "g1", "member"); err != nil {
				t.Fatal(err)
			}
			if st.ids, err = s.ObjectIDs(rev, "doc"); err != nil {
				t.Fatal(err)
			}
			out = append(out, st)
		}
		ch, err := s.Changes(s.MinRevision(), 0)
		if err != nil {
			t.Fatal(err)
		}
		return out, ch
	}
	before, changes := snap(s)
	head, src := s.Head(), s.schemaSrc
	s.Close()
	if err := m.CompactAll(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	m, err = diskstore.Open(dir, smallDisk)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s = kvStore(t, m, c, 0)
	if s.Head() != head || s.MinRevision() != 0 || s.schemaSrc != src {
		t.Fatalf("reopened at head %d min %d, want %d and 0", s.Head(), s.MinRevision(), head)
	}
	after, changes2 := snap(s)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("revisions read differently after the restart")
	}
	if !reflect.DeepEqual(changes, changes2) {
		t.Fatal("changes differ after the restart")
	}
	if len(changes) < 50 {
		t.Fatalf("only %d changes", len(changes))
	}
	// Commit times carry on from the last one, even with the clock behind.
	c.skew = -time.Hour
	rev, err := s.Write([]Update{{Op: OpTouch, Relationship: mustRel(t, "doc:new#viewer@user:u0")}}, nil)
	if err != nil || rev != head+1 {
		t.Fatalf("write after restart: %d %v", rev, err)
	}
	if at, _ := s.RevisionTime(rev); !at.Equal(before[len(before)-1].at) {
		t.Fatalf("commit time went back to %s", at)
	}
}

// TestStorageRetention compacts the MVCC as the store's history leaves the
// retention window, and on Open when a store holds more.
func TestStorageRetention(t *testing.T) {
	inChild(t)
	m := memstore.New()
	s := kvStore(t, m, nil, 10)
	withSchema(t, s)
	for range gcEvery + 5 {
		write(t, s, OpTouch, "doc:a#viewer@user:x")
		write(t, s, OpDelete, "doc:a#viewer@user:x")
	}
	min := s.MinRevision()
	if min == 0 || m.MinRevision() != storage.Revision(min)+s.base {
		t.Fatalf("store min %d, storage min %d", min, m.MinRevision())
	}
	if _, err := s.ReadDirect(min-1, "doc", "a", "viewer"); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("expired read: %v", err)
	}
	if _, err := s.Changes(min-1, 0); !errors.Is(err, ErrSnapshotExpired) {
		t.Fatalf("expired changes: %v", err)
	}
	for rev := min; rev <= s.Head(); rev++ {
		got := direct(t, s, rev, "doc", "a", "viewer")
		if alive := rev%2 == 0; alive != (len(got) == 1) {
			t.Fatalf("rev %d: %v", rev, got)
		}
	}
	// Reopened with a smaller window, it compacts down to it.
	s = kvStore(t, m, nil, 3)
	if s.MinRevision() != s.Head()-3 || m.MinRevision() != storage.Revision(s.MinRevision())+s.base {
		t.Fatalf("reopened with min %d at head %d", s.MinRevision(), s.Head())
	}
	ch, err := s.Changes(s.MinRevision(), 0)
	if err != nil || len(ch) != 3 {
		t.Fatalf("changes after reopening: %v %v", ch, err)
	}
}

// TestStorageRefusesDamage opens storages holding values the store never
// writes and checks that reads report them instead of guessing.
func TestStorageRefusesDamage(t *testing.T) {
	inChild(t)
	type row struct {
		sp    storage.Space
		value []byte
		parts []string
	}
	put := func(rows ...row) storage.MVCC {
		m := memstore.New()
		ts := tenants(t, m)
		// A schema and a commit time, as a store writes, unless rows
		// replace them; with a time and no base, the rows count from
		// the MVCC's revision 0.
		all := map[string]row{}
		for _, r := range append([]row{
			{storage.SpaceSchemas, []byte(testSchema), schemaRow},
			{storage.SpaceSchemas, binary.BigEndian.AppendUint64(nil, uint64(t0.UnixNano())), timeRow},
		}, rows...) {
			all[fmt.Sprint(r.sp, r.parts)] = r
		}
		if _, err := ts.Update(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
			for _, r := range all {
				if err := tx.Put(r.sp, r.value, r.parts...); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for name, m := range map[string]storage.MVCC{
		"bad time":   put(row{storage.SpaceSchemas, []byte{1, 2, 3}, timeRow}),
		"bad base":   put(row{storage.SpaceSchemas, []byte{1}, baseRow}),
		"late base":  put(row{storage.SpaceSchemas, binary.BigEndian.AppendUint64(nil, 99), baseRow}),
		"bad schema": put(row{storage.SpaceSchemas, []byte("definition {"), schemaRow}),
	} {
		if _, err := Open(Options{Storage: tenants(t, m)}); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: open %v", name, err)
		}
	}
	rel := mustRel(t, "doc:a#viewer@user:x")
	for name, m := range map[string]storage.MVCC{
		"bad value": put(row{storage.SpaceRelationships, []byte{9}, relParts(rel)}),
		"bad key":   put(row{storage.SpaceRelationships, nil, []string{"doc", "a", "viewer"}}),
	} {
		s := kvStore(t, m, nil, 0)
		h := s.Head()
		for what, err := range map[string]error{
			"ReadDirect": func() error { _, err := s.ReadDirect(h, "doc", "a", "viewer"); return err }(),
			"Read":       func() error { _, _, err := s.Read(h, Filter{ResourceType: "doc"}, "", 10); return err }(),
			"ObjectIDs":  func() error { _, err := s.ObjectIDs(h, "doc"); return err }(),
			"Changes":    func() error { _, err := s.Changes(s.MinRevision(), 0); return err }(),
			"Schema":     func() error { _, err := s.WriteSchema(testSchema); return err }(),
		} {
			if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "storage holds") {
				t.Errorf("%s: %s: %v", name, what, err)
			}
		}
		if name == "bad value" {
			if _, err := s.Write([]Update{{Op: OpTouch, Relationship: rel}}, nil); !errors.Is(err, ErrUnavailable) {
				t.Errorf("write over a bad value: %v", err)
			}
		}
	}
}

// TestStorageMatchesIndex drives the in-memory index and a store on each
// MVCC with the same random operations and the same clock, and checks
// that they agree on every result and error and on every read at every
// retained revision. The disk store is closed and reopened along the way.
func TestStorageMatchesIndex(t *testing.T) {
	inChild(t)
	for _, kind := range []string{"memstore", "diskstore"} {
		t.Run(kind, func(t *testing.T) {
			for seed := range uint64(3) {
				t.Run(fmt.Sprint(seed), func(t *testing.T) { matchIndex(t, kind, seed) })
			}
		})
	}
}

const strictSchema = `
caveat ip_allowed(allowed cidr, client_ip ipaddress) {
  allowed.containsIP(client_ip)
}

caveat quota(limit int, used int) { used < limit }

definition user {}

definition group {
  relation member: user
}

definition doc {
  relation viewer: user | user with ip_allowed | group#member with quota
  relation guest: user with ip_allowed
}
`

func matchIndex(t *testing.T, kind string, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 99))
	c := clock.NewFake(t0)
	const retention, steps = 150, 1200
	ref, err := Open(Options{Clock: c, Retention: retention})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var m storage.MVCC
	reopen := func() {
		if m != nil {
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if kind == "memstore" {
			if m == nil {
				m = memstore.New()
			} else {
				t.Fatal("a memory store cannot reopen")
			}
		} else if m, err = diskstore.Open(dir, smallDisk); err != nil {
			t.Fatal(err)
		}
	}
	reopen()
	t.Cleanup(func() { m.Close() })
	s := kvStore(t, m, c, retention)
	for _, st := range []*Store{ref, s} {
		if _, err := st.WriteSchema(caveatRelSchema); err != nil {
			t.Fatal(err)
		}
	}

	types := map[string][]string{"doc": {"viewer", "guest"}, "group": {"member"}}
	ids := []string{"a", "b", "c", "d"}
	subjects := []string{"user:u1", "user:u2", "user:*", "group:g1#member", "group:a#member"}
	ctxs := []*Caveat{
		nil, nil, nil,
		{Name: "ip_allowed", Context: map[string]any{"allowed": "10.0.0.0/8"}},
		{Name: "ip_allowed"},
		{Name: "quota", Context: map[string]any{"limit": 3}},
		{Name: "quota", Context: map[string]any{"limit": 3, "used": 1}},
	}
	ip := &Caveat{Name: "ip_allowed", Context: map[string]any{"allowed": "10.0.0.0/8"}}
	valid := []struct {
		rel    string
		caveat *Caveat
	}{
		{"doc:%s#viewer@user:u1", nil},
		{"doc:%s#viewer@user:u2", nil},
		{"doc:%s#viewer@user:u2", ip},
		{"doc:%s#viewer@user:*", ip},
		{"doc:%s#viewer@group:g1#member", &Caveat{Name: "quota", Context: map[string]any{"limit": 2}}},
		{"doc:%s#guest@user:u1", ip},
		{"group:%s#member@user:u1", nil},
		{"group:%s#member@user:u2", &Caveat{Name: "quota"}},
	}
	pick := func(xs []string) string { return xs[rng.IntN(len(xs))] }
	randRel := func() Relationship {
		typ := []string{"doc", "group"}[rng.IntN(2)]
		return mustRel(t, typ+":"+pick(ids)+"#"+pick(types[typ])+"@"+pick(subjects))
	}
	randFilter := func() Filter {
		typ := []string{"doc", "group"}[rng.IntN(2)]
		f := Filter{ResourceType: typ}
		if rng.IntN(2) == 0 {
			f.ResourceID = pick(ids)
		}
		if rng.IntN(2) == 0 {
			f.Relation = pick(types[typ])
		}
		if rng.IntN(3) == 0 {
			f.SubjectType = "user"
			if rng.IntN(2) == 0 {
				f.SubjectID = "u1"
			}
		}
		return f
	}
	same := func(what string, a, b any) {
		t.Helper()
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("%s: index %#v, storage %#v", what, a, b)
		}
	}
	sameErr := func(what string, a, b error) {
		t.Helper()
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Fatalf("%s: index %v, storage %v", what, a, b)
		}
	}
	byRevision := func(ch []Change) []Change {
		out := append([]Change(nil), ch...)
		for i := range out {
			out[i].cav = nil
		}
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Revision != out[j].Revision {
				return out[i].Revision < out[j].Revision
			}
			return out[i].Relationship.String() < out[j].Relationship.String()
		})
		return out
	}
	compare := func(rev Revision) {
		t.Helper()
		for typ, rels := range types {
			for _, id := range ids {
				for _, rel := range rels {
					a, err1 := ref.ReadDirectCaveated(rev, typ, id, rel)
					b, err2 := s.ReadDirectCaveated(rev, typ, id, rel)
					sameErr("ReadDirectCaveated", err1, err2)
					same(fmt.Sprintf("ReadDirectCaveated %d %s:%s#%s", rev, typ, id, rel), a, b)
					x, err1 := ref.ReadDirect(rev, typ, id, rel)
					y, err2 := s.ReadDirect(rev, typ, id, rel)
					sameErr("ReadDirect", err1, err2)
					same("ReadDirect", x, y)
				}
			}
			a, err1 := ref.ObjectIDs(rev, typ)
			b, err2 := s.ObjectIDs(rev, typ)
			sameErr("ObjectIDs", err1, err2)
			same(fmt.Sprintf("ObjectIDs %d %s", rev, typ), a, b)
		}
		f := randFilter()
		limit := 1 + rng.IntN(4)
		cur1, cur2 := "", ""
		for {
			a, n1, err1 := ref.ReadStored(rev, f, cur1, limit)
			b, n2, err2 := s.ReadStored(rev, f, cur2, limit)
			sameErr("ReadStored", err1, err2)
			same(fmt.Sprintf("ReadStored %d %+v", rev, f), a, b)
			same("ReadStored cursor", n1, n2)
			if n1 == "" {
				break
			}
			cur1, cur2 = n1, n2
		}
		at1, err1 := ref.RevisionTime(rev)
		at2, err2 := s.RevisionTime(rev)
		sameErr("RevisionTime", err1, err2)
		same("RevisionTime", at1, at2)
	}

	for step := range steps {
		switch n := rng.IntN(100); {
		case n < 3:
			src := []string{caveatRelSchema, strictSchema}[rng.IntN(2)]
			lim := 1 + rng.IntN(3)
			d1, err1 := ref.DryRunSchema(src, lim)
			d2, err2 := s.DryRunSchema(src, lim)
			sameErr("DryRunSchema", err1, err2)
			same("DryRunSchema broken", d1.Broken, d2.Broken)
			same("DryRunSchema count", d1.BrokenCount, d2.BrokenCount)
			r1, err1 := ref.WriteSchema(src)
			r2, err2 := s.WriteSchema(src)
			sameErr("WriteSchema", err1, err2)
			same("WriteSchema revision", r1, r2)
		case n < 10:
			c.Advance(time.Duration(rng.IntN(4000)) * time.Millisecond)
		case n < 18:
			req := DeleteRequest{Filter: randFilter(), Limit: rng.IntN(4), AllowPartial: rng.IntN(2) == 0}
			if rng.IntN(4) == 0 {
				req.Preconditions = []Precondition{{MustExist: rng.IntN(2) == 0, Filter: randFilter()}}
			}
			a, err1 := ref.DeleteByFilter(req)
			b, err2 := s.DeleteByFilter(req)
			sameErr("DeleteByFilter", err1, err2)
			same("DeleteByFilter result", a, b)
		default:
			var u []Update
			seen := map[Relationship]bool{}
			for range 1 + rng.IntN(5) {
				r := randRel()
				if seen[r] {
					continue
				}
				seen[r] = true
				up := Update{Op: []Op{OpTouch, OpTouch, OpCreate, OpDelete}[rng.IntN(4)], Relationship: r, Caveat: ctxs[rng.IntN(len(ctxs))]}
				if rng.IntN(10) != 0 {
					// Mostly what the schema allows, so most writes land.
					v := valid[rng.IntN(len(valid))]
					up.Relationship = mustRel(t, fmt.Sprintf(v.rel, pick(ids)))
					up.Caveat = v.caveat
					if seen[up.Relationship] {
						continue
					}
					seen[up.Relationship] = true
				}
				if rng.IntN(3) == 0 {
					up.ExpiresAt = c.Now().Add(time.Duration(rng.IntN(5000)) * time.Millisecond)
				}
				u = append(u, up)
			}
			var pre []Precondition
			if rng.IntN(5) == 0 {
				pre = []Precondition{{MustExist: rng.IntN(2) == 0, Filter: randFilter()}}
			}
			r1, err1 := ref.Write(u, pre)
			r2, err2 := s.Write(u, pre)
			sameErr("Write", err1, err2)
			same("Write revision", r1, r2)
		}
		same("Head", ref.Head(), s.Head())
		if kind == "diskstore" && step%150 == 149 {
			s.Close()
			reopen()
			s = kvStore(t, m, c, retention)
			same("Head after reopen", ref.Head(), s.Head())
		}
		lo := max(ref.MinRevision(), s.MinRevision())
		if lo > s.Head() || s.MinRevision() < ref.MinRevision() && kind == "memstore" {
			t.Fatalf("min revisions %d and %d at head %d", ref.MinRevision(), s.MinRevision(), s.Head())
		}
		if step%10 == 0 || step == steps-1 {
			compare(s.Head())
			compare(lo + Revision(rng.Uint64N(uint64(s.Head()-lo+1))))
			after := lo + Revision(rng.Uint64N(uint64(s.Head()-lo+1)))
			limit := rng.IntN(6)
			a, err1 := ref.Changes(after, limit)
			b, err2 := s.Changes(after, limit)
			sameErr("Changes", err1, err2)
			same(fmt.Sprintf("Changes after %d limit %d", after, limit), byRevision(a), byRevision(b))
		}
	}
	t.Logf("head %d, min %d and %d", s.Head(), ref.MinRevision(), s.MinRevision())
	if ref.MinRevision() == 0 {
		t.Fatal("history never left the retention window")
	}
	if kind == "memstore" {
		same("MinRevision", ref.MinRevision(), s.MinRevision())
	}
	ch, err := s.Changes(s.MinRevision(), 0)
	if err != nil || len(ch) < 100 {
		t.Fatalf("%d changes kept: %v", len(ch), err)
	}
}

// BenchmarkReadDirectStorage reads one object relation with 10 subjects out
// of 100,000 relationships, from the in-memory index, a memory store and a
// disk store compacted into segments.
func BenchmarkReadDirectStorage(b *testing.B) {
	if os.Getenv(storageEnv) != "" {
		b.Skip("compares the stores itself")
	}
	load := func(b *testing.B, s *Store) {
		withSchema(b, s)
		u := make([]Update, 0, MaxUpdatesPerWrite)
		for i := range 100_000 {
			r := Relationship{ResourceType: "doc", ResourceID: fmt.Sprintf("d%05d", i/10), Relation: "viewer", SubjectType: "user", SubjectID: fmt.Sprintf("u%d", i%10)}
			if u = append(u, Update{Op: OpTouch, Relationship: r}); len(u) == cap(u) {
				if _, err := s.Write(u, nil); err != nil {
					b.Fatal(err)
				}
				u = u[:0]
			}
		}
	}
	run := func(b *testing.B, s *Store) {
		load(b, s)
		rev := s.Head()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; b.Loop(); i++ {
			got, err := s.ReadDirect(rev, "doc", fmt.Sprintf("d%05d", i%10_000), "viewer")
			if err != nil || len(got) != 10 {
				b.Fatalf("%v %v", got, err)
			}
		}
	}
	b.Run("index", func(b *testing.B) {
		s, _ := Open(Options{})
		run(b, s)
	})
	b.Run("memstore", func(b *testing.B) {
		s, _ := Open(Options{Storage: tenants(b, memstore.New())})
		run(b, s)
	})
	b.Run("diskstore", func(b *testing.B) {
		m, err := diskstore.Open(b.TempDir(), diskstore.Options{Sync: wal.SyncNever})
		if err != nil {
			b.Fatal(err)
		}
		defer m.Close()
		s, _ := Open(Options{Storage: tenants(b, m)})
		load(b, s)
		if err := m.CompactAll(); err != nil {
			b.Fatal(err)
		}
		rev := s.Head()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; b.Loop(); i++ {
			got, err := s.ReadDirect(rev, "doc", fmt.Sprintf("d%05d", i%10_000), "viewer")
			if err != nil || len(got) != 10 {
				b.Fatalf("%v %v", got, err)
			}
		}
	})
}
