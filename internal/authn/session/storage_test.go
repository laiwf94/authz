package session

import (
	"bytes"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/policy"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// logOnly lists the package's tests that cannot run on storage, and why.
// Their storage counterparts are the tests in this file and the disk
// store's own crash, fault and corruption tests.
var logOnly = map[string]string{
	"TestClaimsSurviveRestartAndCompaction":        "reads the compacted log",
	"TestPreWALLogOpensUnchanged":                  "opens a log written before the wal stream",
	"TestCompactionFollowsTheFile":                 "swaps the log's file under the stream",
	"TestOversizedSessionRefused":                  "reads the log's broken state",
	"TestSIDPersists":                              "reads the log",
	"TestRevalidationSurvivesRestartAndCompaction": "counts the compacted log's records",
	"TestRevalidatedOnDeadLog":                     "breaks the log's file",
	"TestPersistence":                              "reads the log's file and its permissions",
	"TestTornTailAndCorruption":                    "cuts and damages the log",
	"TestWriteFailures":                            "injects faults into the log's file",
	"TestAuthContextSurvivesRestartAndCompaction":  "reads the compacted log",
	"TestDevicePersistsNotListed":                  "reads the log",
	"TestSweepCompacts":                            "reads the log's file after a compaction",
}

func inChild(t *testing.T) {
	if os.Getenv(storageEnv) != "" {
		t.Skip("runs in the parent test process")
	}
}

// TestOnStorage runs every other test of the package again, unchanged, in a
// child process whose Open keeps sessions in a memory store.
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
	if passed < 35 {
		t.Fatalf("only %d tests passed on memstore:\n%s", passed, out)
	}
	t.Logf("%d tests passed on memstore", passed)
}

// Every test in logOnly still exists, so the list cannot outlive them.
func TestLogOnlyTestsExist(t *testing.T) {
	inChild(t)
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	src := ""
	for _, f := range files {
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

// tenantsOn returns a tenant store over m scoping the sessions key space,
// with the default tenant in it.
func tenantsOn(t *testing.T, m storage.MVCC) *tenant.Store {
	t.Helper()
	ts, err := tenant.New(m, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	return ts
}

func storageOpts(t *testing.T, m storage.MVCC, c *clock) Options {
	return Options{Storage: tenantsOn(t, m), Scope: tenant.In(tenant.Default), IdleTimeout: time.Hour, AbsoluteTimeout: 8 * time.Hour, Now: c.now}
}

func openOn(t *testing.T, m storage.MVCC, c *clock) *Store {
	t.Helper()
	s, err := Open(storageOpts(t, m, c))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// stored returns the create records of the default tenant's sessions in m
// by id.
func stored(t *testing.T, m storage.MVCC) map[string]record {
	t.Helper()
	return storedIn(t, tenantsOn(t, m), tenant.In(tenant.Default))
}

// storedIn returns the create records of scope's sessions in ts by id.
func storedIn(t *testing.T, ts *tenant.Store, scope tenant.Scope) map[string]record {
	t.Helper()
	out := map[string]record{}
	err := ts.View(scope, func(tx *tenant.Tx) error {
		return tx.Scan(storage.SpaceSessions, nil, func(parts []string, value []byte) bool {
			rec, err := decodeSession(parts, value)
			if err != nil {
				t.Fatal(err)
			}
			out[rec.Session.ID] = rec
			return true
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// view is everything a session carries that a restart must keep, in a form
// reflect.DeepEqual compares (times as Unix nanoseconds).
type view struct {
	ID, Provider, Subject, Email  string
	Groups                        []string
	Claims                        map[string][]string
	Created, Seen, Expires, Reval int64
	Refresh, SID, Device, IP      string
	AuthTime                      int64
	ACR, StepUp                   string
}

func viewOf(s *Store, sess Session) view {
	v := view{ID: sess.ID, Provider: sess.Identity.Provider, Subject: sess.Identity.Subject, Email: sess.Identity.Email,
		Groups: sess.Identity.Groups, Claims: sess.Identity.Claims,
		Created: sess.CreatedAt.UnixNano(), Seen: sess.LastSeen.UnixNano(), Expires: sess.ExpiresAt.UnixNano(),
		Reval: sess.Revalidated().UnixNano(), SID: sess.SID(), Device: sess.Device(), IP: sess.IP(),
		ACR: sess.Auth().ACR, StepUp: sess.StepUp()}
	if !sess.Auth().Time.IsZero() {
		v.AuthTime = sess.Auth().Time.UnixNano()
	}
	s.mu.Lock()
	v.Refresh = s.byID[sess.ID].refresh
	s.mu.Unlock()
	return v
}

func views(s *Store) []view {
	var out []view
	for _, sess := range s.List("", 0) {
		out = append(out, viewOf(s, sess))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Everything a session carries survives a restart on a disk store shared
// with other key spaces, which the session store leaves alone; revoked and
// ended sessions stay ended; no cookie secret is stored.
func TestStorageSurvivesRestartOnDisk(t *testing.T) {
	dir := t.TempDir()
	m, err := diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	other := storage.SpaceApprovals.Key("request", "apr_1")
	if _, err := m.Commit(new(storage.Batch).Put(other, []byte("theirs"))); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Unix(1_000_000, 0)}
	s := openOn(t, m, c)
	withClaims := alice()
	withClaims.Claims = map[string][]string{"department": {"eng", "ops"}, "tenant": {"acme"}}
	authAt := c.now().Add(-3 * time.Minute)
	full, fullSess, err := s.CreateWith(withClaims, Extra{Refresh: "sealed-1", SID: "sid-a", Device: "Firefox on Linux",
		IP: "2001:db8::1", AuthTime: authAt, ACR: "urn:mfa", StepUp: "paths[3]"})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, _ := s.Create(policy.Identity{Provider: "corp", Subject: "bob"}, time.Time{})
	_, revoked, _ := s.Create(policy.Identity{Provider: "corp", Subject: "carol"}, time.Time{})
	_, ended, _ := s.CreateWith(policy.Identity{Provider: "corp", Subject: "dave"}, Extra{SID: "sid-d"})
	_, gone, _ := s.Create(policy.Identity{Provider: "other", Subject: "erin"}, time.Time{})
	if ok, err := s.Revoke(revoked.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got, err := s.EndProviderSessions("corp", "", "sid-d"); err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	if n, err := s.RevokeSubject("", "erin"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	c.add(2 * time.Minute)
	if _, err := s.Lookup(full); err != nil { // a touch
		t.Fatal(err)
	}
	if err := s.Revalidated(fullSess.ID, "sealed-2", c.now()); err != nil { // rotated
		t.Fatal(err)
	}
	c.add(time.Minute)
	if err := s.Revalidated(fullSess.ID, "", c.now()); err != nil { // confirmed
		t.Fatal(err)
	}
	want := views(s)
	if len(want) != 2 || want[0].Refresh == "" && want[1].Refresh == "" {
		t.Fatalf("before restart: %+v", want)
	}
	s.Close()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	m, err = diskstore.Open(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s2 := openOn(t, m, c)
	defer s2.Close()
	if got := views(s2); !reflect.DeepEqual(got, want) {
		t.Fatalf("after restart:\n got %+v\nwant %+v", got, want)
	}
	for _, id := range []string{revoked.ID, ended.ID, gone.ID} {
		if _, ok := s2.Get(id); ok {
			t.Fatalf("ended session %s came back", id)
		}
	}
	if l := s2.UserSessions("corp", "alice"); len(l) != 1 || l[0].Device() != "Firefox on Linux" {
		t.Fatalf("user sessions: %+v", l)
	}
	if got, err := s2.EndProviderSessions("corp", "", "sid-a"); err != nil || len(got) != 1 || got[0].ID != fullSess.ID {
		t.Fatalf("by sid after restart: %+v %v", got, err)
	}
	if _, err := s2.Lookup(plain); err != nil {
		t.Fatal(err)
	}
	r, _ := m.Snapshot(m.Head())
	if it, ok, err := r.Get(other); !ok || err != nil || string(it.Value) != "theirs" {
		t.Fatalf("another key space changed: %q %v %v", it.Value, ok, err)
	}
	var all []byte
	_ = r.Scan(storage.SpaceSessions.Range(), func(it storage.Item) bool {
		all = append(append(all, it.Key...), it.Value...)
		return true
	})
	if bytes.Contains(all, []byte(full)) || bytes.Contains(all, []byte(plain)) {
		t.Fatal("the store holds a cookie secret")
	}
	if got := stored(t, m); len(got) != 1 {
		t.Fatalf("stored after ending the rest: %d sessions", len(got))
	}
}

// A touch is stored at most once a touchInterval, and a restart sees the
// last stored one: idle expiry moves earlier, never later.
func TestStorageTouches(t *testing.T) {
	m := memstore.New()
	c := &clock{t: time.Unix(1_000_000, 0)}
	s := openOn(t, m, c)
	secret, sess, _ := s.Create(alice(), time.Time{})
	head := m.Head()
	c.add(30 * time.Second)
	s.Lookup(secret)
	if m.Head() != head {
		t.Fatal("a touch within the interval was committed")
	}
	c.add(31 * time.Second)
	s.Lookup(secret)
	if m.Head() != head+1 {
		t.Fatal("a touch after the interval was not committed")
	}
	touched := c.now()
	if got := stored(t, m)[sess.ID].Session.LastSeen; !got.Equal(touched) {
		t.Fatalf("stored last seen %v, want %v", got, touched)
	}
	c.add(30 * time.Second)
	s.Lookup(secret) // in memory only
	c.add(time.Hour - 45*time.Second)
	// 59m45s after the stored touch, 59m15s after the last use.
	if _, ok := openOn(t, m, c).Get(sess.ID); !ok {
		t.Fatal("restart lost a session the stored touch keeps alive")
	}
	c.add(20 * time.Second)
	if _, ok := openOn(t, m, c).Get(sess.ID); ok {
		t.Fatal("a session idle since its stored touch survived")
	}
}

// Expired sessions are deleted on open and by Sweep.
func TestStorageDropsExpired(t *testing.T) {
	m := memstore.New()
	c := &clock{t: time.Unix(1_000_000, 0)}
	s := openOn(t, m, c)
	_, old, _ := s.Create(alice(), time.Time{})
	c.add(50 * time.Minute)
	_, young, _ := s.Create(policy.Identity{Provider: "corp", Subject: "bob"}, time.Time{})
	c.add(20 * time.Minute)
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, m); len(got) != 1 || got[young.ID].Session == nil {
		t.Fatalf("after sweep: %v", got)
	}
	if err := s.Sweep(); err != nil { // nothing to delete
		t.Fatal(err)
	}
	c.add(time.Hour)
	s2 := openOn(t, m, c)
	if s2.Len() != 0 || len(stored(t, m)) != 0 {
		t.Fatalf("open kept expired sessions: %d in memory, %d stored", s2.Len(), len(stored(t, m)))
	}
	_ = old
}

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

// A failed commit never acknowledges what it did not store: a login fails
// and leaves nothing, a revocation still ends the session at once and is
// stored by the next commit, a failed touch is tried again on the next use,
// and a rotated refresh token stays in memory for this process.
func TestStorageCommitFailures(t *testing.T) {
	m := &failing{MVCC: memstore.New()}
	c := &clock{t: time.Unix(1_000_000, 0)}
	s := openOn(t, m, c)
	a, aSess, _ := s.CreateWith(alice(), Extra{Refresh: "r1"})
	_, bSess, _ := s.Create(policy.Identity{Provider: "corp", Subject: "bob"}, time.Time{})

	m.fail.Store(true)
	if _, _, err := s.Create(alice(), time.Time{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("create: %v", err)
	}
	if s.Len() != 2 {
		t.Fatalf("a failed create left %d sessions", s.Len())
	}
	if ok, err := s.Revoke(bSess.ID); !ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if _, ok := s.Get(bSess.ID); ok {
		t.Fatal("a revocation that was not stored left the session working")
	}
	c.add(2 * time.Minute)
	if _, err := s.Lookup(a); err != nil {
		t.Fatalf("a failed touch failed the lookup: %v", err)
	}
	if err := s.Revalidated(aSess.ID, "r2", c.now()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("rotated revalidation: %v", err)
	}
	if d := s.Due("corp", c.now(), 0); len(d) != 1 || d[0].Refresh != "r2" {
		t.Fatalf("the rotated token was not kept in memory: %+v", d)
	}
	if err := s.Sweep(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("sweep: %v", err)
	}
	if got := stored(t, m); len(got) != 2 || !got[aSess.ID].Session.LastSeen.Equal(aSess.CreatedAt) {
		t.Fatalf("stored while failing: %v", got)
	}

	m.fail.Store(false)
	c.add(time.Second)
	if _, err := s.Lookup(a); err != nil { // the touch is due again
		t.Fatal(err)
	}
	got := stored(t, m)
	if _, ok := got[bSess.ID]; ok || len(got) != 1 {
		t.Fatalf("the revocation was not stored by the next commit: %v", got)
	}
	if !got[aSess.ID].Session.LastSeen.Equal(c.now()) || got[aSess.ID].Refresh != "r2" {
		t.Fatalf("stored after recovery: %+v refresh %q", got[aSess.ID].Session, got[aSess.ID].Refresh)
	}
}

// Expired sessions whose deletion fails on open do not stop the store from
// opening, and the next commit deletes them.
func TestStorageOpenDeleteFailure(t *testing.T) {
	m := &failing{MVCC: memstore.New()}
	c := &clock{t: time.Unix(1_000_000, 0)}
	_, old, _ := openOn(t, m, c).Create(alice(), time.Time{})
	c.add(2 * time.Hour)
	m.fail.Store(true)
	s := openOn(t, m, c)
	if _, ok := stored(t, m)[old.ID]; !ok {
		t.Fatal("the failed delete deleted")
	}
	m.fail.Store(false)
	if _, _, err := s.Create(alice(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored(t, m)[old.ID]; ok {
		t.Fatal("the next commit did not delete the expired session")
	}
}

// A login that evicts a user's oldest session deletes it in the same
// commit, and a later commit does not delete it again.
func TestStorageEviction(t *testing.T) {
	m := memstore.New()
	c := &clock{t: time.Unix(1_000_000, 0)}
	opts := storageOpts(t, m, c)
	opts.MaxPerSubject = 2
	s, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	_, first, _ := s.Create(alice(), time.Time{})
	c.add(time.Second)
	s.Create(alice(), time.Time{})
	c.add(time.Second)
	head := m.Head()
	s.Create(alice(), time.Time{})
	if m.Head() != head+1 {
		t.Fatal("the login and its eviction were not one commit")
	}
	if got := stored(t, m); len(got) != 2 || got[first.ID].Session != nil {
		t.Fatalf("stored: %v", got)
	}
	if len(s.dead) != 0 {
		t.Fatalf("the evicted session is still to delete: %v", s.dead)
	}
}

// A value that does not decode strictly, fails the log's checks or does not
// match its key is refused as damage, and an owned store is closed.
func TestStorageDamage(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	id := strings.Repeat("a", 32)
	sess := &Session{ID: id, Identity: alice(), CreatedAt: c.now(), LastSeen: c.now(), ExpiresAt: c.now().Add(time.Hour)}
	gv, err := encodeSession(createRecord(sess))
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("b", 32)
	row := sessionParts(id)
	bad := map[string]struct {
		parts []string
		value []byte
	}{
		"not json":       {row, []byte("nope")},
		"unknown field":  {row, bytes.Replace(gv, []byte(`{`), []byte(`{"extra":1,`), 1)},
		"trailing data":  {row, append(bytes.Clone(gv), " {}"...)},
		"not a create":   {row, []byte(`{"op":"revoke","id":"` + id + `"}`)},
		"short id":       {sessionParts("abc"), bytes.Replace(gv, []byte(id), []byte("abc"), 1)},
		"bad sid":        {row, bytes.Replace(gv, []byte(`{"op":"create"`), []byte(`{"op":"create","sid":"a b"`), 1)},
		"bad ip":         {row, bytes.Replace(gv, []byte(`{"op":"create"`), []byte(`{"op":"create","ip":"::ffff:1.2.3.4"`), 1)},
		"bad acr":        {row, bytes.Replace(gv, []byte(`{"op":"create"`), []byte(`{"op":"create","acr":"a\u0001"`), 1)},
		"bad claims":     {row, bytes.Replace(gv, []byte(`"provider"`), []byte(`"claims":{"":["x"]},"provider"`), 1)},
		"wrong key":      {sessionParts(other), gv},
		"key of another": {[]string{"session", id, "more"}, gv},
		"other kind":     {[]string{"sessions", id}, gv},
		"too large":      {row, append(bytes.Clone(gv), bytes.Repeat([]byte(" "), maxRecordBytes)...)},
	}
	for name, kv := range bad {
		t.Run(name, func(t *testing.T) {
			m := memstore.New()
			putRow(t, tenantsOn(t, m), tenant.In(tenant.Default), kv.parts, kv.value)
			if _, err := Open(storageOpts(t, m, c)); err == nil || !strings.Contains(err.Error(), "damaged") {
				t.Fatalf("open: %v", err)
			}
			defer func(prev func(string) (storage.MVCC, error)) { testStorage = prev }(testStorage)
			testStorage = func(string) (storage.MVCC, error) { return m, nil }
			if _, err := Open(Options{Now: c.now}); err == nil {
				t.Fatal("accepted")
			}
			if _, err := m.Commit(new(storage.Batch).Put([]byte{1}, nil)); !errors.Is(err, storage.ErrClosed) {
				t.Fatalf("an owned store was left open: %v", err)
			}
		})
	}
	m := memstore.New()
	putRow(t, tenantsOn(t, m), tenant.In(tenant.Default), row, gv)
	if s, err := Open(storageOpts(t, m, c)); err != nil || s.Len() != 1 {
		t.Fatalf("the undamaged session: %v", err)
	}
	opts := storageOpts(t, m, c)
	m.Close()
	if _, err := Open(opts); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open on a closed store: %v", err)
	}
}

// putRow writes value at the row parts of scope's sessions, as damage or
// another writer would.
func putRow(t *testing.T, ts *tenant.Store, scope tenant.Scope, parts []string, value []byte) {
	t.Helper()
	if _, err := ts.Update(scope, func(tx *tenant.Tx) error {
		return tx.Put(storage.SpaceSessions, value, parts...)
	}); err != nil {
		t.Fatal(err)
	}
}

// Storage and Path cannot both be set, and a session too large for the log
// is too large for storage, with the store left writable.
func TestStorageOptionsAndLimits(t *testing.T) {
	m := memstore.New()
	c := &clock{t: time.Unix(1_000_000, 0)}
	if _, err := Open(Options{Storage: tenantsOn(t, m), Scope: tenant.In(tenant.Default), Path: filepath.Join(t.TempDir(), "s.log")}); !errors.Is(err, ErrStorageAndPath) {
		t.Fatalf("both: %v", err)
	}
	s := openOn(t, m, c)
	huge := alice()
	huge.Groups = []string{strings.Repeat("g", maxRecordBytes)}
	if _, _, err := s.Create(huge, time.Time{}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, wal.ErrTooLarge) {
		t.Fatalf("oversized create: %v", err)
	}
	if s.Len() != 0 || len(stored(t, m)) != 0 {
		t.Fatal("a refused create changed the store")
	}
	if _, _, err := s.Create(alice(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Commit(new(storage.Batch).Put([]byte{1}, nil)); err != nil {
		t.Fatalf("Close closed a store it was given: %v", err)
	}
	if openOn(t, m, c).Len() != 1 {
		t.Fatal("the session was not stored")
	}
}

// A store that owns its MVCC closes it once; writes after that fail.
func TestStorageOwnedClose(t *testing.T) {
	m := memstore.New()
	defer func(prev func(string) (storage.MVCC, error)) { testStorage = prev }(testStorage)
	testStorage = func(string) (storage.MVCC, error) { return m, nil }
	c := &clock{t: time.Unix(1_000_000, 0)}
	s, err := Open(Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	_, sess, _ := s.Create(alice(), time.Time{})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, _, err := s.Create(alice(), time.Time{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("create on a closed store: %v", err)
	}
	if ok, err := s.Revoke(sess.ID); !ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("revoke on a closed store: %v %v", ok, err)
	}
}

// The seam the child process uses: Open takes its storage from it, a path
// keeps its memory store across opens without writing a log, and a failing
// seam fails Open.
func TestTestStorageSeam(t *testing.T) {
	inChild(t)
	if useTestStorage("") {
		t.Fatal("an empty kind set a storage")
	}
	defer func(prev func(string) (storage.MVCC, error)) { testStorage = prev }(testStorage)
	if !useTestStorage("memstore") {
		t.Fatal("memstore")
	}
	c := &clock{t: time.Unix(1_000_000, 0)}
	if s, _ := Open(Options{}); s.kv == nil || !s.ownKV {
		t.Fatal("Open did not take the seam's storage")
	}
	path := filepath.Join(t.TempDir(), "sessions.log")
	s := open(t, path, c)
	_, sess, _ := s.Create(alice(), time.Time{})
	s.Close()
	if _, ok := open(t, path, c).Get(sess.ID); !ok {
		t.Fatal("the seam lost a path's sessions")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a log was written: %v", err)
	}
	testStorage = func(string) (storage.MVCC, error) { return nil, errors.New("injected") }
	if _, err := Open(Options{Path: path}); err == nil {
		t.Fatal("a failing seam opened")
	}
}

// Random operations on a disk store that flushes and compacts underneath,
// with restarts in between: after each restart the store holds exactly the
// sessions the running store had, each as it was (last seen at most a
// touchInterval earlier).
func TestStorageModelOnDisk(t *testing.T) {
	dir := t.TempDir()
	opts := diskstore.Options{MemtableSize: 16 << 10, L0Trigger: 2, TargetFileSize: 16 << 10, BaseLevelSize: 64 << 10}
	m, err := diskstore.Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	r := mrand.New(mrand.NewPCG(11, 12))
	c := &clock{t: time.Unix(1_000_000, 0)}
	sOpts := Options{IdleTimeout: time.Hour, AbsoluteTimeout: 4 * time.Hour, MaxPerSubject: 3, Now: c.now}
	sOpts.Storage, sOpts.Scope = tenantsOn(t, m), tenant.In(tenant.Default)
	s, err := Open(sOpts)
	if err != nil {
		t.Fatal(err)
	}
	var secrets []string
	for round := 0; round < 8; round++ {
		for op := 0; op < 300; op++ {
			switch r.IntN(8) {
			case 0, 1:
				id := policy.Identity{Provider: "corp", Subject: fmt.Sprint("u", r.IntN(12)), Groups: []string{strings.Repeat("g", r.IntN(200))}}
				sec, _, err := s.CreateWith(id, Extra{Refresh: fmt.Sprint("r", op), SID: fmt.Sprint("sid", r.IntN(5)), Device: "d", IP: "192.0.2.1"})
				if err != nil {
					t.Fatal(err)
				}
				secrets = append(secrets, sec)
			case 2, 3:
				if len(secrets) > 0 {
					s.Lookup(secrets[r.IntN(len(secrets))])
				}
			case 4:
				if len(secrets) > 0 {
					s.Revoke(IDFromSecret(secrets[r.IntN(len(secrets))]))
				}
			case 5:
				if len(secrets) > 0 {
					if err := s.Revalidated(IDFromSecret(secrets[r.IntN(len(secrets))]), fmt.Sprint("x", op), c.now()); err != nil && !errors.Is(err, ErrNotFound) {
						t.Fatal(err)
					}
				}
			case 6:
				if r.IntN(4) == 0 {
					s.EndProviderSessions("corp", "", fmt.Sprint("sid", r.IntN(5)))
				} else if err := s.Sweep(); err != nil {
					t.Fatal(err)
				}
			case 7:
				c.add(time.Duration(r.IntN(10)) * time.Minute)
			}
		}
		want := views(s)
		s.Close()
		if round%2 == 1 {
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			if m, err = diskstore.Open(dir, opts); err != nil {
				t.Fatal(err)
			}
			sOpts.Storage = tenantsOn(t, m)
		}
		if s, err = Open(sOpts); err != nil {
			t.Fatal(err)
		}
		got := views(s)
		// A restart may have expired a session whose last use was not
		// stored; any session it kept is as it was, but for last seen.
		gotByID := map[string]view{}
		for _, v := range got {
			gotByID[v.ID] = v
		}
		for _, w := range want {
			g, ok := gotByID[w.ID]
			if !ok {
				if time.Duration(c.now().UnixNano()-w.Seen) < time.Hour-touchInterval {
					t.Fatalf("round %d: session %s lost", round, w.ID)
				}
				continue
			}
			if w.Seen-g.Seen >= int64(touchInterval) || g.Seen > w.Seen {
				t.Fatalf("round %d: last seen %d, was %d", round, g.Seen, w.Seen)
			}
			g.Seen = w.Seen
			if !reflect.DeepEqual(g, w) {
				t.Fatalf("round %d:\n got %+v\nwant %+v", round, g, w)
			}
			delete(gotByID, w.ID)
		}
		if len(gotByID) != 0 {
			t.Fatalf("round %d: sessions came back: %v", round, gotByID)
		}
	}
	s.Close()
	m.Close()
}

// Concurrent logins, uses, confirmations and revocations over a disk store
// that flushes and compacts underneath leave exactly the live sessions
// stored.
func TestStorageConcurrentOnDisk(t *testing.T) {
	dir := t.TempDir()
	opts := diskstore.Options{MemtableSize: 16 << 10, L0Trigger: 2, TargetFileSize: 16 << 10, BaseLevelSize: 64 << 10}
	m, err := diskstore.Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Unix(1_000_000, 0)}
	sOpts := Options{Storage: tenantsOn(t, m), Scope: tenant.In(tenant.Default), IdleTimeout: time.Hour, AbsoluteTimeout: 4 * time.Hour,
		MaxPerSubject: 1 << 20, MaxSessions: 1 << 20, Now: c.now}
	s, err := Open(sOpts)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			id := policy.Identity{Provider: "corp", Subject: fmt.Sprint("u", w), Groups: []string{strings.Repeat("g", 100)}}
			for i := 0; i < 150; i++ {
				sec, sess, err := s.CreateWith(id, Extra{Refresh: "r"})
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := s.Lookup(sec); err != nil {
					t.Error(err)
					return
				}
				if err := s.Revalidated(sess.ID, fmt.Sprint("r", i), c.now()); err != nil {
					t.Error(err)
					return
				}
				if i%3 == 0 {
					if ok, err := s.Revoke(sess.ID); !ok || err != nil {
						t.Error(ok, err)
						return
					}
				}
				if i%50 == 0 {
					c.add(time.Minute)
				}
			}
		}(w)
	}
	wg.Wait()
	want := views(s)
	if len(want) != 8*100 {
		t.Fatalf("%d live sessions", len(want))
	}
	s.Close()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = diskstore.Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	sOpts.Storage = tenantsOn(t, m)
	s2, err := Open(sOpts)
	if err != nil {
		t.Fatal(err)
	}
	got := views(s2)
	for i := range got {
		if i < len(want) {
			// A use is stored at most a touchInterval late.
			if d := want[i].Seen - got[i].Seen; d < 0 || d >= int64(touchInterval) {
				t.Fatalf("session %s: last seen %d, was %d", got[i].ID, got[i].Seen, want[i].Seen)
			}
			got[i].Seen = want[i].Seen
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("after restart: %d sessions, want %d", len(got), len(want))
	}
}
