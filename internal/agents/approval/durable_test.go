package approval

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// diskRecords returns the records in the log file at path.
func diskRecords(t *testing.T, path string) []record {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var recs []record
	opts := wal.Options[record]{Codec: wal.JSON[record]{Strict: true}, MaxRecord: maxRecord, Validate: validRecord}
	if _, _, err := wal.Scan(f, opts, func(r record) error { recs = append(recs, r); return nil }); err != nil {
		t.Fatal(err)
	}
	return recs
}

// Opening a log rewrites it as the live requests, so what expired while the
// store was closed, used grants and superseded records leave the disk, the
// arguments they carried with them. A log that already holds only the live
// requests is left alone.
func TestOpenCompactsToTheLiveRequests(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "approvals.wal")
	c := &clock{t: time.Unix(1000, 0)}
	s := openLog(t, path, c)
	pend, _, _ := s.Begin(bind("alice", "still-pending"))
	lapse, _, _ := s.Begin(bind("alice", "grant-lapses"))
	long, _, _ := s.Begin(bind("alice", "grant-lasts"))
	used, _, _ := s.Begin(bind("alice", "grant-used"))
	deny, _, _ := s.Begin(bind("bob", "denied"))
	half, _, _ := s.Begin(bindN("bob", "half-approved", 2))
	for id, ttl := range map[string]time.Duration{lapse.ID: 30 * time.Second, long.ID: 5 * time.Minute, used.ID: time.Minute} {
		if _, err := s.Decide(id, true, ttl, ""); err != nil {
			t.Fatal(err)
		}
	}
	if !s.Consume(used.ID) {
		t.Fatal("consume")
	}
	if _, err := s.Decide(deny.ID, false, 0, "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DecideAs(half.ID, "carol", true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if n := len(diskRecords(t, path)); n != 6+3+1+1+1 {
		t.Fatalf("the log holds %d records before the restart", n)
	}

	// Inside the pending TTL, past the short grant.
	c.add(45 * time.Second)
	s2 := openLog(t, path, c)
	want := map[string]Status{pend.ID: Pending, long.ID: Approved, deny.ID: Denied, half.ID: Pending}
	recs := diskRecords(t, path)
	if len(recs) != len(want) {
		t.Fatalf("after opening the log holds %d records, want %d: %+v", len(recs), len(want), recs)
	}
	for i, r := range recs {
		if r.Op != opPut || want[r.Request.ID] != r.Request.Status {
			t.Fatalf("record %d: %+v", i, r)
		}
		if i > 0 && less(*r.Request, *recs[i-1].Request) {
			t.Fatal("the snapshot is not oldest first")
		}
	}
	data, _ := os.ReadFile(path)
	for _, gone := range []string{"grant-lapses", "grant-used", lapse.ID, used.ID} {
		if bytes.Contains(data, []byte(gone)) {
			t.Fatalf("%q is still on disk", gone)
		}
	}
	if q, _ := s2.Get(half.ID); len(q.Approvals) != 1 || q.Approvals[0].By != "carol" {
		t.Fatalf("a partial approval was lost: %+v", q)
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary file left: %v", err)
	}
	s2.Close()

	// Nothing more to drop: the file is not rewritten.
	before, _ := os.Stat(path)
	s3 := openLog(t, path, c)
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) {
		t.Fatal("a log holding only live requests was rewritten")
	}
	if len(s3.List()) != len(want) {
		t.Fatalf("after a second restart: %+v", s3.List())
	}
	s3.Close()

	// Everything expired: the log is emptied.
	c.add(time.Hour)
	s4 := openLog(t, path, c)
	if len(s4.List()) != 0 || len(diskRecords(t, path)) != 0 {
		t.Fatal("expired requests survived a restart")
	}
}

// A log Open creates has its directory fsynced, so its name survives a
// power cut with the decisions fsynced into it; if that fsync fails Open
// does too. An existing log needs no directory fsync of its own.
func TestOpenSyncsTheDirectoryOfANewLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "approvals.wal")
	c := &clock{t: time.Unix(1000, 0)}
	var synced []string
	fail := false
	old := syncDir
	syncDir = func(d string) error {
		synced = append(synced, d)
		if fail {
			return errors.New("injected directory fsync failure")
		}
		return nil
	}
	t.Cleanup(func() { syncDir = old })

	fail = true
	if _, err := Open(path, logConfig(c)); err == nil {
		t.Fatal("Open succeeded although the new log's directory was not fsynced")
	}
	if len(synced) != 1 || synced[0] != dir {
		t.Fatalf("directory fsyncs %v, want [%s]", synced, dir)
	}
	fail = false
	synced = nil
	os.Remove(path)
	s := openLog(t, path, c)
	if len(synced) != 1 || synced[0] != dir {
		t.Fatalf("directory fsyncs %v, want [%s]", synced, dir)
	}
	r, _, _ := s.Begin(bind("alice", "a"))
	s.Close()
	synced = nil
	s2 := openLog(t, path, c)
	if len(synced) != 0 {
		t.Fatalf("reopening an existing log fsynced %v", synced)
	}
	if _, ok := s2.Get(r.ID); !ok {
		t.Fatal("the request was lost")
	}
}

// A snapshot that cannot be written at Open leaves the old log, and the
// store, as they were; the next write puts the snapshot in place.
func TestOpenSnapshotFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "approvals.wal")
	c := &clock{t: time.Unix(1000, 0)}
	s := openLog(t, path, c)
	a, _, _ := s.Begin(bind("alice", "a"))
	b, _, _ := s.Begin(bind("alice", "b"))
	s.Decide(b.ID, true, time.Minute, "")
	s.Consume(b.ID)
	s.Close()
	old, _ := os.ReadFile(path)

	var failTmp atomic.Bool
	failTmp.Store(true)
	s2, err := open(path, logConfig(c), func(p string, flag int) (wal.File, error) {
		if failTmp.Load() && p == path+".tmp" {
			return nil, errors.New("injected open failure")
		}
		return os.OpenFile(p, flag, 0o600)
	})
	if err != nil {
		t.Fatalf("a failed snapshot stopped Open: %v", err)
	}
	defer s2.Close()
	if now, _ := os.ReadFile(path); !bytes.Equal(now, old) {
		t.Fatal("the old log changed")
	}
	if l := s2.List(); len(l) != 1 || l[0].ID != a.ID {
		t.Fatalf("the store holds %+v", l)
	}
	if s2.Consume(b.ID) {
		t.Fatal("a used grant came back")
	}
	// Still failing: the write fails closed.
	if _, err := s2.Decide(a.ID, true, time.Minute, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("decide while the snapshot fails: %v", err)
	}
	failTmp.Store(false)
	if _, err := s2.Decide(a.ID, true, time.Minute, ""); err != nil {
		t.Fatal(err)
	}
	recs := diskRecords(t, path)
	if len(recs) != 1 || recs[0].Request.ID != a.ID || recs[0].Request.Status != Approved {
		t.Fatalf("after the snapshot the log holds %+v", recs)
	}
}
