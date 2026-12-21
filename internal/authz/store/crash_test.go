package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// The crash test below records every byte the store's log writes while
// concurrent writers share group commits and online checkpoints switch
// the log to new files under them, then crashes the store at every byte
// of that trace: the directory holds exactly the bytes written before the
// cut, in the files that held them, under the names they had then. Each
// cut must open, with a head at least the newest write acknowledged
// before the cut, and with exactly the relationships the writes up to
// that head leave. Writes in one group commit reach the disk in one write
// call, so a cut through a group leaves part of it, and recovery must
// drop the torn record and keep revisions without a gap; a cut through a
// checkpoint's new file, or between its last byte and the rename, must
// leave the old file in charge.

// crashEvent is one step of the trace: bytes written to a file, a file
// renamed over the log, or a write acknowledged to its caller.
type crashEvent struct {
	file  int    // the handle written or opened; -1 for an acknowledgement or a rename
	data  []byte // what was written
	open  bool   // the handle was created (or truncated) here
	toLog bool   // a write to the handle the log's name pointed to
	renew int    // a rename: the handle the log's name points to from here on
	acked Revision
}

// crashTrace records the events of every handle the log opens for writing.
type crashTrace struct {
	mu     sync.Mutex
	events []crashEvent
	files  []string // the name each handle was opened under
	log    int      // the handle grantd.wal names; -1 before the log exists
	tmp    int      // a checkpoint's new file, until it is renamed; -1 if none
}

type crashFile struct {
	wal.File
	tr *crashTrace
	id int
}

func (tr *crashTrace) open(path string, flag int) (wal.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil || flag&(os.O_RDWR|os.O_WRONLY) == 0 {
		// A checkpoint reads the log's tail through a handle of its own.
		return f, err
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	id := len(tr.files)
	tr.files = append(tr.files, filepath.Base(path))
	tr.events = append(tr.events, crashEvent{file: id, open: true})
	if filepath.Base(path) == walName {
		tr.log = id
	} else {
		tr.tmp = id
	}
	return &crashFile{File: f, tr: tr, id: id}, nil
}

func (f *crashFile) Write(b []byte) (int, error) {
	f.tr.mu.Lock()
	defer f.tr.mu.Unlock()
	n, err := f.File.Write(b)
	f.tr.events = append(f.tr.events, crashEvent{file: f.id, data: slices.Clone(b[:n]), toLog: f.id == f.tr.log})
	return n, err
}

// Close of the log's handle while a checkpoint's new file is open is the
// switch: the stream renames the new file over the log, then closes the
// old handle, holding the stream, so no byte reaches either file between
// the rename and this event.
func (f *crashFile) Close() error {
	f.tr.mu.Lock()
	if f.id == f.tr.log && f.tr.tmp >= 0 {
		f.tr.events = append(f.tr.events, crashEvent{file: -1, renew: f.tr.tmp})
		f.tr.log, f.tr.tmp = f.tr.tmp, -1
	}
	f.tr.mu.Unlock()
	return f.File.Close()
}

// Sync takes as long as an fsync on a slow disk, so writers queue up
// behind it and share the next group commit whatever the test machine.
func (f *crashFile) Sync() error {
	time.Sleep(time.Millisecond)
	return f.File.Sync()
}

func (f *crashFile) Truncate(n int64) error {
	// Nothing fails in this test, so nothing is ever truncated away.
	return fmt.Errorf("unexpected truncate of %s to %d", f.tr.files[f.id], n)
}

func (tr *crashTrace) ack(rev Revision) {
	tr.mu.Lock()
	tr.events = append(tr.events, crashEvent{file: -1, renew: -1, acked: rev})
	tr.mu.Unlock()
}

// crashChange is what one revision did to the model.
type crashChange struct {
	rel string // the relationship
	exp int64  // its expiry in Unix nanoseconds, 0 for none
	del bool
}

// crashModel gives the relationships the writes up to each revision leave.
type crashModel struct {
	changes map[Revision]crashChange
	schema  Revision
}

func (m *crashModel) at(t *testing.T, head Revision) []string {
	t.Helper()
	live := map[string]int64{}
	for rev := m.schema + 1; rev <= head; rev++ {
		c, ok := m.changes[rev]
		if !ok {
			t.Fatalf("no write was given revision %d", rev)
		}
		if c.del {
			delete(live, c.rel)
		} else {
			live[c.rel] = c.exp
		}
	}
	out := make([]string, 0, len(live))
	for rel, exp := range live {
		// As stateOf prints them.
		out = append(out, fmt.Sprintf("%s exp=%d", rel, exp))
	}
	sort.Strings(out)
	return out
}

// crashDir writes the directory a crash at the given cut leaves: every
// event before the cut, and the first part bytes of the one at it.
func (tr *crashTrace) crashDir(t *testing.T, dir string, cut, part int) {
	t.Helper()
	content := make([][]byte, len(tr.files))
	name := make([]string, len(tr.files))
	exists := make([]bool, len(tr.files))
	copy(name, tr.files)
	for i, e := range tr.events[:cut+1] {
		switch {
		case e.open:
			exists[e.file] = true
		case e.file >= 0 && i < cut:
			content[e.file] = append(content[e.file], e.data...)
		case e.file >= 0:
			content[e.file] = append(content[e.file], e.data[:part]...)
		case e.renew >= 0 && i < cut:
			// The rename: the new file takes the log's name, and the
			// handle that had it no longer has a name.
			for id := range name {
				if name[id] == walName {
					name[id] = ""
				}
			}
			name[e.renew] = walName
		}
	}
	for _, n := range []string{walName, walName + ".tmp"} {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	// A later handle under a name replaces an earlier one (O_TRUNC).
	for id, n := range name {
		if n == "" || !exists[id] {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, n), content[id], 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// noSyncFile skips the fsyncs of the store opened on each cut, which
// would only make the thousands of recoveries slow.
type noSyncFile struct{ *os.File }

func (noSyncFile) Sync() error { return nil }

func openNoSync(path string, flag int) (wal.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	return noSyncFile{f}, nil
}

// TestCrashAtEveryByteAcrossGroupCommits runs writers that share group commits while
// checkpoints switch the log under them, and recovers from a crash at
// every byte the log wrote (see above).
func TestCrashAtEveryByteAcrossGroupCommits(t *testing.T) {
	inChild(t)
	const writers, each, keysEach = 4, 16, 2
	tr := &crashTrace{log: -1, tmp: -1}
	walOptions.OpenFile = tr.open
	t.Cleanup(func() { walOptions.OpenFile = nil })

	dir := t.TempDir()
	s, err := Open(Options{Dir: dir, CheckpointBytes: 4 << 10})
	if err != nil {
		t.Fatal(err)
	}
	model := &crashModel{changes: map[Revision]crashChange{}}
	if model.schema, err = s.WriteSchema(testSchema); err != nil {
		t.Fatal(err)
	}
	tr.ack(model.schema)
	expires := time.Now().Add(1000 * time.Hour).Truncate(time.Second)

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		fail error
	)
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each writer creates and deletes its own relationships, so
			// every write changes the store and takes a revision.
			live := make([]bool, keysEach)
			for i := range each {
				k := i % keysEach
				rel := mustRel(t, fmt.Sprintf("doc:d%d#viewer@user:w%d", k, w))
				up := Update{Op: OpCreate, Relationship: rel}
				if live[k] {
					up.Op = OpDelete
				} else if (i/(2*keysEach))%2 == 1 {
					up.ExpiresAt = expires.Add(time.Duration(w*each+i) * time.Second)
				}
				rev, err := s.Write([]Update{up}, nil)
				if err != nil {
					mu.Lock()
					fail = err
					mu.Unlock()
					return
				}
				tr.ack(rev)
				live[k] = !live[k]
				mu.Lock()
				model.changes[rev] = crashChange{
					rel: rel.String(),
					exp: expiryNano(up.ExpiresAt),
					del: up.Op == OpDelete,
				}
				mu.Unlock()
			}
		}()
	}
	// Checkpoints on demand too, besides those the log's growth starts.
	stop := make(chan struct{})
	cps := make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				cps <- nil
				return
			case <-time.After(8 * time.Millisecond):
			}
			if err := s.Checkpoint(); err != nil {
				cps <- err
				return
			}
		}
	}()
	wg.Wait()
	close(stop)
	if err := <-cps; err != nil {
		t.Fatal(err)
	}
	// A checkpoint the log's growth started finishes before Close, which
	// would otherwise close the log under its new file.
	s.cp.wg.Wait()
	if fail != nil {
		t.Fatal(fail)
	}
	final := stateOf(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if want := Revision(writers*each) + model.schema; final.head != want {
		t.Fatalf("head %d after %d writes", final.head, want)
	}
	if got := model.at(t, final.head); !reflect.DeepEqual(got, sortedCopy(final.rels)) {
		t.Fatalf("the model does not match the store:\n got %v\nwant %v", got, final.rels)
	}

	// What the trace holds: the writes that carried several records
	// (group commits) and the switches to a checkpoint's file.
	walOptions.OpenFile = openNoSync
	var bytes, groups, switches int
	for _, e := range tr.events {
		switch {
		case e.open:
		case e.file >= 0:
			bytes += len(e.data)
			if e.toLog && countLines(e.data) > 1 {
				groups++
			}
		case e.renew >= 0:
			switches++
		}
	}
	// One switch is the checkpoint at Open.
	if groups == 0 || switches < 3 {
		t.Fatalf("the trace has %d group writes and %d checkpoint switches", groups, switches)
	}

	rdir := t.TempDir()
	var acked Revision
	cuts := 0
	check := func(cut, part int) {
		cuts++
		tr.crashDir(t, rdir, cut, part)
		r, err := Open(Options{Dir: rdir, CheckpointBytes: -1})
		if err != nil {
			t.Fatalf("crash at event %d byte %d: open: %v", cut, part, err)
		}
		got := stateOf(t, r)
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		where := fmt.Sprintf("crash at event %d byte %d", cut, part)
		if got.head < acked {
			t.Fatalf("%s: head %d, but %d was acknowledged", where, got.head, acked)
		}
		if got.head == 0 {
			if got.schema != "" || len(got.rels) != 0 {
				t.Fatalf("%s: empty head with state %+v", where, got)
			}
			return
		}
		if got.schema != final.schema {
			t.Fatalf("%s: schema %q", where, got.schema)
		}
		if want := model.at(t, got.head); !reflect.DeepEqual(sortedCopy(got.rels), want) {
			t.Fatalf("%s: head %d holds\n%v\nwant\n%v", where, got.head, got.rels, want)
		}
	}
	for i, e := range tr.events {
		switch {
		case e.open:
		case e.file >= 0:
			for part := range len(e.data) {
				check(i, part)
			}
		case e.renew >= 0:
			// Every byte of the new file is written, not yet renamed.
			check(i, 0)
		default:
			acked = max(acked, e.acked)
		}
	}
	tr.events = append(tr.events, crashEvent{file: -1, renew: -1})
	check(len(tr.events)-1, 0)
	t.Logf("%d crashes over %d bytes: %d group writes, %d checkpoint switches", cuts, bytes, groups, switches)
}

func countLines(b []byte) int {
	n := 0
	for _, c := range b {
		if c == '\n' {
			n++
		}
	}
	return n
}

func sortedCopy(s []string) []string {
	out := slices.Clone(s)
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}
