//go:build unix

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testClock is a settable clock for the overlap's end.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// rotatedOptions opens under the other key with the test key as the
// previous one until until, at clk's time.
func rotatedOptions(t *testing.T, clk *testClock, until time.Time) Options {
	t.Helper()
	other, err := ParseSigner(otherSigner(t))
	if err != nil {
		t.Fatal(err)
	}
	return Options{Now: clk.now, Signer: other, Previous: testSigner(t).Verifier(), PreviousUntil: until, CheckpointEvery: time.Hour}
}

// writeSignedLog writes n records under the test key and returns the log's
// lines.
func writeSignedLog(t *testing.T, path string, n int) []string {
	t.Helper()
	l, err := OpenWith(path, Options{Now: fixedNow, Signer: testSigner(t), CheckpointEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := l.Append("tool_call", callRec(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	whole, _ := os.ReadFile(path)
	return strings.SplitAfter(string(whole), "\n")
}

// After a rotation of the signing key, the checkpoint the old key signed
// still guards the log's end until the overlap ends; the open signs the
// state again with the new key, which from then on guards it alone.
func TestCheckpointKeyRotation(t *testing.T) {
	dir := t.TempDir()
	until := fixedNow().Add(time.Hour)
	clk := &testClock{t: fixedNow()}

	path := filepath.Join(dir, "cut.jsonl")
	lines := writeSignedLog(t, path, 5)
	if err := os.WriteFile(path, []byte(strings.Join(lines[:3], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	// Without the previous key the new key does not see the cut.
	other, _ := ParseSigner(otherSigner(t))
	saved, _ := os.ReadFile(CheckpointPath(path))
	if l, err := OpenWith(path, Options{Signer: other}); err != nil {
		t.Fatalf("open under a new key alone: %v", err)
	} else {
		l.Close()
	}
	os.WriteFile(CheckpointPath(path), saved, 0o600)
	// With it, during the overlap, the open is refused.
	if _, err := OpenWith(path, rotatedOptions(t, clk, until)); err == nil || !strings.Contains(err.Error(), "covers 5 records: records were removed from its end") {
		t.Fatalf("open of a cut log during the overlap: %v", err)
	}
	// One nanosecond before the end still; at the end no longer.
	clk.set(until.Add(-time.Nanosecond))
	if _, err := OpenWith(path, rotatedOptions(t, clk, until)); err == nil {
		t.Fatal("open of a cut log just before the overlap ends")
	}
	clk.set(until)
	l, err := OpenWith(path, rotatedOptions(t, clk, until))
	if err != nil {
		t.Fatalf("open after the overlap: %v", err)
	}
	l.Close()

	// The last record changed is seen too.
	clk.set(fixedNow())
	path = filepath.Join(dir, "changed.jsonl")
	lines = writeSignedLog(t, path, 5)
	changed := strings.Join(lines[:4], "") + strings.Replace(lines[4], `"t4"`, `"t9"`, 1)
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWith(path, rotatedOptions(t, clk, until)); err == nil || !strings.Contains(err.Error(), "the last record was changed") {
		t.Fatalf("open of a changed log during the overlap: %v", err)
	}

	// An intact log opens, and its checkpoint is signed again by the new
	// key at once, though the old one covered the same records.
	path = filepath.Join(dir, "intact.jsonl")
	writeSignedLog(t, path, 5)
	o := rotatedOptions(t, clk, until)
	l, err = OpenWith(path, o)
	if err != nil {
		t.Fatal(err)
	}
	if c := readCheckpoint(t, path, o.Signer.Verifier()); c.Size != 5 || c.Origin != o.Signer.Name() {
		t.Fatalf("checkpoint after the open: %+v", c)
	}
	note, c, err := l.Checkpoint()
	if err != nil || c.Origin != o.Signer.Name() {
		t.Fatalf("Checkpoint: %+v %v", c, err)
	}
	if _, err := OpenCheckpoint(note, o.Previous); err == nil {
		t.Fatal("the log's checkpoint is still the old key's")
	}
	if err := l.Append("tool_call", callRec(5)); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if c := readCheckpoint(t, path, o.Signer.Verifier()); c.Size != 6 {
		t.Fatalf("checkpoint on close: %+v", c)
	}
}

// Retention keeps relying on the checkpoint exported under the old key
// until the overlap ends; then it relies on nothing until an export under
// the new key.
func TestRetentionAcrossKeyRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	// Exported under the old key, with a limit nothing is past yet.
	l := openRetaining(t, path, Retention{MaxBytes: 1 << 30}, nil, failOnRetainError(t))
	appendN(t, l, 0, 200)
	if _, _, err := l.Export(); err != nil {
		t.Fatal(err)
	}
	l.Close()
	before := segFirsts(t, path)
	if len(before) < 3 || before[0] != 1 {
		t.Fatalf("segments before: %v", before)
	}

	until := fixedNow().Add(time.Hour)
	clk := &testClock{t: fixedNow()}
	open := func(prev bool) (*Log, *[]error) {
		t.Helper()
		var errs []error
		o := rotatedOptions(t, clk, until)
		if !prev {
			o.Previous, o.PreviousUntil = nil, time.Time{}
		}
		o.Rotation = Rotation{MaxBytes: MinRotateBytes}
		o.Retention = Retention{MaxBytes: MinRetainBytes}
		o.OnRetainError = func(err error) { errs = append(errs, err) }
		l, err := OpenWith(path, o)
		if err != nil {
			t.Fatal(err)
		}
		return l, &errs
	}

	// Without the previous key the export is another key's: nothing goes.
	l, errs := open(false)
	if err := l.Retain(); err == nil || !strings.Contains(err.Error(), "not signed by") {
		t.Fatalf("retention without the previous key: %v", err)
	}
	l.Close()
	if got := segFirsts(t, path); got[0] != 1 || len(*errs) == 0 {
		t.Fatalf("segments %v, errors %v", got, *errs)
	}
	// After the overlap it is the same.
	clk.set(until)
	l, _ = open(true)
	if err := l.Retain(); err == nil || !strings.Contains(err.Error(), "not signed by") {
		t.Fatalf("retention after the overlap: %v", err)
	}
	l.Close()
	if got := segFirsts(t, path); got[0] != 1 {
		t.Fatalf("segments %v removed after the overlap", got)
	}
	// During it, the old export lets the open remove what it covers.
	clk.set(until.Add(-time.Minute))
	l, errs = open(true)
	if err := l.Retain(); err != nil || len(*errs) != 0 {
		t.Fatalf("retention during the overlap: %v %v", err, *errs)
	}
	during := segFirsts(t, path)
	if len(during) == len(before) || len(during) > 0 && during[0] == 1 {
		t.Fatalf("nothing removed during the overlap: %v", during)
	}
	// An export under the new key replaces the old one.
	note, c, err := l.Export()
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if got, _ := os.ReadFile(ExportedPath(path)); string(got) != string(note) || c.Origin != "Other" {
		t.Fatalf("exported %q, origin %s", got, c.Origin)
	}
	clk.set(until.Add(time.Hour))
	l, errs = open(true)
	if err := l.Retain(); err != nil || len(*errs) != 0 {
		t.Fatalf("retention under the new key's export: %v %v", err, *errs)
	}
	l.Close()
	if _, err := VerifyChain(path, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPreviousKeyOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	s := testSigner(t)
	other, _ := ParseSigner(otherSigner(t))
	until := fixedNow().Add(time.Hour)
	for _, tc := range []struct {
		o    Options
		want string
	}{
		{Options{Previous: s.Verifier(), PreviousUntil: until}, "needs a signing key"},
		{Options{Signer: other, Previous: s.Verifier()}, "the time its overlap ends"},
		{Options{Signer: s, Previous: s.Verifier(), PreviousUntil: until}, "the signing key's own"},
	} {
		if _, err := OpenWith(path, tc.o); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", tc.o, err, tc.want)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("a refused open created the log")
	}
}
