//go:build unix

package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// openPrealloc opens the log at path with the smallest preallocation step
// and counts how often it grows the file.
func openPrealloc(t testing.TB, path string, o Options) (*Log, *int) {
	t.Helper()
	if o.Preallocate == 0 {
		o.Preallocate = MinPreallocate
	}
	if o.Now == nil {
		o.Now = fixedNow
	}
	l, err := OpenWith(path, o)
	if err != nil {
		t.Fatal(err)
	}
	grows := new(int)
	l.mu.Lock()
	l.allocate = func(f file, off, n int64) error {
		*grows++
		return allocateFile(f, off, n)
	}
	l.mu.Unlock()
	return l, grows
}

func sizeOf(t testing.TB, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

// liveRecords is chainRecords for a log that is still open: each file is
// read as the log's readers read it, up to the preallocated space.
func liveRecords(t *testing.T, path string) (ChainResult, []Record) {
	t.Helper()
	cr, err := VerifyChain(path, nil)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	var recs []Record
	for _, s := range cr.Segments {
		f, err := os.Open(s.Path)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(f)
		for {
			line, err := readLine(br)
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", s.Path, err)
			}
			var r Record
			if err := json.Unmarshal(line, &r); err != nil {
				t.Fatal(err)
			}
			recs = append(recs, r)
		}
		f.Close()
	}
	for i, r := range recs {
		if r.Seq != uint64(i+1) {
			t.Fatalf("record %d has sequence %d", i+1, r.Seq)
		}
	}
	return cr, recs
}

// allZero reports whether b holds only NUL bytes.
func allZero(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }

// The file grows a step ahead of its records, not with each of them; the
// space after the records is zeros, which the log's readers take as the
// end; Close cuts it off, leaving the log it always was.
func TestPreallocateGrowsAhead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, grows := openPrealloc(t, path, Options{})
	if err := l.Append("tool_call", callRec(0)); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	records := l.size
	l.mu.Unlock()
	if got := sizeOf(t, path); got != records+MinPreallocate {
		t.Fatalf("file is %d bytes after a %d-byte record, want a step past it (%d)", got, records, records+MinPreallocate)
	}
	raw, _ := os.ReadFile(path)
	if !allZero(raw[records:]) {
		t.Fatal("the preallocated space is not zeros")
	}
	// Enough records to cross two steps, in about as many grows.
	const n = 900
	for i := 1; i < n; i++ {
		if err := l.Append("tool_call", callRec(i)); err != nil {
			t.Fatal(err)
		}
	}
	l.mu.Lock()
	records = l.size
	l.mu.Unlock()
	if want := int(records/MinPreallocate) + 1; *grows != want || records < 2*MinPreallocate {
		t.Fatalf("%d grows for %d bytes of records, want %d", *grows, records, want)
	}
	if got := sizeOf(t, path); got <= records || got > records+MinPreallocate+MaxLineBytes {
		t.Fatalf("file is %d bytes for %d bytes of records", got, records)
	}
	// The readers of a live log's files.
	res, err := VerifyFile(path, nil)
	if err != nil || res.Records != n || res.Size != records || res.TornBytes != 0 {
		t.Fatalf("VerifyFile: %+v %v", res, err)
	}
	cr, err := VerifyChain(path, nil)
	if err != nil || cr.Records != n {
		t.Fatalf("VerifyChain: %+v %v", cr, err)
	}
	var matched uint64
	qr, err := Query(path, QueryOptions{ReadOnly: true}, func(*Record, []byte) error { matched++; return nil })
	if err != nil || qr.Records != n || matched != n {
		t.Fatalf("Query: %+v %d %v", qr, matched, err)
	}
	// A stream reader keeps its rules: the zeros are not records.
	f, _ := os.Open(path)
	_, err = Verify(f)
	f.Close()
	if err == nil {
		t.Fatal("Verify accepted a stream that ends in NUL bytes")
	}
	_, head := l.Head()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got := sizeOf(t, path); got != records {
		t.Fatalf("closed file is %d bytes, want its %d bytes of records", got, records)
	}
	if res, err := verifyFile(t, path); err != nil || res.Records != n || res.Head != head {
		t.Fatalf("closed log: %+v %v", res, err)
	}
}

// A writer that dies leaves the zeros; the next open takes up where the
// records end, with or without preallocation.
func TestPreallocateReopenAfterCrash(t *testing.T) {
	for _, step := range []int64{0, MinPreallocate} {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			l, _ := openPrealloc(t, path, Options{})
			appendCalls(t, l, 0, 5)
			_, head := l.Head()
			// A crash: the file is left as it is, lock and all released.
			l.f.(*os.File).Close()
			if sizeOf(t, path) <= MinPreallocate {
				t.Fatal("no preallocated space left behind")
			}
			r, err := OpenWith(path, Options{Now: fixedNow, Preallocate: step})
			if err != nil {
				t.Fatal(err)
			}
			if seq, h := r.Head(); seq != 5 || h != head {
				t.Fatalf("reopened at %d %s, want 5 %s", seq, h, head)
			}
			if step == 0 && sizeOf(t, path) != r.size {
				t.Fatal("a writer without preallocation kept the unused space")
			}
			appendCalls(t, r, 5, 3)
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if res, err := verifyFile(t, path); err != nil || res.Records != 8 {
				t.Fatalf("after reopen: %+v %v", res, err)
			}
		})
	}
}

// A record cut off at any byte by a crash, with the preallocated zeros
// after it, is cut off at the next open as a torn line at the file's end
// always was.
func TestPreallocateTornLineAtEveryByte(t *testing.T) {
	path, l := writeLog(t, 4)
	l.Close()
	orig, _ := os.ReadFile(path)
	zeros := make([]byte, 300)
	dir := t.TempDir()
	for cut := 0; cut <= len(orig); cut++ {
		p := filepath.Join(dir, fmt.Sprint(cut))
		if err := os.WriteFile(p, append(append([]byte(nil), orig[:cut]...), zeros...), 0o600); err != nil {
			t.Fatal(err)
		}
		want := uint64(bytes.Count(orig[:cut], []byte("\n")))
		end := int64(bytes.LastIndexByte(orig[:cut], '\n') + 1)
		res, err := verifyFrom(bytes.NewReader(append(orig[:cut:cut], zeros...)), readTorn|readTail, nil, Result{Head: Genesis}, 0, nil)
		if err != nil || res.Records != want || res.Size != end || res.TornBytes != int64(cut)-end {
			t.Fatalf("cut %d: %+v %v", cut, res, err)
		}
		if res, err := VerifyFile(p, nil); (err == nil) != (int64(cut) == end) || res.Records != want {
			t.Fatalf("cut %d: VerifyFile %+v %v", cut, res, err)
		}
		l, err := OpenWith(p, Options{Now: fixedNow, Preallocate: MinPreallocate})
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		if seq, _ := l.Head(); seq != want {
			t.Fatalf("cut %d: recovered %d records, want %d", cut, seq, want)
		}
		if err := l.Append("after", nil); err != nil {
			t.Fatal(err)
		}
		l.Close()
		if res, err := verifyFile(t, p); err != nil || res.Records != want+1 {
			t.Fatalf("cut %d: chain after recovery: %+v %v", cut, res, err)
		}
	}
}

// Bytes after the zeros are not preallocated space: records hidden behind
// NUL bytes, or damage. The log's readers stop at the NUL as at an end, but
// Open, which checks the whole file under the lock, refuses it.
func TestPreallocateDataAfterZeros(t *testing.T) {
	path, l := writeLog(t, 3)
	l.Close()
	orig, _ := os.ReadFile(path)
	lines := bytes.SplitAfter(orig, []byte("\n"))
	cases := map[string][]byte{
		"a record after the zeros": bytes.Join([][]byte{lines[0], make([]byte, 100), lines[1], lines[2]}, nil),
		"one stray byte":           append(append(append([]byte(nil), orig...), make([]byte, 100)...), 'x'),
		"a NUL inside a record":    bytes.Join([][]byte{lines[0], lines[1][:10], {0}, lines[1][10:], lines[2]}, nil),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "audit.jsonl")
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := OpenWith(p, Options{Preallocate: MinPreallocate})
			var le *LineError
			if !errors.As(err, &le) || !strings.Contains(err.Error(), "hidden behind it or the file was damaged") {
				t.Fatalf("open: %v", err)
			}
			if _, err := Open(p, nil); !errors.As(err, &le) {
				t.Fatalf("open without preallocation: %v", err)
			}
			if got, _ := os.ReadFile(p); !bytes.Equal(got, data) {
				t.Fatal("a refused open changed the file")
			}
		})
	}
}

// A file of zeros alone, left by a crash between the first grow and the
// first record, is an empty log.
func TestPreallocateOnlyZeros(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, make([]byte, 5000), 0o600); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(path)
	first, err := firstSeq(f)
	f.Close()
	if err != nil || first != 0 {
		t.Fatalf("firstSeq: %d %v", first, err)
	}
	l, _ := openPrealloc(t, path, Options{})
	if seq, h := l.Head(); seq != 0 || h != Genesis {
		t.Fatalf("head %d %s", seq, h)
	}
	appendCalls(t, l, 0, 2)
	l.Close()
	if res, err := verifyFile(t, path); err != nil || res.Records != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}

// Rotated-out segments hold their records alone; the active one grows
// ahead of its own.
func TestPreallocateRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := openPrealloc(t, path, Options{Rotation: Rotation{MaxBytes: 4096}})
	appendCalls(t, l, 0, 100)
	segs, err := Segments(path)
	if err != nil || len(segs) < 3 {
		t.Fatalf("segments %v %v", segs, err)
	}
	for _, s := range segs {
		raw, _ := os.ReadFile(s)
		if bytes.IndexByte(raw, 0) >= 0 || !bytes.HasSuffix(raw, []byte("\n")) {
			t.Fatalf("%s holds preallocated space", s)
		}
	}
	if sizeOf(t, path) <= l.size {
		t.Fatal("the active segment was not preallocated")
	}
	cr, recs := liveRecords(t, path)
	if len(cr.Segments) != len(segs)+1 {
		t.Fatalf("chain %v", segNames(cr.Segments))
	}
	checkOnce(t, recs, 100)
	l.Close()
	if raw, _ := os.ReadFile(path); bytes.IndexByte(raw, 0) >= 0 {
		t.Fatal("the closed active segment holds preallocated space")
	}
}

// Writers of one file, with and without preallocation and rotating it,
// keep one chain: each takes the others' records and writes after them,
// into whatever space the file has.
func TestPreallocateSharedWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	rot := Rotation{MaxBytes: 64 << 10}
	a, _ := openPrealloc(t, path, Options{Rotation: rot})
	b, err := OpenWith(path, Options{Now: fixedNow, Rotation: rot})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := openPrealloc(t, path, Options{Rotation: rot, Preallocate: 2 * MinPreallocate})
	logs := []*Log{a, b, c}
	const g, each = 6, 120
	var wg sync.WaitGroup
	for w := range g {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				n := w*each + i
				if err := logs[n%len(logs)].Append("tool_call", callRec(n)); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	sa, ha := a.Head()
	sb, hb := b.Head()
	sc, hc := c.Head()
	if sa != sb || sb != sc || ha != hb || hb != hc {
		t.Fatalf("heads %d %d %d", sa, sb, sc)
	}
	_, recs := liveRecords(t, path)
	checkOnce(t, recs, g*each)
	// b closes first, cutting off what a and c preallocated; they write on
	// past the end and grow the file again.
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	appendCalls(t, a, g*each, 3)
	appendCalls(t, c, g*each+3, 3)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	_, recs = liveRecords(t, path)
	checkOnce(t, recs, g*each+6)
	if raw, _ := os.ReadFile(path); bytes.IndexByte(raw, 0) >= 0 {
		t.Fatal("the closed log holds preallocated space")
	}
}

// Preallocation only saves time: a file system that cannot grow the file
// leaves the appends as they were, and the Log stops trying.
func TestPreallocateFailureFallsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := OpenWith(path, Options{Now: fixedNow, Preallocate: MinPreallocate})
	if err != nil {
		t.Fatal(err)
	}
	tries := 0
	l.allocate = func(file, int64, int64) error { tries++; return errors.New("no space for that") }
	appendCalls(t, l, 0, 20)
	if tries != 1 || l.prealloc != 0 || l.preallocErr == nil {
		t.Fatalf("%d tries, step %d, error %v", tries, l.prealloc, l.preallocErr)
	}
	if sizeOf(t, path) != l.size {
		t.Fatal("the file grew past its records")
	}
	l.Close()
	if res, err := verifyFile(t, path); err != nil || res.Records != 20 {
		t.Fatalf("%+v %v", res, err)
	}
}

// Where fallocate is missing the space is written as zeros, after the
// records and never over them.
func TestZeroFill(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := zeroFill(f, 2, 200<<10); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if len(raw) != 2+200<<10 || string(raw[:4]) != "abc\n" || !allZero(raw[4:]) {
		t.Fatalf("%d bytes, starting %q", len(raw), raw[:4])
	}
	if err := allocateFile(struct{ file }{}, 0, 1); err == nil {
		t.Fatal("preallocated a file that is not an *os.File")
	}
}

func TestPreallocateOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, n := range []int64{-1, MinPreallocate - 1, MaxPreallocate + 1} {
		if _, err := OpenWith(path, Options{Preallocate: n}); err == nil || !strings.Contains(err.Error(), "preallocation step") {
			t.Errorf("step %d: %v", n, err)
		}
	}
	for _, n := range []int64{0, MinPreallocate, DefaultPreallocate, MaxPreallocate} {
		l, err := OpenWith(path, Options{Preallocate: n})
		if err != nil {
			t.Fatalf("step %d: %v", n, err)
		}
		l.Close()
	}
}

// What preallocation saves on one append, fsync included, on the disk the
// test runs on; BENCHMARKS.md gives the figures for the MCP path.
func BenchmarkAppendPreallocated(b *testing.B) {
	data := map[string]any{"agent": "alice-bot", "tool": "fs.read_file", "decision": "allow", "rule_id": "fs-read"}
	for _, step := range []int64{0, DefaultPreallocate} {
		b.Run(fmt.Sprintf("step=%d", step), func(b *testing.B) {
			l, err := OpenWith(filepath.Join(b.TempDir(), "audit.jsonl"), Options{Preallocate: step})
			if err != nil {
				b.Fatal(err)
			}
			defer l.Close()
			for b.Loop() {
				if err := l.Append("tool_call", data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
