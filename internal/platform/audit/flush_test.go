package audit

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gatedFile counts fsyncs and, while gate is set, holds each one until
// the gate is closed.
type gatedFile struct {
	*os.File
	syncs   atomic.Int64
	entered chan struct{} // told, without blocking, when an fsync starts
	mu      sync.Mutex
	gate    chan struct{}
	fail    atomic.Bool
}

func (f *gatedFile) Sync() error {
	f.syncs.Add(1)
	select {
	case f.entered <- struct{}{}:
	default:
	}
	f.mu.Lock()
	g := f.gate
	f.mu.Unlock()
	if g != nil {
		<-g
	}
	if f.fail.Load() {
		return errors.New("fsync failed")
	}
	return f.File.Sync()
}

func (f *gatedFile) hold() chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gate = make(chan struct{})
	return f.gate
}

func gated(t *testing.T, l *Log) *gatedFile {
	t.Helper()
	gf := &gatedFile{File: l.f.(*os.File), entered: make(chan struct{}, 1)}
	l.mu.Lock()
	l.f = gf
	l.mu.Unlock()
	return gf
}

func durableEnd(l *Log) (synced, end int64) {
	l.syncMu.Lock()
	synced = l.synced
	l.syncMu.Unlock()
	l.mu.Lock()
	end = l.base + l.size
	l.mu.Unlock()
	return synced, end
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// AppendDeferred returns once the record is written, while an fsync is
// still under way, and the flusher makes it durable without anyone
// waiting for it.
func TestAppendDeferredDoesNotWaitForFsync(t *testing.T) {
	path, l := writeLog(t, 1)
	gf := gated(t, l)
	gate := gf.hold()

	done := make(chan error, 1)
	go func() { done <- l.AppendDeferred("tool_call", Envelope{}, map[string]any{"stage": "completed"}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AppendDeferred waited for the fsync")
	}
	// The record is in the file before it is durable: a process that dies
	// now leaves it to the kernel.
	if res, err := verifyFile(t, path); err != nil || res.Records != 2 {
		t.Fatalf("written record: %+v %v", res, err)
	}
	// The flusher is in its fsync, held by the gate.
	select {
	case <-gf.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the flusher never started an fsync")
	}
	flushed := make(chan error, 1)
	go func() { flushed <- l.Flush() }()
	select {
	case err := <-flushed:
		t.Fatalf("Flush returned %v while the fsync is held", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(gate)
	if err := <-flushed; err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the flusher's fsync", func() bool { s, e := durableEnd(l); return s >= e })
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// Deferred records written while an fsync is under way share the next
// one, and a durable append made meanwhile covers them too: a burst costs
// a fixed number of fsyncs, not one per record.
func TestDeferredRecordsShareFsyncs(t *testing.T) {
	path, l := writeLog(t, 0)
	gf := gated(t, l)
	gate := gf.hold()

	if err := l.AppendDeferred("tool_call", Envelope{}, map[string]any{"n": 0}); err != nil {
		t.Fatal(err)
	}
	<-gf.entered // the flusher holds syncMu in its first fsync
	const burst = 50
	for i := 1; i <= burst; i++ {
		if err := l.AppendDeferred("tool_call", Envelope{}, map[string]any{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	durable := make(chan error, 1)
	go func() { durable <- l.AppendWith("tool_call", Envelope{}, map[string]any{"n": "durable"}) }()
	waitFor(t, "the durable append's write", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.seq == burst+2
	})
	close(gate)
	if err := <-durable; err != nil {
		t.Fatal(err)
	}
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	// The first fsync, then at most one for the durable append and one
	// the pending wake-up starts (which may find nothing left to do).
	if n := gf.syncs.Load(); n > 3 {
		t.Errorf("%d fsyncs for %d records, want at most 3", n, burst+2)
	}
	if synced, end := durableEnd(l); synced != end {
		t.Errorf("durable to %d of %d", synced, end)
	}
	l.Close()
	if res, err := verifyFile(t, path); err != nil || res.Records != burst+2 {
		t.Fatalf("verify: %+v %v", res, err)
	}
}

// A failed fsync in the flusher breaks the log as a failed AppendWith
// fsync does, tells OnSyncError, and refuses every later append.
func TestDeferredFsyncFailureBreaksLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	errs := make(chan error, 4)
	l, err := OpenWith(path, Options{Now: fixedNow, OnSyncError: func(err error) { errs <- err }})
	if err != nil {
		t.Fatal(err)
	}
	gf := gated(t, l)
	gf.fail.Store(true)
	if err := l.AppendDeferred("tool_call", Envelope{}, map[string]any{"n": 1}); err != nil {
		t.Fatalf("the write itself succeeded, but: %v", err)
	}
	select {
	case err := <-errs:
		if err == nil || errors.Is(err, ErrBroken) {
			t.Fatalf("OnSyncError got %v, want the fsync's own error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnSyncError was not told")
	}
	if l.Healthy() {
		t.Error("the log is healthy after a failed fsync")
	}
	if err := l.AppendWith("tool_call", Envelope{}, map[string]any{"n": 2}); !errors.Is(err, ErrBroken) {
		t.Errorf("AppendWith after the failure: %v", err)
	}
	if err := l.AppendDeferred("tool_call", Envelope{}, map[string]any{"n": 3}); !errors.Is(err, ErrBroken) {
		t.Errorf("AppendDeferred after the failure: %v", err)
	}
	if err := l.Flush(); !errors.Is(err, ErrBroken) {
		t.Errorf("Flush after the failure: %v", err)
	}
	// Close does not report the broken log again; the file still closes.
	if err := l.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// Close fsyncs deferred records the flusher had not reached, and a log
// that never deferred a record starts no flusher.
func TestCloseFlushesDeferredRecords(t *testing.T) {
	path, l := writeLog(t, 0)
	gf := gated(t, l)
	gate := gf.hold()
	if err := l.AppendDeferred("tool_call", Envelope{}, map[string]any{"n": 1}); err != nil {
		t.Fatal(err)
	}
	<-gf.entered
	if err := l.AppendDeferred("tool_call", Envelope{}, map[string]any{"n": 2}); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- l.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned %v while a deferred record waited for its fsync", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(gate)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if synced, end := durableEnd(l); synced != end {
		t.Errorf("closed with %d of %d bytes durable", synced, end)
	}
	if err := l.AppendDeferred("tool_call", Envelope{}, map[string]any{"n": 3}); err == nil {
		t.Error("AppendDeferred after Close succeeded")
	}
	if res, err := verifyFile(t, path); err != nil || res.Records != 2 {
		t.Fatalf("verify: %+v %v", res, err)
	}

	_, l = writeLog(t, 1)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if l.flushC != nil {
		t.Error("a log with no deferred records started a flusher")
	}
}

// Deferred and durable appends, flushes and checkpoints from many
// goroutines keep one valid chain, and Close leaves everything on disk. Run under the race detector.
func TestDeferredAndDurableAppendsConcurrently(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	signer := testSigner(t)
	l, err := OpenWith(path, Options{Now: fixedNow, Signer: signer, CheckpointEvery: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	const workers, each = 8, 60
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				data := map[string]any{"w": w, "i": i}
				switch i % 3 {
				case 0:
					if err := l.AppendWith("tool_call", Envelope{}, data); err != nil {
						t.Error(err)
						return
					}
				case 1:
					if err := l.AppendDeferred("tool_call", Envelope{}, data); err != nil {
						t.Error(err)
						return
					}
				default:
					if err := l.AppendDeferred("tool_call", Envelope{}, data); err != nil {
						t.Error(err)
						return
					}
					if err := l.Flush(); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if synced, end := durableEnd(l); synced != end {
		t.Errorf("closed with %d of %d bytes durable", synced, end)
	}
	res, err := verifyFile(t, path)
	if err != nil || res.Records != workers*each {
		t.Fatalf("verify: %+v %v", res, err)
	}
	// The closing checkpoint covers every record, deferred ones included.
	l2, err := OpenWith(path, Options{Now: fixedNow, Signer: signer})
	if err != nil {
		t.Fatalf("reopen under the checkpoint: %v", err)
	}
	if n, _ := l2.Head(); n != workers*each {
		t.Errorf("reopened with %d records", n)
	}
	l2.Close()
}
