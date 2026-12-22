package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	shipSecret  = []byte("ship-secret-0123456789abcdefghijklmnop")
	shipSecret2 = []byte("ship-secret-second-0123456789abcdefghij")
)

// sinkServer serves a SinkStore in dir and records the batches it stores.
type sinkServer struct {
	*httptest.Server
	store   *SinkStore
	mu      sync.Mutex
	batches []BatchHeader
}

func newSinkServer(t *testing.T, dir string, o SinkOptions) *sinkServer {
	t.Helper()
	st, err := OpenSinkStore(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	s := &sinkServer{store: st}
	h := &SinkHandler{Store: st, Secrets: [][]byte{shipSecret}, OnBatch: func(b BatchHeader) {
		s.mu.Lock()
		s.batches = append(s.batches, b)
		s.mu.Unlock()
	}}
	s.Server = httptest.NewServer(h)
	t.Cleanup(func() { s.Close(); st.Close() })
	return s
}

func (s *sinkServer) stored() []BatchHeader {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]BatchHeader(nil), s.batches...)
}

func newShipper(t *testing.T, path string, sink Sink, mod func(*ShipConfig)) *Shipper {
	t.Helper()
	cfg := ShipConfig{Path: path, Log: "node-1", Name: "siem", Sink: sink, MaxRecords: 50, MaxBytes: 8 << 10}
	if mod != nil {
		mod(&cfg)
	}
	s, err := NewShipper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func httpSink(t *testing.T, url string) *HTTPSink {
	t.Helper()
	hs, err := NewHTTPSink(url, "node-1", [][]byte{shipSecret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

// shipAll ships until there is nothing left and returns the records sent.
func shipAll(t *testing.T, s *Shipper) int {
	t.Helper()
	total := 0
	for range 10000 {
		n, err := s.ShipOnce(context.Background())
		if err != nil {
			t.Fatalf("ShipOnce after %d records: %v", total, err)
		}
		if n == 0 {
			return total
		}
		total += n
	}
	t.Fatal("shipping did not finish")
	return 0
}

// logBytes is every record of the log at path, oldest first, as one byte
// string.
func logBytes(t *testing.T, path string) ([]byte, uint64) {
	t.Helper()
	cr, err := VerifyChain(path, nil)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	var all []byte
	for _, s := range cr.Segments {
		b, err := os.ReadFile(s.Path)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	return all, cr.Records
}

// sinkBytes is every record a sink holds for a log, across its files.
func sinkBytes(t *testing.T, st *SinkStore, log string) []byte {
	t.Helper()
	path, err := st.Path(log)
	if err != nil {
		t.Fatal(err)
	}
	segs, err := Segments(path)
	if err != nil {
		t.Fatal(err)
	}
	var all []byte
	for _, p := range append(segs, path) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	return all
}

func sinkFile(t *testing.T, st *SinkStore) string {
	t.Helper()
	p, err := st.Path("node-1")
	if err != nil || p == "" {
		t.Fatalf("the sink's file: %q, %v", p, err)
	}
	return p
}

func lineHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// A rotating log is shipped in batches that never cross a segment, each
// naming its segment; the sink's file is the log's records byte for byte,
// verifies as a log, and every later record follows on.
func TestShipRotatedLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l := openRotating(t, path, Rotation{MaxBytes: MinRotateBytes}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 300)
	// A record with characters JSON encoders like to escape keeps its bytes.
	if err := l.Append("tool_call", map[string]any{"agent": "<bot>&co", "auth": "key", "decision": "allow", "stage": "policy"}); err != nil {
		t.Fatal(err)
	}
	segs, _ := Segments(path)
	if len(segs) < 5 {
		t.Fatalf("only %d segments", len(segs))
	}
	sinkDir := t.TempDir()
	srv := newSinkServer(t, sinkDir, SinkOptions{})
	s := newShipper(t, path, httpSink(t, srv.URL), nil)
	if n, _ := l.Head(); uint64(shipAll(t, s)) != n {
		t.Fatalf("shipped other than the log's %d records", n)
	}
	want, n := logBytes(t, path)
	got, err := sinkBytes(t, srv.store, "node-1"), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the sink holds %d bytes that differ from the log's %d", len(got), len(want))
	}
	if !bytes.Contains(got, []byte(`"<bot>&co"`)) {
		t.Fatal("the record's bytes were re-encoded")
	}
	if _, head := l.Head(); s.Acked() != (Position{Size: n, Head: head}) {
		t.Fatalf("acknowledged %+v, the log's head is %d %s", s.Acked(), n, head)
	}
	if p, err := ReadShipped(path, "siem"); err != nil || p != s.Acked() {
		t.Fatalf("FILE.shipped.siem holds %+v, %v", p, err)
	}

	// Batches: in order, within one segment each, under the limits.
	starts := map[uint64]bool{}
	for _, sp := range segs {
		f, _ := segmentFirst("audit.jsonl", filepath.Base(sp))
		starts[f] = true
	}
	next := uint64(1)
	for _, b := range srv.stored() {
		if b.First != next {
			t.Fatalf("a batch starts at %d, want %d", b.First, next)
		}
		segFirst, _ := segmentNumber(b.Segment)
		if b.Segment != filepath.Base(SegmentPath(path, segFirst)) {
			t.Fatalf("segment %q", b.Segment)
		}
		for r := b.First + 1; r <= b.Last; r++ {
			if starts[r] {
				t.Fatalf("batch %d-%d of %s crosses the segment starting at %d", b.First, b.Last, b.Segment, r)
			}
		}
		if b.Count > 50 || b.Bytes > 8<<10 {
			t.Fatalf("batch of %d records, %d bytes", b.Count, b.Bytes)
		}
		next = b.Last + 1
	}

	// A log shipped from record 1 verifies as the original does, segment
	// for segment.
	scr, err := VerifyChain(sinkFile(t, srv.store), Default())
	if err != nil || scr.Records != n || scr.Head != s.Acked().Head {
		t.Fatalf("VerifyChain of the sink's copy: %+v, %v", scr, err)
	}
	ocr, _ := VerifyChain(path, nil)
	if len(scr.Segments) != len(ocr.Segments) {
		t.Fatalf("the sink has %d segments, the log %d", len(scr.Segments), len(ocr.Segments))
	}
	for i := range scr.Segments {
		if scr.Segments[i].First != ocr.Segments[i].First {
			t.Fatalf("segment %d starts at %d in the sink, %d in the log", i, scr.Segments[i].First, ocr.Segments[i].First)
		}
	}

	// More records, and a manual rotation, follow on.
	appendCalls(t, l, 300, 20)
	must(t, l.Rotate())
	appendCalls(t, l, 320, 5)
	if m, _ := l.Head(); uint64(shipAll(t, s)) != m-n {
		t.Fatalf("shipped other than the %d more records", m-n)
	}
	want, _ = logBytes(t, path)
	got, _ = sinkBytes(t, srv.store, "node-1"), error(nil)
	if !bytes.Equal(got, want) {
		t.Fatal("the sink's copy differs after more records")
	}
}

// The acknowledged position survives a restart of the shipper and of the
// sink: nothing is sent twice and nothing is missed.
func TestShipResumesAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRotating(t, path, Rotation{MaxBytes: MinRotateBytes}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 120)
	sinkDir := t.TempDir()
	srv := newSinkServer(t, sinkDir, SinkOptions{})
	s := newShipper(t, path, httpSink(t, srv.URL), nil)
	for range 3 {
		if _, err := s.ShipOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	acked := s.Acked()
	if acked.Size == 0 || acked.Size >= 120 {
		t.Fatalf("acknowledged %d", acked.Size)
	}
	s.Close()
	srv.Close()
	srv.store.Close()
	appendCalls(t, l, 120, 30)

	srv2 := newSinkServer(t, sinkDir, SinkOptions{})
	s2 := newShipper(t, path, httpSink(t, srv2.URL), nil)
	if s2.Acked() != acked {
		t.Fatalf("a new shipper starts at %+v, want %+v", s2.Acked(), acked)
	}
	total, _ := l.Head()
	if n := shipAll(t, s2); uint64(n) != total-acked.Size {
		t.Fatalf("shipped %d records after the restart, want %d", n, total-acked.Size)
	}
	if b := srv2.stored(); b[0].First != acked.Size+1 {
		t.Fatalf("the first batch after the restart starts at %d", b[0].First)
	}
	want, _ := logBytes(t, path)
	got, _ := sinkBytes(t, srv2.store, "node-1"), error(nil)
	if !bytes.Equal(got, want) {
		t.Fatal("the sink's copy differs")
	}
}

// lossySink stores batches but loses the answer to the ones lose picks.
type lossySink struct {
	Sink
	lose func(Batch) bool
}

func (s lossySink) Ship(ctx context.Context, b Batch) (Position, error) {
	p, err := s.Sink.Ship(ctx, b)
	if err == nil && s.lose(b) {
		return Position{}, errors.New("connection reset")
	}
	return p, err
}

// An answer lost after the sink stored the batch (a crash, a reset): the
// next round asks the sink, finds it ahead, checks its hash against the
// log and takes its position, so no record is stored twice.
func TestShipLostAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRotating(t, path, Rotation{MaxBytes: MinRotateBytes}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 200)
	srv := newSinkServer(t, t.TempDir(), SinkOptions{})
	var lost int
	sink := lossySink{httpSink(t, srv.URL), func(b Batch) bool {
		if b.First%3 == 1 {
			lost++
			return true
		}
		return false
	}}
	s := newShipper(t, path, sink, nil)
	shipped, fails := 0, 0
	for range 1000 {
		n, err := s.ShipOnce(context.Background())
		if err != nil {
			fails++
			// Each lost answer leaves the acknowledged position behind,
			// though the sink went on, and the file says the same.
			p, _ := ReadShipped(path, "siem")
			if p != s.Acked() {
				t.Fatalf("FILE.shipped.siem %+v, acknowledged %+v", p, s.Acked())
			}
			continue
		}
		if n == 0 {
			break
		}
		shipped += n
	}
	if lost == 0 || fails != lost {
		t.Fatalf("%d answers lost, %d failed rounds", lost, fails)
	}
	if n, _ := l.Head(); s.Acked().Size != n {
		t.Fatalf("acknowledged %d of %d", s.Acked().Size, n)
	}
	before := s.Acked().Size
	want, _ := logBytes(t, path)
	got, _ := sinkBytes(t, srv.store, "node-1"), error(nil)
	if !bytes.Equal(got, want) {
		t.Fatal("the sink's copy differs")
	}
	// The same, with the shipper restarted after a lost answer: the file
	// is behind the sink, and the new shipper catches up from the sink.
	appendCalls(t, l, 200, 10)
	s.Close()
	s2 := newShipper(t, path, lossySink{httpSink(t, srv.URL), func(Batch) bool { return true }}, nil)
	if _, err := s2.ShipOnce(context.Background()); err == nil {
		t.Fatal("the lost answer was not reported")
	}
	s2.Close()
	s3 := newShipper(t, path, httpSink(t, srv.URL), nil)
	if s3.Acked().Size != before {
		t.Fatalf("restarted at %d, want %d", s3.Acked().Size, before)
	}
	shipAll(t, s3)
	if n, _ := l.Head(); s3.Acked().Size != n {
		t.Fatalf("acknowledged %d of %d", s3.Acked().Size, n)
	}
	got, _ = sinkBytes(t, srv.store, "node-1"), error(nil)
	if want, _ := logBytes(t, path); !bytes.Equal(got, want) {
		t.Fatal("the sink's copy differs after the restart")
	}
}

// A sink that lost acknowledged records is not shipped to until an
// operator removes FILE.shipped.NAME, and then gets the log from record 1.
func TestShipSinkBehind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRotating(t, path, Rotation{}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 30)
	srv := newSinkServer(t, t.TempDir(), SinkOptions{})
	s := newShipper(t, path, httpSink(t, srv.URL), nil)
	shipAll(t, s)
	s.Close()

	empty := newSinkServer(t, t.TempDir(), SinkOptions{})
	s2 := newShipper(t, path, httpSink(t, empty.URL), nil)
	_, err := s2.ShipOnce(context.Background())
	if !errors.Is(err, ErrSinkBehind) || !strings.Contains(err.Error(), ShippedPath(path, "siem")) {
		t.Fatalf("ShipOnce to a sink that lost everything: %v", err)
	}
	if len(empty.stored()) != 0 {
		t.Fatal("records were shipped to a sink that is behind")
	}
	s2.Close()
	must(t, os.Remove(ShippedPath(path, "siem")))
	s3 := newShipper(t, path, httpSink(t, empty.URL), nil)
	if n := shipAll(t, s3); n != 30 {
		t.Fatalf("shipped %d, want 30", n)
	}
}

// Two chains that differ are told apart: a sink holding another log under
// the same name, a log rewritten below the acknowledged position, and a log
// holding fewer records than were acknowledged.
func TestShipDiverged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l := openRotating(t, path, Rotation{}, fixedNow)
	appendCalls(t, l, 0, 20)
	l.Close()
	other := filepath.Join(dir, "other.jsonl")
	ol := openRotating(t, other, Rotation{}, fixedNow)
	appendCalls(t, ol, 100, 40)
	ol.Close()

	// The sink holds 40 records of another log as node-1: ahead, and its
	// record 40 is not this log's (which has only 20).
	srv := newSinkServer(t, t.TempDir(), SinkOptions{})
	so := newShipper(t, other, httpSink(t, srv.URL), nil)
	shipAll(t, so)
	s := newShipper(t, path, httpSink(t, srv.URL), nil)
	if _, err := s.ShipOnce(context.Background()); !errors.Is(err, ErrShipDiverged) {
		t.Fatalf("a sink holding another log: %v", err)
	}
	// The sink holds 10 records of another log: ahead, and its record 10
	// has another hash.
	srv2 := newSinkServer(t, t.TempDir(), SinkOptions{})
	so2 := newShipper(t, other, httpSink(t, srv2.URL), func(c *ShipConfig) { c.Name = "s2"; c.MaxRecords = 10 })
	if _, err := so2.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	s2 := newShipper(t, path, httpSink(t, srv2.URL), func(c *ShipConfig) { c.Name = "s2" })
	if _, err := s2.ShipOnce(context.Background()); !errors.Is(err, ErrShipDiverged) {
		t.Fatalf("a sink holding another record 10: %v", err)
	}

	// Same size, other head.
	srv3 := newSinkServer(t, t.TempDir(), SinkOptions{})
	so3 := newShipper(t, other, httpSink(t, srv3.URL), func(c *ShipConfig) { c.Name = "s3"; c.MaxRecords = 20 })
	if _, err := so3.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(ShippedPath(path, "s3"), Position{Size: 20, Head: lineHash([]byte("x"))}.encode(), 0o600))
	s3 := newShipper(t, path, httpSink(t, srv3.URL), func(c *ShipConfig) { c.Name = "s3" })
	if _, err := s3.ShipOnce(context.Background()); !errors.Is(err, ErrShipDiverged) {
		t.Fatalf("same size, another head: %v", err)
	}

	// The acknowledged position names a record 10 with another hash: the
	// log's record 11 does not link to it.
	fake := Position{Size: 10, Head: lineHash([]byte("not record 10"))}
	sink := &memSink{pos: fake}
	must(t, os.WriteFile(ShippedPath(path, "mem"), fake.encode(), 0o600))
	s4 := newShipper(t, path, sink, func(c *ShipConfig) { c.Name = "mem" })
	if _, err := s4.ShipOnce(context.Background()); !errors.Is(err, ErrShipDiverged) {
		t.Fatalf("a log rewritten below the acknowledged position: %v", err)
	}
	// Acknowledged past the end of the log.
	past := Position{Size: 25, Head: lineHash([]byte("record 25"))}
	must(t, os.WriteFile(ShippedPath(path, "past"), past.encode(), 0o600))
	s5 := newShipper(t, path, &memSink{pos: past}, func(c *ShipConfig) { c.Name = "past" })
	if _, err := s5.ShipOnce(context.Background()); !errors.Is(err, ErrShipDiverged) {
		t.Fatalf("acknowledged past the log's end: %v", err)
	}
}

// memSink is a Sink in memory over SinkStore's rules, without HTTP.
type memSink struct {
	mu    sync.Mutex
	pos   Position
	recs  [][]byte
	ships int
	err   error // returned by every call while set
}

func (m *memSink) Head(context.Context) (Position, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return Position{}, m.err
	}
	return m.pos, nil
}

func (m *memSink) Ship(_ context.Context, b Batch) (Position, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ships++
	if m.err != nil {
		return Position{}, m.err
	}
	if b.First != m.pos.Size+1 || b.Prev != m.pos.Head {
		return Position{}, &ConflictError{Pos: m.pos, Msg: "does not continue"}
	}
	m.recs = append(m.recs, b.Records...)
	m.pos = Position{Size: b.Last, Head: b.Head}
	return m.pos, nil
}

// Retention removed the oldest records before shipping began: a sink that
// must start at record 1 refuses, one opened with AllowStart takes the log
// from its oldest record, and a shipper whose next record was removed
// reports the gap.
func TestShipAfterRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRetaining(t, path, Retention{MaxBytes: 2 * MinRotateBytes}, nil, failOnRetainError(t))
	defer l.Close()
	appendN(t, l, 0, 300)
	if _, _, err := l.Export(); err != nil {
		t.Fatal(err)
	}
	cr, err := VerifyChain(path, nil)
	if err != nil || cr.Removed == 0 {
		t.Fatalf("retention removed %d: %v", cr.Removed, err)
	}

	strict := newSinkServer(t, t.TempDir(), SinkOptions{})
	s := newShipper(t, path, httpSink(t, strict.URL), nil)
	var ce *ConflictError
	if _, err := s.ShipOnce(context.Background()); !errors.As(err, &ce) || !strings.Contains(err.Error(), "must start at record 1") {
		t.Fatalf("a strict sink and a log starting at %d: %v", cr.Removed+1, err)
	}

	open := newSinkServer(t, t.TempDir(), SinkOptions{AllowStart: true})
	s2 := newShipper(t, path, httpSink(t, open.URL), func(c *ShipConfig) { c.Name = "archive" })
	if n := shipAll(t, s2); uint64(n) != cr.Records-cr.Removed {
		t.Fatalf("shipped %d records, want %d", n, cr.Records-cr.Removed)
	}
	if b := open.stored(); b[0].First != cr.Removed+1 {
		t.Fatalf("shipping started at %d, want %d", b[0].First, cr.Removed+1)
	}
	want, _ := logBytes(t, path)
	got, _ := sinkBytes(t, open.store, "node-1"), error(nil)
	if !bytes.Equal(got, want) {
		t.Fatal("the sink's copy differs")
	}
	// The sink reopens a log that starts later.
	open.Close()
	open.store.Close()
	reopen := newSinkServer(t, open.store.dir, SinkOptions{})
	if p, err := reopen.store.Head("node-1"); err != nil || p != s2.Acked() {
		t.Fatalf("reopened sink at %+v, %v; want %+v", p, err, s2.Acked())
	}

	// Acknowledged up to record 3, which retention has since removed.
	h3 := lineHash([]byte("record 3"))
	must(t, os.WriteFile(ShippedPath(path, "late"), Position{Size: 3, Head: h3}.encode(), 0o600))
	s3 := newShipper(t, path, &memSink{pos: Position{Size: 3, Head: h3}}, func(c *ShipConfig) { c.Name = "late" })
	if _, err := s3.ShipOnce(context.Background()); !errors.Is(err, ErrShipGap) {
		t.Fatalf("records removed before they were shipped: %v", err)
	}
	// And a sink that is ahead at a removed record cannot be checked.
	s4 := newShipper(t, path, &memSink{pos: Position{Size: 3, Head: h3}}, func(c *ShipConfig) { c.Name = "late2" })
	if _, err := s4.ShipOnce(context.Background()); !errors.Is(err, ErrShipGap) {
		t.Fatalf("a sink ahead at a removed record: %v", err)
	}
}

// Shipping keeps up with writers that rotate the log under it: with Run
// shipping while two writers on one file append and rotate, the sink ends
// with the log byte for byte.
func TestShipWhileWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := openRotating(t, path, Rotation{MaxBytes: MinRotateBytes}, fixedNow)
	defer a.Close()
	b := openRotating(t, path, Rotation{MaxBytes: MinRotateBytes}, fixedNow)
	defer b.Close()
	sink := &memSink{pos: Position{Head: Genesis}}
	var errs atomic.Int64
	s := newShipper(t, path, sink, func(c *ShipConfig) {
		c.MaxRecords = 7
		c.Interval = time.Millisecond
		c.MinBackoff = time.Millisecond
		c.MaxBackoff = 5 * time.Millisecond
		c.OnError = func(err error) { errs.Add(1); t.Errorf("Run: %v", err) }
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	var wg sync.WaitGroup
	for _, l := range []*Log{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 150 {
				if err := l.Append("tool_call", callRec(i)); err != nil {
					t.Error(err)
					return
				}
				if i%60 == 59 {
					if err := l.Rotate(); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	n, _ := a.Head()
	deadline := time.Now().Add(30 * time.Second)
	for s.Acked().Size < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	if s.Acked().Size != n {
		t.Fatalf("acknowledged %d of %d", s.Acked().Size, n)
	}
	want, _ := logBytes(t, path)
	sink.mu.Lock()
	got := bytes.Join(sink.recs, []byte("\n"))
	sink.mu.Unlock()
	if !bytes.Equal(append(got, '\n'), want) {
		t.Fatal("the sink's records differ from the log's")
	}
}

// Run waits after a failure, longer each time up to the limit, tells
// OnError, and ships once the sink is back.
func TestShipRunBacksOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRotating(t, path, Rotation{}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 5)
	sink := &memSink{pos: Position{Head: Genesis}, err: errors.New("down")}
	var mu sync.Mutex
	var times []time.Time
	s := newShipper(t, path, sink, func(c *ShipConfig) {
		c.Interval = time.Millisecond
		c.MinBackoff = 4 * time.Millisecond
		c.MaxBackoff = 16 * time.Millisecond
		c.OnError = func(error) {
			mu.Lock()
			times = append(times, time.Now())
			if len(times) == 6 {
				sink.mu.Lock()
				sink.err = nil
				sink.mu.Unlock()
			}
			mu.Unlock()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	for s.Acked().Size < 5 && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if s.Acked().Size != 5 {
		t.Fatalf("acknowledged %d", s.Acked().Size)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(times) != 6 {
		t.Fatalf("%d errors reported", len(times))
	}
	// The waits are at least half the backoff: 2, 4, 8, 8, 8 ms.
	for i, min := range []time.Duration{2, 4, 8, 8, 8} {
		if d := times[i+1].Sub(times[i]); d < min*time.Millisecond {
			t.Errorf("wait %d was %s, under %s", i+1, d, min*time.Millisecond)
		}
	}
}

// A redirect from the sink is not followed: the signed batch goes nowhere
// else.
func TestShipNoRedirects(t *testing.T) {
	var hit atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Store(true) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	hs := httpSink(t, srv.URL)
	if _, err := hs.Head(context.Background()); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("Head through a redirect: %v", err)
	}
	if hit.Load() {
		t.Fatal("the redirect was followed")
	}
}

// The HTTP sink client: URL and secret checks, errors and answers it does
// not trust.
func TestHTTPSinkClient(t *testing.T) {
	for _, u := range []string{"ftp://x", "http://", "http://x/?q=1", "http://u:p@x", "http://x/#f", "::"} {
		if _, err := NewHTTPSink(u, "node-1", [][]byte{shipSecret}, nil); err == nil {
			t.Errorf("URL %q accepted", u)
		}
	}
	if _, err := NewHTTPSink("http://x", "Node", [][]byte{shipSecret}, nil); err == nil {
		t.Error("an upper-case log name accepted")
	}
	if _, err := NewHTTPSink("http://x", "node-1", nil, nil); err == nil {
		t.Error("no secret accepted")
	}
	if _, err := NewHTTPSink("http://x", "node-1", [][]byte{[]byte("short")}, nil); err == nil {
		t.Error("a short secret accepted")
	}
	answer := func(code int, body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			io.WriteString(w, body)
		}))
	}
	for _, c := range []struct {
		code int
		body string
		want string
	}{
		{200, `{"size":1,"head":"` + Genesis + `"}`, "answered 200"}, // size 1 with the genesis hash
		{200, `not json`, "answered 200"},
		{409, `{"size":0,"head":"zz"}`, "answered 409"},
		{500, `{"error":"disk full"}`, "disk full"},
	} {
		srv := answer(c.code, c.body)
		_, err := httpSink(t, srv.URL).Head(context.Background())
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%d %s: %v, want %q", c.code, c.body, err, c.want)
		}
	}
	hs := httpSink(t, "http://127.0.0.1:1")
	if _, err := hs.Head(context.Background()); err == nil {
		t.Error("an unreachable sink answered")
	}
	if _, err := hs.Ship(context.Background(), Batch{BatchHeader: BatchHeader{Log: "other"}}); err == nil {
		t.Error("a batch of another log was sent")
	}
	// A sink that answers a position other than the batch's end.
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRotating(t, path, Rotation{}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 3)
	wrong := answer(200, `{"size":0,"head":"`+Genesis+`"}`)
	defer wrong.Close()
	s := newShipper(t, path, httpSink(t, wrong.URL), nil)
	if _, err := s.ShipOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "answered position 0") {
		t.Fatalf("a sink answering the wrong position: %v", err)
	}
}

func TestNewShipperChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	sink := &memSink{pos: Position{Head: Genesis}}
	for name, c := range map[string]ShipConfig{
		"no path":        {Log: "a", Name: "b", Sink: sink},
		"no sink":        {Path: path, Log: "a", Name: "b"},
		"bad log":        {Path: path, Log: "../x", Name: "b", Sink: sink},
		"bad name":       {Path: path, Log: "a", Name: "B", Sink: sink},
		"dots":           {Path: path, Log: "a..b", Name: "b", Sink: sink},
		"too many":       {Path: path, Log: "a", Name: "b", Sink: sink, MaxRecords: MaxShipRecords + 1},
		"too many bytes": {Path: path, Log: "a", Name: "b", Sink: sink, MaxBytes: MaxShipBytes + 1},
	} {
		if _, err := NewShipper(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, bad := range []string{"", "authz audit shipped\n1\n" + Genesis + "\n", "authz audit shipped\nx\n" + Genesis + "\n",
		"authz audit shipped\n0\n" + lineHash(nil) + "\n", "other\n0\n" + Genesis + "\n"} {
		must(t, os.WriteFile(ShippedPath(path, "b"), []byte(bad), 0o600))
		if _, err := NewShipper(ShipConfig{Path: path, Log: "a", Name: "b", Sink: sink}); err == nil {
			t.Errorf("acknowledged position %q accepted", bad)
		}
	}
	must(t, os.Remove(ShippedPath(path, "b")))
	must(t, os.Mkdir(ShippedPath(path, "b"), 0o700))
	if _, err := NewShipper(ShipConfig{Path: path, Log: "a", Name: "b", Sink: sink}); err == nil {
		t.Error("an unreadable acknowledged position accepted")
	}
	// The acknowledged position cannot be recorded: the round fails and
	// the next one catches up from the sink.
	l := openRotating(t, path, Rotation{}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 3)
	must(t, os.Remove(ShippedPath(path, "b")))
	s := newShipper(t, path, sink, func(c *ShipConfig) { c.Name = "b" })
	must(t, os.Mkdir(ShippedPath(path, "b")+".tmp", 0o700))
	if _, err := s.ShipOnce(context.Background()); err == nil {
		t.Fatal("an unrecorded acknowledgement was not reported")
	}
	must(t, os.Remove(ShippedPath(path, "b")+".tmp"))
	if n := shipAll(t, s); n != 0 || s.Acked().Size != 3 {
		t.Fatalf("after the failed record: shipped %d, acknowledged %d", n, s.Acked().Size)
	}
	// An empty log has nothing to ship.
	empty := filepath.Join(t.TempDir(), "audit.jsonl")
	el := openRotating(t, empty, Rotation{}, fixedNow)
	defer el.Close()
	es := newShipper(t, empty, &memSink{pos: Position{Head: Genesis}}, nil)
	if n, err := es.ShipOnce(context.Background()); n != 0 || err != nil {
		t.Fatalf("an empty log: %d, %v", n, err)
	}
	// A missing log is an error.
	ms := newShipper(t, filepath.Join(t.TempDir(), "none.jsonl"), &memSink{pos: Position{Head: Genesis}}, nil)
	if _, err := ms.ShipOnce(context.Background()); err == nil {
		t.Fatal("a missing log shipped nothing without an error")
	}
}

// One record longer than the batch's byte limit goes alone.
func TestShipLongRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRotating(t, path, Rotation{}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 2)
	must(t, l.Append("tool_call", map[string]any{"agent": strings.Repeat("a", 3000), "auth": "key", "decision": "allow", "stage": "policy"}))
	appendCalls(t, l, 2, 2)
	sink := &memSink{pos: Position{Head: Genesis}}
	s := newShipper(t, path, sink, func(c *ShipConfig) { c.MaxBytes = 1000 })
	var sizes []int
	for {
		n, err := s.ShipOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		sizes = append(sizes, n)
	}
	if fmt.Sprint(sizes) != "[2 1 2]" {
		t.Fatalf("batches of %v records", sizes)
	}
}

// The shipper checks what it reads: a record out of sequence, a record
// that does not link to the one before it, and a line that is not a record
// are each reported, and nothing after them is shipped.
func TestShipChecksWhatItReads(t *testing.T) {
	for name, c := range map[string]struct {
		old, new string
		want     error
	}{
		"sequence": {`{"seq":3,`, `{"seq":7,`, ErrShipDiverged},
		"chain":    {`"t2"`, `"t8"`, ErrShipDiverged},
		"json":     {`{"seq":3,`, `[{"seq":3,`, nil},
	} {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l := openRotating(t, path, Rotation{}, fixedNow)
		appendCalls(t, l, 0, 6)
		l.Close()
		replaceIn(t, path, c.old, c.new)
		sink := &memSink{pos: Position{Head: Genesis}}
		s := newShipper(t, path, sink, nil)
		_, err := s.ShipOnce(context.Background())
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if sink.ships != 0 {
			t.Errorf("%s: %d batches shipped", name, sink.ships)
		}
	}
}

// OnShipped hears of every record the sink acknowledged exactly once,
// including those whose answer was lost: the next round finds the sink
// ahead and reports the difference, so a count of shipped records adds
// up to the log, and so it does for a new shipper that finds the sink
// ahead of the position file.
func TestShipOnShippedCountsEveryRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openRotating(t, path, Rotation{MaxBytes: MinRotateBytes}, fixedNow)
	defer l.Close()
	appendCalls(t, l, 0, 150)
	srv := newSinkServer(t, t.TempDir(), SinkOptions{})
	var total uint64
	var last Position
	count := func(c *ShipConfig) {
		c.OnShipped = func(n int, p Position) {
			if n <= 0 || p.Size != last.Size+uint64(n) {
				t.Errorf("OnShipped(%d, %d) after position %d", n, p.Size, last.Size)
			}
			total += uint64(n)
			last = p
		}
	}
	lost := 0
	s := newShipper(t, path, lossySink{httpSink(t, srv.URL), func(b Batch) bool {
		if b.First%2 == 1 {
			lost++
			return true
		}
		return false
	}}, count)
	for range 1000 {
		n, err := s.ShipOnce(context.Background())
		if err == nil && n == 0 {
			break
		}
	}
	head, _ := l.Head()
	if lost == 0 || total != head || last != s.Acked() {
		t.Fatalf("%d answers lost; OnShipped heard of %d records up to %+v, the log holds %d, acknowledged %+v", lost, total, last, head, s.Acked())
	}
	// Restarted after a lost answer, a new shipper reports what the sink
	// stored beyond the position file.
	appendCalls(t, l, 150, 10)
	s.Close()
	s2 := newShipper(t, path, lossySink{httpSink(t, srv.URL), func(Batch) bool { return true }}, nil)
	if _, err := s2.ShipOnce(context.Background()); err == nil {
		t.Fatal("the lost answer was not reported")
	}
	s2.Close()
	s3 := newShipper(t, path, httpSink(t, srv.URL), count)
	shipAll(t, s3)
	if head, _ = l.Head(); total != head || last != s3.Acked() {
		t.Fatalf("after the restart OnShipped heard of %d records up to %+v; the log holds %d", total, last, head)
	}
}
