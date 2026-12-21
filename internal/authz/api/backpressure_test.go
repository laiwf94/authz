package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// heldLog opens a disk store's log files so that their fsyncs wait, while
// hold is set, until the test lets them go.
type heldLog struct {
	hold atomic.Bool
	held chan chan struct{}
}

type heldFile struct {
	*os.File
	l *heldLog
}

func (l *heldLog) open(path string, flag int) (wal.File, error) {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	return &heldFile{File: f, l: l}, nil
}

func (f *heldFile) Sync() error {
	if f.l.hold.Load() {
		ch := make(chan struct{})
		f.l.held <- ch
		<-ch
	}
	return f.File.Sync()
}

// release stops holding fsyncs and lets every held one go.
func (l *heldLog) release() {
	l.hold.Store(false)
	for {
		select {
		case ch := <-l.held:
			close(ch)
		case <-time.After(100 * time.Millisecond):
			return
		}
	}
}

// newDiskHarness serves a store on a disk store whose fsyncs the returned
// log holds, with the write queue limited to maxPending.
func newDiskHarness(t *testing.T, maxPending int) (*harness, *heldLog, *metrics.Registry) {
	t.Helper()
	l := &heldLog{held: make(chan chan struct{})}
	d, err := diskstore.Open(t.TempDir(), diskstore.Options{LogFile: l.open})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := store.NewTenants(d)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Storage: ts})
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	tok, _ := token.NewIssuer(bytes.Repeat([]byte{7}, token.KeySize))
	m := metrics.New()
	s, err := New(Config{Store: st, Tokens: tok, APIKeys: []string{apiKey}, Metrics: m, MaxPendingWrites: maxPending})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, srv: httptest.NewServer(s), st: st, api: s}
	// Cleanups run last first: held fsyncs go before the server and the
	// stores close, so a failing test fails instead of hanging.
	t.Cleanup(func() {
		st.Close()
		d.Close()
	})
	t.Cleanup(h.srv.Close)
	t.Cleanup(l.release)
	return h, l, m
}

// refuse sends a request that must be refused at once: it fails the test
// after 5 seconds rather than wait for a held fsync.
func refuse(t *testing.T, h *harness, method, path string, body any) (int, map[string]any, http.Header) {
	t.Helper()
	buf, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, method, h.srv.URL+path, bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s was not refused at once: %v", method, path, err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, out, resp.Header
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// A full write queue refuses relationship writes, filter deletes and
// schema writes at once with 429 resource_exhausted and Retry-After,
// before they reach the store, while reads and schema dry runs go on. The
// writes it holds all commit, and the queue admits writes again once they
// are answered.
func TestWriteQueueFull(t *testing.T) {
	const limit = 4
	h, l, m := newDiskHarness(t, limit)
	h.ok("PUT", "/v1/schema", map[string]any{"schema": schemaSrc})
	h.ok("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
		{"op": "touch", "relationship": "doc:plan#viewer@user:alice"}}})
	if d := h.api.writes.depth(); d != 0 {
		t.Fatalf("depth %d after answered writes", d)
	}

	l.hold.Store(true)
	var wg sync.WaitGroup
	codes := make([]int, limit)
	for i := range limit {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], _ = h.call("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
				{"op": "create", "relationship": fmt.Sprintf("doc:d%d#viewer@user:u%d", i, i)}}})
		}()
	}
	first := <-l.held // the first group's fsync
	var letFirstGo sync.Once
	t.Cleanup(func() { letFirstGo.Do(func() { close(first) }) })
	waitUntil(t, "the queue to fill", func() bool { return h.api.writes.depth() == limit })
	head := h.st.Head()

	refused := []struct {
		method, path string
		body         any
	}{
		{"POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
			{"op": "touch", "relationship": "doc:x#viewer@user:x"}}}},
		{"POST", "/v1/relationships/delete", map[string]any{"filter": map[string]string{"resource_type": "doc"}}},
		{"PUT", "/v1/schema", map[string]any{"schema": schemaSrc}},
	}
	for _, r := range refused {
		code, out, hdr := refuse(t, h, r.method, r.path, r.body)
		if code != http.StatusTooManyRequests || errCode(out) != "resource_exhausted" {
			t.Fatalf("%s %s with a full queue = %d %v", r.method, r.path, code, out)
		}
		if got := hdr.Get("Retry-After"); got != "1" {
			t.Fatalf("%s %s: Retry-After %q, want 1", r.method, r.path, got)
		}
		msg := out["error"].(map[string]any)["message"].(string)
		if !strings.Contains(msg, "4 writes pending") {
			t.Fatalf("message %q", msg)
		}
	}
	if got := m.Counter("grantd_write_rejected_total", "", "").Value(); got != uint64(len(refused)) {
		t.Fatalf("grantd_write_rejected_total = %d, want %d", got, len(refused))
	}
	if h.st.Head() != head {
		t.Fatalf("a refused write reached the store: head %d, was %d", h.st.Head(), head)
	}

	// Reads, checks and dry runs are not writes.
	h.ok("PUT", "/v1/schema?dry_run=true", map[string]any{"schema": schemaSrc})
	h.ok("POST", "/v1/check", map[string]any{"resource": "doc:plan", "permission": "view", "subject": "user:alice",
		"consistency": map[string]string{"mode": "fully_consistent"}})
	h.ok("POST", "/v1/relationships/read", map[string]any{"filter": map[string]string{"resource_type": "doc"}})
	_, metricsOut, _ := h.do("GET", "/metrics", nil, apiKey)
	for _, want := range []string{"grantd_write_rejected_total 3"} {
		if !strings.Contains(metricsOut["text"].(string), want+"\n") {
			t.Fatalf("/metrics lacks %q", want)
		}
	}

	letFirstGo.Do(func() { close(first) })
	l.release()
	wg.Wait()
	for i, c := range codes {
		if c != http.StatusOK {
			t.Fatalf("queued write %d = %d", i, c)
		}
	}
	waitUntil(t, "the queue to empty", func() bool { return h.api.writes.depth() == 0 })
	h.ok("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
		{"op": "touch", "relationship": "doc:x#viewer@user:x"}}})
	out := h.ok("POST", "/v1/relationships/read", map[string]any{"filter": map[string]string{"resource_type": "doc"},
		"consistency": map[string]string{"mode": "fully_consistent"}})
	if rels := out["relationships"].([]any); len(rels) != limit+2 {
		t.Fatalf("%d relationships after the queue drained, want %d", len(rels), limit+2)
	}
}

// A write that fails still gives up its place: a queue of one serves
// failed and successful writes one after another.
func TestWriteQueueReleasesOnError(t *testing.T) {
	h, _, _ := newDiskHarness(t, 1)
	if code, out := h.call("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
		{"op": "touch", "relationship": "doc:a#viewer@user:a"}}}); code != http.StatusFailedDependency {
		t.Fatalf("write without a schema = %d %v", code, out)
	}
	h.ok("PUT", "/v1/schema", map[string]any{"schema": schemaSrc})
	for range 3 {
		h.ok("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
			{"op": "touch", "relationship": "doc:a#viewer@user:a"}}})
		if code, out := h.call("POST", "/v1/relationships/write", map[string]any{"updates": []map[string]string{
			{"op": "create", "relationship": "doc:a#viewer@user:a"}}}); code != http.StatusConflict {
			t.Fatalf("duplicate create = %d %v", code, out)
		}
		h.ok("POST", "/v1/relationships/delete", map[string]any{"filter": map[string]string{"resource_type": "doc"}})
	}
	if d := h.api.writes.depth(); d != 0 {
		t.Fatalf("depth %d", d)
	}
}

func TestWriteQueueLimitConfig(t *testing.T) {
	st, err := store.Open(store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tok, _ := token.NewIssuer(bytes.Repeat([]byte{7}, token.KeySize))
	for _, c := range []struct{ in, want int }{{0, DefaultMaxPendingWrites}, {7, 7}, {-1, -1}} {
		s, err := New(Config{Store: st, Tokens: tok, APIKeys: []string{apiKey}, MaxPendingWrites: c.in})
		if err != nil {
			t.Fatal(err)
		}
		if s.writes.limit != int64(c.want) {
			t.Fatalf("MaxPendingWrites %d: limit %d, want %d", c.in, s.writes.limit, c.want)
		}
	}
	q := newWriteQueue(-1)
	for range 10_000 {
		if !q.admit() {
			t.Fatal("an unlimited queue refused a write")
		}
	}
	if q.depth() != 10_000 {
		t.Fatalf("depth %d", q.depth())
	}
}

// Concurrent writers never hold more places than the limit, and every
// place comes back.
func TestWriteQueueAdmitConcurrent(t *testing.T) {
	const limit, writers, rounds = 8, 64, 2000
	q := newWriteQueue(limit)
	var in, peak, admitted, refused atomic.Int64
	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				if !q.admit() {
					refused.Add(1)
					continue
				}
				admitted.Add(1)
				n := in.Add(1)
				for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
				}
				in.Add(-1)
				q.done(time.Microsecond)
			}
		}()
	}
	wg.Wait()
	if peak.Load() > limit {
		t.Fatalf("%d writes held places at once, limit %d", peak.Load(), limit)
	}
	if q.depth() != 0 {
		t.Fatalf("depth %d after every write finished", q.depth())
	}
	if admitted.Load()+refused.Load() != writers*rounds || admitted.Load() == 0 {
		t.Fatalf("admitted %d, refused %d", admitted.Load(), refused.Load())
	}
}

// Retry-After follows the moving average of write durations, rounded up
// to whole seconds and kept between 1 and 30.
func TestWriteQueueRetryAfter(t *testing.T) {
	q := newWriteQueue(1)
	if got := q.retryAfter(); got != 1 {
		t.Fatalf("before any write: %d", got)
	}
	q.admit()
	q.done(2500 * time.Millisecond) // the first write sets the average
	if got := q.retryAfter(); got != 3 {
		t.Fatalf("after a 2.5s write: %d, want 3", got)
	}
	for range 64 {
		q.admit()
		q.done(time.Millisecond)
	}
	if got := q.retryAfter(); got != 1 {
		t.Fatalf("after fast writes: %d, want 1", got)
	}
	// One slow write moves the average by an eighth of the difference.
	q.admit()
	q.done(41 * time.Second)
	if got, ewma := q.retryAfter(), time.Duration(q.ewma.Load()); got != 6 || ewma < 5*time.Second || ewma > 5200*time.Millisecond {
		t.Fatalf("after one 41s write: Retry-After %d, average %v", got, ewma)
	}
	for range 64 {
		q.admit()
		q.done(10 * time.Minute)
	}
	if got := q.retryAfter(); got != maxWriteRetryAfter {
		t.Fatalf("after 10m writes: %d, want %d", got, maxWriteRetryAfter)
	}
}
