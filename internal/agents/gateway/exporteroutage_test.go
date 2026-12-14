package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/telemetry"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// outageCollector is an OTLP/HTTP receiver that can be healthy, hang
// (take a request and not answer until released) or refuse every batch
// with a 500. It keeps the spans it accepted.
type outageCollector struct {
	srv     *httptest.Server
	mode    atomic.Int32 // collectorHealthy, collectorHang, collectorRefuse
	release chan struct{}
	hanging atomic.Int32 // requests held now
	held    atomic.Int32 // requests ever held

	mu    sync.Mutex
	spans []collectedSpan
}

const (
	collectorHealthy = iota
	collectorHang
	collectorRefuse
)

type collectedSpan struct {
	TraceID      string `json:"traceId"`
	SpanID       string `json:"spanId"`
	ParentSpanID string `json:"parentSpanId"`
	Name         string `json:"name"`
}

func newOutageCollector(t *testing.T) *outageCollector {
	c := &outageCollector{release: make(chan struct{})}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch c.mode.Load() {
		case collectorHang:
			c.held.Add(1)
			c.hanging.Add(1)
			select {
			case <-c.release:
			case <-r.Context().Done():
			}
			c.hanging.Add(-1)
			http.Error(w, `{"code":13,"message":"collector overloaded"}`, http.StatusInternalServerError)
			return
		case collectorRefuse:
			http.Error(w, `{"code":13,"message":"collector overloaded"}`, http.StatusInternalServerError)
			return
		}
		var req struct {
			ResourceSpans []struct {
				ScopeSpans []struct {
					Spans []collectedSpan `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("collector: %v", err)
		}
		c.mu.Lock()
		for _, rs := range req.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				c.spans = append(c.spans, ss.Spans...)
			}
		}
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	t.Cleanup(c.srv.Close)
	t.Cleanup(func() {
		select {
		case <-c.release:
		default:
			close(c.release)
		}
	})
	return c
}

// traces groups the spans received so far by trace, from index from on.
func (c *outageCollector) traces(from int) (map[string][]collectedSpan, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := map[string][]collectedSpan{}
	for _, s := range c.spans[from:] {
		m[s.TraceID] = append(m[s.TraceID], s)
	}
	return m, len(c.spans)
}

// completeCall reports whether spans are one whole tool call: the server
// span, the call under it, the upstream stage under the call and the
// client span under the stage.
func completeCall(spans []collectedSpan) bool {
	byName := map[string]collectedSpan{}
	for _, s := range spans {
		byName[s.Name] = s
	}
	srv, call, up, client := byName["POST /mcp"], byName["mcp.call_tool"], byName["mcp.upstream"], byName["HTTP POST"]
	return srv.SpanID != "" && call.ParentSpanID == srv.SpanID && call.SpanID != "" &&
		up.ParentSpanID == call.SpanID && up.SpanID != "" && client.ParentSpanID == up.SpanID
}

// countingExporter counts the spans that ended before passing them on.
type countingExporter struct {
	n    atomic.Int64
	next trace.Exporter
}

func (c *countingExporter) ExportSpan(d trace.SpanData) { c.n.Add(1); c.next.ExportSpan(d) }

// lockedBuffer is a log destination safe for the exporter's goroutine.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// A collector that stops answering, and then refuses everything, does
// not slow tool calls down or hold them: every call under the outage
// succeeds at once while the exporter's one request hangs, the spans
// that do not fit the bounded queue are dropped and counted, and the
// exporter sends no second request alongside the one that hangs. When
// the collector comes back, the next calls' traces arrive whole without
// a restart, the outage and the recovery are logged once each, and every
// span that ended is accounted for: exported, or dropped under a reason.
func TestExporterOutageUnderTraffic(t *testing.T) {
	e := newEnv(t)
	writePolicy(t, e, allowAll)
	col := newOutageCollector(t)
	var logs lockedBuffer
	reg := metrics.New()
	exp, err := telemetry.New(telemetry.Options{TracesURL: col.srv.URL + "/v1/traces", Metrics: reg,
		QueueSize: 32, BatchSize: 8, FlushInterval: 5 * time.Millisecond,
		// The hanging request lasts until the test releases it.
		Timeout: time.Minute, MaxAttempts: 1, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ended := &countingExporter{next: exp}
	ts := httptest.NewServer(trace.Middleware(trace.New(trace.Options{Exporter: ended, SampleRatio: 1}), e.gw.Handler()))
	defer ts.Close()
	e.gwURL = ts.URL + "/mcp"
	flush := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := exp.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	calls := func(n int) {
		t.Helper()
		for range n {
			if r := e.call(bobKey, "fake.echo", map[string]any{"text": "t"}); r.text() != "t" {
				t.Fatalf("call: %s", r.raw)
			}
		}
	}
	wholeTraces := func(from int) (int, int) {
		tr, n := col.traces(from)
		whole := 0
		for _, spans := range tr {
			if completeCall(spans) {
				whole++
			}
		}
		return whole, n
	}

	calls(10)
	flush()
	if whole, _ := wholeTraces(0); whole != 10 {
		t.Fatalf("%d whole traces of 10 calls while healthy", whole)
	}

	// The collector hangs. Calls go on at full speed.
	col.mode.Store(collectorHang)
	waitUntil(t, "the exporter's request to hang", func() bool {
		calls(1)
		return col.hanging.Load() == 1
	})
	const workers, each = 6, 40
	var slowest atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range each {
				start := time.Now()
				r := e.call(bobKey, "fake.echo", map[string]any{"text": "t"})
				if d := int64(time.Since(start)); d > slowest.Load() {
					slowest.Store(d)
				}
				if r.text() != "t" {
					t.Errorf("call during the outage: %s", r.raw)
					return
				}
			}
		})
	}
	waited := make(chan struct{})
	go func() { wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(30 * time.Second):
		col.mode.Store(collectorRefuse)
		close(col.release) // let the exporter go, so the calls and the test can end
		t.Fatal("tool calls are held while the collector hangs")
	}
	// Each call is a few milliseconds; the export it would wait on is
	// held for a minute.
	if d := time.Duration(slowest.Load()); d > 2*time.Second {
		t.Fatalf("the slowest call during the outage took %s", d)
	}
	if col.held.Load() != 1 || col.hanging.Load() != 1 {
		t.Fatalf("%d requests held, %d hanging; want the one", col.held.Load(), col.hanging.Load())
	}
	st := exp.Stats()
	if st.DroppedQueueFull == 0 || st.SpansExported == 0 {
		t.Fatalf("stats during the outage: %+v", st)
	}
	// The registry the process exports shows the drops, and the queue
	// never holds more than its size.
	text := metricsText(t, reg)
	if !strings.Contains(text, `authz_telemetry_spans_dropped_total{reason="queue_full"} `+strconv.FormatUint(st.DroppedQueueFull, 10)) {
		t.Fatalf("queue_full drops not on the registry:\n%s", text)
	}
	if n := seriesValue(t, text, "authz_telemetry_spans_queued"); n > 32 {
		t.Fatalf("%v spans queued, more than the queue holds", n)
	}

	// It refuses everything: the held request is answered 500, and the
	// queued batches are refused and dropped.
	col.mode.Store(collectorRefuse)
	close(col.release)
	calls(5)
	flush()
	if st := exp.Stats(); st.DroppedFailed == 0 || st.TraceFailures < 2 {
		t.Fatalf("stats after the refusals: %+v", st)
	}

	// It comes back: the next calls' traces arrive whole.
	col.mode.Store(collectorHealthy)
	_, mark := wholeTraces(0)
	calls(10)
	flush()
	if whole, _ := wholeTraces(mark); whole != 10 {
		t.Fatalf("%d whole traces of 10 calls after the collector came back", whole)
	}
	out := logs.String()
	if strings.Count(out, "otlp export failing") != 1 || strings.Count(out, "otlp export recovered") != 1 ||
		!strings.Contains(out, "collector overloaded") {
		t.Fatalf("exporter log:\n%s", out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := exp.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	st = exp.Stats()
	accounted := st.SpansExported + st.DroppedQueueFull + st.DroppedFailed + st.DroppedRejected + st.DroppedShutdown
	_, received := wholeTraces(0)
	if uint64(ended.n.Load()) != accounted || uint64(received) != st.SpansExported {
		t.Fatalf("%d spans ended, %d accounted for (%+v), %d received", ended.n.Load(), accounted, st, received)
	}
	t.Logf("%d spans ended: %d exported, %d dropped with the queue full, %d dropped as refused; slowest call %s",
		ended.n.Load(), st.SpansExported, st.DroppedQueueFull, st.DroppedFailed, time.Duration(slowest.Load()))
}

// metricsText is reg in the Prometheus text format.
func metricsText(t *testing.T, reg *metrics.Registry) string {
	t.Helper()
	var b strings.Builder
	if err := reg.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
