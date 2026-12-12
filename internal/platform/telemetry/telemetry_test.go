package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// collector is a fake OTLP/HTTP receiver. answer decides each response;
// nil answers 200 with an empty body.
type collector struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []received
	answer func(n int, r *http.Request) (int, http.Header, string)
}

type received struct {
	path    string
	header  http.Header
	body    []byte // decompressed
	rawSize int
}

func newCollector(t *testing.T) *collector {
	c := &collector{t: t}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := raw
		if r.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Errorf("gzip body: %v", err)
				return
			}
			body, _ = io.ReadAll(zr)
		}
		if !json.Valid(body) {
			t.Errorf("request body is not valid JSON: %s", body)
		}
		c.mu.Lock()
		n := len(c.reqs)
		c.reqs = append(c.reqs, received{path: r.URL.Path, header: r.Header.Clone(), body: body, rawSize: len(raw)})
		answer := c.answer
		c.mu.Unlock()
		status, h, out := 200, http.Header(nil), ""
		if answer != nil {
			status, h, out = answer(n, r)
		}
		for k, v := range h {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		io.WriteString(w, out)
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *collector) requests(path string) []received {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []received
	for _, r := range c.reqs {
		if path == "" || r.path == path {
			out = append(out, r)
		}
	}
	return out
}

// The OTLP/JSON shapes the tests read back.
type anyValue struct {
	StringValue *string `json:"stringValue"`
	IntValue    *string `json:"intValue"`
	BoolValue   *bool   `json:"boolValue"`
}
type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}
type jsonSpan struct {
	TraceID      string     `json:"traceId"`
	SpanID       string     `json:"spanId"`
	ParentSpanID string     `json:"parentSpanId"`
	TraceState   string     `json:"traceState"`
	Flags        int        `json:"flags"`
	Name         string     `json:"name"`
	Kind         int        `json:"kind"`
	Start        string     `json:"startTimeUnixNano"`
	End          string     `json:"endTimeUnixNano"`
	Attributes   []keyValue `json:"attributes"`
	DroppedAttrs int        `json:"droppedAttributesCount"`
	Status       *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"status"`
}
type tracesRequest struct {
	ResourceSpans []struct {
		Resource struct {
			Attributes []keyValue `json:"attributes"`
		} `json:"resource"`
		ScopeSpans []struct {
			Scope struct {
				Name string `json:"name"`
			} `json:"scope"`
			Spans []jsonSpan `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

func decodeSpans(t *testing.T, body []byte) []jsonSpan {
	t.Helper()
	var r tracesRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("decode traces request: %v\n%s", err, body)
	}
	if len(r.ResourceSpans) != 1 || len(r.ResourceSpans[0].ScopeSpans) != 1 || r.ResourceSpans[0].ScopeSpans[0].Scope.Name != ScopeName {
		t.Fatalf("unexpected request shape: %s", body)
	}
	return r.ResourceSpans[0].ScopeSpans[0].Spans
}

func span(i int) trace.SpanData {
	var d trace.SpanData
	d.TraceID[0], d.TraceID[15] = 0xab, byte(i)
	d.SpanID[7] = byte(i + 1)
	d.Name = fmt.Sprintf("span-%d", i)
	d.Kind = trace.KindInternal
	d.Start = time.Unix(1700000000, int64(i))
	d.End = d.Start.Add(time.Millisecond)
	return d
}

func newExporter(t *testing.T, o Options) *Exporter {
	t.Helper()
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Shutdown(context.Background()) })
	return e
}

func flush(t *testing.T, e *Exporter) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.Flush(ctx); err != nil {
		t.Fatal(err)
	}
}

// noSleep records the waits between attempts instead of waiting.
func noSleep(e *Exporter) *[]time.Duration {
	var mu sync.Mutex
	waits := &[]time.Duration{}
	e.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		*waits = append(*waits, d)
		mu.Unlock()
		return ctx.Err()
	}
	return waits
}

func TestSpansEncoded(t *testing.T) {
	c := newCollector(t)
	e := newExporter(t, Options{TracesURL: c.srv.URL + "/v1/traces", FlushInterval: time.Hour,
		Headers:  map[string]string{"Authorization": "Bearer k"},
		Resource: []trace.Attr{trace.String("service.name", "authz-mcp"), trace.Int("replica", 2), trace.Bool("canary", true)}})
	root := span(1)
	root.Kind = trace.KindServer
	root.State = "vendor=a,other=b"
	root.Flags = trace.FlagSampled
	root.Attrs = []trace.Attr{trace.String("route", "POST /mcp"), trace.Int("count", -3), trace.Bool("allowed", false),
		trace.String("odd", "quote\" back\\ nl\n ctl\x01 bad\xff é")}
	root.DroppedAttrs = 4
	child := span(2)
	child.TraceID = root.TraceID
	child.Parent = root.SpanID
	child.Status, child.StatusMessage = trace.StatusError, "upstream failed"
	e.ExportSpan(root)
	e.ExportSpan(child)
	flush(t, e)

	reqs := c.requests("/v1/traces")
	if len(reqs) != 1 {
		t.Fatalf("got %d requests, want 1", len(reqs))
	}
	if got := reqs[0].header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := reqs[0].header.Get("Authorization"); got != "Bearer k" {
		t.Errorf("Authorization = %q", got)
	}
	var whole tracesRequest
	json.Unmarshal(reqs[0].body, &whole)
	res := whole.ResourceSpans[0].Resource.Attributes
	if len(res) != 3 || *res[0].Value.StringValue != "authz-mcp" || *res[1].Value.IntValue != "2" || !*res[2].Value.BoolValue {
		t.Errorf("resource = %s", reqs[0].body)
	}
	spans := decodeSpans(t, reqs[0].body)
	if len(spans) != 2 {
		t.Fatalf("got %d spans", len(spans))
	}
	s := spans[0]
	if s.TraceID != root.TraceID.String() || s.SpanID != root.SpanID.String() || s.ParentSpanID != "" ||
		s.TraceState != root.State || s.Flags != 1 || s.Kind != 2 || s.Name != "span-1" ||
		s.Start != "1700000000000000001" || s.End != "1700000000001000001" || s.DroppedAttrs != 4 || s.Status != nil {
		t.Errorf("root span = %+v", s)
	}
	if len(s.Attributes) != 4 || *s.Attributes[0].Value.StringValue != "POST /mcp" || *s.Attributes[1].Value.IntValue != "-3" ||
		*s.Attributes[2].Value.BoolValue || *s.Attributes[3].Value.StringValue != "quote\" back\\ nl\n ctl\x01 bad� é" {
		t.Errorf("root attributes = %+v", s.Attributes)
	}
	s = spans[1]
	if s.ParentSpanID != root.SpanID.String() || s.Status == nil || s.Status.Code != 2 || s.Status.Message != "upstream failed" || s.Attributes != nil {
		t.Errorf("child span = %+v", s)
	}
	if st := e.Stats(); st.SpansExported != 2 || st.TraceExports != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestDefaultServiceName(t *testing.T) {
	var r tracesRequest
	b := encodeSpans(encodeScope(nil), []trace.SpanData{span(0)})
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if a := r.ResourceSpans[0].Resource.Attributes; len(a) != 1 || a[0].Key != "service.name" || *a[0].Value.StringValue != "authz" {
		t.Errorf("resource = %+v", a)
	}
}

func TestBatching(t *testing.T) {
	c := newCollector(t)
	e := newExporter(t, Options{TracesURL: c.srv.URL + "/v1/traces", BatchSize: 3, FlushInterval: time.Hour})
	for i := range 7 {
		e.ExportSpan(span(i))
	}
	// Two full batches go out on their own, without a flush or a tick.
	deadline := time.Now().Add(10 * time.Second)
	for len(c.requests("")) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(c.requests("")); got != 2 {
		t.Fatalf("got %d requests before the flush, want 2", got)
	}
	flush(t, e)
	var sizes []int
	var names []string
	for _, r := range c.requests("") {
		spans := decodeSpans(t, r.body)
		sizes = append(sizes, len(spans))
		for _, s := range spans {
			names = append(names, s.Name)
		}
	}
	if fmt.Sprint(sizes) != "[3 3 1]" {
		t.Errorf("batch sizes = %v", sizes)
	}
	if fmt.Sprint(names) != "[span-0 span-1 span-2 span-3 span-4 span-5 span-6]" {
		t.Errorf("order = %v", names)
	}
}

func TestFlushInterval(t *testing.T) {
	c := newCollector(t)
	e := newExporter(t, Options{TracesURL: c.srv.URL, FlushInterval: 10 * time.Millisecond})
	e.ExportSpan(span(0))
	deadline := time.Now().Add(10 * time.Second)
	for len(c.requests("")) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(c.requests("")) != 1 {
		t.Fatal("the flush interval sent nothing")
	}
}

func TestQueueFullDrops(t *testing.T) {
	c := newCollector(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	c.answer = func(n int, r *http.Request) (int, http.Header, string) {
		if n == 0 {
			once.Do(func() { close(entered) })
			<-release
		}
		return 200, nil, ""
	}
	reg := metrics.New()
	e := newExporter(t, Options{TracesURL: c.srv.URL, Metrics: reg, QueueSize: 4, BatchSize: 1, FlushInterval: time.Hour})
	e.ExportSpan(span(0))
	<-entered // the worker is stuck sending span 0
	for i := 1; i <= 7; i++ {
		e.ExportSpan(span(i)) // 4 fit the queue, 3 are dropped
	}
	if st := e.Stats(); st.DroppedQueueFull != 3 {
		t.Errorf("dropped %d, want 3", st.DroppedQueueFull)
	}
	var w strings.Builder
	reg.Write(&w)
	for _, line := range []string{`authz_telemetry_spans_dropped_total{reason="queue_full"} 3`, `authz_telemetry_spans_queued 4`} {
		if !strings.Contains(w.String(), line+"\n") {
			t.Errorf("exposition lacks %q", line)
		}
	}
	close(release)
	flush(t, e)
	if st := e.Stats(); st.SpansExported != 5 || st.TraceExports != 5 {
		t.Errorf("stats = %+v", st)
	}
}

func TestRetries(t *testing.T) {
	c := newCollector(t)
	date := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	c.answer = func(n int, r *http.Request) (int, http.Header, string) {
		switch n {
		case 0:
			return 503, nil, ""
		case 1:
			return 429, http.Header{"Retry-After": {"7"}}, ""
		case 2:
			return 502, http.Header{"Retry-After": {date.Add(3 * time.Second).Format(http.TimeFormat)}}, ""
		case 3:
			return 504, http.Header{"Retry-After": {"3600"}}, ""
		}
		return 200, nil, ""
	}
	e := newExporter(t, Options{TracesURL: c.srv.URL, FlushInterval: time.Hour, Now: func() time.Time { return date }})
	waits := noSleep(e)
	e.ExportSpan(span(0))
	flush(t, e)
	if len(c.requests("")) != 5 {
		t.Fatalf("got %d attempts, want 5", len(c.requests("")))
	}
	w := *waits
	if len(w) != 4 || w[0] < retryInitial/2 || w[0] > retryInitial || w[1] != 7*time.Second || w[2] != 3*time.Second || w[3] != retryAfterMax {
		t.Errorf("waits = %v", w)
	}
	if st := e.Stats(); st.SpansExported != 1 || st.TraceRetries != 4 || st.TraceFailures != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestRetriesGiveUp(t *testing.T) {
	c := newCollector(t)
	c.answer = func(int, *http.Request) (int, http.Header, string) { return 503, nil, "" }
	e := newExporter(t, Options{TracesURL: c.srv.URL, FlushInterval: time.Hour, MaxAttempts: 3})
	waits := noSleep(e)
	for i := range 4 {
		e.ExportSpan(span(i))
	}
	flush(t, e)
	if n := len(c.requests("")); n != 3 {
		t.Errorf("got %d attempts, want 3", n)
	}
	w := *waits
	if len(w) != 2 || w[1] < retryInitial || w[1] > 2*retryInitial {
		t.Errorf("waits = %v (the backoff doubles)", w)
	}
	if st := e.Stats(); st.DroppedFailed != 4 || st.TraceFailures != 1 || st.TraceRetries != 2 || st.SpansExported != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestPermanentFailureAndRecovery(t *testing.T) {
	c := newCollector(t)
	var mu sync.Mutex
	fail := true
	c.answer = func(int, *http.Request) (int, http.Header, string) {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return 400, nil, `{"code":3,"message":"bad span"}`
		}
		return 200, nil, ""
	}
	var logs bytes.Buffer
	e := newExporter(t, Options{TracesURL: c.srv.URL, FlushInterval: time.Hour,
		Log: slog.New(slog.NewTextHandler(&logs, nil))})
	noSleep(e)
	for range 2 {
		e.ExportSpan(span(0))
		flush(t, e)
	}
	if n := len(c.requests("")); n != 2 {
		t.Errorf("got %d requests, want 2 (a 400 is not retried)", n)
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	e.ExportSpan(span(1))
	flush(t, e)
	out := logs.String()
	if strings.Count(out, "otlp export failing") != 1 || !strings.Contains(out, "bad span") || strings.Count(out, "otlp export recovered") != 1 {
		t.Errorf("log:\n%s", out)
	}
	if st := e.Stats(); st.DroppedFailed != 2 || st.TraceFailures != 2 || st.SpansExported != 1 || st.TraceRetries != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	other := newCollector(t)
	c := newCollector(t)
	c.answer = func(int, *http.Request) (int, http.Header, string) {
		return 307, http.Header{"Location": {other.srv.URL}}, ""
	}
	e := newExporter(t, Options{TracesURL: c.srv.URL, FlushInterval: time.Hour, Client: &http.Client{}})
	e.ExportSpan(span(0))
	flush(t, e)
	if len(other.requests("")) != 0 {
		t.Error("the redirect was followed")
	}
	if st := e.Stats(); st.DroppedFailed != 1 || st.TraceRetries != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestNetworkOutage(t *testing.T) {
	c := newCollector(t)
	url := c.srv.URL
	c.srv.Close() // nothing listens
	e := newExporter(t, Options{TracesURL: url, FlushInterval: time.Hour, MaxAttempts: 2, Timeout: time.Second})
	noSleep(e)
	e.ExportSpan(span(0))
	flush(t, e)
	if st := e.Stats(); st.DroppedFailed != 1 || st.TraceRetries != 1 || st.TraceFailures != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestPartialSuccess(t *testing.T) {
	c := newCollector(t)
	c.answer = func(n int, r *http.Request) (int, http.Header, string) {
		if r.URL.Path == "/v1/traces" {
			return 200, nil, `{"partialSuccess":{"rejectedSpans":"2","errorMessage":"too old"}}`
		}
		return 200, nil, `{"partialSuccess":{"rejectedDataPoints":1}}`
	}
	reg := metrics.New()
	reg.Counter("x_total", "", "X.").Inc()
	e := newExporter(t, Options{TracesURL: c.srv.URL + "/v1/traces", MetricsURL: c.srv.URL + "/v1/metrics", Metrics: reg, FlushInterval: time.Hour, MetricInterval: time.Hour})
	for i := range 5 {
		e.ExportSpan(span(i))
	}
	flush(t, e)
	st := e.Stats()
	if st.DroppedRejected != 2 || st.SpansExported != 3 || st.PointsRejected != 1 || st.PointsExported == 0 {
		t.Errorf("stats = %+v", st)
	}
	for _, a := range []string{``, `not json`, `{"partialSuccess":{}}`, `{"partialSuccess":{"rejectedSpans":"-1"}}`} {
		if n := partialRejected([]byte(a)); n != 0 {
			t.Errorf("partialRejected(%q) = %d", a, n)
		}
	}
}

type metricsRequest struct {
	ResourceMetrics []struct {
		Resource struct {
			Attributes []keyValue `json:"attributes"`
		} `json:"resource"`
		ScopeMetrics []struct {
			Scope struct {
				Name string `json:"name"`
			} `json:"scope"`
			Metrics []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Unit        string `json:"unit"`
				Sum         *struct {
					AggregationTemporality int         `json:"aggregationTemporality"`
					IsMonotonic            bool        `json:"isMonotonic"`
					DataPoints             []dataPoint `json:"dataPoints"`
				} `json:"sum"`
				Gauge *struct {
					DataPoints []dataPoint `json:"dataPoints"`
				} `json:"gauge"`
				Histogram *struct {
					AggregationTemporality int         `json:"aggregationTemporality"`
					DataPoints             []dataPoint `json:"dataPoints"`
				} `json:"histogram"`
			} `json:"metrics"`
		} `json:"scopeMetrics"`
	} `json:"resourceMetrics"`
}

type dataPoint struct {
	Attributes     []keyValue      `json:"attributes"`
	Start          string          `json:"startTimeUnixNano"`
	Time           string          `json:"timeUnixNano"`
	AsInt          string          `json:"asInt"`
	AsDouble       json.RawMessage `json:"asDouble"`
	Count          string          `json:"count"`
	Sum            json.RawMessage `json:"sum"`
	BucketCounts   []string        `json:"bucketCounts"`
	ExplicitBounds []float64       `json:"explicitBounds"`
}

func TestMetrics(t *testing.T) {
	c := newCollector(t)
	reg := metrics.New()
	reg.Counter("toolgate_tool_calls_total", metrics.Labels("tool", "read", "outcome", "allowed"), "Tool calls.").Add(11)
	reg.Counter("toolgate_tool_calls_total", metrics.Labels("tool", "write", "outcome", "denied"), "Tool calls.").Add(2)
	reg.Gauge("toolgate_sessions_open", "Open sessions.", func() float64 { return 3 })
	reg.GaugeSeries("weird_gauge", "", "NaN.").Set(math.NaN())
	h := reg.HistogramBuckets("toolgate_http_request_duration_seconds", `route="/mcp"`, "Latency.", []float64{0.001, 0.01})
	h.Observe(500 * time.Microsecond)
	h.Observe(5 * time.Millisecond)
	h.Observe(time.Second)
	start := time.Unix(1700000000, 0)
	now := start
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e := newExporter(t, Options{MetricsURL: c.srv.URL + "/v1/metrics", Metrics: reg, MetricInterval: time.Hour, Now: clock, MetricPoints: 4})
	mu.Lock()
	now = start.Add(time.Minute)
	mu.Unlock()
	flush(t, e)

	reqs := c.requests("/v1/metrics")
	byName := map[string]int{}
	points := 0
	type metric = struct {
		name, unit, desc string
		kind             string
		pts              []dataPoint
		temporality      int
		monotonic        bool
	}
	got := map[string]*metric{}
	for _, r := range reqs {
		var m metricsRequest
		dec := json.NewDecoder(bytes.NewReader(r.body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("decode: %v\n%s", err, r.body)
		}
		n := 0
		for _, x := range m.ResourceMetrics[0].ScopeMetrics[0].Metrics {
			byName[x.Name]++
			g := got[x.Name]
			if g == nil {
				g = &metric{name: x.Name, unit: x.Unit, desc: x.Description}
				got[x.Name] = g
			}
			switch {
			case x.Sum != nil:
				g.kind, g.temporality, g.monotonic = "sum", x.Sum.AggregationTemporality, x.Sum.IsMonotonic
				g.pts = append(g.pts, x.Sum.DataPoints...)
				n += len(x.Sum.DataPoints)
			case x.Gauge != nil:
				g.kind = "gauge"
				g.pts = append(g.pts, x.Gauge.DataPoints...)
				n += len(x.Gauge.DataPoints)
			case x.Histogram != nil:
				g.kind, g.temporality = "histogram", x.Histogram.AggregationTemporality
				g.pts = append(g.pts, x.Histogram.DataPoints...)
				n += len(x.Histogram.DataPoints)
			}
		}
		if n > 4 {
			t.Errorf("a request carries %d points, over the limit of 4", n)
		}
		points += n
	}
	if len(reqs) < 2 {
		t.Errorf("got %d requests, want the snapshot split", len(reqs))
	}
	calls := got["toolgate_tool_calls_total"]
	if calls == nil || calls.kind != "sum" || calls.temporality != 2 || !calls.monotonic || len(calls.pts) != 2 ||
		calls.pts[0].AsInt != "11" || calls.pts[0].Start != "1700000000000000000" || calls.pts[0].Time != "1700000060000000000" ||
		calls.pts[0].Attributes[0].Key != "tool" || *calls.pts[0].Attributes[0].Value.StringValue != "read" || calls.desc != "Tool calls." {
		t.Errorf("counter = %+v", calls)
	}
	if g := got["toolgate_sessions_open"]; g == nil || g.kind != "gauge" || string(g.pts[0].AsDouble) != "3" || g.pts[0].Start != "" {
		t.Errorf("gauge = %+v", g)
	}
	if g := got["weird_gauge"]; g == nil || string(g.pts[0].AsDouble) != `"NaN"` {
		t.Errorf("NaN gauge = %+v", g)
	}
	hist := got["toolgate_http_request_duration_seconds"]
	if hist == nil || hist.kind != "histogram" || hist.unit != "s" || hist.temporality != 2 ||
		fmt.Sprint(hist.pts[0].BucketCounts) != "[1 1 1]" || hist.pts[0].Count != "3" ||
		fmt.Sprint(hist.pts[0].ExplicitBounds) != "[0.001 0.01]" || string(hist.pts[0].Sum) != "1.0055" {
		t.Errorf("histogram = %+v", hist)
	}
	// The exporter's own families go out with the rest.
	if got["authz_telemetry_spans_dropped_total"] == nil || got["authz_telemetry_spans_queued"] == nil {
		t.Errorf("own families missing: %v", byName)
	}
	if st := e.Stats(); st.PointsExported != uint64(points) || st.MetricExports != uint64(len(reqs)) {
		t.Errorf("stats = %+v, points %d", st, points)
	}
}

func TestMetricsFailureCounted(t *testing.T) {
	c := newCollector(t)
	c.answer = func(int, *http.Request) (int, http.Header, string) { return 500, nil, "boom" }
	reg := metrics.New()
	e := newExporter(t, Options{MetricsURL: c.srv.URL, Metrics: reg, MetricInterval: time.Hour})
	flush(t, e)
	st := e.Stats()
	if st.MetricFailures != 1 || st.PointsFailed == 0 || st.PointsExported != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestMetricInterval(t *testing.T) {
	c := newCollector(t)
	newExporter(t, Options{MetricsURL: c.srv.URL, Metrics: metrics.New(), MetricInterval: 10 * time.Millisecond})
	deadline := time.Now().Add(10 * time.Second)
	for len(c.requests("")) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(c.requests("")) < 2 {
		t.Fatal("the metric interval sent nothing")
	}
}

func TestNoMetricsWithoutRegistry(t *testing.T) {
	c := newCollector(t)
	e := newExporter(t, Options{TracesURL: c.srv.URL + "/v1/traces", MetricsURL: c.srv.URL + "/v1/metrics"})
	flush(t, e)
	if n := len(c.requests("/v1/metrics")); n != 0 {
		t.Errorf("sent %d metric requests with no registry", n)
	}
}

func TestGzip(t *testing.T) {
	c := newCollector(t)
	e := newExporter(t, Options{TracesURL: c.srv.URL, Gzip: true, FlushInterval: time.Hour})
	for i := range 50 {
		e.ExportSpan(span(i))
	}
	flush(t, e)
	r := c.requests("")[0]
	if r.header.Get("Content-Encoding") != "gzip" || r.rawSize >= len(r.body) {
		t.Errorf("encoding %q, %d bytes sent for %d", r.header.Get("Content-Encoding"), r.rawSize, len(r.body))
	}
	if n := len(decodeSpans(t, r.body)); n != 50 {
		t.Errorf("got %d spans", n)
	}
}

func TestShutdown(t *testing.T) {
	c := newCollector(t)
	reg := metrics.New()
	e, err := New(Options{TracesURL: c.srv.URL + "/v1/traces", MetricsURL: c.srv.URL + "/v1/metrics", Metrics: reg, FlushInterval: time.Hour, MetricInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		e.ExportSpan(span(i))
	}
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(decodeSpans(t, c.requests("/v1/traces")[0].body)); n != 3 {
		t.Errorf("shutdown sent %d spans, want 3", n)
	}
	if len(c.requests("/v1/metrics")) != 1 {
		t.Error("shutdown sent no metrics")
	}
	e.ExportSpan(span(9))
	if st := e.Stats(); st.DroppedShutdown != 1 {
		t.Errorf("stats = %+v", st)
	}
	if err := e.Shutdown(context.Background()); err != nil {
		t.Errorf("second shutdown: %v", err)
	}
	if err := e.Flush(context.Background()); err == nil {
		t.Error("flush after shutdown succeeded")
	}
}

func TestShutdownGivesUp(t *testing.T) {
	c := newCollector(t)
	hang := make(chan struct{})
	defer close(hang)
	c.answer = func(int, *http.Request) (int, http.Header, string) { <-hang; return 200, nil, "" }
	e, err := New(Options{TracesURL: c.srv.URL, FlushInterval: time.Hour, Timeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	e.ExportSpan(span(0))
	e.ExportSpan(span(1))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	begin := time.Now()
	if err := e.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("shutdown = %v", err)
	}
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("shutdown took %v", d)
	}
	if st := e.Stats(); st.DroppedFailed != 2 || st.TraceRetries != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestFlushContext(t *testing.T) {
	c := newCollector(t)
	hang := make(chan struct{})
	defer close(hang)
	c.answer = func(int, *http.Request) (int, http.Header, string) { <-hang; return 200, nil, "" }
	e := newExporter(t, Options{TracesURL: c.srv.URL, FlushInterval: time.Hour})
	e.ExportSpan(span(0))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := e.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("flush = %v", err)
	}
	// The worker is still sending; a second flush cannot be taken.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	if err := e.Flush(ctx2); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("second flush = %v", err)
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel3()
	e.Shutdown(ctx3)
}

func TestNoTracesURL(t *testing.T) {
	e := newExporter(t, Options{})
	e.ExportSpan(span(0))
	if len(e.queue) != 0 {
		t.Error("a span was queued with nowhere to send it")
	}
}

func TestNewRejectsURL(t *testing.T) {
	for _, u := range []string{"collector:4318", "ftp://x/v1/traces", "localhost/v1"} {
		if _, err := New(Options{TracesURL: u}); err == nil {
			t.Errorf("New accepted %q", u)
		}
		if _, err := New(Options{MetricsURL: u}); err == nil {
			t.Errorf("New accepted metrics URL %q", u)
		}
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"": 0, "0": 0, "12": 12 * time.Second, "-1": 0, "soon": 0,
		now.Add(-time.Hour).Format(http.TimeFormat):       0,
		now.Add(90 * time.Second).Format(http.TimeFormat): 90 * time.Second,
	} {
		if got := parseRetryAfter(v, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", v, got, want)
		}
	}
}

// TestWithTracer sends a trace made by trace.Tracer through the exporter:
// a server span and a stage span under it arrive with their parentage.
func TestWithTracer(t *testing.T) {
	c := newCollector(t)
	e := newExporter(t, Options{TracesURL: c.srv.URL, FlushInterval: time.Hour})
	tr := trace.New(trace.Options{Exporter: e, SampleRatio: 1})
	ctx, root := tr.StartRoot(context.Background(), "POST /mcp", trace.KindServer, trace.SpanContext{})
	_, stage := trace.Start(ctx, "mcp.call_tool")
	stage.SetString("tool", "read")
	stage.End()
	root.End()
	flush(t, e)
	spans := decodeSpans(t, c.requests("")[0].body)
	if len(spans) != 2 || spans[0].Name != "mcp.call_tool" || spans[1].Name != "POST /mcp" ||
		spans[0].ParentSpanID != spans[1].SpanID || spans[0].TraceID != spans[1].TraceID || spans[1].Flags != 1 {
		t.Errorf("spans = %+v", spans)
	}
}

func TestSplitPoints(t *testing.T) {
	fam := func(name string, n int) metrics.Family {
		return metrics.Family{Name: name, Type: metrics.TypeGauge, Series: make([]metrics.Series, n)}
	}
	parts := splitPoints([]metrics.Family{fam("a", 3), fam("b", 5), fam("c", 1)}, 4)
	var shape []string
	for _, p := range parts {
		var s []string
		for _, f := range p {
			s = append(s, fmt.Sprintf("%s%d", f.Name, len(f.Series)))
		}
		shape = append(shape, strings.Join(s, "+"))
	}
	if got := strings.Join(shape, " "); got != "a3+b1 b4 c1" {
		t.Errorf("parts = %s", got)
	}
	if splitPoints(nil, 4) != nil {
		t.Error("an empty snapshot has parts")
	}
}

func TestAppendString(t *testing.T) {
	for _, s := range []string{"", "plain", "é ü 日本", "\x00\x1f\x7f", "\"\\/", "\xff\xfe", "a b", "\r\n\t"} {
		b := appendString(nil, s)
		var got string
		if err := json.Unmarshal(b, &got); err != nil {
			t.Errorf("appendString(%q) = %s: %v", s, b, err)
			continue
		}
		if want := strings.ToValidUTF8(s, "�"); got != want {
			t.Errorf("appendString(%q) decodes to %q", s, got)
		}
	}
}

func FuzzAppendString(f *testing.F) {
	for _, s := range []string{"", "a\"b", "\xff", "\x01é"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var got string
		if err := json.Unmarshal(appendString(nil, s), &got); err != nil {
			t.Fatal(err)
		}
		if got != strings.ToValidUTF8(s, "�") {
			t.Fatalf("%q decodes to %q", s, got)
		}
	})
}

func TestStatusMessage(t *testing.T) {
	if got := statusMessage([]byte(`{"code":3,"message":"bad"}`)); got != "bad" {
		t.Errorf("got %q", got)
	}
	if got := statusMessage([]byte(strings.Repeat("x", 300) + "\xff")); len(got) != 200 {
		t.Errorf("got %d bytes", len(got))
	}
}

// BenchmarkExportSpan is the cost a request's goroutine pays when a span
// ends: a queue send, with a worker sending batches to a collector that
// discards them.
func BenchmarkExportSpan(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }))
	defer srv.Close()
	e, err := New(Options{TracesURL: srv.URL, FlushInterval: time.Hour})
	if err != nil {
		b.Fatal(err)
	}
	defer e.Shutdown(context.Background())
	d := span(1)
	d.Attrs = []trace.Attr{trace.String("route", "POST /mcp")}
	b.ReportAllocs()
	for b.Loop() {
		e.ExportSpan(d)
	}
}

// BenchmarkExportSpanQueueFull is the cost of a span dropped because the
// collector is stuck and the queue is full.
func BenchmarkExportSpanQueueFull(b *testing.B) {
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-hang }))
	defer srv.Close()
	defer close(hang)
	e, err := New(Options{TracesURL: srv.URL, QueueSize: 1, BatchSize: 1, FlushInterval: time.Hour})
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()
		e.Shutdown(ctx)
	}()
	for e.Stats().DroppedQueueFull == 0 {
		e.ExportSpan(span(0)) // until the worker is stuck and the queue full
	}
	d := span(1)
	b.ReportAllocs()
	for b.Loop() {
		e.ExportSpan(d)
	}
}

func BenchmarkEncodeSpans(b *testing.B) {
	batch := make([]trace.SpanData, DefaultBatchSize)
	for i := range batch {
		batch[i] = span(i)
		batch[i].Parent[0] = 1
		batch[i].Attrs = []trace.Attr{trace.String("route", "POST /mcp"), trace.String("tool", "read"), trace.Int("count", 3), trace.Bool("allowed", true)}
	}
	scope := encodeScope([]trace.Attr{trace.String("service.name", "authz")})
	b.ReportAllocs()
	var n int
	for b.Loop() {
		n = len(encodeSpans(scope, batch))
	}
	b.ReportMetric(float64(n)/DefaultBatchSize, "bytes/span")
}

func TestAppendDouble(t *testing.T) {
	for f, want := range map[float64]string{1.5: "1.5", 0: "0", 1e-7: "1e-07", math.Inf(1): `"Infinity"`, math.Inf(-1): `"-Infinity"`} {
		if got := string(appendDouble(nil, f)); got != want {
			t.Errorf("appendDouble(%v) = %s, want %s", f, got, want)
		}
	}
}

func TestSleepCtx(t *testing.T) {
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("sleepCtx = %v", err)
	}
}
