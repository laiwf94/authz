package trace_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/trace"
	"github.com/laiwf94/authz/internal/platform/trace/tracetest"
)

const callerTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func TestExtract(t *testing.T) {
	h := http.Header{}
	if trace.Extract(h).IsValid() {
		t.Fatal("no header gave a span context")
	}
	h.Set("Traceparent", callerTP)
	h.Add("Tracestate", "rojo=1 ")
	h.Add("Tracestate", "congo=2")
	sc := trace.Extract(h)
	if sc.Traceparent() != callerTP || sc.State != "rojo=1,congo=2" {
		t.Fatalf("%+v", sc)
	}
	// A malformed tracestate is dropped and the traceparent kept.
	h.Set("Tracestate", "Bad=1")
	if sc := trace.Extract(h); sc.Traceparent() != callerTP || sc.State != "" {
		t.Fatalf("%+v", sc)
	}
	// A malformed traceparent drops both.
	h.Set("Traceparent", strings.ToUpper(callerTP))
	h.Set("Tracestate", "rojo=1")
	if sc := trace.Extract(h); sc.IsValid() || sc.State != "" {
		t.Fatalf("%+v", sc)
	}
}

func TestInject(t *testing.T) {
	// Under a span: its trace, its ID as the parent, its flags and state.
	var rec tracetest.Recorder
	p, _ := trace.ParseTraceparent(callerTP)
	p.State = "rojo=1"
	ctx, s := rec.Tracer().StartRoot(context.Background(), "x", trace.KindServer, p)
	h := http.Header{"Tracestate": {"stale=1"}}
	if !trace.Inject(ctx, h) {
		t.Fatal("Inject under a span")
	}
	want := s.Context().Traceparent()
	if h.Get("traceparent") != want || h.Get("tracestate") != "rojo=1" || !strings.HasSuffix(want, "-01") {
		t.Fatalf("headers %v, want %s", h, want)
	}
	// A span without tracestate removes a stale one.
	ctx, s = rec.Tracer().StartRoot(context.Background(), "x", trace.KindServer, trace.SpanContext{})
	trace.Inject(ctx, h)
	if h.Get("traceparent") != s.Context().Traceparent() || len(h.Values("tracestate")) != 0 {
		t.Fatalf("headers %v", h)
	}
	// Under no span: the correlation ID, a new parent, not sampled.
	id := logging.NewCorrelationID()
	h = http.Header{"Tracestate": {"stale=1"}}
	if !trace.Inject(logging.WithCorrelationID(context.Background(), id), h) {
		t.Fatal("Inject with a correlation ID")
	}
	if got, ok := logging.ParseTraceparent(h.Get("traceparent")); !ok || got != id || !strings.HasSuffix(h.Get("traceparent"), "-00") ||
		len(h.Values("tracestate")) != 0 {
		t.Fatalf("headers %v", h)
	}
	// Nothing to carry: h is left alone.
	h = http.Header{"Traceparent": {callerTP}}
	if trace.Inject(logging.WithCorrelationID(context.Background(), "req-1"), h) || h.Get("traceparent") != callerTP {
		t.Fatalf("headers %v", h)
	}
}

// The middleware continues the caller's trace, names the span after the
// route ServeMux matched, records the status, and gives the handler the
// trace ID as the correlation ID.
func TestMiddleware(t *testing.T) {
	var rec tracetest.Recorder
	mux := http.NewServeMux()
	var corr string
	mux.HandleFunc("GET /items/{id}", func(w http.ResponseWriter, r *http.Request) {
		corr = logging.CorrelationID(r.Context())
		if r.PathValue("id") == "boom" {
			http.Error(w, "boom", http.StatusBadGateway)
			return
		}
		w.Write([]byte("ok"))
	})
	h := trace.Middleware(rec.Tracer(), mux)
	for _, c := range []struct {
		path, tp   string
		code       int
		name       string
		route      any
		failed     bool
		continuing bool
	}{
		{"/items/7", callerTP, 200, "GET /items/{id}", "/items/{id}", false, true},
		{"/items/boom", "", 502, "GET /items/{id}", "/items/{id}", true, false},
		{"/nowhere", "", 404, "GET", nil, false, false},
	} {
		rec.Reset()
		req := httptest.NewRequest("GET", c.path, nil)
		if c.tp != "" {
			req.Header.Set("Traceparent", c.tp)
			req.Header.Set("Tracestate", "rojo=1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		spans := rec.Spans()
		if w.Code != c.code || len(spans) != 1 {
			t.Fatalf("%s: status %d, %d spans", c.path, w.Code, len(spans))
		}
		d := spans[0]
		if d.Name != c.name || d.Kind != trace.KindServer || tracetest.Attr(d, "http.route") != c.route ||
			tracetest.Attr(d, "http.response.status_code") != int64(c.code) || tracetest.Attr(d, "http.request.method") != "GET" ||
			(d.Status == trace.StatusError) != c.failed {
			t.Fatalf("%s: span %+v", c.path, d)
		}
		if c.code != 404 && corr != d.TraceID.String() {
			t.Fatalf("%s: correlation ID %s, trace %s", c.path, corr, d.TraceID)
		}
		if c.continuing && (d.Traceparent()[3:35] != callerTP[3:35] || d.Parent.String() != callerTP[36:52] || d.State != "rojo=1") {
			t.Fatalf("%s: did not continue the caller's trace: %+v", c.path, d)
		}
		if !c.continuing && d.Parent.IsValid() {
			t.Fatalf("%s: new trace has a parent", c.path)
		}
	}
}

// A handler that streams flushes through the middleware's writer, and one
// that never writes counts as 200.
func TestMiddlewareStreams(t *testing.T) {
	var rec tracetest.Recorder
	h := trace.Middleware(rec.Tracer(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/quiet" {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: 1\n\n")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	for _, p := range []string{"/stream", "/quiet"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || (p == "/stream" && string(body) != "data: 1\n\n") {
			t.Fatalf("%s: %d %q", p, resp.StatusCode, body)
		}
	}
	for _, d := range rec.Spans() {
		if tracetest.Attr(d, "http.response.status_code") != int64(200) {
			t.Fatalf("span %+v", d)
		}
	}
	if n := len(rec.Spans()); n != 2 {
		t.Fatalf("%d spans", n)
	}
}

// Without recording, the middleware still gives the request a span
// context: outbound requests carry the caller's trace under a new parent.
func TestMiddlewareWithoutRecording(t *testing.T) {
	var got http.Header
	h := trace.Middleware(nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = http.Header{}
		trace.Inject(r.Context(), got)
	}))
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Traceparent", callerTP)
	req.Header.Set("Tracestate", "rojo=1")
	h.ServeHTTP(httptest.NewRecorder(), req)
	tp := got.Get("traceparent")
	if tp[:36] != callerTP[:36] || tp == callerTP || !strings.HasSuffix(tp, "-01") || got.Get("tracestate") != "rojo=1" {
		t.Fatalf("outbound headers %v", got)
	}
}

// Through Transport, the server called sees the client span as its parent;
// the client span is a child of the caller's stage and records the status.
func TestTransportRecorded(t *testing.T) {
	var rec tracetest.Recorder
	var seen http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer up.Close()
	client := &http.Client{Transport: trace.Transport(up.Client().Transport)}
	p, _ := trace.ParseTraceparent(callerTP)
	p.State = "rojo=1"
	ctx, root := rec.Tracer().StartRoot(context.Background(), "POST /mcp", trace.KindServer, p)
	sctx, stage := trace.Start(ctx, "mcp.upstream")
	for _, path := range []string{"/ok", "/fail"} {
		req, _ := http.NewRequestWithContext(sctx, "POST", up.URL+path, strings.NewReader("{}"))
		req.Header.Set("Traceparent", "00-"+strings.Repeat("1", 32)+"-"+strings.Repeat("2", 16)+"-00")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if req.Header.Get("Traceparent") != "00-"+strings.Repeat("1", 32)+"-"+strings.Repeat("2", 16)+"-00" {
			t.Fatal("the caller's request was changed")
		}
		spans := rec.Named("HTTP POST")
		cs := spans[len(spans)-1]
		if seen.Get("Traceparent") != cs.Traceparent() || seen.Get("Tracestate") != "rojo=1" {
			t.Fatalf("%s: upstream saw %v, client span %s", path, seen, cs.Traceparent())
		}
		if cs.Kind != trace.KindClient || cs.Parent != stage.Context().SpanID || tracetest.Attr(cs, "server.address") != "127.0.0.1" ||
			tracetest.Attr(cs, "server.port") == nil || (cs.Status == trace.StatusError) != (path == "/fail") {
			t.Fatalf("%s: client span %+v", path, cs)
		}
	}
	// A request that cannot be sent fails its span.
	req, _ := http.NewRequestWithContext(sctx, "POST", "http://127.0.0.1:1/", nil)
	if _, err := client.Do(req); err == nil {
		t.Fatal("request to a closed port")
	}
	stage.End()
	root.End()
	spans := rec.Named("HTTP POST")
	if len(spans) != 3 || spans[2].Status != trace.StatusError || spans[2].StatusMessage == "" {
		t.Fatalf("spans %+v", spans)
	}
	tree, err := tracetest.Tree(rec.Spans())
	if err != nil || tree != "POST /mcp\n  mcp.upstream\n    HTTP POST\n    HTTP POST\n    HTTP POST\n" {
		t.Fatalf("tree %q %v", tree, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Without a recorded span, Transport adds a traceparent only when the
// request has none and the context has a trace to carry, and never
// changes the caller's request.
func TestTransportUnrecorded(t *testing.T) {
	var got *http.Request
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = r
		return nil, errors.New("not sent")
	})
	rt := trace.Transport(base)
	id := logging.NewCorrelationID()
	for _, c := range []struct {
		name   string
		ctx    context.Context
		header string
		same   bool
		want   string
	}{
		{"correlation ID", logging.WithCorrelationID(context.Background(), id), "", false, id},
		{"own traceparent", logging.WithCorrelationID(context.Background(), id), callerTP, true, callerTP[3:35]},
		{"nothing to carry", context.Background(), "", true, ""},
	} {
		req, _ := http.NewRequestWithContext(c.ctx, "GET", "http://example.test/", nil)
		if c.header != "" {
			req.Header.Set("Traceparent", c.header)
		}
		rt.RoundTrip(req)
		if (got == req) != c.same {
			t.Fatalf("%s: same request %v", c.name, got == req)
		}
		tid, _ := logging.ParseTraceparent(got.Header.Get("Traceparent"))
		if tid != c.want || (c.header == "" && req.Header.Get("Traceparent") != "") {
			t.Fatalf("%s: sent %v, caller's %v", c.name, got.Header, req.Header)
		}
	}
	if u, ok := rt.(interface{ Unwrap() http.RoundTripper }); !ok || u.Unwrap() == nil {
		t.Fatal("Unwrap")
	}
	if trace.Transport(nil).(interface{ Unwrap() http.RoundTripper }).Unwrap() != http.DefaultTransport {
		t.Fatal("nil base")
	}
}

func BenchmarkMiddleware(b *testing.B) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	exp := trace.ExporterFunc(func(trace.SpanData) {})
	for _, c := range []struct {
		name string
		h    http.Handler
		tp   string
	}{
		{"none", ok, callerTP},
		{"unrecorded", trace.Middleware(nil, ok), callerTP},
		{"unrecorded/new trace", trace.Middleware(nil, ok), ""},
		{"recorded", trace.Middleware(trace.New(trace.Options{Exporter: exp, SampleRatio: 1}), ok), callerTP},
	} {
		b.Run(c.name, func(b *testing.B) {
			req := httptest.NewRequest("GET", "/", nil)
			if c.tp != "" {
				req.Header.Set("Traceparent", c.tp)
			}
			w := httptest.NewRecorder()
			b.ReportAllocs()
			for b.Loop() {
				c.h.ServeHTTP(w, req)
			}
		})
	}
}

func BenchmarkInject(b *testing.B) {
	ctx, _ := trace.New(trace.Options{}).StartRoot(context.Background(), "x", trace.KindServer, trace.SpanContext{})
	h := http.Header{}
	b.ReportAllocs()
	for b.Loop() {
		trace.Inject(ctx, h)
	}
}
