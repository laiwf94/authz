package trace_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/logging"
	"github.com/laiwf94/authz/internal/platform/trace"
	"github.com/laiwf94/authz/internal/platform/trace/tracetest"
)

func parent(t testing.TB, flags string) trace.SpanContext {
	t.Helper()
	sc, ok := trace.ParseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-" + flags)
	if !ok {
		t.Fatal("parent")
	}
	sc.State = "rojo=1"
	return sc
}

// A caller's sampled trace is recorded and continued: same trace ID, the
// caller's span as parent, its flags and tracestate, and the trace ID as
// the correlation ID.
func TestStartRootContinuesTheCallersTrace(t *testing.T) {
	var rec tracetest.Recorder
	tr := rec.Tracer()
	p := parent(t, "01")
	ctx, s := tr.StartRoot(context.Background(), "GET", trace.KindServer, p)
	if !s.Recording() || trace.SpanFromContext(ctx) != s {
		t.Fatal("span not recorded or not in the context")
	}
	sc := s.Context()
	if sc.TraceID != p.TraceID || sc.SpanID == p.SpanID || !sc.SpanID.IsValid() || sc.Flags != 1 || sc.State != "rojo=1" {
		t.Fatalf("span context %+v", sc)
	}
	if logging.CorrelationID(ctx) != p.TraceID.String() {
		t.Fatalf("correlation ID %q", logging.CorrelationID(ctx))
	}
	s.SetAttr(trace.String("a", "b"))
	s.End()
	s.End()
	spans := rec.Spans()
	if len(spans) != 1 || spans[0].Parent != p.SpanID || spans[0].Kind != trace.KindServer || spans[0].Name != "GET" ||
		tracetest.Attr(spans[0], "a") != "b" || spans[0].End.Before(spans[0].Start) {
		t.Fatalf("spans %+v", spans)
	}
}

// A caller that did not sample is followed: nothing is recorded, and the
// flags passed on keep its decision.
func TestStartRootFollowsAnUnsampledCaller(t *testing.T) {
	var rec tracetest.Recorder
	_, s := rec.Tracer().StartRoot(context.Background(), "GET", trace.KindServer, parent(t, "00"))
	if s.Recording() || s.Context().Sampled() || s.Context().TraceID != parent(t, "00").TraceID {
		t.Fatalf("span %+v recording %v", s.Context(), s.Recording())
	}
	s.SetAttr(trace.String("a", "b"))
	s.SetName("x")
	s.Fail("x")
	s.End()
	if len(rec.Spans()) != 0 {
		t.Fatal("an unsampled span was recorded")
	}
}

// Without a caller, the trace ID is the context's correlation ID when it is
// one, and the ratio decides.
func TestStartRootNewTrace(t *testing.T) {
	var rec tracetest.Recorder
	tr := rec.Tracer()
	id := logging.NewCorrelationID()
	ctx, s := tr.StartRoot(logging.WithCorrelationID(context.Background(), id), "GET", trace.KindServer, trace.SpanContext{})
	if s.Context().TraceID.String() != id || logging.CorrelationID(ctx) != id || !s.Context().Sampled() || !s.Recording() {
		t.Fatalf("span %+v", s.Context())
	}
	s.End()
	if d := rec.Spans()[0]; d.Parent.IsValid() {
		t.Fatalf("root span has parent %s", d.Parent)
	}
	// A correlation ID that is not a trace ID (a request ID) is replaced.
	ctx, s = tr.StartRoot(logging.WithCorrelationID(context.Background(), "req-1"), "GET", trace.KindServer, trace.SpanContext{})
	if got := s.Context().TraceID.String(); got == "req-1" || logging.CorrelationID(ctx) != got || !s.Context().TraceID.IsValid() {
		t.Fatalf("trace ID %s, correlation ID %s", got, logging.CorrelationID(ctx))
	}
}

func TestSampleRatio(t *testing.T) {
	exp := trace.ExporterFunc(func(trace.SpanData) {})
	count := func(ratio float64) int {
		tr := trace.New(trace.Options{Exporter: exp, SampleRatio: ratio})
		n := 0
		for range 4000 {
			if _, s := tr.StartRoot(context.Background(), "x", trace.KindServer, trace.SpanContext{}); s.Recording() {
				n++
			}
		}
		return n
	}
	if n := count(0); n != 0 {
		t.Fatalf("ratio 0 sampled %d", n)
	}
	if n := count(-1); n != 0 {
		t.Fatalf("ratio -1 sampled %d", n)
	}
	if n := count(1); n != 4000 {
		t.Fatalf("ratio 1 sampled %d", n)
	}
	if n := count(7); n != 4000 {
		t.Fatalf("ratio 7 sampled %d", n)
	}
	// 4000 draws at 0.25: 1000 expected, sd about 27.
	if n := count(0.25); n < 850 || n > 1150 {
		t.Fatalf("ratio 0.25 sampled %d of 4000", n)
	}
	// The decision depends on the trace ID only, so every process with
	// the same ratio makes the same one.
	a := trace.New(trace.Options{Exporter: exp, SampleRatio: 0.5})
	b := trace.New(trace.Options{Exporter: exp, SampleRatio: 0.5})
	for range 200 {
		ctx := logging.WithCorrelationID(context.Background(), logging.NewCorrelationID())
		_, sa := a.StartRoot(ctx, "x", trace.KindServer, trace.SpanContext{})
		_, sb := b.StartRoot(ctx, "x", trace.KindServer, trace.SpanContext{})
		if sa.Recording() != sb.Recording() {
			t.Fatal("two tracers decided differently for one trace ID")
		}
	}
}

// A nil tracer, or one without an exporter, records nothing and still
// gives every request a span context to propagate.
func TestTracerWithoutExporter(t *testing.T) {
	for _, tr := range []*trace.Tracer{nil, trace.New(trace.Options{SampleRatio: 1})} {
		ctx, s := tr.StartRoot(context.Background(), "x", trace.KindServer, parent(t, "01"))
		if s.Recording() || !s.Context().IsValid() || !s.Context().Sampled() {
			t.Fatalf("span %+v", s.Context())
		}
		if _, c := trace.Start(ctx, "stage"); c != nil {
			t.Fatal("a stage span under a span that is not recorded")
		}
		s.End()
		_, s = tr.StartRoot(context.Background(), "x", trace.KindServer, trace.SpanContext{})
		if s.Recording() || s.Context().Sampled() {
			t.Fatal("a new trace was sampled without an exporter")
		}
	}
}

func TestStageSpans(t *testing.T) {
	var rec tracetest.Recorder
	now := time.Unix(1000, 0)
	tr := trace.New(trace.Options{Exporter: &rec, SampleRatio: 1, Now: func() time.Time { now = now.Add(time.Millisecond); return now }})
	ctx, root := tr.StartRoot(context.Background(), "POST /mcp", trace.KindServer, parent(t, "01"))
	cctx, c := trace.Start(ctx, "mcp.call_tool")
	_, p := trace.Start(cctx, "mcp.policy")
	p.SetBool("allowed", true)
	p.SetInt("checks", 2)
	p.End()
	uctx, u := trace.Start(cctx, "mcp.upstream")
	if trace.SpanFromContext(uctx) != u || u.Context().TraceID != root.Context().TraceID || u.Context().State != "rojo=1" {
		t.Fatal("child span context")
	}
	u.Fail(strings.Repeat("e", 300))
	u.End()
	c.End()
	root.End()
	tree, err := tracetest.Tree(rec.Spans())
	if err != nil {
		t.Fatal(err)
	}
	if want := "POST /mcp\n  mcp.call_tool\n    mcp.policy\n    mcp.upstream\n"; tree != want {
		t.Fatalf("tree\n%s\nwant\n%s", tree, want)
	}
	pd := rec.Named("mcp.policy")[0]
	if pd.Kind != trace.KindInternal || tracetest.Attr(pd, "allowed") != true || tracetest.Attr(pd, "checks") != int64(2) ||
		pd.Status != trace.StatusUnset || !pd.End.After(pd.Start) {
		t.Fatalf("policy span %+v", pd)
	}
	ud := rec.Named("mcp.upstream")[0]
	if ud.Status != trace.StatusError || len(ud.StatusMessage) != 256 {
		t.Fatalf("upstream span status %d %d", ud.Status, len(ud.StatusMessage))
	}
	if tracetest.Attr(ud, "missing") != nil {
		t.Fatal("Attr of a missing key")
	}
}

func TestSpanAttrLimit(t *testing.T) {
	var rec tracetest.Recorder
	_, s := rec.Tracer().StartRoot(context.Background(), "x", trace.KindServer, trace.SpanContext{})
	for i := range trace.MaxAttrs + 5 {
		s.SetInt("k", int64(i))
	}
	s.SetString("late", "x")
	s.SetName("renamed")
	s.End()
	d := rec.Spans()[0]
	if len(d.Attrs) != trace.MaxAttrs || d.DroppedAttrs != 6 || d.Name != "renamed" {
		t.Fatalf("%d attributes, %d dropped, name %q", len(d.Attrs), d.DroppedAttrs, d.Name)
	}
}

// Every method works on a nil span, which is what Start returns when the
// trace is not recorded.
func TestNilSpan(t *testing.T) {
	var s *trace.Span
	s.SetAttr(trace.String("a", "b"))
	s.SetString("a", "b")
	s.SetInt("a", 1)
	s.SetBool("a", true)
	s.SetName("x")
	s.Fail("x")
	s.End()
	if s.Recording() || s.Context().IsValid() {
		t.Fatal("nil span")
	}
	ctx := context.Background()
	if c, sp := trace.Start(ctx, "x"); c != ctx || sp != nil {
		t.Fatal("Start without a span")
	}
	if trace.SpanFromContext(ctx) != nil {
		t.Fatal("SpanFromContext of an empty context")
	}
}

func TestAttrValues(t *testing.T) {
	if trace.String("k", "v").Value() != "v" || trace.Int("k", 3).Value() != int64(3) ||
		trace.Bool("k", true).Value() != true || trace.Bool("k", false).Value() != false {
		t.Fatal("attribute values")
	}
}

// Stages of a trace that is not recorded cost a context lookup: no
// allocation, so the check and tool call hot paths are unchanged.
func TestStartUnrecordedDoesNotAllocate(t *testing.T) {
	ctx, _ := trace.New(trace.Options{}).StartRoot(context.Background(), "x", trace.KindServer, trace.SpanContext{})
	if n := testing.AllocsPerRun(1000, func() {
		_, s := trace.Start(ctx, "stage")
		s.SetString("a", "b")
		s.SetInt("n", 1)
		s.End()
	}); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func BenchmarkStart(b *testing.B) {
	b.Run("no span", func(b *testing.B) {
		ctx := context.Background()
		b.ReportAllocs()
		for b.Loop() {
			_, s := trace.Start(ctx, "stage")
			s.End()
		}
	})
	b.Run("unrecorded", func(b *testing.B) {
		ctx, _ := trace.New(trace.Options{}).StartRoot(context.Background(), "x", trace.KindServer, trace.SpanContext{})
		b.ReportAllocs()
		for b.Loop() {
			_, s := trace.Start(ctx, "stage")
			s.End()
		}
	})
	b.Run("recorded", func(b *testing.B) {
		tr := trace.New(trace.Options{Exporter: trace.ExporterFunc(func(trace.SpanData) {}), SampleRatio: 1})
		ctx, _ := tr.StartRoot(context.Background(), "x", trace.KindServer, trace.SpanContext{})
		b.ReportAllocs()
		for b.Loop() {
			_, s := trace.Start(ctx, "stage")
			s.SetString("a", "b")
			s.End()
		}
	})
}
