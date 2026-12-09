package trace

import (
	"context"
	"encoding/binary"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/platform/logging"
)

// Kind is what a span stands for, with OTLP's numbering.
type Kind uint8

// The kinds.
const (
	KindInternal Kind = 1 // a stage inside one process
	KindServer   Kind = 2 // a request this process answered
	KindClient   Kind = 3 // a request this process sent
)

// Status is a span's outcome, with OTLP's numbering.
type Status uint8

// The statuses. Spans are Unset unless they failed.
const (
	StatusUnset Status = 0
	StatusError Status = 2
)

// AttrType says which field of an Attr holds its value.
type AttrType uint8

// The attribute types.
const (
	TypeString AttrType = iota
	TypeInt
	TypeBool
)

// Attr is one span attribute.
type Attr struct {
	Key  string
	Type AttrType
	Str  string
	Int  int64
}

// String returns a string attribute.
func String(k, v string) Attr { return Attr{Key: k, Type: TypeString, Str: v} }

// Int returns an integer attribute.
func Int(k string, v int64) Attr { return Attr{Key: k, Type: TypeInt, Int: v} }

// Bool returns a boolean attribute.
func Bool(k string, v bool) Attr {
	a := Attr{Key: k, Type: TypeBool}
	if v {
		a.Int = 1
	}
	return a
}

// Value returns the attribute's value as a string, int64 or bool.
func (a Attr) Value() any {
	switch a.Type {
	case TypeInt:
		return a.Int
	case TypeBool:
		return a.Int != 0
	}
	return a.Str
}

// MaxAttrs bounds the attributes of one span; later ones are dropped and
// counted in SpanData.DroppedAttrs.
const MaxAttrs = 32

// SpanData is a span that ended, as an Exporter receives it.
type SpanData struct {
	SpanContext
	Parent        SpanID // zero for a root span
	Name          string
	Kind          Kind
	Start, End    time.Time
	Attrs         []Attr
	DroppedAttrs  int
	Status        Status
	StatusMessage string
}

// Exporter receives every recorded span when it ends. ExportSpan is
// called on the request's goroutine, so it must not block: an exporter
// queues the span, or drops and counts it when its queue is full. It owns
// the SpanData it is given.
type Exporter interface {
	ExportSpan(SpanData)
}

// ExporterFunc adapts a function to Exporter.
type ExporterFunc func(SpanData)

// ExportSpan calls f.
func (f ExporterFunc) ExportSpan(d SpanData) { f(d) }

// Options configure a Tracer.
type Options struct {
	// Exporter receives recorded spans. Without one nothing is recorded,
	// and trace context is still read and propagated.
	Exporter Exporter
	// SampleRatio is the share of traces this process starts that are
	// recorded, from 0 (none) to 1 (all). A trace a caller started is
	// recorded when the caller's traceparent has the sampled flag, so the
	// spans of one trace are recorded at every hop or at none.
	SampleRatio float64
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Tracer starts server spans and decides which traces are recorded. A nil
// *Tracer records nothing and still propagates trace context.
type Tracer struct {
	exp       Exporter
	threshold uint64 // a root trace is sampled when its low 56 bits are below it
	now       func() time.Time
}

// New returns a Tracer for o. A ratio outside [0, 1] is clamped.
func New(o Options) *Tracer {
	t := &Tracer{exp: o.Exporter, now: o.Now}
	if t.now == nil {
		t.now = time.Now
	}
	r := o.SampleRatio
	switch {
	case r >= 1:
		t.threshold = 1 << 56
	case r > 0:
		t.threshold = uint64(r * (1 << 56))
	}
	return t
}

// sampleRoot decides for a trace this process starts, from the trace ID's
// last 7 bytes (random in every trace ID this package and logging make),
// so every process with the same ratio decides the same way.
func (t *Tracer) sampleRoot(id TraceID) bool {
	if t == nil || t.exp == nil {
		return false
	}
	return binary.BigEndian.Uint64(id[8:])&(1<<56-1) < t.threshold
}

// Span is one span. Its methods may be called on a nil *Span, which is
// what Start returns under a span that is not recorded, and do nothing
// then. A span is used by one goroutine at a time; End may be called more
// than once and only the first counts.
type Span struct {
	tracer    *Tracer
	sc        SpanContext
	parent    SpanID
	name      string
	kind      Kind
	recording bool
	start     time.Time
	attrs     []Attr
	dropped   int
	status    Status
	statusMsg string
	ended     atomic.Bool
}

// Context returns the span's context; a nil span's is zero.
func (s *Span) Context() SpanContext {
	if s == nil {
		return SpanContext{}
	}
	return s.sc
}

// Recording reports whether the span goes to an exporter when it ends.
func (s *Span) Recording() bool { return s != nil && s.recording }

// SetAttr adds attributes to a recorded span.
func (s *Span) SetAttr(attrs ...Attr) {
	if !s.Recording() {
		return
	}
	for _, a := range attrs {
		if len(s.attrs) == MaxAttrs {
			s.dropped++
			continue
		}
		s.attrs = append(s.attrs, a)
	}
}

// SetString adds one string attribute to a recorded span; unlike SetAttr it
// costs nothing on a span that is not recorded.
func (s *Span) SetString(k, v string) {
	if s.Recording() {
		s.SetAttr(String(k, v))
	}
}

// SetInt adds one integer attribute to a recorded span.
func (s *Span) SetInt(k string, v int64) {
	if s.Recording() {
		s.SetAttr(Int(k, v))
	}
}

// SetBool adds one boolean attribute to a recorded span.
func (s *Span) SetBool(k string, v bool) {
	if s.Recording() {
		s.SetAttr(Bool(k, v))
	}
}

// SetName renames a recorded span, for a server span whose route is known
// only once the request was routed.
func (s *Span) SetName(name string) {
	if s.Recording() {
		s.name = name
	}
}

// Fail marks a recorded span as failed with msg, cut to 256 bytes.
func (s *Span) Fail(msg string) {
	if !s.Recording() {
		return
	}
	if len(msg) > 256 {
		msg = msg[:256]
	}
	s.status, s.statusMsg = StatusError, msg
}

// End ends the span and hands a recorded one to the exporter.
func (s *Span) End() {
	if s == nil || !s.ended.CompareAndSwap(false, true) || !s.recording {
		return
	}
	s.tracer.exp.ExportSpan(SpanData{SpanContext: s.sc, Parent: s.parent, Name: s.name, Kind: s.kind,
		Start: s.start, End: s.tracer.now(), Attrs: s.attrs, DroppedAttrs: s.dropped,
		Status: s.status, StatusMessage: s.statusMsg})
}

type spanKey struct{}

// ContextWithSpan returns ctx carrying s as the current span, and s's
// trace ID as the correlation ID logging and audit records use.
func ContextWithSpan(ctx context.Context, s *Span) context.Context {
	ctx = context.WithValue(ctx, spanKey{}, s)
	if id := s.sc.TraceID.String(); logging.CorrelationID(ctx) != id {
		ctx = logging.WithCorrelationID(ctx, id)
	}
	return ctx
}

// SpanFromContext returns ctx's current span, or nil.
func SpanFromContext(ctx context.Context) *Span {
	s, _ := ctx.Value(spanKey{}).(*Span)
	return s
}

// Start starts a stage span as a child of ctx's current span, and returns
// a context carrying it. Under no span or one that is not recorded it
// returns ctx and a nil span, without allocating: stages of a trace that
// is not recorded cost one context lookup.
func Start(ctx context.Context, name string) (context.Context, *Span) {
	return start(ctx, name, KindInternal)
}

func start(ctx context.Context, name string, kind Kind) (context.Context, *Span) {
	p := SpanFromContext(ctx)
	if !p.Recording() {
		return ctx, nil
	}
	s := &Span{tracer: p.tracer, name: name, kind: kind, recording: true, parent: p.sc.SpanID,
		sc:    SpanContext{TraceID: p.sc.TraceID, SpanID: newSpanID(), Flags: p.sc.Flags, State: p.sc.State},
		start: p.tracer.now()}
	return context.WithValue(ctx, spanKey{}, s), s
}

// StartRoot starts a server span: a child of parent when parent is valid,
// otherwise the root of a new trace whose ID is the correlation ID ctx
// carries when that is a trace ID, or a new one. The span is recorded when
// t has an exporter and the trace is sampled. The returned context carries
// the span and its trace ID as the correlation ID.
func (t *Tracer) StartRoot(ctx context.Context, name string, kind Kind, parent SpanContext) (context.Context, *Span) {
	s := &Span{tracer: t, name: name, kind: kind}
	if parent.IsValid() {
		s.sc = SpanContext{TraceID: parent.TraceID, Flags: parent.Flags, State: parent.State}
		s.parent = parent.SpanID
		s.recording = t != nil && t.exp != nil && parent.Sampled()
	} else {
		s.sc.TraceID = traceIDFor(logging.CorrelationID(ctx))
		if t.sampleRoot(s.sc.TraceID) {
			s.sc.Flags = FlagSampled
			s.recording = true
		}
	}
	s.sc.SpanID = newSpanID()
	if s.recording {
		s.start = t.now()
	}
	return ContextWithSpan(ctx, s), s
}

// traceIDFor returns id as a TraceID when it is one, otherwise a new
// random trace ID.
func traceIDFor(id string) TraceID {
	if !isTraceID(id) {
		id = logging.NewCorrelationID()
	}
	var t TraceID
	decodeHex(t[:], id)
	return t
}

// isTraceID reports whether s is 32 lowercase hex characters, not all zeros.
func isTraceID(s string) bool {
	if len(s) != 32 {
		return false
	}
	zero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !digit(c) && (c < 'a' || c > 'f') {
			return false
		}
		zero = zero && c == '0'
	}
	return !zero
}

func decodeHex(dst []byte, s string) {
	for i := range dst {
		dst[i] = unhex(s[2*i])<<4 | unhex(s[2*i+1])
	}
}

func unhex(c byte) byte {
	if c >= 'a' {
		return c - 'a' + 10
	}
	return c - '0'
}
