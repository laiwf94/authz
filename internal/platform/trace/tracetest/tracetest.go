// Package tracetest records spans in memory for tests of code that traces.
package tracetest

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/laiwf94/authz/internal/platform/trace"
)

// Recorder is a trace.Exporter that keeps every span it is given.
type Recorder struct {
	mu    sync.Mutex
	spans []trace.SpanData
}

// ExportSpan implements trace.Exporter.
func (r *Recorder) ExportSpan(d trace.SpanData) {
	r.mu.Lock()
	r.spans = append(r.spans, d)
	r.mu.Unlock()
}

// Tracer returns a tracer that records every trace into r.
func (r *Recorder) Tracer() *trace.Tracer {
	return trace.New(trace.Options{Exporter: r, SampleRatio: 1})
}

// Spans returns the spans recorded so far, in the order they ended.
func (r *Recorder) Spans() []trace.SpanData {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.spans)
}

// Reset forgets the spans recorded so far.
func (r *Recorder) Reset() {
	r.mu.Lock()
	r.spans = nil
	r.mu.Unlock()
}

// Named returns the recorded spans called name.
func (r *Recorder) Named(name string) []trace.SpanData {
	var out []trace.SpanData
	for _, s := range r.Spans() {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

// Attr returns the value of the attribute key on d, or nil.
func Attr(d trace.SpanData, key string) any {
	for _, a := range d.Attrs {
		if a.Key == key {
			return a.Value()
		}
	}
	return nil
}

// Tree renders the spans of one trace as an indented tree of names, each
// child under its parent in the order the children started, so a test can
// compare a trace's shape with one string. Spans whose parent was not
// recorded are roots. It fails if the spans belong to more than one trace.
func Tree(spans []trace.SpanData) (string, error) {
	if len(spans) == 0 {
		return "", nil
	}
	id := spans[0].TraceID
	byID := map[trace.SpanID]bool{}
	for _, s := range spans {
		if s.TraceID != id {
			return "", fmt.Errorf("spans of two traces: %s and %s", id, s.TraceID)
		}
		byID[s.SpanID] = true
	}
	children := map[trace.SpanID][]trace.SpanData{}
	var roots []trace.SpanData
	for _, s := range spans {
		if s.Parent.IsValid() && byID[s.Parent] {
			children[s.Parent] = append(children[s.Parent], s)
		} else {
			roots = append(roots, s)
		}
	}
	byStart := func(a, b trace.SpanData) int { return a.Start.Compare(b.Start) }
	var b strings.Builder
	var walk func(s trace.SpanData, depth int)
	walk = func(s trace.SpanData, depth int) {
		b.WriteString(strings.Repeat("  ", depth))
		b.WriteString(s.Name)
		b.WriteByte('\n')
		kids := children[s.SpanID]
		slices.SortStableFunc(kids, byStart)
		for _, k := range kids {
			walk(k, depth+1)
		}
	}
	slices.SortStableFunc(roots, byStart)
	for _, r := range roots {
		walk(r, 0)
	}
	return b.String(), nil
}
