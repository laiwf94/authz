package tracetest

import (
	"context"
	"testing"

	"github.com/laiwf94/authz/internal/platform/trace"
)

func TestRecorder(t *testing.T) {
	var r Recorder
	tr := r.Tracer()
	ctx, root := tr.StartRoot(context.Background(), "root", trace.KindServer, trace.SpanContext{})
	actx, a := trace.Start(ctx, "a")
	_, a1 := trace.Start(actx, "a1")
	a1.SetString("k", "v")
	a1.End()
	a.End()
	_, b := trace.Start(ctx, "b")
	b.End()
	root.End()
	if n := len(r.Spans()); n != 4 {
		t.Fatalf("%d spans", n)
	}
	if got := r.Named("a1"); len(got) != 1 || Attr(got[0], "k") != "v" || Attr(got[0], "x") != nil {
		t.Fatalf("Named %+v", got)
	}
	tree, err := Tree(r.Spans())
	if err != nil || tree != "root\n  a\n    a1\n  b\n" {
		t.Fatalf("tree %q %v", tree, err)
	}
	// Spans whose parent was not recorded are roots.
	tree, _ = Tree(r.Named("a1"))
	if tree != "a1\n" {
		t.Fatalf("orphan tree %q", tree)
	}
	if tree, err := Tree(nil); tree != "" || err != nil {
		t.Fatal("empty tree")
	}
	_, other := tr.StartRoot(context.Background(), "other", trace.KindServer, trace.SpanContext{})
	other.End()
	if _, err := Tree(r.Spans()); err == nil {
		t.Fatal("spans of two traces made one tree")
	}
	r.Reset()
	if len(r.Spans()) != 0 {
		t.Fatal("Reset")
	}
}
