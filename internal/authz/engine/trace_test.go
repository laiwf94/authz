package engine

import (
	"context"
	"testing"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/platform/trace"
	"github.com/laiwf94/authz/internal/platform/trace/tracetest"
)

// Under a recorded trace each engine operation is a span with what it was
// asked, what it found and the snapshot it read; a failed one is marked
// failed. Without a recorded span the operations record nothing.
func TestEngineSpans(t *testing.T) {
	f := newFixture(t, Options{})
	f.schema(t)
	var rec tracetest.Recorder
	ctx, root := rec.Tracer().StartRoot(context.Background(), "POST /v1/check", trace.KindServer, trace.SpanContext{})

	w, err := f.e.Write(ctx, WriteRequest{Updates: []store.Update{
		{Op: store.OpTouch, Relationship: mustRel(t, "doc:plan#viewer@user:ann")},
		{Op: store.OpTouch, Relationship: mustRel(t, "doc:memo#viewer@user:ann")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ann := subj(t, "user:ann")
	if res, err := f.e.Check(ctx, CheckRequest{ResourceType: "doc", ResourceID: "plan", Permission: "view", Subject: ann}); err != nil || !res.Allowed {
		t.Fatal(res, err)
	}
	if _, err := f.e.CheckBulk(ctx, CheckBulkRequest{Items: []CheckItem{
		{ResourceType: "doc", ResourceID: "plan", Permission: "view", Subject: ann},
		{ResourceType: "doc", ResourceID: "memo", Permission: "view", Subject: ann},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.LookupResources(ctx, LookupResourcesRequest{ResourceType: "doc", Permission: "view", Subject: ann}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.LookupSubjects(ctx, LookupSubjectsRequest{ResourceType: "doc", ResourceID: "plan", Permission: "view", SubjectType: "user"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.DeleteRelationships(ctx, DeleteRequest{Filter: store.Filter{ResourceType: "doc", ResourceID: "memo"}}); err != nil {
		t.Fatal(err)
	}
	// A request the engine refuses fails its span.
	if _, err := f.e.Check(ctx, CheckRequest{ResourceType: "doc", ResourceID: "plan", Permission: "view", Subject: ann,
		Consistency: Consistency{Mode: "sometimes"}}); err == nil {
		t.Fatal("unknown consistency mode accepted")
	}
	root.End()

	tree, err := tracetest.Tree(rec.Spans())
	if err != nil {
		t.Fatal(err)
	}
	if want := "POST /v1/check\n  authz.write\n  authz.check\n  authz.check_bulk\n  authz.lookup_resources\n  authz.lookup_subjects\n  authz.delete\n  authz.check\n"; tree != want {
		t.Fatalf("trace\n%s\nwant\n%s", tree, want)
	}
	rev := int64(w.At.Revision)
	for _, c := range []struct {
		name  string
		i     int
		attrs map[string]any
	}{
		{"authz.write", 0, map[string]any{"authz.updates": int64(2), "authz.revision": rev}},
		{"authz.check", 0, map[string]any{"authz.resource_type": "doc", "authz.permission": "view", "authz.allowed": true,
			"authz.revision": rev}},
		{"authz.check_bulk", 0, map[string]any{"authz.items": int64(2), "authz.revision": rev}},
		{"authz.lookup_resources", 0, map[string]any{"authz.results": int64(2), "authz.permission": "view"}},
		{"authz.lookup_subjects", 0, map[string]any{"authz.results": int64(1), "authz.resource_type": "doc"}},
		{"authz.delete", 0, map[string]any{"authz.deleted": int64(1), "authz.revision": rev + 1}},
		{"authz.check", 1, map[string]any{"authz.allowed": false}},
	} {
		d := rec.Named(c.name)[c.i]
		for k, v := range c.attrs {
			if got := tracetest.Attr(d, k); got != v {
				t.Errorf("%s #%d: %s = %v, want %v", c.name, c.i, k, got, v)
			}
		}
		if (d.Status == trace.StatusError) != (c.i == 1) {
			t.Errorf("%s #%d: status %d %q", c.name, c.i, d.Status, d.StatusMessage)
		}
	}
	if tracetest.Attr(rec.Named("authz.check")[0], "authz.dispatches") == nil {
		t.Error("check span without its dispatch count")
	}

	// Outside a recorded trace nothing is recorded.
	rec.Reset()
	if _, err := f.e.Check(context.Background(), CheckRequest{ResourceType: "doc", ResourceID: "plan", Permission: "view", Subject: ann}); err != nil {
		t.Fatal(err)
	}
	if n := len(rec.Spans()); n != 0 {
		t.Fatalf("%d spans without a trace", n)
	}
}

func mustRel(t *testing.T, s string) store.Relationship {
	t.Helper()
	r, err := store.ParseRelationship(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
