package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// With StageTiming every operation is timed into
// authz_stage_duration_seconds, traced or not, an error when it returned
// one; without it the family does not exist, so a standalone authz serve
// exposes exactly grantd's metrics.
func TestStageTiming(t *testing.T) {
	f := newFixture(t, Options{StageTiming: true})
	f.schema(t)
	ctx := context.Background() // no span: stages are timed anyway
	if _, err := f.e.Write(ctx, WriteRequest{Updates: []store.Update{
		{Op: store.OpTouch, Relationship: mustRel(t, "doc:plan#viewer@user:ann")},
	}}); err != nil {
		t.Fatal(err)
	}
	ann := subj(t, "user:ann")
	for range 3 {
		if res, err := f.e.Check(ctx, CheckRequest{ResourceType: "doc", ResourceID: "plan", Permission: "view", Subject: ann}); err != nil || !res.Allowed {
			t.Fatal(res, err)
		}
	}
	if _, err := f.e.CheckBulk(ctx, CheckBulkRequest{Items: []CheckItem{
		{ResourceType: "doc", ResourceID: "plan", Permission: "view", Subject: ann}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.LookupResources(ctx, LookupResourcesRequest{ResourceType: "doc", Permission: "view", Subject: ann}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.LookupSubjects(ctx, LookupSubjectsRequest{ResourceType: "doc", ResourceID: "plan", Permission: "view", SubjectType: "user"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.DeleteRelationships(ctx, DeleteRequest{Filter: store.Filter{ResourceType: "doc", ResourceID: "plan"}}); err != nil {
		t.Fatal(err)
	}
	// Failures, one per operation.
	bad := Consistency{Mode: "sometimes"}
	_, _ = f.e.Check(ctx, CheckRequest{ResourceType: "doc", ResourceID: "plan", Permission: "view", Subject: ann, Consistency: bad})
	_, _ = f.e.CheckBulk(ctx, CheckBulkRequest{Items: make([]CheckItem, MaxBulkChecks+1)})
	_, _ = f.e.LookupResources(ctx, LookupResourcesRequest{Limit: -1})
	_, _ = f.e.LookupSubjects(ctx, LookupSubjectsRequest{Limit: -1})
	_, _ = f.e.Write(ctx, WriteRequest{Updates: []store.Update{{Op: store.OpTouch, Relationship: mustRel(t, "nope:x#y@user:ann")}}})
	_, _ = f.e.DeleteRelationships(ctx, DeleteRequest{Filter: store.Filter{ResourceType: "doc"}, Limit: -1})

	for stage, want := range map[string][2]uint64{
		"authz.check": {3, 1}, "authz.check_bulk": {1, 1}, "authz.lookup_resources": {1, 1},
		"authz.lookup_subjects": {1, 1}, "authz.write": {1, 1}, "authz.delete": {1, 1},
	} {
		s := f.m.Stage(stage)
		if s.Count(false) != want[0] || s.Count(true) != want[1] {
			t.Errorf("%s: ok %d, error %d; want %d and %d", stage, s.Count(false), s.Count(true), want[0], want[1])
		}
	}

	off := newFixture(t, Options{})
	off.schema(t)
	if _, err := off.e.Check(ctx, CheckRequest{ResourceType: "doc", ResourceID: "plan", Permission: "view", Subject: ann}); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := off.m.Write(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), metrics.StageMetric) {
		t.Fatalf("stage timings without StageTiming:\n%s", b.String())
	}
}
