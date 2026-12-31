package disk

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// Replicas through the real binary: a leader and two followers on disk
// under load, one follower stopped and caught up again, a promotion that
// fences the old leader, the other follower restored from the new
// leader's checkpoint, and the old leader returning fenced. Replicas
// fails on any wrong answer; the test checks what it reports.
func TestReplicasEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds authz")
	}
	bin := buildAuthz(t, t.TempDir())
	dir := t.TempDir()
	r, err := Replicas(context.Background(), dir, ReplicasOptions{Binary: bin, Writers: 4, Readers: 2, Preload: 3000,
		Duration: 1500 * time.Millisecond, FollowWait: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if r.Writers != 4 || r.Readers != 2 || r.Preload != 3000 || r.LoadSeconds != 1.5 || r.FollowWaitSeconds != 0.25 || r.Go == "" || r.CPUs <= 0 {
		t.Fatalf("result %+v", r)
	}
	// Schema and six preload writes: both followers start from an empty
	// copy and stream seven revisions.
	if len(r.Start) != 2 || r.Start[0].Follower != "a" || r.Start[1].Follower != "b" {
		t.Fatalf("start %+v", r.Start)
	}
	for _, cu := range r.Start {
		if cu.From != 0 || cu.To < 7 || cu.Revisions != cu.To || cu.Checkpoint || cu.ReadySeconds <= 0 {
			t.Errorf("start %+v", cu)
		}
	}
	// b missed the writes of its outage and streamed them on restart.
	if o := r.Outage; o.Follower != "b" || o.From < r.Start[1].To || o.To <= o.From || o.Revisions != o.To-o.From || o.Checkpoint || o.ReadySeconds <= 0 {
		t.Errorf("outage %+v", o)
	}
	for name, l := range map[string]ReplicaLoad{"load": r.Load, "new leader": r.NewLeaderLoad} {
		if l.Writes <= 0 || l.WritesPerSecond <= 0 || l.WriteLatency.P50 <= 0 || l.WriteLatency.Max < l.WriteLatency.P99 ||
			l.Reads <= 0 || l.ReadLatency.P50 <= 0 || l.Redirected < 0 || l.LagRevisions.Samples == 0 ||
			l.LagRevisions.Max < l.LagRevisions.P50 || l.LagSeconds.Samples != l.LagRevisions.Samples || l.Head < uint64(l.Writes) || l.Verified <= 0 {
			t.Errorf("%s %+v", name, l)
		}
	}
	if r.Load.Head < r.Outage.To || r.DrainSeconds < 0 {
		t.Errorf("load head %d, outage %+v, drain %v", r.Load.Head, r.Outage, r.DrainSeconds)
	}
	p := r.Promotion
	if p.StaleWrites != 10 || p.Epoch != 1 || !p.OldLeaderFenced || p.FencedStatus != 503 || p.PromoteSeconds <= 0 || p.LeaderReady <= 0 ||
		p.Verified != r.Load.Verified+1 {
		t.Errorf("promotion %+v", p)
	}
	if f := p.Follower; f.Follower != "b" || !f.Checkpoint || f.From != 0 || f.To <= r.Load.Head || f.Revisions != f.To {
		t.Errorf("follower of the new leader %+v", f)
	}
	if s := r.StaleLeader; s.ReadySeconds <= 0 || s.FencedBy != 1 || s.ReadyStatus != 503 || s.WriteStatus != 503 || !s.ReadsAnswered {
		t.Errorf("stale leader %+v", s)
	}
	b, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(b), `"revisions_per_second"`) || !strings.Contains(string(b), `"redirected_reads"`) {
		t.Fatalf("%s, %v", b, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestReplicasRefuses(t *testing.T) {
	ctx := context.Background()
	for name, opts := range map[string]ReplicasOptions{
		"no binary":       {},
		"negative writer": {Binary: "authz", Writers: -1},
		"negative reader": {Binary: "authz", Readers: -1},
		"negative time":   {Binary: "authz", Duration: -time.Second},
		"negative wait":   {Binary: "authz", FollowWait: -time.Second},
	} {
		if _, err := Replicas(ctx, t.TempDir(), opts); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A binary that never listens.
	_, err := Replicas(ctx, t.TempDir(), ReplicasOptions{Binary: script(t, "exit 3"), Ready: time.Second})
	if err == nil || !strings.Contains(err.Error(), "starting leader") {
		t.Fatalf("a server that exits: %v", err)
	}
}

func TestRelCheck(t *testing.T) {
	if got := string(relCheck("doc:a#viewer@user:u", "")); got != `{"resource":"doc:a","permission":"viewer","subject":"user:u"}` {
		t.Fatal(got)
	}
	want := `{"resource":"doc:a","permission":"viewer","subject":"user:u","consistency":{"mode":"at_least_as_fresh","token":"t"}}`
	if got := string(relCheck("doc:a#viewer@user:u", "t")); got != want {
		t.Fatal(got)
	}
}

func TestLagQuantiles(t *testing.T) {
	if q := lagQuantiles(nil); q != (LagQuantiles{}) {
		t.Fatal(q)
	}
	v := make([]float64, 100)
	for i := range v {
		v[i] = float64(100 - i)
	}
	if q := lagQuantiles(v); q.Samples != 100 || q.P50 != 51 || q.P99 != 100 || q.Max != 100 {
		t.Fatalf("%+v", q)
	}
}
