package metrics

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

// render writes a snapshot back in the exposition format, the way Write
// does, so a snapshot can be compared with Write byte for byte.
func render(fams []Family) string {
	var b strings.Builder
	for _, f := range fams {
		typ := map[Type]string{TypeCounter: "counter", TypeGauge: "gauge", TypeHistogram: "histogram"}[f.Type]
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.Name, escapeHelp(f.Help), f.Name, typ)
		for _, s := range f.Series {
			kv := make([]string, 0, 2*len(s.Labels))
			for _, l := range s.Labels {
				kv = append(kv, l.Name, l.Value)
			}
			labels := Labels(kv...)
			switch f.Type {
			case TypeCounter:
				fmt.Fprintf(&b, "%s %d\n", series(f.Name, labels), s.Count)
			case TypeGauge:
				fmt.Fprintf(&b, "%s %s\n", series(f.Name, labels), formatFloat(s.Value))
			case TypeHistogram:
				sep := ""
				if labels != "" {
					sep = ","
				}
				var cum uint64
				for i, bound := range f.Bounds {
					cum += s.Buckets[i]
					fmt.Fprintf(&b, "%s_bucket{%s%sle=\"%s\"} %d\n", f.Name, labels, sep, formatFloat(bound), cum)
				}
				cum += s.Buckets[len(f.Bounds)]
				fmt.Fprintf(&b, "%s_bucket{%s%sle=\"+Inf\"} %d\n", f.Name, labels, sep, cum)
				fmt.Fprintf(&b, "%s_sum%s %s\n", f.Name, braces(labels), formatFloat(s.Value))
				fmt.Fprintf(&b, "%s_count%s %d\n", f.Name, braces(labels), s.Count)
			}
		}
	}
	return b.String()
}

// TestSnapshotMatchesWrite reads every family the three tracks register,
// plus collectors, overflow and escaped label values, through Snapshot and
// checks that rendering it gives exactly Write's exposition.
func TestSnapshotMatchesWrite(t *testing.T) {
	r := New()
	registerTracks(r)
	r.LimitFamily("capped_total", 2)
	for _, v := range []string{"a", "b", "c", "d"} {
		r.Counter("capped_total", Labels("v", v), "Capped.").Inc()
	}
	r.Counter("escaped_total", Labels("path", `C:\dir "x"`+"\nnext", "bad", "\xff"), "Escapes.").Add(2)
	r.GaugeSeries("plain_gauge", "", "A gauge.").Set(-1.5)
	r.HistogramBuckets("custom_seconds", `op="x"`, "Custom.", []float64{0.5, 1}).Observe(2 * time.Second)

	var w strings.Builder
	if err := r.Write(&w); err != nil {
		t.Fatal(err)
	}
	snap := r.Snapshot()
	if got := render(snap); got != w.String() {
		t.Fatalf("snapshot renders differently from Write:\n--- snapshot\n%s\n--- write\n%s", got, w.String())
	}
	names := map[string]bool{}
	for _, f := range snap {
		if names[f.Name] {
			t.Errorf("family %s appears twice", f.Name)
		}
		names[f.Name] = true
	}
	esc := find(t, snap, "escaped_total")
	if want := []Label{{"path", `C:\dir "x"` + "\nnext"}, {"bad", "\uFFFD"}}; !slices.Equal(esc.Series[0].Labels, want) {
		t.Errorf("escaped labels = %q, want %q", esc.Series[0].Labels, want)
	}
	of := find(t, snap, OverflowMetric)
	if of.Type != TypeCounter || of.Series[0].Count != 2 || of.Series[0].Labels[0] != (Label{"metric", "capped_total"}) {
		t.Errorf("overflow family = %+v", of)
	}
	h := find(t, snap, "custom_seconds")
	if !slices.Equal(h.Bounds, []float64{0.5, 1}) || !slices.Equal(h.Series[0].Buckets, []uint64{0, 0, 1}) || h.Series[0].Value != 2 || h.Series[0].Count != 1 {
		t.Errorf("histogram = %+v", h)
	}
	if g := find(t, snap, "plain_gauge"); g.Type != TypeGauge || g.Series[0].Value != -1.5 || g.Series[0].Labels != nil {
		t.Errorf("gauge = %+v", g)
	}
}

// TestSnapshotGroupsFamilies checks that a family whose unlabelled and
// labelled series sort apart ("a" < "a_b" < "a{x}") is still one family.
func TestSnapshotGroupsFamilies(t *testing.T) {
	r := New()
	r.Counter("a", "", "A.").Inc()
	r.Counter("a_b", "", "AB.").Inc()
	r.Counter("a", `x="1"`, "A.").Add(2)
	r.Gauge("nan_gauge", "Not a number.", func() float64 { return math.NaN() })
	snap := r.Snapshot()
	if len(snap) != 3 {
		t.Fatalf("got %d families, want 3: %+v", len(snap), snap)
	}
	a := find(t, snap, "a")
	if len(a.Series) != 2 || a.Series[0].Count != 1 || a.Series[1].Count != 2 || a.Series[1].Labels[0] != (Label{"x", "1"}) {
		t.Errorf("family a = %+v", a)
	}
	if g := find(t, snap, "nan_gauge"); !math.IsNaN(g.Series[0].Value) {
		t.Errorf("nan gauge = %v", g.Series[0].Value)
	}
	if New().Snapshot() != nil {
		t.Error("an empty registry has families")
	}
}

func find(t *testing.T, fams []Family, name string) Family {
	t.Helper()
	for _, f := range fams {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("no family %s", name)
	return Family{}
}
