package metrics

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// namesGolden is every metric family the platform registers: its type, name
// and label names, then every stage of StageMetric. Dashboards and alert
// rules (deploy/monitoring) are written against it.
const namesGolden = "testdata/names.golden"

// registerPlatform adds to registerTracks' families the ones internal/platform
// registers: the stage timings of every stage in stages, the OTLP exporter's
// counters (internal/platform/telemetry, which imports this package, so its
// families are listed here and TestMetricNames holds them to its source),
// the event stream's (internal/platform/events, likewise) and
// the overflow counter, by overflowing a family.
func registerPlatform(r *Registry, stages []string) {
	for _, s := range stages {
		r.Stage(s).Observe(0, false)
	}
	r.Counter("authz_telemetry_spans_exported_total", "", "Spans an OTLP collector accepted.")
	r.Counter("authz_telemetry_spans_dropped_total", Labels("reason", "queue_full"), "Spans not exported.")
	r.Counter("authz_telemetry_metric_points_exported_total", "", "Metric data points an OTLP collector accepted.")
	r.Counter("authz_telemetry_metric_points_dropped_total", Labels("reason", "rejected"), "Metric data points not exported.")
	r.Counter("authz_telemetry_exports_total", Labels("signal", "traces", "result", "ok"), "OTLP export requests.")
	r.Counter("authz_telemetry_export_retries_total", Labels("signal", "traces"), "OTLP export retries.")
	r.Gauge("authz_telemetry_spans_queued", "Spans waiting to be exported.", func() float64 { return 0 })
	// internal/platform/events, which imports this package: the event
	// stream's delivery counters and its queues as an events.Monitor reads
	// them.
	r.Counter("authz_events_deliveries_total", Labels("subscription", "siem", "result", "delivered"), "Webhook deliveries by subscription and result.")
	r.Histogram("authz_events_delivery_duration_seconds", "", "Time each webhook delivery try took.").Observe(0)
	r.Counter("authz_events_monitor_failures_total", "", "Times the event monitor could not read the queues.")
	r.Gauge("authz_events_subscriptions", "Event subscriptions in the store.", func() float64 { return 1 })
	for _, n := range []string{"authz_events_pending", "authz_events_queued", "authz_events_dropped", "authz_events_dead_letters",
		"authz_events_lag_seconds", "authz_events_lag_bound_seconds", "authz_events_lag_exceeded"} {
		r.GaugeSeries(n, Labels("subscription", "siem"), "Per subscription.")
	}
	// internal/platform/replication, which imports this package: a
	// follower's lag behind its leader (Lag.Register).
	for _, n := range []string{"grantd_replication_lag_revisions", "grantd_replication_lag_seconds",
		"grantd_replication_applied_revision", "grantd_replication_leader_head_revision",
		"wicket_replication_lag_revisions", "wicket_replication_lag_seconds",
		"wicket_replication_applied_revision", "wicket_replication_leader_head_revision",
		"toolgate_replication_lag_revisions", "toolgate_replication_lag_seconds",
		"toolgate_replication_applied_revision", "toolgate_replication_leader_head_revision"} {
		r.Gauge(n, "A follower's lag.", func() float64 { return 0 })
	}
	r.LimitFamily("toolgate_rate_limited_total", 1)
	r.Counter("toolgate_rate_limited_total", `scope="overflowed"`, "Requests refused by a rate limit.")
}

// nameLines renders a registry's families as names.golden's lines: type,
// name and the sorted label names (le and overflow aside), one family a
// line in name order, then one line per stage.
func nameLines(r *Registry, stages []string) []byte {
	var lines []string
	for _, f := range r.Snapshot() {
		labels := map[string]bool{}
		for _, s := range f.Series {
			for _, l := range s.Labels {
				if l.Name != "overflow" {
					labels[l.Name] = true
				}
			}
		}
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		lines = append(lines, strings.TrimRight(fmt.Sprintf("%s %s %s", f.Name, typeName(f.Type), strings.Join(keys, " ")), " "))
	}
	slices.Sort(lines)
	var b bytes.Buffer
	b.WriteString("# Every metric family the platform registers: name, type and label names\n" +
		"# (le and overflow aside), then every stage of " + StageMetric + ".\n" +
		"# go test ./internal/platform/metrics -run TestMetricNames -update rewrites it.\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	for _, s := range stages {
		b.WriteString("stage " + s + "\n")
	}
	return b.Bytes()
}

func typeName(t Type) string {
	switch t {
	case TypeCounter:
		return "counter"
	case TypeGauge:
		return "gauge"
	}
	return "histogram"
}

// goldenNames parses names.golden into family -> label names (with le for
// a histogram), family -> type, and the stages.
func goldenNames(t testing.TB, data []byte) (families map[string]map[string]bool, types map[string]string, stages []string) {
	t.Helper()
	families, types = map[string]map[string]bool{}, map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if f[0] == "stage" {
			stages = append(stages, f[1])
			continue
		}
		if len(f) < 2 {
			t.Fatalf("%s: malformed line %q", namesGolden, l)
		}
		labels := map[string]bool{}
		for _, n := range f[2:] {
			labels[n] = true
		}
		if f[1] == "histogram" {
			labels["le"] = true
		}
		families[f[0]], types[f[0]] = labels, f[1]
	}
	return families, types, stages
}

// TestMetricNames is the golden test of the platform's metric names: the
// families registerTracks and registerPlatform give, with their types and
// label names, and the stages, must be testdata/names.golden; and a scan of
// every source file of internal/ and cmd/ must find only names, label names
// and stages it lists, and every one of them. A stage is named by a string
// literal at its one call of Registry.Stage, so the set of stages, and with
// it StageMetric's series, is fixed in the code.
func TestMetricNames(t *testing.T) {
	src := scanSources(t, "../..", "../../../cmd")
	stages := make([]string, 0, len(src.stages))
	for s := range src.stages {
		stages = append(stages, s)
	}
	slices.Sort(stages)

	r := New()
	registerTracks(r)
	registerPlatform(r, stages)
	got := nameLines(r, stages)
	if *update {
		if err := os.WriteFile(namesGolden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(namesGolden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is out of date (go test -run TestMetricNames -update rewrites it); got:\n%s", namesGolden, got)
	}
	families, _, goldenStages := goldenNames(t, want)
	if len(goldenStages) < 10 {
		t.Errorf("%s has %d stages, want the authn, authz and mcp ones", namesGolden, len(goldenStages))
	}
	if 2*len(goldenStages) > StageLimit {
		t.Errorf("%d stages need %d series, over StageLimit (%d)", len(goldenStages), 2*len(goldenStages), StageLimit)
	}

	for n, where := range src.names {
		if _, ok := families[n]; !ok {
			t.Errorf("%s registers %s, which %s lacks: add it to registerTracks or registerPlatform", where, n, namesGolden)
		}
	}
	for _, u := range src.labels {
		f, ok := families[u.name]
		if !ok {
			continue // reported above
		}
		for _, l := range u.keys {
			if !f[l] {
				t.Errorf("%s labels %s with %q, which %s does not list for it", u.where, u.name, l, namesGolden)
			}
		}
	}
	for f := range families {
		if !src.covers(f) {
			t.Errorf("%s has %s, which nothing in internal/ or cmd/ registers any more", namesGolden, f)
		}
	}
	for _, bad := range src.dynamicStages {
		t.Errorf("%s names a stage with an expression; stage names must be string literals", bad)
	}
}

// sourceScan is what scanSources found.
type sourceScan struct {
	names         map[string]string // full metric name -> where
	suffixes      map[string]bool   // names built from a prefix this scan could not resolve
	prefixes      []string          // httpx.Server Prefix values
	labels        []labelUse
	stages        map[string]string
	dynamicStages []string
}

type labelUse struct {
	name, where string
	keys        []string
}

// covers reports whether the sources register family f: by name, through
// an httpx Prefix, or by a suffix appended to a prefix the scan could not
// resolve, or as a family the registry itself registers.
func (s *sourceScan) covers(f string) bool {
	if _, ok := s.names[f]; ok || f == StageMetric || f == OverflowMetric {
		return true
	}
	for suf := range s.suffixes {
		if strings.HasSuffix(f, suf) {
			return true
		}
	}
	return false
}

var labelKey = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)=`)

// metricMethods are the calls whose first argument names a metric and
// whose second, where it has one, is its label set: the Registry's, and the
// tracks' own counting helpers.
var metricMethods = map[string]bool{"Counter": true, "Histogram": true, "HistogramBuckets": true,
	"Gauge": true, "GaugeSeries": true, "count": true}

func scanSources(t *testing.T, trees ...string) *sourceScan {
	t.Helper()
	s := &sourceScan{names: map[string]string{}, suffixes: map[string]bool{}, stages: map[string]string{}}
	fset := token.NewFileSet()
	for _, tree := range trees {
		err := filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			s.scanFile(fset, f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(s.names) < 60 || len(s.stages) < 10 || len(s.labels) < 30 || len(s.prefixes) < 2 {
		t.Fatalf("source scan found too little: %d names, %d stages, %d label sets, %d prefixes",
			len(s.names), len(s.stages), len(s.labels), len(s.prefixes))
	}
	for suf := range s.suffixes {
		if !strings.HasPrefix(suf, "_") {
			continue // a prefix of the same file, such as telemetry's
		}
		for _, p := range s.prefixes {
			s.names[p+suf] = "Prefix " + p
		}
	}
	return s
}

func (s *sourceScan) scanFile(fset *token.FileSet, f *ast.File) {
	consts := fileConsts(f)
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok && id.Name == "Prefix" {
				if v, ok := stringLit(n.Value); ok {
					s.prefixes = append(s.prefixes, v)
				}
			}
		case *ast.CompositeLit:
			if isGaugeFamily(n.Type) {
				addFamily(fset, n, s.names)
			} else if at, ok := n.Type.(*ast.ArrayType); ok && isGaugeFamily(at.Elt) {
				for _, el := range n.Elts {
					if cl, ok := el.(*ast.CompositeLit); ok {
						addFamily(fset, cl, s.names)
					}
				}
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			where := fset.Position(n.Pos()).String()
			if sel.Sel.Name == "Stage" && len(n.Args) == 1 {
				if v, ok := stringLit(n.Args[0]); ok {
					s.stages[v] = where
				} else {
					s.dynamicStages = append(s.dynamicStages, where)
				}
				return true
			}
			if !metricMethods[sel.Sel.Name] || len(n.Args) < 2 {
				return true
			}
			name, ok := constString(n.Args[0], consts)
			if !ok {
				if be, isAdd := n.Args[0].(*ast.BinaryExpr); isAdd && be.Op == token.ADD {
					if suf, ok := stringLit(be.Y); ok {
						s.suffixes[suf] = true
					}
				}
				return true
			}
			s.names[name] = where
			if sel.Sel.Name == "Gauge" || len(n.Args) < 3 {
				return true // a Gauge's second argument is its help
			}
			if keys, ok := labelKeys(n.Args[1]); ok {
				s.labels = append(s.labels, labelUse{name: name, where: where, keys: keys})
			}
		}
		return true
	})
}

// fileConsts returns the string constants a file declares with literal
// values, at any level.
func fileConsts(f *ast.File) map[string]string {
	out := map[string]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		gd, ok := n.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			return true
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, id := range vs.Names {
				if i < len(vs.Values) {
					if v, ok := stringLit(vs.Values[i]); ok {
						out[id.Name] = v
					}
				}
			}
		}
		return true
	})
	return out
}

// constString evaluates a string literal, a constant of the file, or a sum
// of them.
func constString(e ast.Expr, consts map[string]string) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		return stringLit(e)
	case *ast.Ident:
		v, ok := consts[e.Name]
		return v, ok
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		x, ok := constString(e.X, consts)
		if !ok {
			return "", false
		}
		y, ok := constString(e.Y, consts)
		return x + y, ok
	case *ast.ParenExpr:
		return constString(e.X, consts)
	}
	return "", false
}

// labelKeys returns the label names of a label set argument written as a
// literal (`a="x",b="y"`), a concatenation with literal names, a
// fmt.Sprintf with a literal format, or Labels with literal names. ok is
// false for anything else, which the test cannot read.
func labelKeys(e ast.Expr) ([]string, bool) {
	var text strings.Builder
	var walk func(ast.Expr) bool
	walk = func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.BasicLit:
			v, ok := stringLit(e)
			// A value between quotes becomes a placeholder, so only names
			// are followed by '='.
			text.WriteString(v)
			return ok
		case *ast.BinaryExpr:
			if e.Op != token.ADD {
				return false
			}
			ok := walk(e.X)
			text.WriteString("v")
			return walk(e.Y) && ok
		case *ast.Ident:
			text.WriteString("v")
			return true
		case *ast.CallExpr:
			name := ""
			switch fn := e.Fun.(type) {
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			case *ast.Ident:
				name = fn.Name
			}
			switch {
			case name == "Sprintf" && len(e.Args) > 0:
				v, ok := stringLit(e.Args[0])
				text.WriteString(v)
				return ok
			case name == "Labels":
				for i := 0; i < len(e.Args); i += 2 {
					k, ok := stringLit(e.Args[i])
					if !ok {
						return false
					}
					text.WriteString(k + `="v",`)
				}
				return true
			}
			text.WriteString("v")
			return true
		}
		return false
	}
	if !walk(e) {
		return nil, false
	}
	var keys []string
	for _, m := range labelKey.FindAllStringSubmatch(stripQuoted(text.String()), -1) {
		keys = append(keys, m[1])
	}
	return keys, true
}

// stripQuoted removes the contents of double-quoted label values, so a value
// holding '=' is not read as a name.
func stripQuoted(s string) string {
	var b strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			in = !in
			b.WriteByte(c)
			continue
		}
		if !in {
			b.WriteByte(c)
		}
	}
	return b.String()
}
