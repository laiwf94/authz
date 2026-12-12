package metrics

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// monitoringDir holds the dashboards and alert rules shipped for authz.
const monitoringDir = "../../../deploy/monitoring"

// goldenSet is names.golden, read for checking queries.
type goldenSet struct {
	families map[string]map[string]bool
	types    map[string]string
	stages   []string
}

func readGolden(t *testing.T) goldenSet {
	t.Helper()
	data, err := os.ReadFile(namesGolden)
	if err != nil {
		t.Fatal(err)
	}
	f, ty, st := goldenNames(t, data)
	return goldenSet{f, ty, st}
}

var (
	// metricRef is a metric name of one of the platform's namespaces, and
	// the selector braces that may follow it.
	metricRef = regexp.MustCompile(`\b((?:grantd|wicket|toolgate|mcpfake|authz)_[a-zA-Z0-9_]+)\b(\s*\(|\s*\{[^}]*\})?`)
	matcher   = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*("(?:[^"\\]|\\.)*")`)
	grouping  = regexp.MustCompile(`\b(?:by|without)\s*\(([^)]*)\)`)
	legendRef = regexp.MustCompile(`\{\{\s*\$?(?:labels\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}`)
)

// checkExpr checks one PromQL expression against the golden names: every
// metric it reads exists (a histogram through its _bucket, _count or _sum
// series), every label it matches or groups by is one of the metrics'
// labels, and every stage it selects is a stage, by name or by a pattern
// that matches at least one. It returns the labels the expression's
// metrics have, for checking legends and annotations.
func (g goldenSet) checkExpr(expr string) (map[string]bool, []error) {
	var errs []error
	labels := map[string]bool{}
	n := 0
	for _, m := range metricRef.FindAllStringSubmatch(expr, -1) {
		name, sel := m[1], strings.TrimSpace(m[2])
		if strings.HasPrefix(sel, "(") {
			continue // a function, not a metric
		}
		n++
		fam, ok := g.families[name]
		if !ok {
			for _, suf := range []string{"_bucket", "_count", "_sum"} {
				base, cut := strings.CutSuffix(name, suf)
				if cut && g.types[base] == "histogram" {
					fam, ok = g.families[base], true
					if suf != "_bucket" {
						fam = without(fam, "le")
					}
					break
				}
			}
		} else if g.types[name] == "histogram" {
			errs = append(errs, fmt.Errorf("%s is a histogram: read its _bucket, _count or _sum series", name))
		}
		if !ok {
			errs = append(errs, fmt.Errorf("unknown metric %s", name))
			continue
		}
		for l := range fam {
			labels[l] = true
		}
		for _, mm := range matcher.FindAllStringSubmatch(sel, -1) {
			label, op, quoted := mm[1], mm[2], mm[3]
			if !fam[label] {
				errs = append(errs, fmt.Errorf("%s has no label %s", name, label))
				continue
			}
			if label != "stage" {
				continue
			}
			v, err := strconv.Unquote(quoted)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: bad string %s", name, quoted))
				continue
			}
			switch op {
			case "=":
				if !slices.Contains(g.stages, v) {
					errs = append(errs, fmt.Errorf("%s selects stage %q, which is not a stage", name, v))
				}
			case "=~":
				re, err := regexp.Compile("^(?:" + v + ")$")
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: stage pattern %q: %v", name, v, err))
					continue
				}
				if !slices.ContainsFunc(g.stages, re.MatchString) {
					errs = append(errs, fmt.Errorf("%s: stage pattern %q matches no stage", name, v))
				}
			}
		}
	}
	if n == 0 {
		errs = append(errs, fmt.Errorf("reads no metric"))
	}
	for _, m := range grouping.FindAllStringSubmatch(expr, -1) {
		for _, l := range strings.Split(m[1], ",") {
			if l = strings.TrimSpace(l); l != "" && !labels[l] {
				errs = append(errs, fmt.Errorf("groups by %s, which none of its metrics has", l))
			}
		}
	}
	return labels, errs
}

func without(m map[string]bool, k string) map[string]bool {
	out := make(map[string]bool, len(m))
	for l := range m {
		if l != k {
			out[l] = true
		}
	}
	return out
}

// TestCheckExpr: the query checker catches what it is there to catch.
func TestCheckExpr(t *testing.T) {
	g := readGolden(t)
	for _, ok := range []string{
		`sum by (route) (rate(grantd_http_requests_total{code=~"5.."}[5m]))`,
		`histogram_quantile(0.99, sum by (le, stage) (rate(authz_stage_duration_seconds_bucket{stage=~"mcp\\..*"}[5m])))`,
		`sum(rate(authz_stage_duration_seconds_count{stage="authn.decide",outcome="error"}[5m])) > 0`,
		`sum(toolgate_approvals_pending) > 20`,
	} {
		if _, errs := g.checkExpr(ok); len(errs) > 0 {
			t.Errorf("%s: %v", ok, errs)
		}
	}
	for bad, want := range map[string]string{
		`rate(grantd_checks_total[5m])`:                                         "unknown metric grantd_checks_total",
		`rate(grantd_check_duration_seconds[5m])`:                               "is a histogram",
		`rate(wicket_logins_total{outcome="ok"}[5m])`:                           "has no label outcome",
		`sum by (tool) (rate(wicket_logins_total[5m]))`:                         "groups by tool",
		`rate(authz_stage_duration_seconds_count{stage="mcp.nope"}[5m])`:        "is not a stage",
		`rate(authz_stage_duration_seconds_count{stage=~"nope\\..*"}[5m])`:      "matches no stage",
		`rate(authz_stage_duration_seconds_count{stage=~"(mcp"}[5m])`:           "stage pattern",
		`sum by (le) (rate(authz_stage_duration_seconds_count{stage="a"}[5m]))`: "groups by le",
		`vector(1)`: "reads no metric",
	} {
		_, errs := g.checkExpr(bad)
		if !strings.Contains(fmt.Sprint(errs), want) {
			t.Errorf("%s: %v, want an error with %q", bad, errs, want)
		}
	}
}

type dashboard struct {
	UID, Title, Description string
	Templating              struct {
		List []struct{ Name, Type string }
	}
	Panels []struct {
		ID         int
		Type       string
		Title      string
		Datasource *struct{ Type, UID string }
		GridPos    struct{ H, W, X, Y int }
		Targets    []struct {
			RefID        string `json:"refId"`
			Expr         string
			LegendFormat string `json:"legendFormat"`
		}
	}
}

// TestMonitoring: the dashboards and alert rules under deploy/monitoring
// read only metrics, labels and stages the platform has (names.golden),
// cover sign-in, checks and MCP, and are well formed.
func TestMonitoring(t *testing.T) {
	g := readGolden(t)
	files, err := filepath.Glob(filepath.Join(monitoringDir, "dashboards", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 {
		t.Fatalf("dashboards %v, want sign-in, checks and MCP", files)
	}
	uids := map[string]bool{}
	read := map[string]bool{} // metric families the dashboards read
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var d dashboard
		dec := json.NewDecoder(strings.NewReader(string(data)))
		if err := dec.Decode(&d); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if d.UID == "" || d.Title == "" || d.Description == "" || uids[d.UID] {
			t.Errorf("%s: uid %q, title %q, a description, unique", f, d.UID, d.Title)
		}
		uids[d.UID] = true
		if len(d.Templating.List) != 1 || d.Templating.List[0].Name != "datasource" || d.Templating.List[0].Type != "datasource" {
			t.Errorf("%s: want one datasource variable, got %+v", f, d.Templating.List)
		}
		ids := map[int]bool{}
		queries := 0
		for _, p := range d.Panels {
			where := fmt.Sprintf("%s panel %d %q", filepath.Base(f), p.ID, p.Title)
			if ids[p.ID] || p.ID == 0 {
				t.Errorf("%s: missing or repeated id", where)
			}
			ids[p.ID] = true
			if p.GridPos.W < 1 || p.GridPos.X+p.GridPos.W > 24 || p.GridPos.H < 1 {
				t.Errorf("%s: grid position %+v outside the 24 columns", where, p.GridPos)
			}
			if p.Type == "row" {
				continue
			}
			if p.Datasource == nil || p.Datasource.UID != "${datasource}" || len(p.Targets) == 0 {
				t.Errorf("%s: want the datasource variable and at least one query", where)
			}
			for _, q := range p.Targets {
				queries++
				labels, errs := g.checkExpr(q.Expr)
				for _, e := range errs {
					t.Errorf("%s: %s: %v", where, q.Expr, e)
				}
				for _, m := range legendRef.FindAllStringSubmatch(q.LegendFormat, -1) {
					if !labels[m[1]] {
						t.Errorf("%s: legend %q names %s, which the query does not have", where, q.LegendFormat, m[1])
					}
				}
				for _, m := range metricRef.FindAllStringSubmatch(q.Expr, -1) {
					read[strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(m[1], "_bucket"), "_count"), "_sum")] = true
				}
			}
		}
		if queries < 10 {
			t.Errorf("%s: %d queries", f, queries)
		}
	}
	for _, uid := range []string{"authz-signin", "authz-checks", "authz-mcp"} {
		if !uids[uid] {
			t.Errorf("no dashboard %s", uid)
		}
	}
	if !read[StageMetric] {
		t.Error("no dashboard reads the stage timings")
	}

	alerts := readAlerts(t, filepath.Join(monitoringDir, "alerts.yml"))
	groups := map[string]int{}
	names := map[string]bool{}
	for _, a := range alerts {
		where := a.group + "/" + a.name
		groups[a.group]++
		if names[a.name] || !strings.HasPrefix(a.name, "Authz") {
			t.Errorf("%s: alert names start with Authz and are unique", where)
		}
		names[a.name] = true
		if !regexp.MustCompile(`^\d+[smh]$`).MatchString(a.forDur) {
			t.Errorf("%s: for %q", where, a.forDur)
		}
		if !slices.Contains([]string{"info", "warning", "critical"}, a.severity) {
			t.Errorf("%s: severity %q", where, a.severity)
		}
		if a.summary == "" || a.description == "" {
			t.Errorf("%s: needs a summary and a description", where)
		}
		labels, errs := g.checkExpr(a.expr)
		for _, e := range errs {
			t.Errorf("%s: %v", where, e)
		}
		for _, text := range []string{a.summary, a.description} {
			for _, m := range legendRef.FindAllStringSubmatch(text, -1) {
				if !labels[m[1]] || !regexp.MustCompile(`\bby\s*\([^)]*\b`+m[1]+`\b`).MatchString(a.expr) {
					t.Errorf("%s: the annotation names %s, which the expression does not keep", where, m[1])
				}
			}
		}
	}
	for _, grp := range []string{"authz-signin", "authz-checks", "authz-mcp", "authz-platform"} {
		if groups[grp] == 0 {
			t.Errorf("no alerts in group %s", grp)
		}
	}
}

type alertRule struct {
	group, name, expr, forDur, severity, summary, description string
}

// readAlerts reads a Prometheus rules file written in the plain subset of
// YAML deploy/monitoring/alerts.yml uses: groups with a name and rules,
// each rule an alert with a single-line or literal block (|) expr, for,
// a severity label and summary and description annotations. Anything else
// fails the test, so the file stays in what this reader understands.
func readAlerts(t *testing.T, path string) []alertRule {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	var out []alertRule
	group := ""
	indent := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		trim := strings.TrimSpace(l)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		key, val, _ := strings.Cut(strings.TrimPrefix(trim, "- "), ":")
		val = strings.TrimSpace(val)
		cur := func() *alertRule {
			if len(out) == 0 {
				t.Fatalf("%s:%d: %s before the first alert", path, i+1, key)
			}
			return &out[len(out)-1]
		}
		switch key {
		case "groups", "rules", "labels", "annotations":
		case "name":
			group = val
		case "alert":
			out = append(out, alertRule{group: group, name: val})
		case "expr":
			if val != "|" {
				cur().expr = val
				continue
			}
			ind := indent(l)
			var block []string
			for i+1 < len(lines) && (strings.TrimSpace(lines[i+1]) == "" || indent(lines[i+1]) > ind) {
				i++
				block = append(block, strings.TrimSpace(lines[i]))
			}
			cur().expr = strings.TrimSpace(strings.Join(block, "\n"))
		case "for":
			cur().forDur = val
		case "severity":
			cur().severity = val
		case "summary":
			cur().summary = val
		case "description":
			cur().description = val
		default:
			t.Fatalf("%s:%d: unexpected key %q", path, i+1, key)
		}
	}
	if len(out) < 10 {
		t.Fatalf("%s: %d alerts", path, len(out))
	}
	return out
}
