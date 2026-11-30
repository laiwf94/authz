package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const manifest = "../../report/testdata/run/run.json"

func runReport(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// The report is written, -check passes on it, and fails once a chart or
// the report changes or goes missing.
func TestWriteAndCheck(t *testing.T) {
	dir := t.TempDir()
	md, charts := filepath.Join(dir, "BENCHMARKS.md"), filepath.Join(dir, "bench", "charts")
	args := []string{"-run", manifest, "-o", md, "-charts", charts}
	if code, stdout, stderr := runReport(args...); code != 0 || !strings.Contains(stdout, "and 8 charts in") {
		t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
	}
	b, err := os.ReadFile(md)
	if err != nil || !bytes.Contains(b, []byte("](bench/charts/check-latency.svg)")) {
		t.Fatalf("report: %v\n%s", err, b)
	}
	golden, _ := os.ReadFile("../../report/testdata/golden/charts/check-latency.svg")
	if got, _ := os.ReadFile(filepath.Join(charts, "check-latency.svg")); !bytes.Equal(got, golden) {
		t.Error("the chart is not the golden one")
	}
	check := append(args, "-check")
	if code, stdout, stderr := runReport(check...); code != 0 || stdout != "9 files match "+manifest+"\n" {
		t.Fatalf("check: exit %d\n%s%s", code, stdout, stderr)
	}
	os.WriteFile(md, append(b, "edited by hand\n"...), 0o644)
	os.Remove(filepath.Join(charts, "images.svg"))
	code, _, stderr := runReport(check...)
	if code != 1 || !strings.Contains(stderr, "BENCHMARKS.md is not what") || !strings.Contains(stderr, "images.svg is not what") ||
		!strings.Contains(stderr, "2 of 9 files out of date") {
		t.Fatalf("check of an edited report: exit %d\n%s", code, stderr)
	}
}

func TestErrors(t *testing.T) {
	dir := t.TempDir()
	if code, _, _ := runReport("-h"); code != 0 {
		t.Errorf("-h exit %d", code)
	}
	if code, _, _ := runReport("-nope"); code != 2 {
		t.Errorf("bad flag exit %d", code)
	}
	if code, _, stderr := runReport("-run", manifest, "extra"); code != 2 || !strings.Contains(stderr, "unexpected arguments") {
		t.Errorf("extra argument exit %d %s", code, stderr)
	}
	if code, _, stderr := runReport("-run", filepath.Join(dir, "none.json")); code != 1 || !strings.Contains(stderr, "none.json") {
		t.Errorf("missing manifest exit %d %s", code, stderr)
	}
	// The charts cannot be linked from the report: one path is absolute
	// and the other relative.
	if code, _, stderr := runReport("-run", manifest, "-o", filepath.Join(dir, "B.md"), "-charts", "charts"); code != 1 || !strings.Contains(stderr, "relative") {
		t.Errorf("unrelated paths exit %d %s", code, stderr)
	}
	// The chart directory cannot be made: a file is in the way.
	blocker := filepath.Join(dir, "file")
	os.WriteFile(blocker, nil, 0o644)
	if code, _, _ := runReport("-run", manifest, "-o", filepath.Join(dir, "B.md"), "-charts", filepath.Join(blocker, "charts")); code != 1 {
		t.Errorf("unmakeable chart directory exit %d", code)
	}
	// The report cannot be written: its directory does not exist.
	if code, _, _ := runReport("-run", manifest, "-o", filepath.Join(dir, "no", "B.md"), "-charts", filepath.Join(dir, "c")); code != 1 {
		t.Errorf("unwritable report exit %d", code)
	}
}
