package gate

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The serve source's programs are this test binary under the names
// authz, authzdata and authzbench, copied by a fake go command.
func TestMain(m *testing.M) {
	if os.Getenv("GATE_FAKE") == "1" {
		os.Exit(fake(filepath.Base(os.Args[0]), os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fake(name string, args []string) int {
	switch name {
	case "authz":
		if len(args) != 1 || args[0] != "serve" || os.Getenv("GRANTD_API_KEYS") != serveKey || os.Getenv("AUTHZ_LEAK") != "" {
			fmt.Fprintln(os.Stderr, "fake authz: bad arguments or environment", args)
			return 2
		}
		if os.Getenv("GATE_FAKE_SERVE") == "exit" {
			fmt.Fprintln(os.Stderr, "fake authz: cannot start")
			return 1
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		srv := &http.Server{Addr: os.Getenv("GRANTD_ADDR"), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/readyz" {
				http.NotFound(w, r)
			}
		})}
		go srv.ListenAndServe()
		<-sig
		return 0
	case "authzdata":
		switch args[0] {
		case "manifest":
			if os.Getenv("GATE_FAKE_MANIFEST") == "empty" {
				fmt.Println(`{}`)
				return 0
			}
			fmt.Println(`{"authzbench_flags":["-resources","10"]}`)
			return 0
		case "load":
			fs := flag.NewFlagSet("load", flag.ContinueOnError)
			api := fs.String("api", "", "")
			fs.String("size", "", "")
			fs.Bool("schema", false, "")
			if err := fs.Parse(args[1:]); err != nil || os.Getenv("AUTHZBENCH_API_KEY") != serveKey {
				return 2
			}
			resp, err := http.Get(*api + "/readyz")
			if err != nil || resp.StatusCode != 200 {
				fmt.Fprintln(os.Stderr, "fake authzdata: serve is not up")
				return 1
			}
			return 0
		}
	case "authzbench":
		fs := flag.NewFlagSet("authzbench", flag.ContinueOnError)
		out := fs.String("out", "", "")
		label := fs.String("label", "", "")
		for _, f := range []string{"api", "mix", "rate", "workers", "duration", "max-error-rate", "warmup", "zipf", "resources"} {
			fs.String(f, "", "")
		}
		if err := fs.Parse(args); err != nil || fs.Lookup("resources").Value.String() != "10" || fs.Lookup("zipf").Value.String() != "1.1" {
			fmt.Fprintln(os.Stderr, "fake authzbench: bad arguments", args)
			return 2
		}
		p50 := 1e6
		if *label == "head" {
			p50 = 3e6
		}
		pass := os.Getenv("GATE_FAKE_BENCH") != "fail"
		rep := map[string]any{"pass": pass, "unsent": 3, "ops": []map[string]any{{"name": "check",
			"latency": map[string]any{"p50_ns": p50, "p90_ns": 2e6, "p99_ns": 4e6, "p999_ns": 8e6, "mean_ns": 1.5e6}}}}
		b, _ := json.Marshal(rep)
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			return 1
		}
		return 0
	case "authzdisk":
		return fakeDisk(args)
	}
	fmt.Fprintln(os.Stderr, "fake: unknown program", name)
	return 2
}

// fakeGo installs a go command that "builds" any package by copying this
// test binary to the output path.
func fakeGo(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "go")
	body := "#!/bin/sh\n[ \"$1\" = build ] || { echo \"fake go: $*\" >&2; exit 1; }\n[ -n \"$GATE_FAKE_BUILD_FAIL\" ] && { echo broken >&2; exit 1; }\ncp \"" + self + "\" \"$3\"\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	old := GoCmd
	GoCmd = script
	t.Cleanup(func() { GoCmd = old })
	t.Setenv("GATE_FAKE", "1")
}

// modTree is an empty tree with a go.mod, for the fake go command.
func modTree(t *testing.T) string {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func serveFile() *File {
	f := testFile(&Metric{Name: "serve/check p50", Source: "serve", Op: "check", Stat: "p50", Floor: 0.1},
		&Metric{Name: "serve/check p99", Source: "serve", Op: "check", Stat: "p99", Floor: 0.25},
		&Metric{Name: "serve/lookup p99", Source: "serve", Op: "lookup", Stat: "p99", Floor: 0.25})
	f.Settings.Rounds = 5
	f.Settings.Serve = ServeSettings{Size: "1k", Mix: "check=1", Rate: 10, Workers: 2, Warmup: "1s", Duration: "1s", Zipf: "1.1"}
	return f
}

func TestServeSource(t *testing.T) {
	fakeGo(t)
	t.Setenv("AUTHZ_LEAK", "must not reach serve")
	ctx := context.Background()
	work := t.TempDir()
	tools, err := BuildTools(ctx, t.TempDir(), filepath.Join(work, "tools"))
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	opts := Options{Work: work, Tools: tools, Log: &log}
	f := serveFile()
	base, head, err := Compare(ctx, f, modTree(t), modTree(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(base["serve/check p50"]) != 5 || head["serve/check p50"][0] != 3e6 || base["serve/check p99"][0] != 4e6 {
		t.Fatalf("base %v head %v", base, head)
	}
	if _, ok := head["serve/lookup p99"]; ok {
		t.Fatal("an operation the run did not have was measured")
	}
	res := f.Evaluate(base, head)
	if res[0].Verdict != Regression || res[1].Verdict != Pass || res[2].Verdict != Missing {
		t.Fatalf("verdicts %v %v %v", res[0].Verdict, res[1].Verdict, res[2].Verdict)
	}
	if !strings.Contains(log.String(), "head run 5: 2 metrics") {
		t.Fatalf("log %q", log.String())
	}
	// Runs alternate: base first, then head first.
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if !strings.HasPrefix(lines[0], "base run 1") || !strings.HasPrefix(lines[2], "head run 2") || !strings.HasPrefix(lines[3], "base run 2") {
		t.Fatalf("order %q", lines[:4])
	}

	for name, env := range map[string][2]string{
		"bench did not pass": {"GATE_FAKE_BENCH", "fail"},
		"serve exits":        {"GATE_FAKE_SERVE", "exit"},
		"no flags":           {"GATE_FAKE_MANIFEST", "empty"},
		"build fails":        {"GATE_FAKE_BUILD_FAIL", "1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(env[0], env[1])
			if _, err := Measure(ctx, serveFile(), modTree(t), Options{Work: t.TempDir(), Tools: tools}); err == nil {
				t.Fatal("no error")
			}
		})
	}
	if _, _, err := Compare(ctx, f, "x", "x/", opts); err == nil {
		t.Fatal("the same tree twice")
	}
	if _, err := Measure(ctx, f, t.TempDir(), opts); err == nil || !strings.Contains(err.Error(), "not a module root") {
		t.Fatalf("a tree without go.mod: %v", err)
	}
}

func TestWaitReady(t *testing.T) {
	old := readyTimeout
	readyTimeout = 100 * time.Millisecond
	defer func() { readyTimeout = old }()
	addr, err := freeAddr()
	if err != nil {
		t.Fatal(err)
	}
	if err := waitReady(context.Background(), "http://"+addr+"/readyz", nil, nil); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("nothing listening: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitReady(ctx, "http://"+addr+"/readyz", nil, nil); err != context.Canceled {
		t.Fatalf("cancelled: %v", err)
	}
	if _, err := readBenchResult(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Fatal("missing result")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte("{"), 0o644)
	if _, err := readBenchResult(bad); err == nil {
		t.Fatal("bad result")
	}
}

// writeModule writes a module with one benchmark package whose work per
// operation is n loop iterations, and one benchmark that allocates.
func writeModule(t *testing.T, n int, extra string) string {
	t.Helper()
	dir := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/m\n\ngo 1.24\n"), 0o644))
	must(os.MkdirAll(filepath.Join(dir, "p"), 0o755))
	src := fmt.Sprintf(`package p

import "testing"

var sink int
var keep []byte

func work(n int) {
	for i := range n {
		sink += i * i
	}
}

func BenchmarkWork(b *testing.B) {
	b.Run("sub", func(b *testing.B) {
		for b.Loop() {
			work(%d)
		}
	})
}

func BenchmarkAlloc(b *testing.B) {
	for b.Loop() {
		keep = make([]byte, 64)
	}
}
%s`, n, extra)
	must(os.WriteFile(filepath.Join(dir, "p", "p_test.go"), []byte(src), 0o644))
	return dir
}

func moduleFile() *File {
	f := testFile(
		// A wide floor: these runs share the machine with the rest of the
		// test suite, and only a tenfold slowdown must be caught.
		&Metric{Name: "work ns/op", Source: "go", Package: "p", Bench: "BenchmarkWork/sub", Stat: "ns/op", Floor: 0.5},
		&Metric{Name: "work allocs/op", Source: "go", Package: "p", Bench: "BenchmarkWork/sub", Stat: "allocs/op", Slack: 0.5},
		&Metric{Name: "alloc B/op", Source: "go", Package: "p", Bench: "BenchmarkAlloc", Stat: "B/op", Floor: 0.02, Slack: 16},
		&Metric{Name: "other ns/op", Source: "go", Package: "q", Bench: "BenchmarkOther", Stat: "ns/op", Floor: 0.05})
	f.Settings.Runs, f.Settings.Rounds, f.Settings.BenchTime = 5, 5, "2000x"
	return f
}

// A real go test binary: a head that does ten times the work per
// operation is caught, the same code passes, and a package the base does
// not have is new.
func TestGoSource(t *testing.T) {
	if testing.Short() {
		t.Skip("builds test binaries")
	}
	ctx := context.Background()
	base := writeModule(t, 2000, "")
	f := moduleFile()
	s, err := Measure(ctx, f, base, Options{Work: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if len(s["work ns/op"]) != 5 || s["alloc B/op"][0] != 64 || s["work allocs/op"][0] != 0 {
		t.Fatalf("samples %v", s)
	}
	if _, ok := s["other ns/op"]; ok {
		t.Fatal("a package that does not exist was measured")
	}

	slow := writeModule(t, 20000, "")
	if err := os.MkdirAll(filepath.Join(slow, "q"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(slow, "q", "q_test.go"), []byte("package q\n\nimport \"testing\"\n\nfunc BenchmarkOther(b *testing.B) {\n\tfor b.Loop() {\n\t}\n}\n"), 0o644)
	b, h, err := Compare(ctx, f, base, slow, Options{Work: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Verdict{}
	for _, r := range f.Evaluate(b, h) {
		got[r.Name] = r.Verdict
	}
	if got["work ns/op"] != Regression || got["work allocs/op"] != Pass || got["alloc B/op"] != Pass || got["other ns/op"] != New {
		t.Fatalf("verdicts %v\nbase %v\nhead %v", got, b, h)
	}

	same := writeModule(t, 2000, "")
	b, h, err = Compare(ctx, f, base, same, Options{Work: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Evaluate(b, h) {
		if r.Failed() && r.Name != "other ns/op" {
			t.Errorf("same code: %s %s (%s)", r.Name, r.Verdict, r.Detail)
		}
	}

	broken := writeModule(t, 2000, "func BenchmarkBroken(b *testing.B) { undefined() }\n")
	if _, err := Measure(ctx, f, broken, Options{Work: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "undefined") {
		t.Fatalf("a package that does not build: %v", err)
	}
	failing := writeModule(t, 2000, "func init() { if sink == 0 { panic(\"boom\") } }\n")
	if _, err := Measure(ctx, f, failing, Options{Work: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("a binary that fails: %v", err)
	}
	if _, _, err := Compare(ctx, f, broken, same, Options{Work: t.TempDir()}); err == nil {
		t.Fatal("a base that does not build")
	}
	if _, _, err := Compare(ctx, f, base, broken, Options{Work: t.TempDir()}); err == nil {
		t.Fatal("a head that does not build")
	}
}
