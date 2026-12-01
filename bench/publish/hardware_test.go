package publish

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeRoot writes the files Detect reads under a temporary root.
func fakeRoot(t *testing.T, v2 bool) string {
	root := t.TempDir()
	files := map[string]string{
		"proc/cpuinfo":              "processor\t: 0\nvendor_id\t: x\nmodel name\t: Intel(R) Xeon(R)   CPU @ 2.10GHz\n\nprocessor\t: 1\nmodel name\t: other\n",
		"proc/meminfo":              "MemTotal:       16384256 kB\nMemFree: 1 kB\n",
		"etc/os-release":            "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\n",
		"proc/sys/kernel/osrelease": "6.8.0-1017-azure\n",
	}
	if v2 {
		files["sys/fs/cgroup/cgroup.controllers"] = "cpu memory\n"
	}
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestDetect(t *testing.T) {
	x := &fake{t: t, out: map[string]string{"docker": "29.9.3\n", "go": "go1.27.4\n"}}
	h, err := Detect(context.Background(), x, fakeRoot(t, true), "GitHub ubuntu-latest")
	if err != nil {
		t.Fatal(err)
	}
	if h.Machine != "GitHub ubuntu-latest" || h.CPU != "Intel(R) Xeon(R) CPU @ 2.10GHz" || h.VCPUs != runtime.NumCPU() ||
		h.Memory != "16 GB" || h.OS != "Ubuntu 24.04.3 LTS" || h.Kernel != "6.8.0-1017-azure" || h.Cgroup != "v2" ||
		h.Docker != "29.9.3" || h.Go != "go1.27.4" {
		t.Errorf("hardware: %+v", h)
	}
	if h, err := Detect(context.Background(), x, fakeRoot(t, false), "m"); err != nil || h.Cgroup != "v1" {
		t.Errorf("without cgroup.controllers: %+v, %v", h, err)
	}

	for _, missing := range []string{"proc/cpuinfo", "proc/meminfo", "etc/os-release", "proc/sys/kernel/osrelease"} {
		root := fakeRoot(t, true)
		os.Remove(filepath.Join(root, missing))
		if _, err := Detect(context.Background(), x, root, "m"); err == nil {
			t.Errorf("without %s: no error", missing)
		}
	}
	root := fakeRoot(t, true)
	os.WriteFile(filepath.Join(root, "proc/meminfo"), []byte("MemTotal: lots\n"), 0o644)
	if _, err := Detect(context.Background(), x, root, "m"); err == nil || !strings.Contains(err.Error(), "MemTotal") {
		t.Errorf("bad MemTotal: %v", err)
	}
	os.WriteFile(filepath.Join(root, "proc/meminfo"), []byte("MemFree: 1 kB\n"), 0o644)
	if _, err := Detect(context.Background(), x, root, "m"); err == nil || !strings.Contains(err.Error(), "no MemTotal") {
		t.Errorf("no MemTotal: %v", err)
	}
	os.WriteFile(filepath.Join(root, "proc/meminfo"), []byte("MemTotal: 1 kB\n"), 0o644)
	os.WriteFile(filepath.Join(root, "proc/cpuinfo"), []byte("processor: 0\n"), 0o644)
	if _, err := Detect(context.Background(), x, root, "m"); err == nil {
		t.Error("no model name: no error")
	}
	os.WriteFile(filepath.Join(root, "proc/cpuinfo"), []byte("model name: x\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("NAME=x\n"), 0o644)
	if _, err := Detect(context.Background(), x, root, "m"); err == nil {
		t.Error("no PRETTY_NAME: no error")
	}
	os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("PRETTY_NAME=x\n"), 0o644)
	os.WriteFile(filepath.Join(root, "proc/cpuinfo"), bytes.Repeat([]byte("x"), 128*1024), 0o644)
	if _, err := Detect(context.Background(), x, root, "m"); err == nil {
		t.Error("an unreadable cpuinfo line: no error")
	}
	os.WriteFile(filepath.Join(root, "proc/cpuinfo"), []byte("model name: x\n"), 0o644)

	if _, err := Detect(context.Background(), &fake{t: t, out: map[string]string{"go": "go1\n"}}, root, "m"); err == nil ||
		!strings.Contains(err.Error(), "docker version") {
		t.Errorf("no docker: %v", err)
	}
	if _, err := Detect(context.Background(), &fake{t: t, out: map[string]string{"docker": "1\n"}}, root, "m"); err == nil ||
		!strings.Contains(err.Error(), "go env") {
		t.Errorf("no go: %v", err)
	}
}

// gitFake answers git rev-parse and git status.
type gitFake struct {
	fake
	status    string
	failParse bool
	failState bool
}

func (g *gitFake) Output(ctx context.Context, c Cmd) ([]byte, error) {
	switch {
	case c.Args[1] == "rev-parse" && !g.failParse:
		return []byte("0123456789ab\n"), nil
	case c.Args[1] == "status" && !g.failState:
		return []byte(g.status), nil
	}
	return g.fake.Output(ctx, c)
}

func TestCommit(t *testing.T) {
	for _, tc := range []struct {
		g    *gitFake
		want string
	}{
		{&gitFake{}, "0123456789ab"},
		{&gitFake{status: " M bench/publish.json\n"}, "0123456789ab-dirty"},
		{&gitFake{failParse: true}, "git rev-parse"},
		{&gitFake{failState: true}, "git status"},
	} {
		tc.g.t = t
		got, err := Commit(context.Background(), tc.g)
		if err != nil {
			got = err.Error()
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("Commit = %q, want %q", got, tc.want)
		}
	}
}

func TestOS(t *testing.T) {
	var out bytes.Buffer
	x := OS{Dir: t.TempDir(), Stdout: &out, Stderr: &out}
	ctx := context.Background()
	if code, err := x.Run(ctx, Cmd{Args: []string{"sh", "-c", `echo "$A $(pwd)"; exit 3`}, Env: []string{"A=hello"}}); err != nil || code != 3 {
		t.Errorf("Run = %d, %v; want 3", code, err)
	}
	if !strings.HasPrefix(out.String(), "hello "+x.Dir) {
		t.Errorf("output %q: the environment or directory was not set", out.String())
	}
	if code, err := x.Run(ctx, Cmd{Args: []string{"true"}}); err != nil || code != 0 {
		t.Errorf("Run true = %d, %v", code, err)
	}
	if _, err := x.Run(ctx, Cmd{Args: []string{"/no/such/command"}}); err == nil {
		t.Error("a missing command: no error")
	}
	if _, err := x.Start(ctx, Cmd{Args: []string{"/no/such/command"}}); err == nil {
		t.Error("starting a missing command: no error")
	}
	p, err := x.Start(ctx, Cmd{Args: []string{"sh", "-c", "exit 4"}})
	if err != nil {
		t.Fatal(err)
	}
	if code, err := p.Wait(); err != nil || code != 4 {
		t.Errorf("Wait = %d, %v; want 4", code, err)
	}
	b, err := x.Output(ctx, Cmd{Args: []string{"echo", "out"}})
	if err != nil || string(b) != "out\n" {
		t.Errorf("Output = %q, %v", b, err)
	}
	if _, err := x.Output(ctx, Cmd{Args: []string{"false"}}); err == nil {
		t.Error("Output of a failing command: no error")
	}

	// A cancelled command gets SIGTERM, which a product's start command
	// can trap to stop cleanly; one killed by a signal is an error.
	ctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	out.Reset()
	code, err := x.Run(ctx, Cmd{Args: []string{"sh", "-c", `trap 'echo term; exit 7' TERM; while :; do sleep 0.05; done`}})
	if err != nil || code != 7 || !strings.Contains(out.String(), "term") {
		t.Errorf("cancelled: %d, %v, %q; want 7 after SIGTERM", code, err, out.String())
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if _, err := x.Run(ctx2, Cmd{Args: []string{"sleep", "5"}}); err == nil {
		t.Error("a command killed by SIGTERM: no error")
	}
}
