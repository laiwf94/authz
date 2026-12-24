package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/release"
)

// commitTime is the fixture's commit time, which every archive entry and
// bill of materials must carry.
const commitTime = 1766538123 // 2025-12-24T01:02:03Z

// fixture writes a small main module, commits it and returns its root. The
// program prints the stamped version and, when built with them, the
// embedded stamp files, so a test can make two trees build differently.
func fixture(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	dir := t.TempDir()
	goVersion := strings.TrimPrefix(runtime.Version(), "go")
	files := map[string]string{
		"go.mod":    "module example.com/hello\n\ngo " + goVersion + "\n",
		"LICENSE":   "MIT License\n",
		"README.md": "# hello\n",
		"cmd/hello/main.go": `package main

import (
	"embed"
	"os"
)

var version string

//go:embed stamp
var stamps embed.FS

func main() {
	os.Stdout.WriteString("hello " + version + "\n")
	entries, _ := stamps.ReadDir("stamp")
	for _, e := range entries {
		os.Stdout.WriteString(e.Name() + "\n")
	}
}
`,
		"cmd/hello/stamp/0.txt": "tracked\n",
	}
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitRun(t, dir, "init", "-q")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "fixture")
	return dir
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	date := time.Unix(commitTime, 0).UTC().Format(time.RFC3339)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date, "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

func noEnv(string) string { return "" }

func runRelease(t *testing.T, getenv func(string) string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, getenv, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestReleaseReproduces(t *testing.T) {
	src := fixture(t)
	out := filepath.Join(t.TempDir(), "dist")
	code, stdout, stderr := runRelease(t, noEnv, "-C", src, "-pkg", "./cmd/hello", "-name", "hello",
		"-version", "v1.2.3-rc.1", "-targets", "linux/amd64,windows/arm64", "-out", out, "-reproduce")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "identical byte for byte") {
		t.Errorf("stderr:\n%s", stderr)
	}

	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := "SHA256SUMS hello_v1.2.3-rc.1_linux_amd64.spdx.json hello_v1.2.3-rc.1_linux_amd64.tar.gz hello_v1.2.3-rc.1_windows_arm64.spdx.json hello_v1.2.3-rc.1_windows_arm64.tar.gz"
	if got := strings.Join(names, " "); got != want {
		t.Fatalf("files %s", got)
	}

	// SHA256SUMS lists every other file with its digest; stdout lists the
	// archives the same way.
	sumsFile, _ := os.ReadFile(filepath.Join(out, "SHA256SUMS"))
	sums, err := release.ParseChecksums(sumsFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) != 4 {
		t.Fatalf("SHA256SUMS lists %d files", len(sums))
	}
	for name, sum := range sums {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if release.Sum(b) != sum {
			t.Errorf("%s: SHA256SUMS has %s", name, sum)
		}
		if strings.HasSuffix(name, ".tar.gz") && !strings.Contains(stdout, sum+"  "+name+"\n") {
			t.Errorf("stdout does not list %s:\n%s", name, stdout)
		}
	}

	head := strings.TrimSpace(gitRun(t, src, "rev-parse", "HEAD"))
	for _, tg := range []release.Target{{GOOS: "linux", GOARCH: "amd64"}, {GOOS: "windows", GOARCH: "arm64"}} {
		base := release.Base("hello", "v1.2.3-rc.1", tg)
		f, err := os.Open(filepath.Join(out, base+".tar.gz"))
		if err != nil {
			t.Fatal(err)
		}
		files, err := release.ReadArchive(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		bin, ok := files[base+"/"+tg.Exe("hello")]
		if !ok || bin.Mode != 0o755 || len(files) != 3 {
			t.Fatalf("%s: archive holds %d files, binary %v mode %o", tg, len(files), ok, bin.Mode)
		}
		if string(files[base+"/LICENSE"].Data) != "MIT License\n" || string(files[base+"/README.md"].Data) != "# hello\n" {
			t.Errorf("%s: extra files %q %q", tg, files[base+"/LICENSE"].Data, files[base+"/README.md"].Data)
		}

		var doc struct {
			CreationInfo struct{ Created string }
			Packages     []struct {
				SPDXID    string
				Name      string
				Comment   string
				Checksums []struct{ Algorithm, ChecksumValue string }
			}
		}
		b, _ := os.ReadFile(filepath.Join(out, base+".spdx.json"))
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.CreationInfo.Created != "2025-12-24T01:02:03Z" {
			t.Errorf("%s: created %s", tg, doc.CreationInfo.Created)
		}
		p := doc.Packages[0]
		if p.SPDXID != "SPDXRef-Binary" || p.Name != tg.Exe("hello") || len(p.Checksums) != 1 || p.Checksums[0].ChecksumValue != release.Sum(bin.Data) {
			t.Errorf("%s: binary package %+v, binary sha256 %s", tg, p, release.Sum(bin.Data))
		}
		for _, setting := range []string{"-trimpath=true", "CGO_ENABLED=0", "GOOS=" + tg.GOOS, "GOARCH=" + tg.GOARCH,
			"vcs.revision=" + head, "vcs.modified=false"} {
			if !strings.Contains(p.Comment, setting) {
				t.Errorf("%s: build settings miss %s: %s", tg, setting, p.Comment)
			}
		}

		if tg.GOOS == runtime.GOOS && tg.GOARCH == runtime.GOARCH {
			exe := filepath.Join(t.TempDir(), "hello")
			if err := os.WriteFile(exe, bin.Data, 0o755); err != nil {
				t.Fatal(err)
			}
			got, err := exec.Command(exe).Output()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "hello v1.2.3-rc.1\n0.txt\n" {
				t.Errorf("the released binary printed %q", got)
			}
		}
	}

	// The second build's worktree is gone again.
	if wt := gitRun(t, src, "worktree", "list", "--porcelain"); strings.Count(wt, "worktree ") != 1 {
		t.Errorf("worktrees left behind:\n%s", wt)
	}

	// SOURCE_DATE_EPOCH, when set, dates the files instead of the commit.
	out2 := filepath.Join(t.TempDir(), "dist")
	code, _, stderr = runRelease(t, func(k string) string {
		if k == "SOURCE_DATE_EPOCH" {
			return "1000000000"
		}
		return ""
	}, "-C", src, "-pkg", "./cmd/hello", "-name", "hello", "-version", "v1.2.3-rc.1", "-targets", "linux/amd64", "-out", out2)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	b, _ := os.ReadFile(filepath.Join(out2, "hello_v1.2.3-rc.1_linux_amd64.spdx.json"))
	if !bytes.Contains(b, []byte(`"created": "2001-09-09T01:46:40Z"`)) {
		t.Errorf("SOURCE_DATE_EPOCH not used:\n%.600s", b)
	}
	// The binary is the same; only the dates differ.
	a1, _ := os.Open(filepath.Join(out, "hello_v1.2.3-rc.1_linux_amd64.tar.gz"))
	a2, _ := os.Open(filepath.Join(out2, "hello_v1.2.3-rc.1_linux_amd64.tar.gz"))
	f1, _ := release.ReadArchive(a1)
	f2, _ := release.ReadArchive(a2)
	a1.Close()
	a2.Close()
	k := "hello_v1.2.3-rc.1_linux_amd64/hello"
	if !bytes.Equal(f1[k].Data, f2[k].Data) {
		t.Error("the binary differs between two builds of one commit")
	}
}

// A file the worktree of HEAD does not have (ignored, so the tree is
// clean) changes the binary: -reproduce must catch it and name the file.
func TestReproduceCatchesADifference(t *testing.T) {
	src := fixture(t)
	if err := os.WriteFile(filepath.Join(src, "cmd/hello/stamp/local.txt"), []byte("only here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, ".git/info/exclude"), []byte("/cmd/hello/stamp/local.txt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "dist")
	code, _, stderr := runRelease(t, noEnv, "-C", src, "-pkg", "./cmd/hello", "-name", "hello",
		"-version", "v1.0.0", "-targets", "linux/amd64", "-out", out, "-reproduce")
	if code != 1 || !strings.Contains(stderr, "the build is not reproducible: release: hello_v1.0.0_linux_amd64.spdx.json differs at byte") &&
		!strings.Contains(stderr, "the build is not reproducible: release: SHA256SUMS differs at byte") {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	if wt := gitRun(t, src, "worktree", "list", "--porcelain"); strings.Count(wt, "worktree ") != 1 {
		t.Errorf("worktrees left behind:\n%s", wt)
	}
}

func TestReleaseRefusals(t *testing.T) {
	src := fixture(t)
	base := []string{"-C", src, "-pkg", "./cmd/hello", "-name", "hello", "-targets", "linux/amd64"}
	outArg := func() []string { return []string{"-out", filepath.Join(t.TempDir(), "dist")} }

	nonEmpty := t.TempDir()
	os.WriteFile(filepath.Join(nonEmpty, "old"), nil, 0o644)
	notGit := t.TempDir()

	cases := []struct {
		name   string
		args   []string
		getenv func(string) string
		code   int
		msg    string
	}{
		{"no version", append(base, outArg()...), noEnv, 2, "is not v<major>"},
		{"bad version", append(append(base, outArg()...), "-version", "1.0"), noEnv, 2, "is not v<major>"},
		{"bad target", append(append(base, outArg()...), "-version", "v1.0.0", "-targets", "plan9/arm"), noEnv, 2, "unsupported target"},
		{"argument", append(append(base, outArg()...), "-version", "v1.0.0", "extra"), noEnv, 2, `unexpected argument "extra"`},
		{"bad flag", []string{"-nope"}, noEnv, 2, "flag provided but not defined"},
		{"bad name", append(append(base, outArg()...), "-version", "v1.0.0", "-name", "a/b"), noEnv, 2, "bad binary name"},
		{"out not empty", append(base, "-version", "v1.0.0", "-out", nonEmpty), noEnv, 2, "is not empty"},
		{"out is a file", append(base, "-version", "v1.0.0", "-out", filepath.Join(nonEmpty, "old")), noEnv, 2, "not a directory"},
		{"bad epoch", append(append(base, outArg()...), "-version", "v1.0.0"), func(k string) string {
			if k == "SOURCE_DATE_EPOCH" {
				return "yesterday"
			}
			return ""
		}, 2, "SOURCE_DATE_EPOCH"},
		{"no git, no epoch", []string{"-C", notGit, "-version", "v1.0.0", "-out", filepath.Join(t.TempDir(), "d")}, noEnv, 2, "no SOURCE_DATE_EPOCH"},
		{"missing extra", append(append(base, outArg()...), "-version", "v1.0.0", "-extra", "NOTICE"), noEnv, 1, "NOTICE"},
		{"build fails", append(append(base, outArg()...), "-version", "v1.0.0", "-pkg", "./cmd/none"), noEnv, 1, "go build for linux/amd64"},
		{"not a main module", append(append(base, outArg()...), "-version", "v1.0.0", "-pkg", "std"), noEnv, 1, "go build for linux/amd64"},
	}
	for _, c := range cases {
		code, _, stderr := runRelease(t, c.getenv, c.args...)
		if code != c.code || !strings.Contains(stderr, c.msg) {
			t.Errorf("%s: exit %d, want %d with %q:\n%s", c.name, code, c.code, c.msg, stderr)
		}
	}

	if code, _, stderr := runRelease(t, noEnv, "-h"); code != 0 || !strings.Contains(stderr, "usage: authz-release") {
		t.Errorf("-h: exit %d\n%s", code, stderr)
	}

	// -reproduce needs a clean checkout, and says so before building.
	os.WriteFile(filepath.Join(src, "README.md"), []byte("changed\n"), 0o644)
	code, _, stderr := runRelease(t, noEnv, append(append(base, outArg()...), "-version", "v1.0.0", "-reproduce")...)
	if code != 2 || !strings.Contains(stderr, "the tree must be clean") || !strings.Contains(stderr, "README.md") || strings.Contains(stderr, "built") {
		t.Errorf("dirty tree: exit %d\n%s", code, stderr)
	}
	code, _, stderr = runRelease(t, func(k string) string {
		if k == "SOURCE_DATE_EPOCH" {
			return "1"
		}
		return ""
	}, "-C", notGit, "-version", "v1.0.0", "-out", filepath.Join(t.TempDir(), "d"), "-reproduce")
	if code != 2 || !strings.Contains(stderr, "-reproduce needs a git checkout") {
		t.Errorf("no git: exit %d\n%s", code, stderr)
	}
}

// buildEnv fixes every variable that changes a build, whatever the
// caller's environment holds.
func TestBuildEnv(t *testing.T) {
	t.Setenv("GOAMD64", "v3")
	t.Setenv("GOFLAGS", "-race")
	t.Setenv("CGO_ENABLED", "1")
	t.Setenv("GOEXPERIMENT", "aliastypeparams")
	env := buildEnv(release.Target{GOOS: "linux", GOARCH: "amd64"}, "/tmp/cache")
	got := map[string][]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = append(got[k], v)
	}
	for k, v := range map[string]string{"GOAMD64": "v1", "GOFLAGS": "-mod=readonly", "CGO_ENABLED": "0", "GOEXPERIMENT": "",
		"GOOS": "linux", "GOARCH": "amd64", "GOTOOLCHAIN": "local", "GOWORK": "off", "GOCACHE": "/tmp/cache"} {
		if len(got[k]) != 1 || got[k][0] != v {
			t.Errorf("%s=%v, want %q once", k, got[k], v)
		}
	}
	if _, ok := got["PATH"]; !ok {
		t.Error("PATH dropped")
	}
	if env := buildEnv(release.Target{GOOS: "linux", GOARCH: "amd64"}, ""); strings.Contains(strings.Join(env, "\n"), "GOCACHE=/tmp/cache") {
		t.Error("an empty cache argument still set GOCACHE")
	}
}
