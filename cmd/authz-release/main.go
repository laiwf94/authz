// Command authz-release builds the files of an authz release, reproducibly.
//
//	authz-release -version vX.Y.Z [-out DIR] [-targets LIST] [-reproduce]
//
// For each target it builds ./cmd/authz with the module's own toolchain
// (GOTOOLCHAIN=local), CGO_ENABLED=0, -trimpath, -buildid= and stripped
// symbols, the version stamped into "authz version", and writes to DIR:
//
//	authz_<version>_<os>_<arch>.tar.gz     the binary, LICENSE and README.md
//	authz_<version>_<os>_<arch>.spdx.json  an SPDX 2.3 bill of materials
//	SHA256SUMS                             both, for every target
//
// Every entry of an archive and every bill of materials is dated by the
// commit (SOURCE_DATE_EPOCH, or the time of HEAD when it is unset), so the
// output depends only on the commit and the toolchain.
//
// -reproduce proves that: it builds every target a second time from a git
// worktree of HEAD at another path, with an empty build cache, and fails
// unless the two outputs are identical byte for byte. The tree must be
// clean for this, since the second build sees HEAD only.
//
// The release workflow (.github/workflows/release.yml) runs it with
// -reproduce on every change and on every tag, where it attests the
// archives' provenance and publishes them. Exit codes: 0 built, 1 the build
// or the comparison failed, 2 bad flags.
package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/laiwf94/authz/internal/platform/release"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

const usage = `usage: authz-release -version vX.Y.Z [-out DIR] [-targets LIST] [-reproduce]

Builds the release archives, their SPDX bills of materials and SHA256SUMS.

`

// config is what one release build needs.
type config struct {
	version string
	src     string // the module's root
	pkg     string // the main package, relative to src
	name    string // the binary's name
	extra   []string
	license string
	ns      string
	targets []release.Target
	epoch   time.Time
	log     io.Writer
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("authz-release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	version := fs.String("version", "", "the release version, v<major>.<minor>.<patch>[-<prerelease>] (required)")
	out := fs.String("out", "dist", "where the release files are written; must not exist or be empty")
	targets := fs.String("targets", targetList(release.DefaultTargets), "comma-separated GOOS/GOARCH pairs")
	src := fs.String("C", ".", "the module's root directory")
	pkg := fs.String("pkg", "./cmd/authz", "the main package to build")
	name := fs.String("name", "authz", "the binary's name")
	extra := fs.String("extra", "LICENSE,README.md", "files from the module root added to every archive")
	license := fs.String("license", "MIT", "the SPDX license expression of the main module")
	ns := fs.String("namespace", "https://github.com/laiwf94/authz/releases/spdx", "URI prefix of each bill of materials' namespace")
	reproduce := fs.Bool("reproduce", false, "build again from a worktree of HEAD with an empty cache and compare byte for byte")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "authz-release: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	cfg := config{version: *version, pkg: *pkg, name: *name, license: *license, ns: *ns, log: stderr}
	if err := release.CheckVersion(cfg.version); err != nil {
		fmt.Fprintln(stderr, "authz-release:", err)
		return 2
	}
	var err error
	if cfg.targets, err = release.ParseTargets(*targets); err != nil {
		fmt.Fprintln(stderr, "authz-release:", err)
		return 2
	}
	if cfg.src, err = filepath.Abs(*src); err != nil {
		fmt.Fprintln(stderr, "authz-release:", err)
		return 2
	}
	for _, e := range strings.Split(*extra, ",") {
		if e = strings.TrimSpace(e); e != "" {
			cfg.extra = append(cfg.extra, e)
		}
	}
	if *name == "" || strings.ContainsAny(*name, `/\ `) {
		fmt.Fprintf(stderr, "authz-release: bad binary name %q\n", *name)
		return 2
	}
	if cfg.epoch, err = sourceEpoch(ctx, cfg.src, getenv); err != nil {
		fmt.Fprintln(stderr, "authz-release:", err)
		return 2
	}
	if err := emptyDir(*out); err != nil {
		fmt.Fprintln(stderr, "authz-release:", err)
		return 2
	}
	if *reproduce {
		// Check before the first build, so a dirty tree fails at once.
		if err := cleanTree(ctx, cfg.src); err != nil {
			fmt.Fprintln(stderr, "authz-release:", err)
			return 2
		}
	}

	start := time.Now()
	sums, err := build(ctx, cfg, *out, "")
	if err != nil {
		fmt.Fprintln(stderr, "authz-release:", err)
		return 1
	}
	if *reproduce {
		if err := reproduceBuild(ctx, cfg, *out); err != nil {
			fmt.Fprintln(stderr, "authz-release:", err)
			return 1
		}
	}
	for _, t := range cfg.targets {
		base := release.Base(cfg.name, cfg.version, t)
		fmt.Fprintf(stdout, "%s  %s.tar.gz\n", sums[base+".tar.gz"], base)
	}
	msg := fmt.Sprintf("built %d targets in %s", len(cfg.targets), time.Since(start).Round(time.Second))
	if *reproduce {
		msg += "; a second build from a separate worktree with an empty cache is identical byte for byte"
	}
	fmt.Fprintln(stderr, "authz-release:", msg)
	return 0
}

func targetList(ts []release.Target) string {
	s := make([]string, len(ts))
	for i, t := range ts {
		s[i] = t.String()
	}
	return strings.Join(s, ",")
}

// sourceEpoch is SOURCE_DATE_EPOCH, or the committer time of HEAD.
func sourceEpoch(ctx context.Context, src string, getenv func(string) string) (time.Time, error) {
	if v := getenv("SOURCE_DATE_EPOCH"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH %q is not a non-negative number of seconds", v)
		}
		return time.Unix(n, 0).UTC(), nil
	}
	out, err := git(ctx, src, "log", "-1", "--format=%ct", "HEAD")
	if err != nil {
		return time.Time{}, fmt.Errorf("no SOURCE_DATE_EPOCH and no commit time from git: %w", err)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("git gave the commit time %q", strings.TrimSpace(out))
	}
	return time.Unix(n, 0).UTC(), nil
}

// emptyDir makes dir, or accepts it if it exists and is empty.
func emptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dir, 0o755)
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s is not empty", dir)
	}
	return nil
}

func cleanTree(ctx context.Context, src string) error {
	out, err := git(ctx, src, "status", "--porcelain", "--untracked-files=normal")
	if err != nil {
		return fmt.Errorf("-reproduce needs a git checkout: %w", err)
	}
	if strings.TrimSpace(out) != "" {
		return fmt.Errorf("-reproduce builds again from a worktree of HEAD, so the tree must be clean; git status shows:\n%s", out)
	}
	return nil
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// reproduceBuild builds every target again from a worktree of HEAD in a
// temporary directory with an empty GOCACHE and compares the outputs.
func reproduceBuild(ctx context.Context, cfg config, out string) error {
	tmp, err := os.MkdirTemp("", "authz-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	tree := filepath.Join(tmp, "src")
	if _, err := git(ctx, cfg.src, "worktree", "add", "--detach", "--quiet", tree, "HEAD"); err != nil {
		return err
	}
	defer func() {
		// The worktree's record in .git is removed with it; a failure here
		// leaves a stale record that "git worktree prune" clears.
		if _, err := git(context.WithoutCancel(ctx), cfg.src, "worktree", "remove", "--force", tree); err != nil {
			fmt.Fprintln(cfg.log, "authz-release:", err)
		}
	}()
	second := cfg
	second.src = tree
	out2 := filepath.Join(tmp, "dist")
	if err := os.Mkdir(out2, 0o755); err != nil {
		return err
	}
	cache := filepath.Join(tmp, "gocache")
	if _, err := build(ctx, second, out2, cache); err != nil {
		return fmt.Errorf("second build: %w", err)
	}
	if err := release.CompareDirs(out, out2); err != nil {
		return fmt.Errorf("the build is not reproducible: %w", err)
	}
	return nil
}

// build writes every target's archive and bill of materials and SHA256SUMS
// to out. A non-empty gocache replaces the build cache. It returns the
// digests SHA256SUMS lists.
func build(ctx context.Context, cfg config, out, gocache string) (map[string]string, error) {
	extras := make([]release.File, 0, len(cfg.extra))
	for _, e := range cfg.extra {
		data, err := os.ReadFile(filepath.Join(cfg.src, filepath.FromSlash(e)))
		if err != nil {
			return nil, err
		}
		extras = append(extras, release.File{Name: filepath.ToSlash(e), Mode: 0o644, Data: data})
	}
	bindir, err := os.MkdirTemp("", "authz-release-bin-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(bindir)

	sums := map[string]string{}
	for _, t := range cfg.targets {
		base := release.Base(cfg.name, cfg.version, t)
		bin := filepath.Join(bindir, base, t.Exe(cfg.name))
		if err := goBuild(ctx, cfg, t, bin, gocache); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(bin)
		if err != nil {
			return nil, err
		}
		bi, err := buildinfo.ReadFile(bin)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
		sbom, err := release.SBOM(bi, release.SBOMOptions{
			Name: cfg.name, Version: cfg.version, Target: t, SHA256: release.Sum(data),
			License: cfg.license, Created: cfg.epoch, Namespace: cfg.ns,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
		files := append([]release.File{{Name: t.Exe(cfg.name), Mode: 0o755, Data: data}}, extras...)
		var archive bytes.Buffer
		if err := release.WriteArchive(&archive, base, files, cfg.epoch); err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
		for name, b := range map[string][]byte{base + ".tar.gz": archive.Bytes(), base + ".spdx.json": sbom} {
			if err := os.WriteFile(filepath.Join(out, name), b, 0o644); err != nil {
				return nil, err
			}
			sums[name] = release.Sum(b)
		}
		fmt.Fprintf(cfg.log, "authz-release: %s: %d bytes, sha256 %s\n", t, len(data), release.Sum(data))
	}
	var b bytes.Buffer
	if err := release.WriteChecksums(&b, sums); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(out, "SHA256SUMS"), b.Bytes(), 0o644); err != nil {
		return nil, err
	}
	return sums, nil
}

// buildEnv is the environment of a release build: the caller's, with every
// variable that changes the output fixed, so a developer's settings cannot
// make the binary differ from the release.
func buildEnv(t release.Target, gocache string) []string {
	fixed := map[string]string{
		"CGO_ENABLED":  "0",
		"GOOS":         t.GOOS,
		"GOARCH":       t.GOARCH,
		"GOTOOLCHAIN":  "local",
		"GOFLAGS":      "-mod=readonly",
		"GOWORK":       "off",
		"GOEXPERIMENT": "",
		"GOAMD64":      "v1",
		"GOARM64":      "v8.0",
		"GOARM":        "7",
		"GO386":        "sse2",
		"GOPPC64":      "power8",
		"GORISCV64":    "rva20u64",
	}
	if gocache != "" {
		fixed["GOCACHE"] = gocache
	}
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if _, ok := fixed[k]; !ok {
			env = append(env, kv)
		}
	}
	for k, v := range fixed {
		env = append(env, k+"="+v)
	}
	return env
}

func goBuild(ctx context.Context, cfg config, t release.Target, bin, gocache string) error {
	ldflags := "-s -w -buildid= -X main.version=" + cfg.version
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=auto",
		"-ldflags="+ldflags, "-o", bin, cfg.pkg)
	cmd.Dir = cfg.src
	cmd.Env = buildEnv(t, gocache)
	var stderr bytes.Buffer
	cmd.Stdout = &stderr
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("go build for %s: %v\n%s", t, err, stderr.String())
	}
	return nil
}
