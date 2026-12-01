package publish

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/laiwf94/authz/bench/report"
)

// Detect describes the machine from the files under root ("/" on the
// machine itself) and the docker and go commands. machine is the runner
// label or instance type, which no file says.
func Detect(ctx context.Context, x Executor, root, machine string) (report.Hardware, error) {
	h := report.Hardware{Machine: machine, VCPUs: runtime.NumCPU()}
	var err error
	if h.CPU, err = cpuModel(filepath.Join(root, "proc/cpuinfo")); err != nil {
		return h, err
	}
	if h.Memory, err = memTotal(filepath.Join(root, "proc/meminfo")); err != nil {
		return h, err
	}
	if h.OS, err = osName(filepath.Join(root, "etc/os-release")); err != nil {
		return h, err
	}
	b, err := os.ReadFile(filepath.Join(root, "proc/sys/kernel/osrelease"))
	if err != nil {
		return h, err
	}
	h.Kernel = strings.TrimSpace(string(b))
	h.Cgroup = "v1"
	if _, err := os.Stat(filepath.Join(root, "sys/fs/cgroup/cgroup.controllers")); err == nil {
		h.Cgroup = "v2"
	}
	out, err := x.Output(ctx, Cmd{Args: []string{"docker", "version", "--format", "{{.Server.Version}}"}})
	if err != nil {
		return h, fmt.Errorf("docker version: %w", err)
	}
	h.Docker = strings.TrimSpace(string(out))
	if out, err = x.Output(ctx, Cmd{Args: []string{"go", "env", "GOVERSION"}}); err != nil {
		return h, fmt.Errorf("go env: %w", err)
	}
	h.Go = strings.TrimSpace(string(out))
	return h, nil
}

// Commit is the checked-out commit, abbreviated, with -dirty when the
// working tree has changes, since then the commit is not what was
// measured.
func Commit(ctx context.Context, x Executor) (string, error) {
	out, err := x.Output(ctx, Cmd{Args: []string{"git", "rev-parse", "--short=12", "HEAD"}})
	if err != nil {
		return "", fmt.Errorf("git rev-parse: %w", err)
	}
	commit := strings.TrimSpace(string(out))
	status, err := x.Output(ctx, Cmd{Args: []string{"git", "status", "--porcelain", "--untracked-files=no"}})
	if err != nil {
		return "", fmt.Errorf("git status: %w", err)
	}
	if strings.TrimSpace(string(status)) != "" {
		commit += "-dirty"
	}
	return commit, nil
}

func cpuModel(path string) (string, error) {
	v, err := field(path, "model name", ':')
	if err != nil {
		return "", err
	}
	return strings.Join(strings.Fields(v), " "), nil
}

func memTotal(path string) (string, error) {
	v, err := field(path, "MemTotal", ':')
	if err != nil {
		return "", err
	}
	kb, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 64)
	if err != nil {
		return "", fmt.Errorf("%s: MemTotal %q", path, v)
	}
	return strconv.FormatFloat(kb/(1<<20), 'f', 0, 64) + " GB", nil
}

func osName(path string) (string, error) {
	v, err := field(path, "PRETTY_NAME", '=')
	if err != nil {
		return "", err
	}
	return strings.Trim(v, `"`), nil
}

// field is the value of the first line of path that starts with key and
// sep, ignoring space around key.
func field(path, key string, sep byte) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), string(sep))
		if ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s: no %s", path, key)
}
