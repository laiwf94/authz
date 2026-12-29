package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"syscall"
	"testing"
	"time"
)

// readProfile ungzips a pprof file. The protobuf inside is not decoded:
// its string table holds the sample types and function names, which is
// enough to tell a CPU profile of this binary from anything else.
func readProfile(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("%s is not a gzipped pprof profile: %v", path, err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWithCPUProfile(t *testing.T) {
	dir := t.TempDir()

	t.Run("unset runs without a profile", func(t *testing.T) {
		var stderr bytes.Buffer
		ran := false
		if code := withCPUProfile("", &stderr, func() int { ran = true; return 3 }); code != 3 || !ran || stderr.Len() != 0 {
			t.Fatalf("code %d, ran %v, stderr %q", code, ran, stderr.String())
		}
	})

	t.Run("writes the profile and keeps the exit code", func(t *testing.T) {
		path := filepath.Join(dir, "cpu.pprof")
		if err := os.WriteFile(path, []byte("an older file is replaced"), 0o644); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		code := withCPUProfile(path, &stderr, func() int {
			deadline := time.Now().Add(300 * time.Millisecond)
			for x := 0; time.Now().Before(deadline); x++ {
				_ = strings.Repeat("x", x%64)
			}
			return 5
		})
		if code != 5 || stderr.Len() != 0 {
			t.Fatalf("code %d, stderr %q", code, stderr.String())
		}
		p := readProfile(t, path)
		for _, want := range []string{"samples", "cpu", "nanoseconds", "TestWithCPUProfile"} {
			if !strings.Contains(p, want) {
				t.Errorf("profile lacks %q", want)
			}
		}
	})

	t.Run("a new file is private", func(t *testing.T) {
		path := filepath.Join(dir, "new.pprof")
		if code := withCPUProfile(path, io.Discard, func() int { return 0 }); code != 0 {
			t.Fatalf("code %d", code)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, %v; want 0600", st.Mode(), err)
		}
	})

	t.Run("an unwritable path stops the run", func(t *testing.T) {
		var stderr bytes.Buffer
		ran := false
		code := withCPUProfile(filepath.Join(dir, "missing", "cpu.pprof"), &stderr, func() int { ran = true; return 0 })
		if code != exitProfile || ran || !strings.Contains(stderr.String(), "AUTHZ_CPU_PROFILE") {
			t.Fatalf("code %d, ran %v, stderr %q", code, ran, stderr.String())
		}
	})

	t.Run("a profiler already running stops the run", func(t *testing.T) {
		if err := pprof.StartCPUProfile(io.Discard); err != nil {
			t.Skipf("cannot start a profile here: %v", err)
		}
		defer pprof.StopCPUProfile()
		var stderr bytes.Buffer
		ran := false
		code := withCPUProfile(filepath.Join(dir, "busy.pprof"), &stderr, func() int { ran = true; return 0 })
		if code != exitProfile || ran || !strings.Contains(stderr.String(), "AUTHZ_CPU_PROFILE") {
			t.Fatalf("code %d, ran %v, stderr %q", code, ran, stderr.String())
		}
	})
}

// Through main itself: serve runs with the profiler on, stops cleanly on
// SIGTERM, and the profile it leaves is a finished CPU profile.
func TestMainWritesCPUProfileOnCleanStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serve.pprof")
	cmd, sc := startMain(t, "serve", append(serveEnv, "AUTHZ_CPU_PROFILE="+path)...)
	waitListening(t, sc)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := waitExit(t, cmd); err != nil {
		t.Fatalf("serve exited with %v, want a clean exit 0", err)
	}
	p := readProfile(t, path)
	for _, want := range []string{"samples", "cpu", "nanoseconds"} {
		if !strings.Contains(p, want) {
			t.Errorf("profile lacks %q", want)
		}
	}
}

// A profile that cannot be created is refused before the subcommand runs.
func TestMainRefusesUnwritableCPUProfile(t *testing.T) {
	cmd, _ := startMain(t, "version", "AUTHZ_CPU_PROFILE="+filepath.Join(t.TempDir(), "missing", "cpu.pprof"))
	err := waitExit(t, cmd)
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != exitProfile {
		t.Fatalf("exit %v, want %d", err, exitProfile)
	}
}
