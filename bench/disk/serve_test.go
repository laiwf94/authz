package disk

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// buildAuthz builds cmd/authz from this module into dir.
func buildAuthz(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "authz")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/authz")
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building authz: %v\n%s", err, out)
	}
	return bin
}

func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestServe(t *testing.T) {
	if testing.Short() {
		t.Skip("builds authz")
	}
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	bin := buildAuthz(t, t.TempDir())
	ctx := context.Background()
	opts := ServeOptions{Binary: bin, Checks: 600, Warmup: 60, Workers: 3, Zipf: 1.1, Seed: 2, Ready: time.Minute}

	t.Run("end to end", func(t *testing.T) {
		dir, m := loaded(t, "30k")
		r, err := Serve(ctx, dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		if r.Size != "30k" || r.Relationships != m.Relationships || r.DiskBytes <= 0 || r.ReadySeconds <= 0 || r.Go == "" {
			t.Fatalf("result %+v", r)
		}
		if r.Revision != m.Revision || r.Verified != len(m.Expect) || r.Checks != 600 || r.Workers != 3 {
			t.Fatalf("result %+v", r)
		}
		if r.Allowed <= 0 || r.Allowed >= r.Checks || r.PerSecond <= 0 || r.Latency.P50 <= 0 || r.Latency.P99 < r.Latency.P50 || r.Latency.Max < r.Latency.P99 {
			t.Fatalf("checks %+v", r)
		}
		if r.Server.RSS <= 0 || r.Server.PeakRSS < r.Server.RSS {
			t.Fatalf("server memory %+v", r.Server)
		}
		wantRel := "doc:d" + strconv.Itoa(m.Expect[0].Doc) + "#owner@user:u" + strconv.Itoa(m.Graph.Users)
		if r.Restart.Relationship != wantRel || r.Restart.Revision != m.Revision+1 || r.Restart.Verified != len(m.Expect)+1 || r.Restart.ReadySeconds <= 0 {
			t.Fatalf("restart %+v, want %s", r.Restart, wantRel)
		}
		after, err := ReadManifest(dir)
		if err != nil {
			t.Fatal(err)
		}
		added := Expect{Doc: m.Expect[0].Doc, User: m.Graph.Users, Permission: "edit", Allowed: true}
		if after.Revision != m.Revision+1 || len(after.Expect) != len(m.Expect)+1 || after.Expect[len(m.Expect)] != added {
			t.Fatalf("manifest after: revision %d, %d expectations", after.Revision, len(after.Expect))
		}
		// Measure opens the store Serve left and asks the write too.
		mr, err := Measure(ctx, dir, MeasureOptions{Checks: 100, Workers: 2, CacheSize: 10})
		if err != nil {
			t.Fatal(err)
		}
		if mr.Verified != len(m.Expect)+1 {
			t.Fatalf("measure verified %d", mr.Verified)
		}
		// Served again, the run writes for a user of its own, a new
		// revision, and asks the first run's write as well.
		r, err = Serve(ctx, dir, opts)
		if err != nil {
			t.Fatal(err)
		}
		wantRel = "doc:d" + strconv.Itoa(m.Expect[0].Doc) + "#owner@user:u" + strconv.Itoa(m.Graph.Users+1)
		if r.Revision != m.Revision+1 || r.Verified != len(m.Expect)+1 || r.Restart.Relationship != wantRel ||
			r.Restart.Revision != m.Revision+2 || r.Restart.Verified != len(m.Expect)+2 {
			t.Fatalf("second serve %+v", r)
		}
		if after, _ = ReadManifest(dir); after.Revision != m.Revision+2 || len(after.Expect) != len(m.Expect)+2 {
			t.Fatalf("manifest after the second serve: revision %d, %d expectations", after.Revision, len(after.Expect))
		}
	})

	t.Run("refuses", func(t *testing.T) {
		dir, m := loaded(t, "3k")
		for name, c := range map[string]struct {
			opts ServeOptions
			want string
		}{
			"no binary": {ServeOptions{Checks: 1}, "no authz binary"},
			"no checks": {ServeOptions{Binary: bin}, "checks must be positive"},
			"bad zipf":  {ServeOptions{Binary: bin, Checks: 1, Zipf: 0.5}, "zipf must be above 1"},
			"exits":     {ServeOptions{Binary: script(t, "echo broken >&2; exit 3"), Checks: 1}, "authz serve exited before listening: exit status 3: broken"},
			"never":     {ServeOptions{Binary: script(t, "exec sleep 30"), Checks: 1, Ready: 300 * time.Millisecond}, "authz serve did not listen within 300ms"},
			"missing":   {ServeOptions{Binary: filepath.Join(t.TempDir(), "missing"), Checks: 1}, "no such file"},
		} {
			if _, err := Serve(ctx, dir, c.opts); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want %q", name, err, c.want)
			}
		}
		if _, err := Serve(ctx, t.TempDir(), opts); err == nil {
			t.Error("a directory without a manifest: no error")
		}

		// A manifest that disagrees with the store is caught before any
		// check, and a wrong answer is caught by the sampled checks.
		write := func(m Manifest) {
			b, _ := json.Marshal(m)
			if err := os.WriteFile(filepath.Join(dir, ManifestName), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		bad := m
		bad.Revision++
		write(bad)
		if _, err := Serve(ctx, dir, opts); err == nil || !strings.Contains(err.Error(), "the manifest records") {
			t.Errorf("revision: %v", err)
		}
		bad = m
		bad.Expect = append([]Expect{}, m.Expect...)
		bad.Expect[0].Allowed = false
		write(bad)
		if _, err := Serve(ctx, dir, opts); err == nil || !strings.Contains(err.Error(), "over the API, the dataset says false") {
			t.Errorf("a wrong expectation: %v", err)
		}
		// Neither failure changed the store: it serves at the load's
		// revision.
		write(m)
		if r, err := Serve(ctx, dir, opts); err != nil || r.Revision != m.Revision {
			t.Errorf("after the failures: %+v, %v", r, err)
		}

		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := Serve(cctx, dir, ServeOptions{Binary: script(t, "exec sleep 30"), Checks: 1}); err == nil {
			t.Error("a cancelled context: no error")
		}
	})
}

func TestProcMemory(t *testing.T) {
	old := procStatusOf
	defer func() { procStatusOf = old }()
	p := filepath.Join(t.TempDir(), "status")
	if err := os.WriteFile(p, []byte("Name:\tauthz\nVmHWM:\t  2048 kB\nVmRSS:\t  1024 kB\nVmBad: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	procStatusOf = func(int) string { return p }
	if m, err := procMemory(1); err != nil || m.RSS != 1<<20 || m.PeakRSS != 2<<20 {
		t.Fatalf("%+v, %v", m, err)
	}
	procStatusOf = func(int) string { return filepath.Join(t.TempDir(), "missing") }
	if _, err := procMemory(1); (err == nil) != (runtime.GOOS != "linux") {
		t.Fatalf("a missing status file on %s: %v", runtime.GOOS, err)
	}
}

func TestTail(t *testing.T) {
	tl := &tail{max: 5}
	tl.Write([]byte("abc"))
	tl.Write([]byte("defgh"))
	if got := tl.String(); got != "defgh" {
		t.Fatalf("%q", got)
	}
}

func TestCheckBody(t *testing.T) {
	var v map[string]any
	if err := json.Unmarshal(checkBody(3, 4, "view", "at_least_as_fresh", "tok"), &v); err != nil {
		t.Fatal(err)
	}
	if v["resource"] != "doc:d3" || v["subject"] != "user:u4" || v["permission"] != "view" ||
		v["consistency"].(map[string]any)["mode"] != "at_least_as_fresh" || v["consistency"].(map[string]any)["token"] != "tok" {
		t.Fatalf("%v", v)
	}
	if err := json.Unmarshal(checkBody(3, 4, "edit", "fully_consistent", ""), &v); err != nil {
		t.Fatal(err)
	}
}
