package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/bench/collect"
)

// TestMain lets the test binary be the product coldstart starts.
func TestMain(m *testing.M) {
	if addr := os.Getenv("AUTHZCOLLECT_SERVE"); addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			os.Exit(4)
		}
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
		if os.Getenv("AUTHZCOLLECT_TLS") != "" {
			// httptest's certificate, which the test trusts with -cacert.
			srv := httptest.NewUnstartedServer(h)
			srv.Listener.Close()
			srv.Listener = ln
			srv.StartTLS()
			select {}
		}
		http.Serve(ln, h)
		return
	}
	os.Exit(m.Run())
}

func runCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"nope"},
		{"memory"},
		{"memory", "-pid", "1", "-cgroup", "/x"},
		{"memory", "-cgroup", "/x", "extra"},
		{"memory", "-cgroup", "/x", "-interval", "0s"},
		{"memory", "-bogus"},
		{"coldstart", "-url", "http://127.0.0.1:1/"},
		{"coldstart", "--", "true"},
		{"coldstart", "-runs", "0", "-url", "http://x/", "--", "true"},
		{"coldstart", "-runs", "x"},
		{"image"},
		{"image", "-platform"},
	} {
		if code, _, stderr := runCmd(t, args...); code != 2 || !strings.Contains(strings.ToLower(stderr), "usage") {
			t.Errorf("%q: exit %d, %q", args, code, stderr)
		}
	}
	if code, out, _ := runCmd(t, "help"); code != 0 || !strings.Contains(out, "authzcollect memory") {
		t.Errorf("help: %d %q", code, out)
	}
}

func TestMemory(t *testing.T) {
	root := t.TempDir()
	procRoot, cgroupRoot = filepath.Join(root, "proc"), filepath.Join(root, "cg")
	t.Cleanup(func() { procRoot, cgroupRoot, docker = collect.ProcRoot, collect.CgroupRoot, "docker" })
	dir := filepath.Join(cgroupRoot, "system.slice", "docker-1.scope")
	write(t, filepath.Join(dir, "memory.current"), "12500000\n")
	write(t, filepath.Join(dir, "memory.stat"), "anon 8000000\n")
	write(t, filepath.Join(procRoot, "77", "cgroup"), "0::/system.slice/docker-1.scope\n")
	bin := filepath.Join(root, "docker")
	write(t, bin, "#!/bin/sh\necho true 77\n")
	os.Chmod(bin, 0o755)
	docker = bin

	for _, args := range [][]string{
		{"memory", "-cgroup", dir, "-interval", "5ms", "-duration", "20ms"},
		{"memory", "-pid", "77", "-interval", "5ms", "-duration", "20ms"},
		{"memory", "-container", "bench-authz-1", "-interval", "5ms", "-duration", "20ms"},
	} {
		code, out, stderr := runCmd(t, args...)
		if code != 0 {
			t.Fatalf("%q: exit %d: %s", args, code, stderr)
		}
		var rep collect.MemoryReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Cgroup != dir || rep.Current.Max != 12500000 || rep.Anon.Median != 8000000 || len(rep.Samples) < 2 {
			t.Errorf("%q: %+v", args, rep)
		}
		if !strings.Contains(stderr, "current median 12.5 MB max 12.5 MB, anon median 8.0 MB") {
			t.Errorf("%q: summary %q", args, stderr)
		}
	}

	outFile := filepath.Join(root, "mem.json")
	if code, out, _ := runCmd(t, "memory", "-cgroup", dir, "-duration", "0s", "-o", outFile); code != 0 || out != "" {
		t.Errorf("-o: %d %q", code, out)
	}
	if b, err := os.ReadFile(outFile); err != nil || !json.Valid(b) {
		t.Errorf("-o file: %v %q", err, b)
	}
	if code, _, stderr := runCmd(t, "memory", "-cgroup", dir, "-duration", "0s", "-o", filepath.Join(root, "no", "dir.json")); code != 1 || !strings.Contains(stderr, "no such file") {
		t.Errorf("unwritable -o: %d %q", code, stderr)
	}
	for _, args := range [][]string{
		{"memory", "-pid", "78", "-duration", "0s"},
		{"memory", "-cgroup", root, "-duration", "0s"},
	} {
		if code, _, stderr := runCmd(t, args...); code != 1 || !strings.Contains(stderr, "authzcollect: collect:") {
			t.Errorf("%q: %d %q", args, code, stderr)
		}
	}
	write(t, bin, "#!/bin/sh\necho 'Error: No such container' >&2; exit 1\n")
	if code, _, stderr := runCmd(t, "memory", "-container", "gone", "-duration", "0s"); code != 1 || !strings.Contains(stderr, "No such container") {
		t.Errorf("missing container: %d %q", code, stderr)
	}
}

func TestColdStart(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	t.Setenv("AUTHZCOLLECT_SERVE", addr)
	code, out, stderr := runCmd(t, "coldstart", "-url", "http://"+addr+"/", "-runs", "2", "--", os.Args[0], "-test.run=^$")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var rep collect.ColdStartReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Runs) != 2 || rep.Median <= 0 {
		t.Fatalf("%v %+v", err, rep)
	}
	if !strings.Contains(stderr, "cold start "+os.Args[0]+" -test.run=^$: median ") || !strings.Contains(stderr, "over 2 runs") {
		t.Errorf("summary %q", stderr)
	}
	t.Setenv("AUTHZCOLLECT_SERVE", "")
	if code, _, stderr := runCmd(t, "coldstart", "-url", "http://"+addr+"/", "-runs", "1", "-timeout", "2s", "--", "false"); code != 1 || !strings.Contains(stderr, "exited before answering") {
		t.Errorf("failing product: %d %q", code, stderr)
	}
}

// -cacert makes an https URL served with a certificate of the
// benchmark's own CA count as up.
func TestColdStartCACert(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	dir := t.TempDir()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close()
	ca := filepath.Join(dir, "ca.pem")
	write(t, ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	t.Setenv("AUTHZCOLLECT_SERVE", addr)
	t.Setenv("AUTHZCOLLECT_TLS", "1")
	code, out, stderr := runCmd(t, "coldstart", "-url", "https://"+addr+"/", "-runs", "1", "-timeout", "5s",
		"-cacert", ca, "--", os.Args[0], "-test.run=^$")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var rep collect.ColdStartReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Runs) != 1 {
		t.Fatalf("%v %+v", err, rep)
	}
	if code, _, stderr := runCmd(t, "coldstart", "-url", "https://"+addr+"/", "-runs", "1", "-timeout", "1s",
		"--", os.Args[0], "-test.run=^$"); code != 1 || !strings.Contains(stderr, "no 200") {
		t.Errorf("without -cacert: %d %q", code, stderr)
	}
	write(t, filepath.Join(dir, "empty.pem"), "nothing")
	if code, _, stderr := runCmd(t, "coldstart", "-url", "https://"+addr+"/", "-cacert", filepath.Join(dir, "empty.pem"),
		"--", "true"); code != 2 || !strings.Contains(stderr, "no PEM certificate") {
		t.Errorf("a CA file with no certificate: %d %q", code, stderr)
	}
}

func TestImage(t *testing.T) {
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"size":1000},"layers":[{"size":2000000},{"size":500000}]}`)
	sum := sha256.Sum256(manifest)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/authz/manifests/bench", "/v2/authz/manifests/" + digest:
			w.Write(manifest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	code, out, stderr := runCmd(t, "image", host+"/authz:bench", host+"/authz@"+digest)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var sizes []collect.ImageSize
	if err := json.Unmarshal([]byte(out), &sizes); err != nil || len(sizes) != 2 {
		t.Fatalf("%v %s", err, out)
	}
	for _, s := range sizes {
		if s.CompressedBytes != 2501000 || s.Digest != digest || s.Platform != "linux/amd64" {
			t.Errorf("%+v", s)
		}
	}
	if !strings.Contains(stderr, "image "+host+"/authz:bench: 2.5 MB compressed in 2 layers") {
		t.Errorf("summary %q", stderr)
	}
	if code, _, stderr := runCmd(t, "image", host+"/authz:bench", host+"/missing:v1"); code != 1 || !strings.Contains(stderr, "404") {
		t.Errorf("missing image: %d %q", code, stderr)
	}
}

func TestFormat(t *testing.T) {
	if mb(25_000_000) != "25.0 MB" || ms(1500*time.Microsecond) != "1.5 ms" {
		t.Error(mb(25_000_000), ms(1500*time.Microsecond))
	}
}
