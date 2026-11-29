package collect

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for a product: with
// COLLECT_HELPER set it runs as one instead of running the tests.
func TestMain(m *testing.M) {
	if mode := os.Getenv("COLLECT_HELPER"); mode != "" {
		helper(mode, os.Getenv("COLLECT_ADDR"))
		return
	}
	os.Exit(m.Run())
}

// helper is a product: "serve" listens after 30ms, answers 503 for
// another 30ms and then 200; "exit" fails at once; "hang" never listens;
// "stubborn" serves but ignores SIGTERM.
func helper(mode, addr string) {
	switch mode {
	case "exit":
		fmt.Fprintln(os.Stderr, "config: no key")
		os.Exit(3)
	case "hang":
		time.Sleep(time.Hour)
	case "stubborn":
		signal.Ignore(syscall.SIGTERM)
	}
	time.Sleep(30 * time.Millisecond)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(4)
	}
	ready := time.Now().Add(30 * time.Millisecond)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	go func() { <-stop; os.Exit(0) }()
	http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if time.Now().Before(ready) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	}))
}

// freeAddr is a loopback address nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func helperConfig(t *testing.T, mode string) ColdStartConfig {
	addr := freeAddr(t)
	return ColdStartConfig{
		Command: []string{os.Args[0], "-test.run=^$"},
		Env:     []string{"COLLECT_HELPER=" + mode, "COLLECT_ADDR=" + addr},
		URL:     "http://" + addr + "/healthz",
		Runs:    3,
		Timeout: 10 * time.Second,
	}
}

func TestMeasureColdStart(t *testing.T) {
	cfg := helperConfig(t, "serve")
	rep, err := MeasureColdStart(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Runs) != 3 || rep.URL != cfg.URL || rep.Command[0] != os.Args[0] {
		t.Fatalf("%+v", rep)
	}
	// The helper sleeps 30ms and then answers 503 for 30ms: a run can be
	// no shorter, and the 503s must not have counted as up.
	for _, d := range rep.Runs {
		if d < 60*time.Millisecond || d > 5*time.Second {
			t.Errorf("run of %v", d)
		}
	}
	t.Logf("runs %v", rep.Runs)
	if rep.Min > rep.Median || rep.Median > rep.Max {
		t.Errorf("min %v median %v max %v", rep.Min, rep.Median, rep.Max)
	}
	// Every run stopped its product: nothing answers any more.
	if code, _ := answer(context.Background(), http.DefaultClient, cfg.URL); code != 0 {
		t.Errorf("product left running, answering %d", code)
	}
}

func TestMeasureColdStartStubborn(t *testing.T) {
	cfg := helperConfig(t, "stubborn")
	cfg.Runs, cfg.Grace = 2, 50*time.Millisecond
	start := time.Now()
	rep, err := MeasureColdStart(context.Background(), cfg)
	if err != nil || len(rep.Runs) != 2 {
		t.Fatalf("%+v, %v", rep, err)
	}
	if time.Since(start) < 100*time.Millisecond {
		t.Error("SIGTERM was not given its grace before SIGKILL")
	}
}

func TestMeasureColdStartFailures(t *testing.T) {
	ctx := context.Background()
	if _, err := MeasureColdStart(ctx, ColdStartConfig{URL: "http://127.0.0.1:1/"}); err == nil {
		t.Error("no command accepted")
	}
	if _, err := MeasureColdStart(ctx, ColdStartConfig{Command: []string{"true"}}); err == nil {
		t.Error("no URL accepted")
	}

	cfg := helperConfig(t, "exit")
	_, err := MeasureColdStart(ctx, cfg)
	if err == nil || !strings.Contains(err.Error(), "exited before answering 200") || !strings.Contains(err.Error(), "config: no key") {
		t.Errorf("exit: %v", err)
	}

	cfg = helperConfig(t, "hang")
	cfg.Timeout, cfg.Grace = 100*time.Millisecond, 50*time.Millisecond
	if _, err := MeasureColdStart(ctx, cfg); err == nil || !strings.Contains(err.Error(), "no 200") {
		t.Errorf("hang: %v", err)
	}

	cfg = helperConfig(t, "serve")
	cfg.Command = []string{"/nonexistent/authz"}
	if _, err := MeasureColdStart(ctx, cfg); err == nil || !strings.Contains(err.Error(), "run 1") {
		t.Errorf("missing binary: %v", err)
	}

	cfg = helperConfig(t, "serve")
	cfg.URL = "http://bad host/"
	if _, err := MeasureColdStart(ctx, cfg); err == nil {
		t.Error("bad URL accepted")
	}

	// Something already answering at the URL is never taken for a start.
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()
	cfg = helperConfig(t, "serve")
	cfg.URL = "http://" + ln.Addr().String() + "/"
	if _, err := MeasureColdStart(ctx, cfg); err == nil || !strings.Contains(err.Error(), "already answers 200") {
		t.Errorf("already up: %v", err)
	}

	cfg = helperConfig(t, "hang")
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	cfg.Grace = 50 * time.Millisecond
	if _, err := MeasureColdStart(cctx, cfg); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Errorf("cancelled: %v", err)
	}
}

func TestTail(t *testing.T) {
	tl := &tail{max: 5}
	tl.Write([]byte("abc"))
	tl.Write([]byte("defg"))
	if tl.String() != "defg" && tl.String() != "cdefg" {
		t.Errorf("%q", tl.String())
	}
	if tl.String() != "cdefg" {
		t.Errorf("kept %q, want the last 5 bytes", tl.String())
	}
}
