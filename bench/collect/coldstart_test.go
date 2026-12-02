package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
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
// "stubborn" serves but ignores SIGTERM; "tls" serves like "serve" over
// TLS with the certificate and key in COLLECT_CERT and COLLECT_KEY.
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
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if time.Now().Before(ready) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	if mode == "tls" {
		http.ServeTLS(ln, h, os.Getenv("COLLECT_CERT"), os.Getenv("COLLECT_KEY"))
		return
	}
	http.Serve(ln, h)
}

// selfSigned writes a self-signed CA certificate for 127.0.0.1 and its
// key to dir, returning their paths.
func selfSigned(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bench test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// A product serving a certificate of the benchmark's own CA is up once
// it answers 200 over TLS checked against that CA; with the system's
// CAs its certificate never verifies, so it never counts as up.
func TestMeasureColdStartTLS(t *testing.T) {
	dir := t.TempDir()
	cert, key := selfSigned(t, dir)
	cfg := helperConfig(t, "tls")
	cfg.Env = append(cfg.Env, "COLLECT_CERT="+cert, "COLLECT_KEY="+key)
	cfg.URL = strings.Replace(cfg.URL, "http://", "https://", 1)
	cfg.Runs = 2
	pool, err := CertPool(cert)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RootCAs = pool
	rep, err := MeasureColdStart(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range rep.Runs {
		if d < 60*time.Millisecond {
			t.Errorf("run of %v: the 503s counted as up", d)
		}
	}

	cfg.RootCAs, cfg.Runs, cfg.Timeout, cfg.Grace = nil, 1, 500*time.Millisecond, time.Second
	if _, err := MeasureColdStart(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "no 200") {
		t.Errorf("an untrusted certificate: %v", err)
	}
}

func TestCertPool(t *testing.T) {
	dir := t.TempDir()
	cert, key := selfSigned(t, dir)
	if pool, err := CertPool(cert); err != nil || pool == nil {
		t.Fatalf("CertPool: %v", err)
	}
	if _, err := CertPool(key); err == nil || !strings.Contains(err.Error(), "no PEM certificate") {
		t.Errorf("a key file: %v", err)
	}
	if _, err := CertPool(filepath.Join(dir, "none.pem")); err == nil {
		t.Error("a missing file: no error")
	}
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
