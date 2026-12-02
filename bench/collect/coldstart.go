package collect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"
)

// ColdStartConfig says how to start a product and how to tell it is up.
type ColdStartConfig struct {
	// Command is the program and its arguments, such as
	// ["./authz", "serve"] or ["docker", "run", "--rm", ...]. It is
	// started afresh for every run.
	Command []string
	Env     []string // appended to the environment of this process
	Dir     string   // working directory; empty for the current one
	// URL answers 200 once the product serves, such as its health check.
	URL string
	// Runs is how many cold starts to measure (default 10).
	Runs int
	// Poll is the wait between requests to URL (default 1ms). Each
	// request opens its own connection, so a refused one costs only the
	// round trip.
	Poll time.Duration
	// Timeout bounds one run, from exec to the first 200 (default 30s).
	Timeout time.Duration
	// Grace is how long a stopped product has between SIGTERM and SIGKILL
	// (default 5s).
	Grace time.Duration
	// RootCAs, if set, are the CAs an https URL's certificate is checked
	// against instead of the system's, for a product serving a
	// certificate of the benchmark's own CA.
	RootCAs *x509.CertPool
}

// CertPool reads a PEM file of CA certificates, such as the CA
// bench/products/verify-identity.sh makes; a file with no certificate in
// it is an error.
func CertPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("collect: no PEM certificate in %s", path)
	}
	return pool, nil
}

// ColdStartReport is the cold starts of one command.
type ColdStartReport struct {
	Command []string        `json:"command"`
	URL     string          `json:"url"`
	Runs    []time.Duration `json:"runs_ns"`
	Min     time.Duration   `json:"min_ns"`
	Median  time.Duration   `json:"median_ns"`
	Max     time.Duration   `json:"max_ns"`
}

// MeasureColdStart starts cfg.Command cfg.Runs times, one after another,
// and measures each time from just before exec to the first 200 from
// cfg.URL; anything else, a refused connection or a certificate that does
// not verify included, means not yet.
// After each run the product gets SIGTERM, then SIGKILL after cfg.Grace,
// and the next run waits until it has exited. Before every run nothing may
// answer at cfg.URL, so a product left running never passes for a fast
// start. A run fails if the product exits before answering 200 or takes
// longer than cfg.Timeout; its output is in the error.
func MeasureColdStart(ctx context.Context, cfg ColdStartConfig) (ColdStartReport, error) {
	if len(cfg.Command) == 0 || cfg.URL == "" {
		return ColdStartReport{}, errors.New("collect: cold start needs a command and a URL")
	}
	if cfg.Runs <= 0 {
		cfg.Runs = 10
	}
	if cfg.Poll <= 0 {
		cfg.Poll = time.Millisecond
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Grace <= 0 {
		cfg.Grace = 5 * time.Second
	}
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil,
			TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs, MinVersion: tls.VersionTLS12}},
		Timeout: time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	rep := ColdStartReport{Command: cfg.Command, URL: cfg.URL}
	for i := range cfg.Runs {
		d, err := coldStart(ctx, cfg, client)
		if err != nil {
			return ColdStartReport{}, fmt.Errorf("collect: cold start run %d: %w", i+1, err)
		}
		rep.Runs = append(rep.Runs, d)
	}
	sorted := slices.Clone(rep.Runs)
	slices.Sort(sorted)
	rep.Min, rep.Max = sorted[0], sorted[len(sorted)-1]
	rep.Median = sorted[(len(sorted)-1)/2]
	return rep, nil
}

// answer is the status of one GET of url, or 0 when there was none.
func answer(ctx context.Context, client *http.Client, url string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	return resp.StatusCode, nil
}

func coldStart(ctx context.Context, cfg ColdStartConfig, client *http.Client) (time.Duration, error) {
	if code, err := answer(ctx, client, cfg.URL); err != nil {
		return 0, err
	} else if code != 0 {
		return 0, fmt.Errorf("%s already answers %d before the start", cfg.URL, code)
	}
	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	cmd.Env = append(os.Environ(), cfg.Env...)
	cmd.Dir = cfg.Dir
	out := &tail{max: 4096}
	cmd.Stdout, cmd.Stderr = out, out
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	exited := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(exited) }()
	defer stop(cmd, exited, cfg.Grace)

	deadline := time.NewTimer(cfg.Timeout)
	defer deadline.Stop()
	poll := time.NewTimer(0)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-exited:
			return 0, fmt.Errorf("%s exited before answering 200 (%v): %s", cfg.Command[0], waitErr, out)
		case <-deadline.C:
			return 0, fmt.Errorf("no 200 from %s within %v: %s", cfg.URL, cfg.Timeout, out)
		case <-poll.C:
		}
		code, err := answer(ctx, client, cfg.URL)
		if err != nil {
			return 0, err
		}
		if code == http.StatusOK {
			return time.Since(start), nil
		}
		poll.Reset(cfg.Poll)
	}
}

// stop ends a started command and waits for it to exit.
func stop(cmd *exec.Cmd, exited <-chan struct{}, grace time.Duration) {
	select {
	case <-exited:
		return
	default:
	}
	cmd.Process.Signal(syscall.SIGTERM)
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case <-exited:
	case <-t.C:
		cmd.Process.Kill()
		<-exited
	}
}

// tail keeps the last max bytes written to it.
type tail struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if over := len(t.b) - t.max; over > 0 {
		t.b = t.b[over:]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.TrimSpace(t.b))
}
