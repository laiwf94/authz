package disk

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/laiwf94/authz/bench/datasets"
	"github.com/laiwf94/authz/bench/hdr"
)

// ServeOptions configure Serve.
type ServeOptions struct {
	// Binary is the authz executable to run "authz serve" from.
	Binary string
	// Checks timed checks of doc view run over HTTP after Warmup untimed
	// ones, from Workers concurrent clients.
	Checks, Warmup, Workers int
	// Zipf draws documents and users as MeasureOptions.Zipf does.
	Zipf float64
	Seed uint64
	// Ready is how long the server may take to open the store and listen;
	// 0 is ten minutes.
	Ready time.Duration
	// Log, when set, receives the server's standard error.
	Log io.Writer
}

// ServeResult is one run of Serve: authz serve opened the loaded store
// from disk, answered over its API, took a write, and was restarted.
type ServeResult struct {
	Size          string `json:"size"`
	Relationships int64  `json:"relationships"`
	DiskBytes     int64  `json:"disk_bytes"`
	// ReadySeconds is from starting the process to its listening line,
	// which comes after the store is open.
	ReadySeconds float64 `json:"ready_seconds"`
	Revision     uint64  `json:"revision"`
	// Verified is how many sampled checks the API answered as the dataset
	// fixes them, fully consistent.
	Verified  int       `json:"verified"`
	Checks    int       `json:"checks"`
	Workers   int       `json:"workers"`
	Allowed   int       `json:"allowed"`
	PerSecond float64   `json:"checks_per_second"`
	Latency   Quantiles `json:"latency"`
	// Server is the server's memory after the checks, from its
	// /proc/PID/status.
	Server ProcMemory `json:"server"`
	// Restart is the write and the restart after the checks.
	Restart Restart `json:"restart"`
	Go      string  `json:"go"`
}

// ProcMemory is another process's VmRSS and VmHWM, bytes.
type ProcMemory struct {
	RSS     int64 `json:"rss_bytes"`
	PeakRSS int64 `json:"peak_rss_bytes"`
}

// Restart is what Serve checked across a restart: a relationship written
// over the API before SIGTERM is there after it, at the next revision.
type Restart struct {
	Relationship string  `json:"relationship"`
	Revision     uint64  `json:"revision"`
	ReadySeconds float64 `json:"ready_seconds"`
	// Verified is how many sampled checks, and the written one, were
	// answered rightly after the restart.
	Verified int `json:"verified"`
}

// Serve runs "authz serve" with GRANTD_STORAGE=disk over the store Load
// wrote under dir, in a process of its own, and checks it end to end:
// the store opens at the load's revision, every sampled check is answered
// rightly over HTTP, and Checks drawn checks are timed. Then it writes a
// relationship that the dataset lacks (a new user owning a sampled
// document), stops the server with SIGTERM, which must exit 0, starts it
// again and checks that the write and the sampled answers are there.
//
// The write stays in the store, so the manifest is rewritten with the new
// revision and the write as one more sampled check, which Measure and
// later runs of Serve then ask too. Each run adds a user of its own,
// numbered after the dataset's users and the ones earlier runs added, so
// every run's write is a new revision; none is a user the checks draw, so
// no drawn answer changes.
func Serve(ctx context.Context, dir string, opts ServeOptions) (ServeResult, error) {
	man, err := ReadManifest(dir)
	if err != nil {
		return ServeResult{}, err
	}
	if opts.Binary == "" {
		return ServeResult{}, errors.New("no authz binary")
	}
	if opts.Checks <= 0 {
		return ServeResult{}, errors.New("checks must be positive")
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
	}
	if opts.Zipf != 0 && opts.Zipf <= 1 {
		return ServeResult{}, errors.New("zipf must be above 1, or 0 for uniform draws")
	}
	if opts.Ready <= 0 {
		opts.Ready = 10 * time.Minute
	}
	res := ServeResult{Size: man.Size, Relationships: man.Relationships, Checks: opts.Checks, Workers: opts.Workers, Go: runtime.Version()}
	sdir := filepath.Join(dir, storeDir)
	if res.DiskBytes, err = du(sdir); err != nil {
		return ServeResult{}, err
	}
	env, err := serveEnv(sdir)
	if err != nil {
		return ServeResult{}, err
	}

	srv, err := startServer(ctx, opts.Binary, env, opts.Log, opts.Ready)
	if err != nil {
		return ServeResult{}, err
	}
	defer srv.kill()
	res.ReadySeconds = round(srv.ready.Seconds(), 3)
	c := newClient(srv.addr, env, opts.Workers)
	if res.Revision, err = c.revision(ctx); err != nil {
		return ServeResult{}, err
	}
	if res.Revision != man.Revision {
		return ServeResult{}, fmt.Errorf("authz serve opened the store at revision %d, the manifest records %d", res.Revision, man.Revision)
	}
	if res.Verified, err = c.verify(ctx, man.Expect, ""); err != nil {
		return ServeResult{}, err
	}
	if err := c.drawn(ctx, man.Graph, opts, opts.Warmup, opts.Seed^0x5eed, nil); err != nil {
		return ServeResult{}, err
	}
	h := hdr.MustNew(time.Minute, 3)
	t0 := time.Now()
	if err := c.drawn(ctx, man.Graph, opts, opts.Checks, opts.Seed, func(w *hdr.Histogram, n int) {
		if err := h.Merge(w); err != nil {
			panic(err)
		}
		res.Allowed += n
	}); err != nil {
		return ServeResult{}, err
	}
	res.PerSecond = round(float64(opts.Checks)/time.Since(t0).Seconds(), 0)
	res.Latency = Quantiles{P50: float64(h.Quantile(0.5)), P90: float64(h.Quantile(0.9)), P99: float64(h.Quantile(0.99)),
		P999: float64(h.Quantile(0.999)), Max: float64(h.Max()), Mean: float64(h.Mean())}
	if res.Server, err = procMemory(srv.cmd.Process.Pid); err != nil {
		return ServeResult{}, err
	}

	// A write, then a restart.
	added := Expect{Doc: man.Expect[0].Doc, User: man.Graph.Users, Permission: "edit", Allowed: true}
	for _, e := range man.Expect {
		if e.User >= added.User {
			added.User = e.User + 1
		}
	}
	res.Restart.Relationship = fmt.Sprintf("doc:%s#owner@user:%s", datasets.ObjectID(datasets.TypeDoc, added.Doc), datasets.ObjectID(datasets.TypeUser, added.User))
	at, err := c.write(ctx, res.Restart.Relationship)
	if err != nil {
		return ServeResult{}, err
	}
	if _, err := c.verify(ctx, []Expect{added}, at); err != nil {
		return ServeResult{}, fmt.Errorf("reading the write back: %w", err)
	}
	if err := srv.stop(); err != nil {
		return ServeResult{}, err
	}
	srv, err = startServer(ctx, opts.Binary, env, opts.Log, opts.Ready)
	if err != nil {
		return ServeResult{}, fmt.Errorf("restarting: %w", err)
	}
	defer srv.kill()
	res.Restart.ReadySeconds = round(srv.ready.Seconds(), 3)
	c = newClient(srv.addr, env, opts.Workers)
	if res.Restart.Revision, err = c.revision(ctx); err != nil {
		return ServeResult{}, err
	}
	if res.Restart.Revision != man.Revision+1 {
		return ServeResult{}, fmt.Errorf("after the write and a restart the store is at revision %d, not %d", res.Restart.Revision, man.Revision+1)
	}
	expect := append(slices.Clip(man.Expect), added)
	if res.Restart.Verified, err = c.verify(ctx, expect, ""); err != nil {
		return ServeResult{}, fmt.Errorf("after the restart: %w", err)
	}
	if err := srv.stop(); err != nil {
		return ServeResult{}, err
	}
	man.Revision, man.Expect = res.Restart.Revision, expect
	b, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return ServeResult{}, err
	}
	if err := writeFileSync(filepath.Join(dir, ManifestName), append(b, '\n')); err != nil {
		return ServeResult{}, err
	}
	return res, nil
}

// serveEnv is the server's environment: this process's, without any
// GRANTD_ or AUTHZ_ variable, and a fresh API key and token key.
func serveEnv(sdir string) ([]string, error) {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GRANTD_") && !strings.HasPrefix(kv, "AUTHZ_") {
			env = append(env, kv)
		}
	}
	var k [48]byte
	if _, err := rand.Read(k[:]); err != nil {
		return nil, err
	}
	return append(env, "GRANTD_ADDR=127.0.0.1:0", "GRANTD_STORAGE=disk", "GRANTD_DATA_DIR="+sdir,
		"GRANTD_API_KEYS=authzdisk-"+hex.EncodeToString(k[:16]), "GRANTD_TOKEN_KEY="+hex.EncodeToString(k[16:])), nil
}

func envValue(env []string, name string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}
	return ""
}

// server is one running authz serve.
type server struct {
	cmd    *exec.Cmd
	addr   string
	ready  time.Duration
	exited chan error
	stderr *tail
	// lines holds the last log line of each message the server wrote
	// to standard output, such as "restored a checkpoint from the leader".
	lines sync.Map
}

// logged is the last log line with message msg, or nil.
func (s *server) logged(msg string) map[string]any {
	v, ok := s.lines.Load(msg)
	if !ok {
		return nil
	}
	return v.(map[string]any)
}

// startServer starts bin serve and waits for its listening line.
func startServer(ctx context.Context, bin string, env []string, log io.Writer, wait time.Duration) (*server, error) {
	cmd := exec.Command(bin, "serve")
	cmd.Env = env
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	s := &server{cmd: cmd, exited: make(chan error, 1), stderr: &tail{max: 4096}}
	cmd.Stderr = s.stderr
	if log != nil {
		cmd.Stderr = io.MultiWriter(s.stderr, log)
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	addrc := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		found := false
		for sc.Scan() {
			var line map[string]any
			if json.Unmarshal(sc.Bytes(), &line) != nil {
				continue
			}
			msg, _ := line["msg"].(string)
			s.lines.Store(msg, line)
			if addr, _ := line["addr"].(string); !found && msg == "listening" && addr != "" {
				found = true
				addrc <- addr
			}
		}
		_, _ = io.Copy(io.Discard, out)
		s.exited <- cmd.Wait()
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case s.addr = <-addrc:
		s.ready = time.Since(start)
		return s, nil
	case err := <-s.exited:
		s.exited <- err
		return nil, fmt.Errorf("authz serve exited before listening: %v: %s", err, s.stderr)
	case <-timer.C:
		s.kill()
		return nil, fmt.Errorf("authz serve did not listen within %s: %s", wait, s.stderr)
	case <-ctx.Done():
		s.kill()
		return nil, ctx.Err()
	}
}

// stop sends SIGTERM and waits for a clean exit.
func (s *server) stop() error {
	if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	select {
	case err := <-s.exited:
		s.exited <- err
		if err != nil {
			return fmt.Errorf("authz serve after SIGTERM: %v: %s", err, s.stderr)
		}
		return nil
	case <-time.After(2 * time.Minute):
		s.kill()
		return fmt.Errorf("authz serve did not stop within 2m of SIGTERM: %s", s.stderr)
	}
}

// kill ends the process if it still runs and waits for it.
func (s *server) kill() {
	select {
	case err := <-s.exited:
		s.exited <- err
		return
	default:
	}
	_ = s.cmd.Process.Kill()
	err := <-s.exited
	s.exited <- err
}

// tail keeps the last max bytes written to it.
type tail struct {
	mu  sync.Mutex
	b   []byte
	max int
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append(t.b[:0], t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.b))
}

// client asks one server's API.
type client struct {
	base string
	key  string
	http *http.Client
}

func newClient(addr string, env []string, workers int) *client {
	tr := &http.Transport{MaxIdleConns: workers * 2, MaxIdleConnsPerHost: workers * 2, IdleConnTimeout: time.Minute,
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}
	return &client{base: "http://" + addr, key: strings.Split(envValue(env, "GRANTD_API_KEYS"), ",")[0],
		// A follower's 307 is an answer to count, not to follow.
		http: &http.Client{Transport: tr, Timeout: time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *client) do(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(b))
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: %v", method, path, err)
	}
	return nil
}

// revision reads the revision /readyz reports.
func (c *client) revision(ctx context.Context) (uint64, error) {
	var out struct {
		Status   string `json:"status"`
		Revision string `json:"revision"`
	}
	if err := c.do(ctx, "GET", "/readyz", nil, &out); err != nil {
		return 0, err
	}
	if out.Status != "ok" {
		return 0, fmt.Errorf("/readyz: %q", out.Status)
	}
	return strconv.ParseUint(out.Revision, 10, 64)
}

func checkBody(doc, user int, perm string, mode, token string) []byte {
	b := fmt.Appendf(nil, `{"resource":"doc:%s","permission":%q,"subject":"user:%s","consistency":{"mode":%q`,
		datasets.ObjectID(datasets.TypeDoc, doc), perm, datasets.ObjectID(datasets.TypeUser, user), mode)
	if token != "" {
		b = fmt.Appendf(b, `,"token":%q`, token)
	}
	return append(b, "}}"...)
}

func (c *client) check(ctx context.Context, body []byte) (bool, error) {
	var out struct {
		Allowed *bool `json:"allowed"`
	}
	if err := c.do(ctx, "POST", "/v1/check", body, &out); err != nil {
		return false, err
	}
	if out.Allowed == nil {
		return false, errors.New("a check answer without allowed")
	}
	return *out.Allowed, nil
}

// verify asks every sampled check, fully consistent or, with a token, at
// least as fresh as it, and fails on the first wrong answer.
func (c *client) verify(ctx context.Context, expect []Expect, token string) (int, error) {
	mode := "fully_consistent"
	if token != "" {
		mode = "at_least_as_fresh"
	}
	for i, e := range expect {
		ok, err := c.check(ctx, checkBody(e.Doc, e.User, e.Permission, mode, token))
		if err != nil {
			return i, fmt.Errorf("check %s: %w", describe(e), err)
		}
		if ok != e.Allowed {
			return i, fmt.Errorf("check %s answered %v over the API, the dataset says %v", describe(e), ok, e.Allowed)
		}
	}
	return len(expect), nil
}

// write touches one relationship and returns its written_at token.
func (c *client) write(ctx context.Context, rel string) (string, error) {
	body, _ := json.Marshal(map[string]any{"updates": []map[string]string{{"op": "touch", "relationship": rel}}})
	var out struct {
		WrittenAt string `json:"written_at"`
	}
	if err := c.do(ctx, "POST", "/v1/relationships/write", body, &out); err != nil {
		return "", err
	}
	if out.WrittenAt == "" {
		return "", errors.New("a write answer without written_at")
	}
	return out.WrittenAt, nil
}

// drawn asks n checks of doc view for drawn documents and users over
// opts.Workers clients, as run does through the engine.
func (c *client) drawn(ctx context.Context, g datasets.Graph, opts ServeOptions, n int, seed uint64, done func(*hdr.Histogram, int)) error {
	if n <= 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error
	)
	per, extra := n/opts.Workers, n%opts.Workers
	for w := range opts.Workers {
		count := per
		if w < extra {
			count++
		}
		wg.Add(1)
		go func(w, count int) {
			defer wg.Done()
			r := mrand.New(mrand.NewPCG(seed, uint64(w)))
			docs, users := drawer(r, g.Docs, opts.Zipf), drawer(r, g.Users, opts.Zipf)
			h := hdr.MustNew(time.Minute, 3)
			allowed := 0
			for range count {
				if ctx.Err() != nil {
					return
				}
				body := checkBody(docs(), users(), "view", "minimize_latency", "")
				t := time.Now()
				ok, err := c.check(ctx, body)
				d := time.Since(t)
				if err != nil {
					mu.Lock()
					if first == nil {
						first = err
					}
					mu.Unlock()
					cancel()
					return
				}
				h.Record(d)
				if ok {
					allowed++
				}
			}
			if done != nil {
				mu.Lock()
				done(h, allowed)
				mu.Unlock()
			}
		}(w, count)
	}
	wg.Wait()
	if first != nil {
		return first
	}
	return ctx.Err()
}

// procStatusOf is the status file of process pid; a variable for tests.
var procStatusOf = func(pid int) string { return "/proc/" + strconv.Itoa(pid) + "/status" }

// procMemory reads another process's VmRSS and VmHWM. Where /proc is
// missing both are zero.
func procMemory(pid int) (ProcMemory, error) {
	b, err := os.ReadFile(procStatusOf(pid))
	if errors.Is(err, os.ErrNotExist) && runtime.GOOS != "linux" {
		return ProcMemory{}, nil
	}
	if err != nil {
		return ProcMemory{}, err
	}
	var m ProcMemory
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch k {
		case "VmRSS":
			m.RSS = kB(v)
		case "VmHWM":
			m.PeakRSS = kB(v)
		}
	}
	return m, nil
}
