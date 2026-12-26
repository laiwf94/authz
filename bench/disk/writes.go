package disk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/bench/datasets"
	"github.com/laiwf94/authz/bench/hdr"
)

// WritesOptions configure Writes.
type WritesOptions struct {
	// Binary is the authz executable to run "authz serve" from.
	Binary string
	// Storages are the GRANTD_STORAGE values to measure, "log" or "disk";
	// empty is both.
	Storages []string
	// Writers are the numbers of concurrent clients, one step each; empty
	// is 1, 4, 16, 64 and 256.
	Writers []int
	// Duration is how long each step is timed, after Warmup untimed.
	// Duration 0 is ten seconds; Warmup 0 is none.
	Duration, Warmup time.Duration
	// Ready is how long the server may take to listen; 0 is a minute.
	Ready time.Duration
	// Log, when set, receives the server's standard error.
	Log io.Writer
}

// WritesResult is one run of Writes.
type WritesResult struct {
	// Label names the binary in reports, such as "before" or a commit.
	Label   string       `json:"label,omitempty"`
	Steps   []WritesStep `json:"steps"`
	Seconds float64      `json:"step_seconds"`
	Go      string       `json:"go"`
	CPUs    int          `json:"cpus"`
}

// WritesStep is one storage at one number of writers.
type WritesStep struct {
	Storage string `json:"storage"`
	Writers int    `json:"writers"`
	// Writes is how many writes were acknowledged in the timed window.
	Writes    int64     `json:"writes"`
	PerSecond float64   `json:"writes_per_second"`
	Latency   Quantiles `json:"latency"`
	// Revision is the head after the step; Restarted is the head the
	// server opened at after SIGTERM and a restart, which must be the same
	// and must cover every acknowledged write.
	Revision  uint64 `json:"revision"`
	Restarted uint64 `json:"restarted_revision"`
	// DiskBytes is the data directory's size after the step.
	DiskBytes int64 `json:"disk_bytes"`
}

// Writes measures relationship write throughput end to end: for each
// storage and each number of writers it starts "authz serve" over a new
// data directory under dir (so every binary compared runs on the same
// disk), writes the dataset schema, and runs that many clients in a
// closed loop, each sending POST /v1/relationships/write of one touch of
// a relationship no one else writes and waiting for the answer before
// the next. Every commit is fsynced (the server's default), so with one
// writer a write costs at least one fsync, and more writers gain only as
// far as the server lets concurrent writes share them.
//
// Each step then checks durability: the head must have moved by exactly
// the writes acknowledged (warmup included), and after SIGTERM, which
// must exit 0, a restarted server must open at the same head.
func Writes(ctx context.Context, dir string, opts WritesOptions) (WritesResult, error) {
	if opts.Binary == "" {
		return WritesResult{}, errors.New("no authz binary")
	}
	if len(opts.Storages) == 0 {
		opts.Storages = []string{"log", "disk"}
	}
	for _, s := range opts.Storages {
		if s != "log" && s != "disk" {
			return WritesResult{}, fmt.Errorf("storage %q: want log or disk", s)
		}
	}
	if len(opts.Writers) == 0 {
		opts.Writers = []int{1, 4, 16, 64, 256}
	}
	for _, n := range opts.Writers {
		if n <= 0 {
			return WritesResult{}, fmt.Errorf("writers %d: must be positive", n)
		}
	}
	if opts.Duration <= 0 {
		opts.Duration = 10 * time.Second
	}
	if opts.Warmup < 0 {
		return WritesResult{}, errors.New("warmup must not be negative")
	}
	if opts.Ready <= 0 {
		opts.Ready = time.Minute
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return WritesResult{}, err
	}
	res := WritesResult{Seconds: opts.Duration.Seconds(), Go: runtime.Version(), CPUs: runtime.NumCPU()}
	for _, storage := range opts.Storages {
		for _, n := range opts.Writers {
			st, err := writesStep(ctx, dir, storage, n, opts)
			if err != nil {
				return WritesResult{}, fmt.Errorf("%s, %d writers: %w", storage, n, err)
			}
			res.Steps = append(res.Steps, st)
		}
	}
	return res, nil
}

func writesStep(ctx context.Context, dir, storage string, writers int, opts WritesOptions) (WritesStep, error) {
	ddir, err := os.MkdirTemp(dir, "writes-"+storage+"-")
	if err != nil {
		return WritesStep{}, err
	}
	defer os.RemoveAll(ddir)
	env, err := serveEnv(ddir)
	if err != nil {
		return WritesStep{}, err
	}
	env = slices.DeleteFunc(env, func(kv string) bool { return kv == "GRANTD_STORAGE=disk" })
	env = append(env, "GRANTD_STORAGE="+storage)

	srv, err := startServer(ctx, opts.Binary, env, opts.Log, opts.Ready)
	if err != nil {
		return WritesStep{}, err
	}
	defer srv.kill()
	c := newClient(srv.addr, env, writers)
	body, _ := json.Marshal(map[string]string{"schema": datasets.Schema})
	var put map[string]any
	if err := c.do(ctx, "PUT", "/v1/schema", body, &put); err != nil {
		return WritesStep{}, err
	}
	start, err := c.revision(ctx)
	if err != nil {
		return WritesStep{}, err
	}

	st := WritesStep{Storage: storage, Writers: writers}
	acked, h, elapsed, err := c.writeLoop(ctx, writers, opts.Warmup, opts.Duration)
	if err != nil {
		return WritesStep{}, err
	}
	st.Writes = h.Count()
	st.PerSecond = round(float64(st.Writes)/elapsed.Seconds(), 0)
	st.Latency = Quantiles{P50: float64(h.Quantile(0.5)), P90: float64(h.Quantile(0.9)), P99: float64(h.Quantile(0.99)),
		P999: float64(h.Quantile(0.999)), Max: float64(h.Max()), Mean: float64(h.Mean())}
	if st.Revision, err = c.revision(ctx); err != nil {
		return WritesStep{}, err
	}
	if st.Revision != start+uint64(acked) {
		return WritesStep{}, fmt.Errorf("%d writes were acknowledged from revision %d, but the head is %d", acked, start, st.Revision)
	}
	if err := srv.stop(); err != nil {
		return WritesStep{}, err
	}
	if st.DiskBytes, err = du(ddir); err != nil {
		return WritesStep{}, err
	}
	srv, err = startServer(ctx, opts.Binary, env, opts.Log, opts.Ready)
	if err != nil {
		return WritesStep{}, fmt.Errorf("restarting: %w", err)
	}
	defer srv.kill()
	if st.Restarted, err = newClient(srv.addr, env, 1).revision(ctx); err != nil {
		return WritesStep{}, err
	}
	if st.Restarted != st.Revision {
		return WritesStep{}, fmt.Errorf("after a restart the store is at revision %d, not %d", st.Restarted, st.Revision)
	}
	return st, srv.stop()
}

// writeLoop runs writers clients in a closed loop for warmup and then
// duration, each touching relationships of its own, and returns how many
// writes were acknowledged in all, the histogram of the timed ones and how
// long the timed window lasted, which is longer than duration when no
// write had finished by then. Any failed write stops the loop.
func (c *client) writeLoop(ctx context.Context, writers int, warmup, duration time.Duration) (int64, *hdr.Histogram, time.Duration, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		first   error
		acked   atomic.Int64
		counted atomic.Int64
		timed   atomic.Bool
		stopped atomic.Bool
	)
	h := hdr.MustNew(time.Minute, 3)
	for w := range writers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			own := hdr.MustNew(time.Minute, 3)
			prefix := "doc:w" + strconv.Itoa(w) + "n"
			for i := 0; !stopped.Load(); i++ {
				rel := prefix + strconv.Itoa(i) + "#editor@user:u" + strconv.Itoa(i%1000)
				rec := timed.Load()
				t := time.Now()
				_, err := c.write(ctx, rel)
				d := time.Since(t)
				if err != nil {
					if stopped.Load() && ctx.Err() != nil {
						break
					}
					mu.Lock()
					if first == nil {
						first = fmt.Errorf("write %s: %w", rel, err)
					}
					mu.Unlock()
					stopped.Store(true)
					cancel()
					break
				}
				acked.Add(1)
				// A write that began in the warmup is not timed, and one
				// that ends after the window is not counted, so the count
				// over the window is the writes the window completed.
				if rec && !stopped.Load() {
					own.Record(d)
					counted.Add(1)
				}
			}
			mu.Lock()
			if err := h.Merge(own); err != nil && first == nil {
				first = err
			}
			mu.Unlock()
		}(w)
	}
	var elapsed time.Duration
	wait := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if wait(warmup) {
		timed.Store(true)
		t0 := time.Now()
		if wait(duration) {
			// On a disk slower than the window no write may finish in it.
			// Keep timing until one has, so the step reports a rate and
			// latencies from the time it really took, for at most the
			// longest latency the histogram holds.
			for counted.Load() == 0 && time.Since(t0) < time.Minute && wait(5*time.Millisecond) {
			}
		}
		elapsed = time.Since(t0)
	}
	stopped.Store(true)
	wg.Wait()
	if first != nil {
		return 0, nil, 0, first
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, 0, err
	}
	return acked.Load(), h, elapsed, nil
}
