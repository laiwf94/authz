// Package disk measures the authorization store on disk at scale (#89):
// a seeded dataset (bench/datasets) is loaded into internal/authz/store
// over internal/platform/diskstore, the store is closed, and a fresh
// process opens it again and answers checks from disk, recording check
// latency, the time to open, the size on disk and the process's resident
// memory.
//
// Load and Measure are separate so the measured process holds only what
// serving needs: authzdisk runs Measure in a child process, so the memory
// a load used (its memtables, the generator) is not counted.
//
// Every load also samples, from the generated relationships themselves,
// checks whose answers the dataset fixes: a document's owner can edit it,
// and a user a document bans cannot view it. Measure asks them all after
// the restart and fails on a wrong answer, so a measurement is never taken
// over a store that lost or garbled its data.
package disk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laiwf94/authz/bench/datasets"
	"github.com/laiwf94/authz/bench/hdr"
	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/authz/token"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// ManifestName is the file Load writes beside the store's own files: what
// was loaded and the sampled checks.
const ManifestName = "authzdisk.json"

// storeDir is where the diskstore lives under a load's directory.
const storeDir = "store"

// Samples is how many checks of each kind Load samples.
const Samples = 500

// Expect is one sampled check and the answer the dataset fixes for it.
type Expect struct {
	Doc        int    `json:"doc"`
	User       int    `json:"user"`
	Permission string `json:"permission"`
	Allowed    bool   `json:"allowed"`
}

// Manifest describes a loaded directory.
type Manifest struct {
	Size          string          `json:"size"`
	Graph         datasets.Graph  `json:"graph"`
	Relationships int64           `json:"relationships"`
	Revision      uint64          `json:"revision"`
	Load          LoadResult      `json:"load"`
	Expect        []Expect        `json:"expect"`
	Store         diskstore.Stats `json:"store"`
}

// LoadResult is what loading cost.
type LoadResult struct {
	Seconds   float64 `json:"seconds"`
	PerSecond float64 `json:"relationships_per_second"`
	Batch     int     `json:"batch"`
	// PeakRSS is the loading process's peak resident set (VmHWM), bytes.
	PeakRSS int64 `json:"peak_rss_bytes"`
}

// LoadOptions configure Load.
type LoadOptions struct {
	// Size names the dataset (a preset or a count, datasets.ParseSize).
	Size string
	Seed uint64
	// Batch is the updates per write; 0 is store.MaxUpdatesPerWrite.
	Batch int
	// Progress, when set, is called about every second with the count
	// written so far.
	Progress func(written, total int64)
}

// Load generates the dataset and writes it into a new disk store under
// dir, which must not hold one already, then flushes and closes it. The
// log is fsynced in the background (wal.SyncInterval) rather than on every
// write, as a bulk import would, and fsynced in full before Load returns.
func Load(ctx context.Context, dir string, opts LoadOptions) (Manifest, error) {
	n, err := datasets.ParseSize(opts.Size)
	if err != nil {
		return Manifest{}, err
	}
	g, err := datasets.Size(n, opts.Seed)
	if err != nil {
		return Manifest{}, err
	}
	batch := opts.Batch
	if batch <= 0 {
		batch = store.MaxUpdatesPerWrite
	}
	if batch > store.MaxUpdatesPerWrite {
		return Manifest{}, fmt.Errorf("a batch holds at most %d updates", store.MaxUpdatesPerWrite)
	}
	if _, err := os.Stat(filepath.Join(dir, ManifestName)); err == nil {
		return Manifest{}, fmt.Errorf("%s already holds a loaded store", dir)
	}
	sdir := filepath.Join(dir, storeDir)
	if err := os.MkdirAll(sdir, 0o755); err != nil {
		return Manifest{}, err
	}
	if ents, err := os.ReadDir(sdir); err != nil {
		return Manifest{}, err
	} else if len(ents) > 0 {
		return Manifest{}, fmt.Errorf("%s is not empty", sdir)
	}
	ds, err := diskstore.Open(sdir, diskstore.Options{Sync: wal.SyncInterval})
	if err != nil {
		return Manifest{}, err
	}
	man, err := load(ctx, ds, g, batch, opts.Progress)
	if err == nil {
		err = ds.Flush()
	}
	if err == nil {
		man.Store = ds.Stats()
	}
	if cerr := ds.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Manifest{}, err
	}
	man.Size = opts.Size
	man.Load.PeakRSS = ReadMemory().PeakRSS
	b, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	if err := writeFileSync(filepath.Join(dir, ManifestName), append(b, '\n')); err != nil {
		return Manifest{}, err
	}
	return man, nil
}

func load(ctx context.Context, ds *diskstore.Store, g datasets.Graph, batch int, progress func(int64, int64)) (Manifest, error) {
	ts, err := store.NewTenants(ds)
	if err != nil {
		return Manifest{}, err
	}
	st, err := store.Open(store.Options{Storage: ts})
	if err != nil {
		return Manifest{}, err
	}
	defer st.Close()
	if _, err := st.WriteSchema(datasets.Schema); err != nil {
		return Manifest{}, err
	}
	total := g.Count()
	sample := newSampler(g)
	start := time.Now()
	lastReport := start
	ups := make([]store.Update, 0, batch)
	var written int64
	flush := func() error {
		if len(ups) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := st.Write(ups, nil); err != nil {
			return fmt.Errorf("write at relationship %d: %w", written, err)
		}
		written += int64(len(ups))
		ups = ups[:0]
		if progress != nil && time.Since(lastReport) >= time.Second {
			lastReport = time.Now()
			progress(written, total)
		}
		return nil
	}
	err = g.Each(func(r *datasets.Relationship) error {
		sample.see(r)
		ups = append(ups, store.Update{Op: store.OpTouch, Relationship: toStore(r)})
		if len(ups) == batch {
			return flush()
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return Manifest{}, err
	}
	secs := time.Since(start).Seconds()
	if written != total {
		return Manifest{}, fmt.Errorf("wrote %d relationships of %d", written, total)
	}
	return Manifest{Graph: g, Relationships: written, Revision: uint64(st.Head()), Expect: sample.expect(),
		Load: LoadResult{Seconds: round(secs, 2), PerSecond: round(float64(written)/secs, 0), Batch: batch}}, nil
}

func toStore(r *datasets.Relationship) store.Relationship {
	sub := "*"
	if r.Subject != datasets.Wildcard {
		sub = datasets.ObjectID(r.SubjectType, r.Subject)
	}
	return store.Relationship{ResourceType: r.ResourceType, ResourceID: datasets.ObjectID(r.ResourceType, r.Resource),
		Relation: r.Relation, SubjectType: r.SubjectType, SubjectID: sub, SubjectRelation: r.SubjectRelation}
}

// sampler keeps the owners of up to Samples documents spread evenly over
// the documents, and the bans of the first Samples documents that ban a
// user. An owner can always edit (edit has no exclusion) and a banned user
// can never view (view excludes banned), whatever else the graph holds.
type sampler struct {
	every  int
	owners map[int]int
	bans   map[int][]int
	order  []int
}

func newSampler(g datasets.Graph) *sampler {
	return &sampler{every: max(g.Docs/Samples, 1), owners: map[int]int{}, bans: map[int][]int{}}
}

func (s *sampler) see(r *datasets.Relationship) {
	if r.ResourceType != datasets.TypeDoc {
		return
	}
	switch r.Relation {
	case "owner":
		if r.Resource%s.every == 0 && len(s.owners) < Samples {
			s.owners[r.Resource] = r.Subject
			s.order = append(s.order, r.Resource)
		}
	case "banned":
		if len(s.bans) < Samples || s.bans[r.Resource] != nil {
			s.bans[r.Resource] = append(s.bans[r.Resource], r.Subject)
		}
	}
}

func (s *sampler) expect() []Expect {
	var out []Expect
	for _, d := range s.order {
		out = append(out, Expect{Doc: d, User: s.owners[d], Permission: "edit", Allowed: true})
	}
	docs := make([]int, 0, len(s.bans))
	for d := range s.bans {
		docs = append(docs, d)
	}
	slices.Sort(docs)
	for _, d := range docs {
		for _, u := range s.bans[d] {
			out = append(out, Expect{Doc: d, User: u, Permission: "view", Allowed: false})
		}
	}
	return out
}

// ReadManifest reads a loaded directory's manifest.
func ReadManifest(dir string) (Manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("%s: %v", ManifestName, err)
	}
	if m.Relationships <= 0 || m.Graph.Docs <= 0 || m.Graph.Users <= 0 || len(m.Expect) == 0 {
		return Manifest{}, fmt.Errorf("%s: incomplete manifest", ManifestName)
	}
	return m, nil
}

// MeasureOptions configure Measure.
type MeasureOptions struct {
	// Checks is how many timed checks to run; Warmup checks run first,
	// untimed.
	Checks, Warmup int
	// Workers run checks concurrently; 0 is GOMAXPROCS.
	Workers int
	// Zipf, above 1, draws documents and users so low numbers are hot,
	// as authzbench -zipf does; 0 draws uniformly.
	Zipf float64
	// CacheSize is the engine's check cache, as GRANTD_CACHE_SIZE; serve's
	// default is 100,000.
	CacheSize int
	Seed      uint64
}

// Result is one measurement of a loaded store served from disk.
type Result struct {
	Size          string  `json:"size"`
	Relationships int64   `json:"relationships"`
	DiskBytes     int64   `json:"disk_bytes"`
	OpenSeconds   float64 `json:"open_seconds"`
	// Verified is how many sampled checks were answered as the dataset
	// fixes them.
	Verified int `json:"verified"`
	Checks   int `json:"checks"`
	Workers  int `json:"workers"`
	// Allowed is how many timed checks were allowed.
	Allowed   int     `json:"allowed"`
	PerSecond float64 `json:"checks_per_second"`
	// Latency is per check, in nanoseconds.
	Latency Quantiles `json:"latency"`
	// Memory is read after the checks; its peak covers the whole process.
	Memory Memory          `json:"memory"`
	Store  diskstore.Stats `json:"store"`
	Go     string          `json:"go"`
}

// Quantiles of a latency histogram, nanoseconds.
type Quantiles struct {
	P50  float64 `json:"p50_ns"`
	P90  float64 `json:"p90_ns"`
	P99  float64 `json:"p99_ns"`
	P999 float64 `json:"p999_ns"`
	Max  float64 `json:"max_ns"`
	Mean float64 `json:"mean_ns"`
}

// Measure opens the store Load wrote under dir, with the disk store's
// defaults (every commit fsynced), asks the sampled checks, then runs
// Warmup and Checks checks of doc view for drawn documents and users
// through the engine, as authz serve's handlers do, and reads the
// process's memory.
func Measure(ctx context.Context, dir string, opts MeasureOptions) (Result, error) {
	man, err := ReadManifest(dir)
	if err != nil {
		return Result{}, err
	}
	if opts.Checks <= 0 {
		return Result{}, errors.New("checks must be positive")
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
	}
	if opts.Zipf != 0 && opts.Zipf <= 1 {
		return Result{}, errors.New("zipf must be above 1, or 0 for uniform draws")
	}
	res := Result{Size: man.Size, Relationships: man.Relationships, Checks: opts.Checks, Workers: opts.Workers, Go: runtime.Version()}
	if res.DiskBytes, err = du(filepath.Join(dir, storeDir)); err != nil {
		return Result{}, err
	}
	start := time.Now()
	ds, err := diskstore.Open(filepath.Join(dir, storeDir), diskstore.Options{})
	if err != nil {
		return Result{}, err
	}
	defer ds.Close()
	ts, err := store.NewTenants(ds)
	if err != nil {
		return Result{}, err
	}
	st, err := store.Open(store.Options{Storage: ts})
	if err != nil {
		return Result{}, err
	}
	defer st.Close()
	res.OpenSeconds = round(time.Since(start).Seconds(), 3)
	if got := uint64(st.Head()); got != man.Revision {
		return Result{}, fmt.Errorf("the store opened at revision %d, the manifest records %d", got, man.Revision)
	}
	tokens, err := token.NewIssuer(make([]byte, 32))
	if err != nil {
		return Result{}, err
	}
	eng, err := engine.New(engine.Options{Store: st, Tokens: tokens, CacheSize: opts.CacheSize})
	if err != nil {
		return Result{}, err
	}
	for _, e := range man.Expect {
		r, err := eng.Check(ctx, checkReq(e.Doc, e.User, e.Permission, engine.FullyConsistent))
		if err != nil {
			return Result{}, fmt.Errorf("check %s: %w", describe(e), err)
		}
		if r.Allowed != e.Allowed {
			return Result{}, fmt.Errorf("check %s answered %v after the restart, the dataset says %v", describe(e), r.Allowed, e.Allowed)
		}
		res.Verified++
	}
	if err := run(ctx, eng, man.Graph, opts, opts.Warmup, opts.Seed^0x5eed, nil); err != nil {
		return Result{}, err
	}
	h := hdr.MustNew(time.Minute, 3)
	t0 := time.Now()
	allowed := 0
	if err := run(ctx, eng, man.Graph, opts, opts.Checks, opts.Seed, func(w *hdr.Histogram, n int) {
		if err := h.Merge(w); err != nil {
			panic(err)
		}
		allowed += n
	}); err != nil {
		return Result{}, err
	}
	elapsed := time.Since(t0)
	res.Allowed = allowed
	res.PerSecond = round(float64(opts.Checks)/elapsed.Seconds(), 0)
	res.Latency = Quantiles{P50: float64(h.Quantile(0.5)), P90: float64(h.Quantile(0.9)), P99: float64(h.Quantile(0.99)),
		P999: float64(h.Quantile(0.999)), Max: float64(h.Max()), Mean: float64(h.Mean())}
	res.Store = ds.Stats()
	res.Memory = ReadMemory()
	return res, nil
}

func checkReq(doc, user int, perm string, mode engine.Mode) engine.CheckRequest {
	return engine.CheckRequest{ResourceType: datasets.TypeDoc, ResourceID: datasets.ObjectID(datasets.TypeDoc, doc), Permission: perm,
		Subject: store.Subject{Type: datasets.TypeUser, ID: datasets.ObjectID(datasets.TypeUser, user)}, Consistency: engine.Consistency{Mode: mode}}
}

func describe(e Expect) string {
	return fmt.Sprintf("doc:d%d#%s@user:u%d", e.Doc, e.Permission, e.User)
}

// run asks n checks over opts.Workers goroutines, each with its own
// random stream and histogram, handed to done (under a lock) at the end.
func run(ctx context.Context, eng *engine.Local, g datasets.Graph, opts MeasureOptions, n int, seed uint64, done func(*hdr.Histogram, int)) error {
	if n <= 0 {
		return nil
	}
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
			r := rand.New(rand.NewPCG(seed, uint64(w)))
			docs, users := drawer(r, g.Docs, opts.Zipf), drawer(r, g.Users, opts.Zipf)
			h := hdr.MustNew(time.Minute, 3)
			allowed := 0
			for i := 0; i < count; i++ {
				if i%1024 == 0 && ctx.Err() != nil {
					break
				}
				req := checkReq(docs(), users(), "view", engine.MinimizeLatency)
				t := time.Now()
				res, err := eng.Check(ctx, req)
				d := time.Since(t)
				if err != nil {
					mu.Lock()
					if first == nil {
						first = fmt.Errorf("check doc:%s#view@user:%s: %w", req.ResourceID, req.Subject.ID, err)
					}
					mu.Unlock()
					return
				}
				h.Record(d)
				if res.Allowed {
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

func drawer(r *rand.Rand, n int, s float64) func() int {
	if s > 1 && n > 1 {
		z := rand.NewZipf(r, s, 1, uint64(n-1))
		return func() int { return int(z.Uint64()) }
	}
	return func() int { return r.IntN(n) }
}

// Memory is a process's memory, bytes.
type Memory struct {
	// RSS and PeakRSS are /proc/self/status's VmRSS and VmHWM: what the
	// kernel holds resident for the process now and at most so far. They
	// are zero where /proc is missing.
	RSS     int64 `json:"rss_bytes"`
	PeakRSS int64 `json:"peak_rss_bytes"`
	// HeapInuse and Sys are the Go runtime's own view.
	HeapInuse uint64 `json:"heap_inuse_bytes"`
	Sys       uint64 `json:"go_sys_bytes"`
}

// procStatus is read for VmRSS and VmHWM; a variable for tests.
var procStatus = "/proc/self/status"

// ReadMemory reads the process's memory now.
func ReadMemory() Memory {
	var m Memory
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.HeapInuse, m.Sys = ms.HeapInuse, ms.Sys
	f, err := os.Open(procStatus)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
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
	return m
}

// kB reads "  1234 kB" as bytes; zero when it does not parse.
func kB(v string) int64 {
	f := strings.Fields(v)
	if len(f) != 2 || f[1] != "kB" {
		return 0
	}
	n, err := strconv.ParseInt(f[0], 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n << 10
}

// du is the total size of the regular files under dir.
func du(dir string) (int64, error) {
	var n int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			n += info.Size()
		}
		return nil
	})
	return n, err
}

func writeFileSync(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func round(x float64, digits int) float64 {
	p := 1.0
	for range digits {
		p *= 10
	}
	return float64(int64(x*p+0.5)) / p
}
