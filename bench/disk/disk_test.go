package disk

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/bench/datasets"
	"github.com/laiwf94/authz/internal/authz/store"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
)

func loaded(t *testing.T, size string) (string, Manifest) {
	t.Helper()
	dir := t.TempDir()
	var calls int
	m, err := Load(context.Background(), dir, LoadOptions{Size: size, Seed: 3, Batch: 250, Progress: func(w, total int64) {
		calls++
		if w <= 0 || w > total {
			t.Errorf("progress %d of %d", w, total)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	return dir, m
}

func TestLoadAndMeasure(t *testing.T) {
	dir, m := loaded(t, "30k")
	g, _ := datasets.Size(30_000, 3)
	if m.Graph != g || m.Relationships != g.Count() || m.Size != "30k" || m.Load.Batch != 250 {
		t.Fatalf("manifest %+v", m)
	}
	// One revision for the schema and one per batch of 250.
	if want := 1 + (g.Count()+249)/250; int64(m.Revision) != want {
		t.Fatalf("revision %d, want %d", m.Revision, want)
	}
	if m.Load.PerSecond <= 0 || m.Store.Segments == 0 || m.Store.MemtableBytes != 0 {
		t.Fatalf("load %+v store %+v", m.Load, m.Store)
	}
	owners, bans := 0, 0
	for _, e := range m.Expect {
		switch {
		case e.Permission == "edit" && e.Allowed:
			owners++
		case e.Permission == "view" && !e.Allowed:
			bans++
		default:
			t.Fatalf("expectation %+v", e)
		}
		if e.Doc < 0 || e.Doc >= g.Docs || e.User < 0 || e.User >= g.Users {
			t.Fatalf("expectation out of range %+v", e)
		}
	}
	if owners == 0 || bans == 0 || owners > Samples {
		t.Fatalf("%d owners and %d bans sampled", owners, bans)
	}
	back, err := ReadManifest(dir)
	if err != nil || back.Revision != m.Revision || len(back.Expect) != len(m.Expect) {
		t.Fatalf("read back %+v, %v", back, err)
	}

	// Every relationship the generator emits is in the store, and nothing else.
	ds, err := diskstore.Open(filepath.Join(dir, storeDir), diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := store.NewTenants(ds)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Storage: ts})
	if err != nil {
		t.Fatal(err)
	}
	want := map[store.Relationship]bool{}
	g.Each(func(r *datasets.Relationship) error { want[toStore(r)] = true; return nil })
	n := 0
	for _, typ := range []string{"user", "group", "folder", "doc"} {
		after := ""
		for {
			rels, next, err := st.Read(st.Head(), store.Filter{ResourceType: typ}, after, store.MaxReadLimit)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rels {
				if !want[r] {
					t.Fatalf("unexpected %v", r)
				}
				n++
			}
			if next == "" {
				break
			}
			after = next
		}
	}
	if int64(n) != g.Count() {
		t.Fatalf("read %d relationships, generated %d", n, g.Count())
	}
	st.Close()
	ds.Close()

	res, err := Measure(context.Background(), dir, MeasureOptions{Checks: 3000, Warmup: 300, Workers: 3, Zipf: 1.1, CacheSize: 1000, Seed: 9})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified != len(m.Expect) || res.Checks != 3000 || res.Workers != 3 || res.Size != "30k" || res.Relationships != g.Count() {
		t.Fatalf("result %+v", res)
	}
	if res.Allowed <= 0 || res.Allowed >= res.Checks {
		t.Fatalf("%d of %d checks allowed: the draws do not reach both answers", res.Allowed, res.Checks)
	}
	l := res.Latency
	if !(l.P50 > 0 && l.P50 <= l.P90 && l.P90 <= l.P99 && l.P99 <= l.P999 && l.P999 <= l.Max && l.Mean > 0) {
		t.Fatalf("latency %+v", l)
	}
	if res.DiskBytes <= 0 || res.OpenSeconds < 0 || res.PerSecond <= 0 || res.Store.Segments == 0 || res.Go == "" {
		t.Fatalf("result %+v", res)
	}
	if _, err := os.Stat(procStatus); err == nil && (res.Memory.RSS <= 0 || res.Memory.PeakRSS < res.Memory.RSS) {
		t.Fatalf("memory %+v", res.Memory)
	}

	// The same seed draws the same checks; uniform draws work too.
	again, err := Measure(context.Background(), dir, MeasureOptions{Checks: 3000, Workers: 3, Zipf: 1.1, CacheSize: 1000, Seed: 9})
	if err != nil || again.Allowed != res.Allowed {
		t.Fatalf("allowed %d then %d, %v", res.Allowed, again.Allowed, err)
	}
	if u, err := Measure(context.Background(), dir, MeasureOptions{Checks: 500}); err != nil || u.Workers <= 0 {
		t.Fatalf("uniform: %+v, %v", u, err)
	}
}

func TestLoadRefuses(t *testing.T) {
	ctx := context.Background()
	for name, opts := range map[string]LoadOptions{
		"bad size":  {Size: "lots"},
		"too small": {Size: "10"},
		"big batch": {Size: "1k", Batch: store.MaxUpdatesPerWrite + 1},
	} {
		if _, err := Load(ctx, t.TempDir(), opts); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	dir, _ := loaded(t, "1k")
	if _, err := Load(ctx, dir, LoadOptions{Size: "1k"}); err == nil || !strings.Contains(err.Error(), "already holds") {
		t.Fatalf("loading twice: %v", err)
	}
	busy := t.TempDir()
	os.MkdirAll(filepath.Join(busy, storeDir), 0o755)
	os.WriteFile(filepath.Join(busy, storeDir, "x"), nil, 0o644)
	if _, err := Load(ctx, busy, LoadOptions{Size: "1k"}); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("a store directory with files: %v", err)
	}
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o644)
	if _, err := Load(ctx, file, LoadOptions{Size: "1k"}); err == nil {
		t.Fatal("a file for a directory")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Load(cancelled, t.TempDir(), LoadOptions{Size: "5k"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled load: %v", err)
	}
}

func rewrite(t *testing.T, dir string, edit func(*Manifest)) {
	t.Helper()
	m, err := ReadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	edit(&m)
	b, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, ManifestName), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMeasureRefuses(t *testing.T) {
	ctx := context.Background()
	dir, _ := loaded(t, "2k")
	for name, opts := range map[string]MeasureOptions{
		"no checks": {},
		"zipf of 1": {Checks: 10, Zipf: 1},
	} {
		if _, err := Measure(ctx, dir, opts); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Measure(ctx, t.TempDir(), MeasureOptions{Checks: 10}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no manifest: %v", err)
	}

	// A wrong answer after the restart fails the measurement.
	wrong, _ := loaded(t, "2k")
	rewrite(t, wrong, func(m *Manifest) { m.Expect[0].Allowed = !m.Expect[0].Allowed })
	if _, err := Measure(ctx, wrong, MeasureOptions{Checks: 10}); err == nil || !strings.Contains(err.Error(), "after the restart") {
		t.Fatalf("a wrong answer: %v", err)
	}
	// So does a store that did not keep every write.
	short, _ := loaded(t, "2k")
	rewrite(t, short, func(m *Manifest) { m.Revision++ })
	if _, err := Measure(ctx, short, MeasureOptions{Checks: 10}); err == nil || !strings.Contains(err.Error(), "revision") {
		t.Fatalf("a missing revision: %v", err)
	}
	// And a check the engine cannot answer.
	bad, _ := loaded(t, "2k")
	rewrite(t, bad, func(m *Manifest) { m.Expect[0].Permission = "nope" })
	if _, err := Measure(ctx, bad, MeasureOptions{Checks: 10}); err == nil || !strings.Contains(err.Error(), "check doc:") {
		t.Fatalf("an unknown permission: %v", err)
	}
	// A directory another process holds does not open.
	held, _ := loaded(t, "2k")
	ds, err := diskstore.Open(filepath.Join(held, storeDir), diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	if _, err := Measure(ctx, held, MeasureOptions{Checks: 10}); err == nil {
		t.Fatal("a locked store opened")
	}
	// A cancelled context stops the checks.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Measure(cancelled, dir, MeasureOptions{Checks: 10}); err == nil {
		t.Fatal("a cancelled measurement passed")
	}
}

func TestStoreWithoutSchemaFailsChecks(t *testing.T) {
	// A store whose schema was never written answers no check: the
	// sampled checks catch it.
	dir := t.TempDir()
	ds, err := diskstore.Open(filepath.Join(dir, storeDir), diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var b storage.Batch
	b.Put(storage.SpaceSchemas.Key("time"), make([]byte, 8))
	if _, err := ds.Commit(&b); err != nil {
		t.Fatal(err)
	}
	ds.Close()
	m := Manifest{Size: "x", Graph: datasets.Graph{Users: 4, Docs: 4, Groups: 4, Folders: 1}, Relationships: 1, Revision: 1,
		Expect: []Expect{{Doc: 1, User: 1, Permission: "edit", Allowed: true}}}
	b2, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, ManifestName), b2, 0o644)
	if _, err := Measure(context.Background(), dir, MeasureOptions{Checks: 10}); err == nil {
		t.Fatal("no error")
	}
}

func TestReadManifest(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{"{", `{}`, `{"relationships":1,"graph":{"docs":1,"users":1}}`} {
		os.WriteFile(filepath.Join(dir, ManifestName), []byte(body), 0o644)
		if _, err := ReadManifest(dir); err == nil {
			t.Errorf("%s: no error", body)
		}
	}
}

func TestMemory(t *testing.T) {
	old := procStatus
	defer func() { procStatus = old }()
	f := filepath.Join(t.TempDir(), "status")
	os.WriteFile(f, []byte("Name:\tx\nVmHWM:\t  2048 kB\nVmRSS:\t  1024 kB\nVmSwap: 1 MB\nbroken\n"), 0o644)
	procStatus = f
	m := ReadMemory()
	if m.RSS != 1<<20 || m.PeakRSS != 2<<20 || m.HeapInuse == 0 || m.Sys == 0 {
		t.Fatalf("memory %+v", m)
	}
	procStatus = filepath.Join(t.TempDir(), "missing")
	if m := ReadMemory(); m.RSS != 0 || m.PeakRSS != 0 || m.Sys == 0 {
		t.Fatalf("without /proc: %+v", m)
	}
	for v, want := range map[string]int64{" 3 kB": 3 << 10, "3": 0, "x kB": 0, "-1 kB": 0, "3 MB": 0} {
		if got := kB(v); got != want {
			t.Errorf("kB(%q) = %d, want %d", v, got, want)
		}
	}
}

func TestDrawer(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, s := range []float64{0, 1.1} {
		d := drawer(r, 100, s)
		low := 0
		for range 10_000 {
			x := d()
			if x < 0 || x >= 100 {
				t.Fatalf("s %v drew %d", s, x)
			}
			if x < 10 {
				low++
			}
		}
		if s > 1 && low < 5000 || s == 0 && (low < 800 || low > 1200) {
			t.Fatalf("s %v: %d of 10,000 draws below 10", s, low)
		}
	}
	if d := drawer(r, 1, 1.1); d() != 0 {
		t.Fatal("one object")
	}
}

func TestDu(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a"), make([]byte, 10), 0o644)
	os.MkdirAll(filepath.Join(dir, "b"), 0o755)
	os.WriteFile(filepath.Join(dir, "b", "c"), make([]byte, 5), 0o644)
	os.Symlink("a", filepath.Join(dir, "l"))
	if n, err := du(dir); err != nil || n != 15 {
		t.Fatalf("du %d, %v", n, err)
	}
	if _, err := du(filepath.Join(dir, "none")); err == nil {
		t.Fatal("a missing directory")
	}
	if err := writeFileSync(filepath.Join(dir, "none", "x"), nil); err == nil {
		t.Fatal("wrote into a missing directory")
	}
	if round(1.23456, 2) != 1.23 || round(2.5, 0) != 3 {
		t.Fatal("round")
	}
}
