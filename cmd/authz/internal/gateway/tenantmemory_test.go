package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The child process of the tenant memory benchmark: the test binary run
// again with these set serves the tenants and prints what it measured,
// instead of running the tests.
const (
	tenantMemoryDirEnv = "AUTHZ_TEST_TENANT_MEMORY_DIR"
	tenantMemoryNEnv   = "AUTHZ_TEST_TENANT_MEMORY_N"
	tenantMemoryPrefix = "tenant-memory "
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(tenantMemoryDirEnv); dir != "" {
		n, err := strconv.Atoi(os.Getenv(tenantMemoryNEnv))
		if err == nil {
			err = tenantMemoryChild(os.Stdout, dir, n)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "tenant memory:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// memoryTenants is how many tenants BenchmarkTenantMemory holds: the
// roadmap's 10,000 on one node (#91).
const memoryTenants = 10_000

// memorySample is what a process holds after a collection that returns
// freed memory to the system.
type memorySample struct {
	RSS        int64 `json:"rss"`  // resident set, bytes
	Heap       int64 `json:"heap"` // live heap objects, bytes
	Goroutines int   `json:"goroutines"`
}

// tenantMemory is what a gateway holds with its tenants registered
// (Registered: started, only the default tenant served) and with every
// tenant served once and idle since (Served).
type tenantMemory struct {
	Tenants    int          `json:"tenants"`
	Registered memorySample `json:"registered"`
	Served     memorySample `json:"served"`
}

func sampleMemory() (memorySample, error) {
	runtime.GC()
	debug.FreeOSMemory()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	rss, err := residentBytes()
	return memorySample{RSS: rss, Heap: int64(ms.HeapAlloc), Goroutines: runtime.NumGoroutine()}, err
}

// residentBytes is VmRSS from /proc/self/status.
func residentBytes() (int64, error) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "VmRSS:"); ok {
			kb, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
			return kb << 10, err
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("no VmRSS in /proc/self/status")
}

// memoryTenantID is the ID of the i'th tenant of the benchmark.
func memoryTenantID(i int) string { return fmt.Sprintf("t%05d", i) }

// seedTenants registers tenants t00000 to t<n-1>, besides the default
// tenant, in a data directory, as `authz gateway` keeps them.
func seedMemoryTenants(dir string, n int) error {
	// Each registration is a commit; fsyncing every one would make the
	// seeding, not the gateway, the slow part. Close syncs the log.
	ds, err := diskstore.Open(dir, diskstore.Options{Sync: wal.SyncNever})
	if err != nil {
		return err
	}
	ts, err := tenant.New(ds, tenant.Options{Spaces: []storage.Space{storage.SpaceSessions, storage.SpaceConfig, storage.SpaceMembers}})
	if err == nil {
		_, err = ts.EnsureTenant(tenant.Default)
	}
	for i := 0; err == nil && i < n; i++ {
		_, err = ts.CreateTenant(tenant.Tenant{ID: memoryTenantID(i)})
	}
	return errors.Join(err, ds.Close())
}

// tenantMemoryChild runs `authz gateway` in this process over the data
// directory under dir that seedMemoryTenants filled with n tenants,
// serves the default tenant, samples memory, serves one forward-auth
// request to each tenant at /t/<tenant>/auth, samples memory again, and
// writes both to w.
func tenantMemoryChild(w io.Writer, dir string, n int) error {
	cfgPath := filepath.Join(dir, "wicket.json")
	cfg, err := json.Marshal(map[string]any{
		"public_url": "https://auth.example.com",
		"providers": []any{map[string]any{"id": "corp", "type": "oidc", "issuer": "https://idp.example.com",
			"client_id": "c", "client_secret_env": "CORP_SECRET"}},
		"apps": []any{map[string]any{"id": "app", "hosts": []string{"app.example.com"}, "providers": []string{"corp"},
			"allow": map[string]any{"any_user": true}}},
		"tenancy": map[string]any{"path_prefix": "/t"},
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		return err
	}
	e := map[string]string{"WICKET_CONFIG": cfgPath, "WICKET_COOKIE_KEYS": cookieKey, "CORP_SECRET": "s",
		"WICKET_ADDR": "127.0.0.1:0", "WICKET_ADMIN_ADDR": "127.0.0.1:0", "WICKET_DATA_DIR": filepath.Join(dir, "data")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrs := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, env(e), io.Discard, make(chan os.Signal), func(p, _ string) { addrs <- p })
	}()
	var public string
	select {
	case public = <-addrs:
	case err := <-done:
		return fmt.Errorf("gateway stopped: %v", err)
	case <-time.After(time.Minute):
		return errors.New("gateway did not start")
	}
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1}}
	auth := func(path string) error {
		req, _ := http.NewRequest(http.MethodGet, "http://"+public+path, nil)
		req.Host = "auth.example.com"
		req.Header.Set("X-Forwarded-Host", "app.example.com")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			return fmt.Errorf("%s: status %d", path, resp.StatusCode)
		}
		return nil
	}
	m := tenantMemory{Tenants: n}
	if err := auth("/auth"); err != nil {
		return err
	}
	if m.Registered, err = sampleMemory(); err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		if err := auth("/t/" + memoryTenantID(i) + "/auth"); err != nil {
			return err
		}
	}
	if m.Served, err = sampleMemory(); err != nil {
		return err
	}
	client.CloseIdleConnections()
	cancel()
	if err := <-done; err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s%s\n", tenantMemoryPrefix, b)
	return err
}

// measureTenantMemory seeds n tenants and measures a gateway serving
// them in a process of its own, so nothing else this process holds is
// counted.
func measureTenantMemory(tb testing.TB, n int) tenantMemory {
	tb.Helper()
	dir := tb.TempDir()
	if err := seedMemoryTenants(filepath.Join(dir, "data"), n); err != nil {
		tb.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), tenantMemoryDirEnv+"="+dir, tenantMemoryNEnv+"="+strconv.Itoa(n))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		tb.Fatalf("%v\n%s", err, stderr.String())
	}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if v, ok := strings.CutPrefix(line, tenantMemoryPrefix); ok {
			var m tenantMemory
			if err := json.Unmarshal([]byte(v), &m); err != nil {
				tb.Fatal(err)
			}
			return m
		}
	}
	tb.Fatalf("no measurement in the child's output:\n%s\n%s", stdout.String(), stderr.String())
	return tenantMemory{}
}

// perTenant is what each of the tenants many has more than few costs,
// from the two measurements' served samples (total) and from the growth
// serving them added to each (served).
func perTenant(few, many tenantMemory) (rss, heap, servedRSS, servedHeap float64) {
	n := float64(many.Tenants - few.Tenants)
	rss = float64(many.Served.RSS-few.Served.RSS) / n
	heap = float64(many.Served.Heap-few.Served.Heap) / n
	servedRSS = float64((many.Served.RSS-many.Registered.RSS)-(few.Served.RSS-few.Registered.RSS)) / n
	servedHeap = float64((many.Served.Heap-many.Registered.Heap)-(few.Served.Heap-few.Registered.Heap)) / n
	return rss, heap, servedRSS, servedHeap
}

// TestTenantMemory (#91) runs what BenchmarkTenantMemory measures on few
// tenants: every one of them is served, the child reports both samples,
// and an idle tenant keeps no goroutine of its own.
func TestTenantMemory(t *testing.T) {
	if _, err := residentBytes(); err != nil {
		t.Skipf("no resident set size to read here: %v", err)
	}
	few, many := measureTenantMemory(t, 1), measureTenantMemory(t, 50)
	for _, m := range []tenantMemory{few, many} {
		if m.Registered.RSS <= 0 || m.Served.RSS <= 0 || m.Served.Heap <= 0 {
			t.Fatalf("%d tenants: empty samples %+v", m.Tenants, m)
		}
	}
	if many.Served.Goroutines > few.Served.Goroutines+2 {
		t.Fatalf("serving 50 tenants left %d goroutines, one tenant %d", many.Served.Goroutines, few.Served.Goroutines)
	}
	if _, heap, _, _ := perTenant(few, many); heap <= 0 {
		t.Fatalf("50 tenants hold no more heap than one: %+v %+v", few, many)
	}
}

// BenchmarkTenantMemory is what an idle tenant costs a gateway holding
// 10,000 of them on one node (#91): registered in its data directory and
// served once (its session store open, its runtime built, the registry's
// answer remembered), then idle. It measures a gateway with one tenant
// and one with 10,001, each in a process of its own after a collection
// that returns freed memory to the system, and reports the difference per
// tenant: rss-B/tenant (resident set, which the roadmap holds under 4 KB in
// CI's benchmark limits) and heap-B/tenant (live heap), and the part of
// each that serving the tenants added (served-rss-B/tenant,
// served-heap-B/tenant). Run it with -benchtime 1x: an iteration starts
// two gateways and sends 10,002 requests.
func BenchmarkTenantMemory(b *testing.B) {
	if _, err := residentBytes(); err != nil {
		b.Skipf("no resident set size to read here: %v", err)
	}
	var rss, heap, servedRSS, servedHeap float64
	runs := 0
	for b.Loop() {
		few, many := measureTenantMemory(b, 1), measureTenantMemory(b, memoryTenants+1)
		r, h, sr, sh := perTenant(few, many)
		rss, heap, servedRSS, servedHeap = rss+r, heap+h, servedRSS+sr, servedHeap+sh
		runs++
	}
	n := float64(runs)
	b.ReportMetric(rss/n, "rss-B/tenant")
	b.ReportMetric(heap/n, "heap-B/tenant")
	b.ReportMetric(servedRSS/n, "served-rss-B/tenant")
	b.ReportMetric(servedHeap/n, "served-heap-B/tenant")
}
