package disk

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestMain runs this test binary as a fake "authz serve" when
// AUTHZDISK_FAKE_SERVE names a mode, so Writes' checks can be shown to
// catch a server that loses writes.
func TestMain(m *testing.M) {
	if mode := os.Getenv("AUTHZDISK_FAKE_SERVE"); mode != "" {
		fakeServe(mode)
		return
	}
	os.Exit(m.Run())
}

// fakeServe answers the API Writes uses. Its head is kept in a file in
// GRANTD_DATA_DIR, like a store, except as mode says:
//
//	ok       every acknowledged write moves the head and is kept
//	lose     the first relationship write is acknowledged but does not move the head
//	forget   a restart opens one revision behind the head
//	refuse   the first relationship write is refused with 503
//	badstop  SIGTERM exits 1
//	slow     every relationship write takes 150 ms
//
// lose and refuse act on the first write, which every step makes, so a
// runner too slow for many writes in the window still sees them (#291).
func fakeServe(mode string) {
	dir := os.Getenv("GRANTD_DATA_DIR")
	headFile := filepath.Join(dir, "head")
	var mu sync.Mutex
	head, writes := uint64(0), 0
	if b, err := os.ReadFile(headFile); err == nil {
		head, _ = strconv.ParseUint(string(b), 10, 64)
		if mode == "forget" && head > 0 {
			head--
		}
	}
	commit := func() {
		head++
		_ = os.WriteFile(headFile, []byte(strconv.FormatUint(head, 10)), 0o644)
	}
	key := "Bearer " + strings.Split(os.Getenv("GRANTD_API_KEYS"), ",")[0]
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != key {
				http.Error(w, "no key", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			h(w, r)
		}
	}
	mux.HandleFunc("GET /readyz", auth(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"status":"ok","revision":"%d"}`, head)
	}))
	mux.HandleFunc("PUT /v1/schema", auth(func(w http.ResponseWriter, r *http.Request) {
		commit()
		fmt.Fprintf(w, `{"written_at":"%d"}`, head)
	}))
	mux.HandleFunc("POST /v1/relationships/write", auth(func(w http.ResponseWriter, r *http.Request) {
		writes++
		if mode == "slow" {
			time.Sleep(150 * time.Millisecond)
		}
		switch {
		case writes == 1 && mode == "refuse":
			http.Error(w, `{"error":{"code":"unavailable"}}`, http.StatusServiceUnavailable)
			return
		case writes == 1 && mode == "lose":
		default:
			commit()
		}
		fmt.Fprintf(w, `{"written_at":"%d"}`, head)
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(3)
	}
	// SIGTERM is caught before the listening line: the harness may stop
	// a server as soon as it reads that line (the reopen check does).
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	fmt.Printf(`{"msg":"listening","addr":%q}`+"\n", ln.Addr().String())
	go func() { _ = http.Serve(ln, mux) }()
	<-stop
	if mode == "badstop" {
		os.Exit(1)
	}
	os.Exit(0)
}

func fakeBinary(t *testing.T, mode string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return script(t, "AUTHZDISK_FAKE_SERVE="+mode+" exec "+exe)
}

func TestWritesChecksDurability(t *testing.T) {
	ctx := context.Background()
	opts := func(bin string) WritesOptions {
		return WritesOptions{Binary: bin, Storages: []string{"log"}, Writers: []int{2}, Duration: 150 * time.Millisecond, Warmup: 20 * time.Millisecond}
	}
	dir := t.TempDir()
	// The ok run must time some writes: over a window of a second even
	// a runner loaded by every other package's tests does, where 150 ms
	// saw only three writes, all in the warmup (#291). The failing modes
	// fail on the first write, so they keep the short window.
	okOpts := opts(fakeBinary(t, "ok"))
	okOpts.Duration = time.Second
	r, err := Writes(ctx, dir, okOpts)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Steps) != 1 {
		t.Fatalf("%+v", r)
	}
	s := r.Steps[0]
	if s.Storage != "log" || s.Writers != 2 || s.Writes <= 0 || s.PerSecond <= 0 || s.Revision <= uint64(s.Writes) ||
		s.Restarted != s.Revision || s.DiskBytes <= 0 || r.Seconds != 1 || r.CPUs != runtime.NumCPU() {
		t.Fatalf("%+v", r)
	}
	for name, want := range map[string]string{
		"lose":    "writes were acknowledged from revision 1, but the head is",
		"forget":  "after a restart the store is at revision",
		"refuse":  "503 Service Unavailable",
		"badstop": "authz serve after SIGTERM: exit status 1",
	} {
		if _, err := Writes(ctx, dir, opts(fakeBinary(t, name))); err == nil || !strings.Contains(err.Error(), want) ||
			!strings.HasPrefix(err.Error(), "log, 2 writers: ") {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	// Every step's data directory is removed, whether it passed or failed.
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestWritesRefuses(t *testing.T) {
	ctx := context.Background()
	bin := script(t, "exit 0")
	for name, c := range map[string]struct {
		opts WritesOptions
		want string
	}{
		"no binary":  {WritesOptions{}, "no authz binary"},
		"storage":    {WritesOptions{Binary: bin, Storages: []string{"memory"}}, `storage "memory": want log or disk`},
		"writers":    {WritesOptions{Binary: bin, Writers: []int{4, 0}}, "writers 0: must be positive"},
		"warmup":     {WritesOptions{Binary: bin, Warmup: -time.Second}, "warmup must not be negative"},
		"exits":      {WritesOptions{Binary: script(t, "echo broken >&2; exit 3")}, "log, 1 writers: authz serve exited before listening: exit status 3: broken"},
		"never":      {WritesOptions{Binary: script(t, "exec sleep 30"), Storages: []string{"disk"}, Writers: []int{8}, Ready: 200 * time.Millisecond}, "disk, 8 writers: authz serve did not listen within 200ms"},
		"not a dir:": {WritesOptions{Binary: bin}, "not a directory"},
	} {
		dir := t.TempDir()
		if name == "not a dir:" {
			dir = filepath.Join(dir, "f")
			if err := os.WriteFile(dir, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			dir = filepath.Join(dir, "sub")
		}
		if _, err := Writes(ctx, dir, c.opts); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Writes(cctx, t.TempDir(), WritesOptions{Binary: fakeBinary(t, "ok"), Writers: []int{1}}); err == nil {
		t.Error("a cancelled context: no error")
	}
}

// Writes through the real binary, on both storages: the head covers every
// acknowledged write, before and after a restart.
func TestWritesEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds authz")
	}
	bin := buildAuthz(t, t.TempDir())
	dir := t.TempDir()
	r, err := Writes(context.Background(), dir, WritesOptions{Binary: bin, Writers: []int{1, 8},
		Duration: 300 * time.Millisecond, Warmup: 50 * time.Millisecond, Ready: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range r.Steps {
		got = append(got, s.Storage+"/"+strconv.Itoa(s.Writers))
		if s.Writes <= 0 || s.PerSecond <= 0 || s.Latency.P50 <= 0 || s.Latency.P99 < s.Latency.P50 || s.Latency.Max < s.Latency.P99 ||
			s.Revision <= uint64(s.Writes) || s.Restarted != s.Revision || s.DiskBytes <= 0 {
			t.Errorf("step %+v", s)
		}
	}
	if strings.Join(got, " ") != "log/1 log/8 disk/1 disk/8" {
		t.Fatalf("steps %v", got)
	}
	b, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(b), `"writes_per_second"`) || !strings.Contains(string(b), `"restarted_revision"`) {
		t.Fatalf("%s, %v", b, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A window shorter than one write still times a write: the step keeps
// timing until one finishes, and says how long that took (#294).
func TestWritesWindowOutlastsSlowWrites(t *testing.T) {
	r, err := Writes(context.Background(), t.TempDir(), WritesOptions{Binary: fakeBinary(t, "slow"),
		Storages: []string{"disk"}, Writers: []int{1, 4}, Duration: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Steps) != 2 {
		t.Fatalf("steps %+v", r.Steps)
	}
	for _, s := range r.Steps {
		if s.Writes < 1 || s.PerSecond <= 0 || s.Latency.P50 < float64(100*time.Millisecond) || s.Restarted != s.Revision {
			t.Errorf("step %+v", s)
		}
	}
}
