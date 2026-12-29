package pgo

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"testing"
	"time"
)

func TestCPUs(t *testing.T) {
	for list, want := range map[string]int{"0": 1, "0,1": 2, "2-3": 2, "0-3,6": 5, "1,1": 2} {
		if got, err := CPUs(list); err != nil || got != want {
			t.Errorf("CPUs(%q) = %d, %v; want %d", list, got, err, want)
		}
	}
	for _, bad := range []string{"", "a", "-1", "3-1", "1-", "0,,1", "1-x"} {
		if _, err := CPUs(bad); err == nil {
			t.Errorf("CPUs(%q) accepted", bad)
		}
	}
}

func TestSettingsCheck(t *testing.T) {
	ok := Defaults()
	ok.Tree, ok.Work = "/src", "/work"
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	if n := ok.gatewayCPUs(); n != 2 {
		t.Fatalf("gateway CPUs %d, want 2", n)
	}
	unpinned := ok
	unpinned.GatewayCPUs, unpinned.LoadCPUs = "", ""
	if err := unpinned.Check(); err != nil || unpinned.gatewayCPUs() < 1 {
		t.Fatalf("unpinned: %v, %d CPUs", err, unpinned.gatewayCPUs())
	}
	for name, f := range map[string]func(*Settings){
		"no tree":         func(s *Settings) { s.Tree = "" },
		"no work":         func(s *Settings) { s.Work = "" },
		"one side pinned": func(s *Settings) { s.LoadCPUs = "" },
		"bad cpu list":    func(s *Settings) { s.GatewayCPUs = "x" },
		"bad load list":   func(s *Settings) { s.LoadCPUs = "3-2" },
		"no workers":      func(s *Settings) { s.Workers = 0 },
		"no rate":         func(s *Settings) { s.Rate = 0 },
		"no duration":     func(s *Settings) { s.Duration = 0 },
		"negative warmup": func(s *Settings) { s.Warmup = -time.Second },
		"no slo":          func(s *Settings) { s.SLO = 0 },
		"no search start": func(s *Settings) { s.SearchStart = 0 },
		"max below start": func(s *Settings) { s.SearchMax = s.SearchStart - 1 },
		"resolution 0":    func(s *Settings) { s.Resolution = 0 },
		"resolution 1":    func(s *Settings) { s.Resolution = 1 },
		"no search runs":  func(s *Settings) { s.SearchDuration = 0 },
		"negative sw":     func(s *Settings) { s.SearchWarmup = -1 },
	} {
		s := ok
		f(&s)
		if err := s.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPinned(t *testing.T) {
	if got := pinned("", "a", "b"); strings.Join(got, " ") != "a b" {
		t.Fatal(got)
	}
	if got := pinned("0,1", "a", "b"); strings.Join(got, " ") != "taskset -c 0,1 a b" {
		t.Fatal(got)
	}
}

func TestSearch(t *testing.T) {
	// capacity is the highest rate that passes.
	for _, tc := range []struct {
		capacity, start, max int
		res                  float64
		lo, hi               int // the answer must be in [lo, capacity]
	}{
		{capacity: 1234, start: 250, max: 64000, res: 0.05, lo: 1234 * 95 / 100},
		{capacity: 250, start: 250, max: 64000, res: 0.05, lo: 238},
		{capacity: 100, start: 250, max: 64000, res: 0.05, lo: 95},
		{capacity: 3, start: 250, max: 64000, res: 0.05, lo: 3},
		{capacity: 10000, start: 250, max: 4000, res: 0.05, lo: 4000},
		{capacity: 3000, start: 250, max: 2500, res: 0.05, lo: 2500},
		{capacity: 2400, start: 250, max: 2500, res: 0.01, lo: 2376},
	} {
		var tried []int
		got, err := Search(tc.start, tc.max, tc.res, func(r int) (bool, error) {
			tried = append(tried, r)
			if r > tc.max {
				t.Fatalf("tried %d above max %d", r, tc.max)
			}
			return r <= tc.capacity, nil
		})
		want := min(tc.capacity, tc.max)
		if err != nil || got < tc.lo || got > want {
			t.Errorf("capacity %d, start %d, max %d: got %d, %v; want %d..%d (tried %v)", tc.capacity, tc.start, tc.max, got, err, tc.lo, want, tried)
		}
		if len(tried) > 20 {
			t.Errorf("capacity %d: %d runs, too many: %v", tc.capacity, len(tried), tried)
		}
	}
	if got, err := Search(250, 1000, 0.05, func(int) (bool, error) { return false, nil }); err != nil || got != 0 {
		t.Fatalf("nothing passes: %d, %v", got, err)
	}
	boom := errors.New("boom")
	for _, failAt := range []int{1, 2, 4} {
		n := 0
		if _, err := Search(250, 64000, 0.05, func(r int) (bool, error) {
			n++
			if n == failAt {
				return false, boom
			}
			return r <= 700, nil
		}); !errors.Is(err, boom) {
			t.Errorf("error on run %d: got %v", failAt, err)
		}
	}
	if _, err := Search(250, 300, 0.05, func(r int) (bool, error) {
		if r == 300 {
			return false, boom
		}
		return true, nil
	}); !errors.Is(err, boom) {
		t.Errorf("error at max: got %v", err)
	}
}

func TestParseStat(t *testing.T) {
	// A command name with a space and a bracket, as the kernel allows.
	line := "1234 (authz (mcp) x) S 1 1234 1234 0 -1 4194560 2000 0 0 0 250 75 0 0 20 0 9 0 100 0 0"
	got, err := parseStat(line)
	if err != nil || got != 3250*time.Millisecond {
		t.Fatalf("got %v, %v; want 3.25s", got, err)
	}
	for _, bad := range []string{"no brackets", "1 (x) S 1 2", "1 (x) S 1 1 1 0 -1 0 0 0 0 0 abc 0", "1 (x) S 1 1 1 0 -1 0 0 0 0 0 -5 0"} {
		if _, err := parseStat(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// This process's own: it has used some CPU by now.
	d, err := procCPUTime("/proc/self/stat")
	if err != nil || d < 0 {
		t.Fatalf("self: %v, %v", d, err)
	}
	if _, err := procCPUTime(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing stat file read")
	}
}

func TestGatewayConfig(t *testing.T) {
	tree := filepath.Join("..", "..")
	b, err := gatewayConfig(tree, "http://127.0.0.1:9/mcp")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Agents    []map[string]any `json:"agents"`
		Upstreams []struct {
			Name, URL string
		} `json:"upstreams"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Upstreams) != 1 || cfg.Upstreams[0].URL != "http://127.0.0.1:9/mcp" || cfg.Upstreams[0].Name != "fake" || len(cfg.Agents) != 1 {
		t.Fatalf("config %s", b)
	}
	bad := t.TempDir()
	if _, err := gatewayConfig(bad, "x"); err == nil {
		t.Fatal("a tree without the scenario accepted")
	}
	dir := filepath.Join(bad, "bench/products/mcp")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"{", `{"upstreams":[]}`, `{"upstreams":[1]}`, `{"upstreams":[{},{}]}`} {
		if err := os.WriteFile(filepath.Join(dir, "authz-mcp.json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := gatewayConfig(bad, "x"); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestCleanEnv(t *testing.T) {
	t.Setenv("AUTHZ_MCP_ADDR", "x")
	t.Setenv("MCPFAKE_TOKEN", "x")
	t.Setenv("AUTHZBENCH_MCP_KEY", "x")
	t.Setenv("PGO_TEST_KEEP", "y")
	env := strings.Join(cleanEnv(), "\n")
	if strings.Contains(env, "AUTHZ_MCP_ADDR") || strings.Contains(env, "MCPFAKE_") || strings.Contains(env, "AUTHZBENCH_") || !strings.Contains(env, "PGO_TEST_KEEP=y") {
		t.Fatalf("env %s", env)
	}
}

func TestReadLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"config":{"args":["-rate","200"]},"pass":true,"ops":[{"name":"mcp_call","ok":10,"latency":{"p50_ns":5,"p99_ns":9}}]}`)
	l, err := readLoad(path)
	if err != nil || !l.Pass || l.OK != 10 || l.P50 != 5 || l.P99 != 9 || strings.Join(l.Args, " ") != "-rate 200" {
		t.Fatalf("%+v, %v", l, err)
	}
	s := Defaults()
	if !s.within(l) || s.within(load{Pass: false, P99: 1}) || s.within(load{Pass: true, P99: s.SLO.Nanoseconds() + 1}) {
		t.Fatal("within is wrong")
	}
	write(`{"pass":true,"ops":[{"name":"check"}]}`)
	if _, err := readLoad(path); err == nil {
		t.Fatal("a result without mcp_call read")
	}
	write(`{`)
	if _, err := readLoad(path); err == nil {
		t.Fatal("bad JSON read")
	}
	if _, err := readLoad(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file read")
	}
}

// profileOf writes a real CPU profile of some busy work.
func profileOf(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := pprof.StartCPUProfile(&buf); err != nil {
		t.Skipf("cannot profile here: %v", err)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	x := 0
	for time.Now().Before(deadline) {
		x += len(strings.Repeat("y", x%97))
	}
	pprof.StopCPUProfile()
	return buf.Bytes()
}

func gz(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func field(num, wire uint64, payload []byte) []byte {
	b := binary.AppendUvarint(nil, num<<3|wire)
	if wire == 2 {
		b = binary.AppendUvarint(b, uint64(len(payload)))
	}
	return append(b, payload...)
}

func TestSamples(t *testing.T) {
	n, err := Samples(profileOf(t))
	if err != nil || n < 5 {
		t.Fatalf("a 300 ms busy profile: %d samples, %v", n, err)
	}
	// Hand-made profiles: a packed sample of 3 and an unpacked one of 4,
	// with other fields of every wire type around them.
	packed := field(2, 2, binary.AppendUvarint(binary.AppendUvarint(nil, 3), 30000000))
	unpacked := append(field(1, 0, []byte{1}), append(field(2, 0, []byte{4}), field(2, 0, []byte{9})...)...)
	other := append(field(6, 2, []byte("cpu")), field(9, 0, []byte{0x80, 0x01})...)
	other = append(other, field(10, 1, make([]byte, 8))...)
	other = append(other, field(11, 5, make([]byte, 4))...)
	raw := append(append(append(other, field(2, 2, packed)...), field(2, 2, unpacked)...), field(2, 2, nil)...)
	if n, err := Samples(gz(t, raw)); err != nil || n != 7 {
		t.Fatalf("hand-made: %d, %v; want 7", n, err)
	}
	for name, b := range map[string][]byte{
		"not gzip":       []byte("plain"),
		"truncated gzip": gz(t, raw)[:10],
		"no samples":     gz(t, other),
		"bad key":        gz(t, []byte{0x80}),
		"bad varint":     gz(t, []byte{0x08, 0x80}),
		"bad length":     gz(t, []byte{0x12, 0x05, 0x01}),
		"short fixed64":  gz(t, []byte{0x09, 0x01}),
		"short fixed32":  gz(t, []byte{0x0d, 0x01}),
		"wire type 3":    gz(t, []byte{0x0b}),
		"bad sample":     gz(t, field(2, 2, []byte{0x80})),
		"bad packed":     gz(t, field(2, 2, field(2, 2, []byte{0x80}))),
	} {
		if _, err := Samples(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := io.ReadAll(bytes.NewReader(nil)); err != nil {
		t.Fatal(err)
	}
}
