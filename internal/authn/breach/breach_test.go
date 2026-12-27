package breach_test

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/breach"
)

// sha1Hex is the upper-case SHA-1 hex of s.
func sha1Hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func TestHash(t *testing.T) {
	// The corpus's own example: "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
	p, s := breach.Hash("password")
	if p != "5BAA6" || s != "1E4C9B93F3F0682250B6CF8331B7EE68FD8" {
		t.Fatalf("Hash(password) = %s %s", p, s)
	}
	p, s = breach.Hash("pässwörd")
	if p+s != sha1Hex("pässwörd") {
		t.Fatalf("Hash is not the SHA-1 of the UTF-8 bytes: %s%s", p, s)
	}
}

// corpus is a set of hashes with counts, written in order.
type corpus map[string]int64

func randomCorpus(r *rand.Rand, n int) corpus {
	c := corpus{}
	for len(c) < n {
		var b [sha1.Size]byte
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		c[strings.ToUpper(hex.EncodeToString(b[:]))] = 1 + r.Int64N(5_000_000)
	}
	return c
}

func (c corpus) sorted() []string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// writeFile writes c as a hash file. crlf ends lines with "\r\n"; lower
// writes lower-case hex; trailing ends the file with a newline.
func (c corpus) writeFile(t testing.TB, crlf, lower, trailing bool) string {
	t.Helper()
	var b bytes.Buffer
	eol := "\n"
	if crlf {
		eol = "\r\n"
	}
	keys := c.sorted()
	for i, k := range keys {
		if lower {
			k = strings.ToLower(k)
		}
		fmt.Fprintf(&b, "%s:%d", k, c[strings.ToUpper(k)])
		if trailing || i < len(keys)-1 {
			b.WriteString(eol)
		}
	}
	path := filepath.Join(t.TempDir(), "pwned.txt")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func openFile(t testing.TB, path string) *breach.File {
	t.Helper()
	f, err := breach.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func lookup(t testing.TB, s breach.Source, hash string) int64 {
	t.Helper()
	n, err := s.Lookup(context.Background(), hash[:5], hash[5:])
	if err != nil {
		t.Fatalf("Lookup(%s): %v", hash, err)
	}
	return n
}

// neighbours returns hashes just below and above h, which are not in a
// random corpus but sort right next to its entries.
func neighbours(h string) []string {
	b, _ := hex.DecodeString(h)
	lo, hi := slices.Clone(b), slices.Clone(b)
	for i := len(lo) - 1; i >= 0; i-- {
		lo[i]--
		if lo[i] != 0xff {
			break
		}
	}
	for i := len(hi) - 1; i >= 0; i-- {
		hi[i]++
		if hi[i] != 0 {
			break
		}
	}
	return []string{strings.ToUpper(hex.EncodeToString(lo)), strings.ToUpper(hex.EncodeToString(hi))}
}

func TestFileFindsEveryEntry(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, tc := range []struct {
		name                  string
		n                     int
		crlf, lower, trailing bool
	}{
		{"one line", 1, false, false, true},
		{"one line without newline", 1, false, false, false},
		{"two lines", 2, false, false, true},
		{"lf", 1500, false, false, true},
		{"crlf", 1500, true, false, true},
		{"lower case", 500, false, true, true},
		{"crlf without final newline", 500, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := randomCorpus(r, tc.n)
			f := openFile(t, c.writeFile(t, tc.crlf, tc.lower, tc.trailing))
			for h, want := range c {
				if got := lookup(t, f, h); got != want {
					t.Fatalf("%s: got %d, want %d", h, got, want)
				}
				for _, nb := range neighbours(h) {
					if got := lookup(t, f, nb); got != c[nb] {
						t.Fatalf("neighbour %s of %s: got %d, want %d", nb, h, got, c[nb])
					}
				}
				// A Source takes upper case only, as Hash gives it.
				if _, err := f.Lookup(context.Background(), h[:5], strings.ToLower(h[5:])); !errors.Is(err, breach.ErrInvalid) {
					t.Fatalf("lower-case suffix of %s: %v", h, err)
				}
			}
			for _, h := range []string{strings.Repeat("0", 40), strings.Repeat("F", 40)} {
				if lookup(t, f, h) != c[h] {
					t.Fatalf("%s found", h)
				}
			}
			for range 500 {
				h := randomCorpus(r, 1).sorted()[0]
				if got := lookup(t, f, h); got != c[h] {
					t.Fatalf("random %s: got %d, want %d", h, got, c[h])
				}
			}
		})
	}
}

func TestFileConcurrent(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	c := randomCorpus(r, 5000)
	f := openFile(t, c.writeFile(t, false, false, true))
	keys := c.sorted()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for g := range 8 {
		wg.Go(func() {
			for i := g; i < len(keys); i += 8 {
				n, err := f.Lookup(context.Background(), keys[i][:5], keys[i][5:])
				if err != nil || n != c[keys[i]] {
					errs <- fmt.Errorf("%s: %d, %v", keys[i], n, err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestFileErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := sha1Hex("a") + ":1\n"
	long := strings.Repeat("9", 200)
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"empty", "", breach.ErrCorrupt},
		{"first line", "nonsense\n" + good, breach.ErrCorrupt},
		{"last line", good + "nonsense\n", breach.ErrCorrupt},
		{"short hash", sha1Hex("a")[:39] + ":1\n", breach.ErrCorrupt},
		{"no count", sha1Hex("a") + ":\n", breach.ErrCorrupt},
		{"negative count", sha1Hex("a") + ":-1\n", breach.ErrCorrupt},
		{"huge count", sha1Hex("a") + ":1234567890123456789\n", breach.ErrCorrupt},
		{"suffix range", sha1Hex("a")[5:] + ":1\n", breach.ErrCorrupt},
		{"long first line", long + "\n" + good, breach.ErrCorrupt},
		{"long last line", good + strings.Repeat(good, 3) + long, breach.ErrCorrupt},
		{"only a long line", long, breach.ErrCorrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := breach.OpenFile(write(strings.ReplaceAll(tc.name, " ", "-"), tc.body))
			if !errors.Is(err, tc.want) {
				t.Fatalf("OpenFile: %v, want %v", err, tc.want)
			}
		})
	}
	if _, err := breach.OpenFile(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := breach.OpenFile(dir); !errors.Is(err, breach.ErrInvalid) {
		t.Fatalf("directory: %v", err)
	}

	// A malformed line in the middle is found when the search reaches it.
	c := randomCorpus(rand.New(rand.NewPCG(5, 6)), 64)
	keys := c.sorted()
	var b strings.Builder
	for i, k := range keys {
		if i == 32 {
			b.WriteString("not a hash line at all, and long enough to matter\n")
		}
		if i == 40 {
			b.WriteString(long + "\n")
		}
		fmt.Fprintf(&b, "%s:%d\n", k, c[k])
	}
	f := openFile(t, write("middle", b.String()))
	sawCorrupt := false
	for _, k := range keys {
		n, err := f.Lookup(context.Background(), k[:5], k[5:])
		switch {
		case errors.Is(err, breach.ErrCorrupt):
			sawCorrupt = true
		case err != nil:
			t.Fatalf("%s: %v", k, err)
		case n != c[k]:
			t.Fatalf("%s: got %d, want %d", k, n, c[k])
		}
	}
	if !sawCorrupt {
		t.Fatal("no lookup reached the malformed lines")
	}

	// A malformed hash is refused before any read.
	for _, h := range [][2]string{{"5BAA", sha1Hex("a")[5:]}, {"5BAAG", sha1Hex("a")[5:]}, {"5baa6", sha1Hex("a")[5:]}, {"5BAA6", "1E4C"}, {"5BAA6", strings.Repeat("g", 35)}} {
		if _, err := f.Lookup(context.Background(), h[0], h[1]); !errors.Is(err, breach.ErrInvalid) {
			t.Fatalf("Lookup(%q, %q): %v", h[0], h[1], err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.Lookup(ctx, keys[0][:5], keys[0][5:]); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	f.Close()
	if _, err := f.Lookup(context.Background(), keys[0][:5], keys[0][5:]); err == nil {
		t.Fatal("lookup in a closed file")
	}
}

// writeDir writes c as range files, one per prefix in c, and returns the
// directory.
func (c corpus) writeDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	byPrefix := map[string]*strings.Builder{}
	for _, k := range c.sorted() {
		b := byPrefix[k[:5]]
		if b == nil {
			b = &strings.Builder{}
			byPrefix[k[:5]] = b
		}
		fmt.Fprintf(b, "%s:%d\r\n", k[5:], c[k])
	}
	for p, b := range byPrefix {
		if err := os.WriteFile(filepath.Join(dir, p+".txt"), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestDir(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	c := randomCorpus(r, 300)
	// Several entries in one range.
	for i := range 20 {
		c["ABCDE"+fmt.Sprintf("%035X", i*7919)] = int64(i + 1)
	}
	dir := c.writeDir(t)
	d, err := breach.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for h, want := range c {
		if got := lookup(t, d, h); got != want {
			t.Fatalf("%s: got %d, want %d", h, got, want)
		}
	}
	if got := lookup(t, d, "ABCDE"+strings.Repeat("F", 35)); got != 0 {
		t.Fatalf("absent suffix in a present range: %d", got)
	}
	if _, err := d.Lookup(context.Background(), "00000", strings.Repeat("0", 35)); !errors.Is(err, breach.ErrUnavailable) {
		t.Fatalf("missing range file: %v", err)
	}
	for name, body := range map[string]string{
		"11111": "",
		"22222": "XYZ:1\n",
		"33333": strings.Repeat("0", 35) + ":1\n" + strings.Repeat("A", 300) + "\n",
		"44444": strings.Repeat(strings.Repeat("0", 35)+":1\n", 30000),
		"55555": "\n\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name+".txt"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Lookup(context.Background(), name, strings.Repeat("1", 35)); !errors.Is(err, breach.ErrCorrupt) {
			t.Fatalf("range %s: %v", name, err)
		}
	}
	// Prefixes are validated, so a lookup cannot name another file.
	for _, p := range []string{"../ab", "abcde", "ABCD", "ABCDEF"} {
		if _, err := d.Lookup(context.Background(), p, strings.Repeat("1", 35)); !errors.Is(err, breach.ErrInvalid) {
			t.Fatalf("prefix %q: %v", p, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Lookup(ctx, "ABCDE", strings.Repeat("1", 35)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "66666.txt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Lookup(context.Background(), "66666", strings.Repeat("1", 35)); err == nil || errors.Is(err, breach.ErrUnavailable) {
		t.Fatalf("range that is a directory: %v", err)
	}
	if _, err := breach.OpenDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("OpenDir of a missing directory")
	}
}

// rangeServer serves c as a padded range API under /range/.
type rangeServer struct {
	c       corpus
	mu      sync.Mutex
	headers []http.Header
	paths   []string
}

func (s *rangeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.headers = append(s.headers, r.Header.Clone())
	s.paths = append(s.paths, r.URL.Path)
	s.mu.Unlock()
	prefix, ok := strings.CutPrefix(r.URL.Path, "/range/")
	if !ok || len(prefix) != 5 {
		http.NotFound(w, r)
		return
	}
	for _, k := range s.c.sorted() {
		if k[:5] == prefix {
			fmt.Fprintf(w, "%s:%d\r\n", k[5:], s.c[k])
		}
	}
	if r.Header.Get("Add-Padding") == "true" {
		// Padding lines carry a count of 0; one of them may even be the
		// suffix asked about.
		for i := range 50 {
			fmt.Fprintf(w, "%035X:0\r\n", i)
		}
	}
}

func newAPI(t *testing.T, h http.Handler) (*breach.API, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	a, err := breach.NewAPI(breach.APIOptions{URL: srv.URL + "/range/", Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return a, srv
}

func TestAPI(t *testing.T) {
	c := corpus{sha1Hex("password"): 52_256_179, sha1Hex("hunter2"): 30_000}
	// A padding line's suffix in the corpus's range for "password", to
	// show that count 0 lines are ignored and real ones still found.
	p, _ := breach.Hash("password")
	rs := &rangeServer{c: c}
	a, _ := newAPI(t, rs)
	if got := lookup(t, a, sha1Hex("password")); got != 52_256_179 {
		t.Fatalf("password: %d", got)
	}
	if got := lookup(t, a, p+fmt.Sprintf("%035X", 7)); got != 0 {
		t.Fatalf("padding line counted: %d", got)
	}
	if got := lookup(t, a, sha1Hex("correct horse battery staple, but longer")); got != 0 {
		t.Fatalf("absent password: %d", got)
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i, h := range rs.headers {
		if h.Get("Add-Padding") != "true" || h.Get("User-Agent") != "authz" {
			t.Fatalf("request %d headers %v", i, h)
		}
		// Only the prefix is ever sent.
		if len(rs.paths[i]) != len("/range/")+5 {
			t.Fatalf("request %d path %q", i, rs.paths[i])
		}
	}

	ua, err := breach.NewAPI(breach.APIOptions{URL: "https://example.test/range/", UserAgent: "custom"})
	if err != nil || ua == nil {
		t.Fatalf("NewAPI with default client: %v", err)
	}
}

func TestAPIErrors(t *testing.T) {
	ctx := context.Background()
	h := sha1Hex("password")
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    error
	}{
		{"server error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusServiceUnavailable) }, breach.ErrUnavailable},
		{"rate limited", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, breach.ErrUnavailable},
		{"html", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>maintenance</html>") }, breach.ErrCorrupt},
		{"empty", func(http.ResponseWriter, *http.Request) {}, breach.ErrCorrupt},
		{"too large", func(w http.ResponseWriter, _ *http.Request) {
			line := strings.Repeat("0", 35) + ":0\r\n"
			fmt.Fprint(w, strings.Repeat(line, (1<<20)/len(line)+2))
		}, breach.ErrCorrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newAPI(t, tc.handler)
			if _, err := a.Lookup(ctx, h[:5], h[5:]); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}

	t.Run("redirect", func(t *testing.T) {
		var other *httptest.Server
		a, _ := newAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
		}))
		other = httptest.NewServer(&rangeServer{c: corpus{h: 1}})
		defer other.Close()
		if _, err := a.Lookup(ctx, h[:5], h[5:]); err == nil || !strings.Contains(err.Error(), "redirect refused") {
			t.Fatalf("redirect followed: %v", err)
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.NotFoundHandler())
		a, err := breach.NewAPI(breach.APIOptions{URL: srv.URL + "/range/", Client: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if _, err := a.Lookup(ctx, h[:5], h[5:]); err == nil {
			t.Fatal("lookup at a closed server")
		}
	})

	t.Run("untrusted certificate", func(t *testing.T) {
		srv := httptest.NewTLSServer(&rangeServer{c: corpus{h: 1}})
		defer srv.Close()
		a, err := breach.NewAPI(breach.APIOptions{URL: srv.URL + "/range/"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Lookup(ctx, h[:5], h[5:]); err == nil {
			t.Fatal("lookup trusted a self-signed certificate")
		}
	})

	a, _ := newAPI(t, http.NotFoundHandler())
	if _, err := a.Lookup(ctx, "zzzzz", h[5:]); !errors.Is(err, breach.ErrInvalid) {
		t.Fatalf("bad prefix: %v", err)
	}

	for _, u := range []string{
		"", "http://api.example/range/", "https://api.example/range", "https:///range/", "https://user@api.example/range/",
		"https://api.example/range/?x=1", "https://api.example/range/?", "https://api.example/range/#f", "api.example/range/", "https://api.example/%zz/",
	} {
		if _, err := breach.NewAPI(breach.APIOptions{URL: u}); !errors.Is(err, breach.ErrInvalid) {
			t.Errorf("NewAPI(%q): %v", u, err)
		}
	}
	if err := breach.CheckURL("https://api.pwnedpasswords.com/range/"); err != nil {
		t.Fatal(err)
	}
}

// fakeSource answers from a map, or with err.
type fakeSource struct {
	counts map[string]int64
	err    error
	wait   bool
}

func (f fakeSource) Lookup(ctx context.Context, prefix, suffix string) (int64, error) {
	if f.wait {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	if f.err != nil {
		return 0, f.err
	}
	return f.counts[prefix+suffix], nil
}

func TestChecker(t *testing.T) {
	ctx := context.Background()
	src := fakeSource{counts: map[string]int64{sha1Hex("password"): 1000, sha1Hex("rare"): 2}}

	var off *breach.Checker
	if off.Enabled() {
		t.Fatal("nil checker enabled")
	}
	if r, err := off.Check(ctx, "password"); err != nil || r != (breach.Result{}) {
		t.Fatalf("nil checker: %+v %v", r, err)
	}
	if n, err := off.Count(ctx, "password"); n != 0 || err != nil {
		t.Fatalf("nil checker count: %d %v", n, err)
	}

	c, err := breach.New(breach.Options{Source: src})
	if err != nil || !c.Enabled() {
		t.Fatal(err)
	}
	r, err := c.Check(ctx, "password")
	if !errors.Is(err, breach.ErrBreached) || !r.Checked || r.Count != 1000 || !strings.Contains(err.Error(), "1000") {
		t.Fatalf("password: %+v %v", r, err)
	}
	if r, err := c.Check(ctx, "rare"); !errors.Is(err, breach.ErrBreached) || r.Count != 2 {
		t.Fatalf("rare with default minimum: %+v %v", r, err)
	}
	if r, err := c.Check(ctx, "a fresh passphrase"); err != nil || !r.Checked || r.Count != 0 {
		t.Fatalf("fresh: %+v %v", r, err)
	}

	c, _ = breach.New(breach.Options{Source: src, MinCount: 3})
	if r, err := c.Check(ctx, "rare"); err != nil || r.Count != 2 {
		t.Fatalf("rare below the minimum: %+v %v", r, err)
	}
	if _, err := c.Check(ctx, "password"); !errors.Is(err, breach.ErrBreached) {
		t.Fatalf("password above the minimum: %v", err)
	}

	// A failing source allows the password and says why, or refuses it
	// when the checker fails closed. Either way the error is
	// ErrUnavailable.
	down := fakeSource{err: errors.New("disk on fire")}
	c, _ = breach.New(breach.Options{Source: down})
	r, err = c.Check(ctx, "password")
	if err != nil || r.Checked || !errors.Is(r.Err, breach.ErrUnavailable) || !strings.Contains(r.Err.Error(), "disk on fire") {
		t.Fatalf("fail open: %+v %v", r, err)
	}
	c, _ = breach.New(breach.Options{Source: down, FailClosed: true})
	if r, err := c.Check(ctx, "password"); !errors.Is(err, breach.ErrUnavailable) || r.Checked {
		t.Fatalf("fail closed: %+v %v", r, err)
	}
	// Errors that already are ErrUnavailable are not wrapped twice.
	c, _ = breach.New(breach.Options{Source: fakeSource{err: fmt.Errorf("%w: gone", breach.ErrUnavailable)}, FailClosed: true})
	if _, err := c.Check(ctx, "x"); err == nil || strings.Count(err.Error(), "unavailable") != 1 {
		t.Fatalf("double wrap: %v", err)
	}

	// The timeout bounds a lookup.
	c, _ = breach.New(breach.Options{Source: fakeSource{wait: true}, Timeout: 20 * time.Millisecond, FailClosed: true})
	start := time.Now()
	if _, err := c.Check(ctx, "x"); !errors.Is(err, breach.ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("timeout took %s", d)
	}

	for _, o := range []breach.Options{
		{},
		{Source: src, MinCount: -1},
		{Source: src, Timeout: -time.Second},
		{Source: src, Timeout: breach.MaxTimeout + time.Second},
	} {
		if _, err := breach.New(o); !errors.Is(err, breach.ErrInvalid) {
			t.Errorf("New(%+v): %v", o, err)
		}
	}
}

// TestCheckerSources runs the same passwords through a Checker over each
// source holding the same corpus.
func TestCheckerSources(t *testing.T) {
	ctx := context.Background()
	c := corpus{}
	for i, pw := range []string{"password", "123456", "qwerty", "letmein", "iloveyou"} {
		c[sha1Hex(pw)] = int64(10 * (i + 1))
	}
	// The dir source needs the range of every password checked.
	absent := sha1Hex("not in the corpus")
	c[absent[:5]+strings.Repeat("0", 35)] = 99
	maps := randomCorpus(rand.New(rand.NewPCG(9, 10)), 2000)
	for k, v := range maps {
		c[k] = v
	}
	f := openFile(t, c.writeFile(t, true, false, true))
	d, err := breach.OpenDir(c.writeDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a, _ := newAPI(t, &rangeServer{c: c})
	for name, src := range map[string]breach.Source{"file": f, "dir": d, "api": a} {
		ck, err := breach.New(breach.Options{Source: src, MinCount: 20, FailClosed: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			pw   string
			want error
		}{{"password", nil}, {"123456", breach.ErrBreached}, {"iloveyou", breach.ErrBreached}, {"not in the corpus", nil}} {
			if _, err := ck.Check(ctx, tc.pw); (tc.want == nil && err != nil) || !errors.Is(err, tc.want) {
				t.Errorf("%s: %s: %v, want %v", name, tc.pw, err, tc.want)
			}
		}
	}
}

func FuzzScanRange(f *testing.F) {
	f.Add([]byte(strings.Repeat("0", 35)+":1\r\n"), "00000000000000000000000000000000000")
	f.Add([]byte("1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\n\n"), "1E4C9B93F3F0682250B6CF8331B7EE68FD8")
	f.Add([]byte("garbage"), "1E4C9B93F3F0682250B6CF8331B7EE68FD8")
	f.Fuzz(func(t *testing.T, body []byte, suffix string) {
		if len(suffix) != 35 {
			return
		}
		n, err := breach.ScanRange(bytes.NewReader(body), suffix)
		if err != nil {
			if !errors.Is(err, breach.ErrCorrupt) {
				t.Fatalf("error not ErrCorrupt: %v", err)
			}
			return
		}
		if n < 0 {
			t.Fatalf("negative count %d", n)
		}
		if n > 0 && !bytes.Contains(bytes.ToUpper(body), []byte(strings.ToUpper(suffix)+":")) {
			t.Fatalf("count %d for a suffix not in the body", n)
		}
	})
}

// BenchmarkFileLookup measures a lookup in a hash file of a million
// entries (47 MB): about 22 reads of 60 bytes. On a 4-core Xeon with the
// file in the page cache it takes 14 µs and allocates nothing.
func BenchmarkFileLookup(b *testing.B) {
	r := rand.New(rand.NewPCG(11, 12))
	c := randomCorpus(r, 1_000_000)
	f := openFile(b, c.writeFile(b, true, false, true))
	keys := c.sorted()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		k := keys[i%len(keys)]
		if _, err := f.Lookup(ctx, k[:5], k[5:]); err != nil {
			b.Fatal(err)
		}
	}
}

// FuzzFile opens arbitrary bytes as a hash file and looks hashes up in it:
// nothing panics, every error is ErrCorrupt, and a hash whose line is in
// the file and in order with its neighbours is found.
func FuzzFile(f *testing.F) {
	f.Add([]byte(sha1Hex("a")+":1\n"+sha1Hex("b")+":2\n"), "b")
	f.Add([]byte(sha1Hex("b")+":2\r\n"+sha1Hex("a")+":1"), "a")
	f.Add([]byte(sha1Hex("a")+":1\n\n\n"+sha1Hex("b")+":2\n"), "a")
	f.Add([]byte(strings.Repeat("0", 40)+":0\n"+strings.Repeat("9", 70)+"\n"+strings.Repeat("F", 40)+":3\n"), "x")
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, body []byte, pw string) {
		path := filepath.Join(dir, "fuzz.txt")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		h, err := breach.OpenFile(path)
		if err != nil {
			if !errors.Is(err, breach.ErrCorrupt) {
				t.Fatalf("OpenFile: %v", err)
			}
			return
		}
		defer h.Close()
		hash := sha1Hex(pw)
		lines := strings.Split(string(body), "\n")
		for _, target := range append([]string{hash}, firstHashes(lines, 4)...) {
			n, err := h.Lookup(context.Background(), target[:5], target[5:])
			if err != nil {
				if !errors.Is(err, breach.ErrCorrupt) {
					t.Fatalf("Lookup(%s): %v", target, err)
				}
				continue
			}
			if n < 0 {
				t.Fatalf("negative count %d", n)
			}
			if sortedFile(lines) {
				want := int64(0)
				for _, l := range lines {
					l = strings.TrimSuffix(l, "\r")
					if strings.EqualFold(l[:min(40, len(l))], target) {
						fmt.Sscanf(l[41:], "%d", &want)
						break
					}
				}
				if n != want {
					t.Fatalf("Lookup(%s) in an ordered file = %d, want %d", target, n, want)
				}
			}
		}
	})
}

// firstHashes returns the hex hashes of up to n lines of a hash file.
func firstHashes(lines []string, n int) []string {
	var out []string
	for _, l := range lines {
		if len(out) == n {
			break
		}
		if len(l) >= 40 && !strings.ContainsFunc(strings.ToUpper(l[:40]), func(r rune) bool {
			return !strings.ContainsRune("0123456789ABCDEF", r)
		}) {
			out = append(out, strings.ToUpper(l[:40]))
		}
	}
	return out
}

// sortedFile reports whether lines are well-formed upper-case "HASH:COUNT"
// lines in strictly ascending order, with only a final empty line.
func sortedFile(lines []string) bool {
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	prev := ""
	for _, l := range lines {
		l = strings.TrimSuffix(l, "\r")
		if len(l) < 42 || len(l) > 40+1+18 || l[40] != ':' || firstHashes([]string{l}, 1) == nil || l[:40] != strings.ToUpper(l[:40]) || l[:40] <= prev {
			return false
		}
		if strings.ContainsFunc(l[41:], func(r rune) bool { return r < '0' || r > '9' }) {
			return false
		}
		prev = l[:40]
	}
	return len(lines) > 0
}
