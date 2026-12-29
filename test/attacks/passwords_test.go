package attacks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/authn/server"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The password world: the sign-on gateway in front of one app whose only
// provider is the tenant's own directory, with a username and password
// form. Its users:
//
//	alice  argon2id with the tenant's parameters, email alice@example.com
//	bob    imported bcrypt, cost 4: far quicker to check than the decoy
//	frank  argon2id from before the parameters were lowered: three
//	       times the passes over twice the memory, so about six times
//	       slower to check than the decoy
//	grace  imported Django PBKDF2-SHA256, 1,000 iterations: quicker still
//	carol  disabled; dave has no password; erin is alice's colleague
//
// Names no user has (mallory) are checked against the decoy.

// pwParams are the cheapest argon2id parameters a tenant may set.
var pwParams = password.Params{Time: 5, MemoryKiB: password.MinMemoryKiB, Threads: 1}

const (
	rightPassword = "correct horse battery staple"
	sprayPassword = "Winter2026!"
)

type passwordWorld struct {
	t      *testing.T
	public string
	host   string
	client http.RoundTripper
	logs   *lockedBuffer
	dl     *server.DirectoryLogin
}

// newPasswordWorld starts the world with lockout settings lo (the
// configuration's passwords.lockout). With trusted set, the gateway sits
// behind a proxy on the loopback address and believes its
// X-Forwarded-For; without, it believes no one's.
func newPasswordWorld(t *testing.T, lo map[string]any, trusted bool) *passwordWorld {
	t.Helper()
	dir := t.TempDir()
	pub := httptest.NewUnstartedServer(nil)
	w := &passwordWorld{t: t, host: pub.Listener.Addr().String(), logs: &lockedBuffer{}}
	w.public = "https://" + w.host

	ts, err := tenant.New(memstore.New(), tenant.Options{Spaces: []storage.Space{storage.SpaceDirectory}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		t.Fatal(err)
	}
	users, err := directory.New(ts, directory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	pws, err := password.NewStore(ts, password.Options{Defaults: pwParams})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := lockout.New(ts, lockout.Options{})
	if err != nil {
		t.Fatal(err)
	}
	w.dl = &server.DirectoryLogin{Users: users, Passwords: pws, Lockout: counters}
	w.seed()

	cfg := map[string]any{
		"public_url": w.public,
		"passwords":  map[string]any{"lockout": lo},
		"providers":  []any{map[string]any{"id": "local", "type": "password", "display_name": "Example"}},
		"apps": []any{map[string]any{"id": "app", "hosts": []string{w.host}, "providers": []string{"local"},
			"allow": map[string]any{"any_user": true}}},
	}
	src, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "gateway.json")
	if err := os.WriteFile(cfgPath, src, 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := session.Open(session.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sessions.Close() })
	keys, err := seal.New([][]byte{seal.RandomKey()})
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, err := jose.NewSigner(ek)
	if err != nil {
		t.Fatal(err)
	}
	o := server.Options{
		Load:     func() (*config.Config, error) { return config.Load(cfgPath, nil) },
		Sessions: sessions, Keys: keys, Signers: []*jose.Signer{signer},
		Logger:  slog.New(slog.NewJSONHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Metrics: metrics.New(), LoginRate: 10_000, Directory: w.dl,
	}
	if trusted {
		o.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	}
	srv, err := server.New(o)
	if err != nil {
		t.Fatal(err)
	}
	pub.Config.Handler = srv.Handler()
	pub.StartTLS()
	t.Cleanup(pub.Close)
	w.client = pub.Client().Transport
	return w
}

func (w *passwordWorld) seed() {
	t, d, pws, ctx, tn := w.t, w.dl.Users, w.dl.Passwords, context.Background(), tenant.Default
	for _, u := range []directory.User{
		{ID: "u-alice", Username: "alice", Email: "alice@example.com", EmailVerified: true},
		{ID: "u-bob", Username: "bob"}, {ID: "u-frank", Username: "frank"}, {ID: "u-grace", Username: "grace"},
		{ID: "u-carol", Username: "carol", Disabled: true}, {ID: "u-dave", Username: "dave"}, {ID: "u-erin", Username: "erin"},
	} {
		if _, err := d.CreateUser(tn, u); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"u-alice", "u-carol", "u-erin"} {
		if err := pws.Set(ctx, tn, id, rightPassword); err != nil {
			t.Fatal(err)
		}
	}
	bc, err := bcrypt.GenerateFromPassword([]byte(rightPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	old := pwParams
	old.Time, old.MemoryKiB = 15, 2*pwParams.MemoryKiB
	ar, err := password.New(rightPassword, old, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pbkdf2.Key(sha256.New, rightPassword, []byte("djangosalt"), 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	dj := "pbkdf2_sha256$1000$djangosalt$" + base64.StdEncoding.EncodeToString(key)
	for id, enc := range map[string]string{"u-bob": string(bc), "u-frank": ar, "u-grace": dj} {
		if err := pws.Import(tn, id, enc); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
}

// attempt is one sign-in try, from a browser of its own.
type attempt struct {
	status int
	header http.Header
	body   string
	took   time.Duration // from posting the form to the answer
	signed bool          // the answer set a session cookie
}

// form opens the sign-in page in a new browser and returns the browser,
// the form's action and its state.
func (w *passwordWorld) form() (*http.Client, string, string) {
	w.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: w.client, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(http.MethodGet, w.public+"/login?app=app", nil)
	req.Header.Set("Accept", "text/html")
	resp, err := c.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	action, fields := formFields(strings.Replace(string(page), `<form class="login" method="post"`, `<form method="post"`, 1))
	if resp.StatusCode != http.StatusOK || action == "" || fields.Get("state") == "" {
		w.t.Fatalf("sign-in page: %d %s", resp.StatusCode, page)
	}
	return c, action, fields.Get("state")
}

// post sends a filled-in form from c, with extra headers h.
func (w *passwordWorld) post(c *http.Client, action, state, name, pw string, h map[string]string) attempt {
	req, _ := http.NewRequest(http.MethodPost, action, strings.NewReader(url.Values{"state": {state}, "username": {name}, "password": {pw}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		w.t.Error(err)
		return attempt{}
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	a := attempt{status: resp.StatusCode, header: resp.Header, body: string(body), took: time.Since(start)}
	for _, ck := range resp.Cookies() {
		if ck.Name == cookieName && ck.Value != "" {
			a.signed = true
		}
	}
	return a
}

// try signs in as name with pw, in a new browser, sending headers h.
func (w *passwordWorld) try(name, pw string, h map[string]string) attempt {
	w.t.Helper()
	c, action, state := w.form()
	return w.post(c, action, state, name, pw, h)
}

// from is the X-Forwarded-For of a request from addr through the proxy.
func from(addr string) map[string]string { return map[string]string{"X-Forwarded-For": addr} }

// refused fails unless a was refused with status, without a session.
func (w *passwordWorld) refused(what string, a attempt, status int) {
	w.t.Helper()
	if a.status != status || a.signed {
		w.t.Fatalf("%s: %d (session set: %v), want %d\n%s", what, a.status, a.signed, status, a.body)
	}
}

// checked is how many tries had their password checked: those refused
// as wrong, and those refused as locked by their own failure.
func (w *passwordWorld) checked() int {
	n := 0
	for _, line := range strings.Split(w.logs.String(), "\n") {
		if strings.Contains(line, `"event":"login_failed"`) &&
			(strings.Contains(line, `"reason":"bad_credentials"`) || strings.Contains(line, `"checked":true`)) {
			n++
		}
	}
	return n
}

func passwordCase(class Class, name, control, attack string, run func(t *testing.T)) Case {
	return Case{ID: string(class) + "/" + name, Class: class, Surface: SignIn, Attack: attack, Control: control, Run: run}
}

var (
	stateRe       = regexp.MustCompile(`name="state" value="[^"]*"`)
	loginCookieRe = regexp.MustCompile(`-login-[0-9a-f]+$`)
)

// shape is what a refusal shows a client, with what differs by request
// alone taken out: the new form's state, the username typed back into it,
// the login cookies' names (from their states) and sealed values, the
// request id and the date.
func shape(a attempt, name string) string {
	body := stateRe.ReplaceAllString(a.body, `name="state" value="STATE"`)
	body = strings.ReplaceAll(body, `value="`+html.EscapeString(name)+`"`, `value="NAME"`)
	var hs []string
	for k, vs := range a.header {
		switch k {
		case "Date", "Content-Length", "X-Request-Id":
			continue
		case "Set-Cookie":
			for _, v := range vs {
				name, rest, _ := strings.Cut(v, "=")
				_, attrs, _ := strings.Cut(rest, ";")
				hs = append(hs, k+": "+loginCookieRe.ReplaceAllString(name, "-login-STATE")+"=SEALED;"+attrs)
			}
			continue
		}
		hs = append(hs, k+": "+strings.Join(vs, ", "))
	}
	slices.Sort(hs)
	return strconv.Itoa(a.status) + "\n" + strings.Join(hs, "\n") + "\n\n" + body
}

func median(ds []time.Duration) time.Duration {
	s := slices.Clone(ds)
	slices.Sort(s)
	return s[len(s)/2]
}

func init() {
	register(
		// User enumeration: which names are accounts?
		passwordCase(UserEnumeration, "refusal-answers", "authn.password-uniform",
			"Wrong passwords for an account, a disabled one, one without a password, an imported one and an email address, compared with names nobody has, to list the accounts from the answers",
			func(t *testing.T) {
				w := newPasswordWorld(t, map[string]any{"user_failures": 100}, false)
				want := ""
				for _, name := range []string{"mallory", "alice", "carol", "dave", "bob", "frank", "grace", "alice@example.com",
					"nobody@example.com", "ALICE", "erin"} {
					a := w.try(name, sprayPassword, nil)
					w.refused(name, a, http.StatusUnauthorized)
					got := shape(a, name)
					if want == "" {
						want = got
					} else if got != want {
						t.Fatalf("the answer for %s differs from the answer for a name nobody has:\n%s\n---\n%s", name, got, want)
					}
				}
			}),
		passwordCase(UserEnumeration, "refusal-timing", "authn.password-pace",
			"Timing wrong passwords: a name nobody has is checked against a decoy hash, while an account with an older, slower hash or a quicker imported one takes its own time",
			func(t *testing.T) {
				w := newPasswordWorld(t, map[string]any{"user_failures": 100, "address_failures": 100_000}, false)
				// One name per kind of hash: the decoy (mallory; carol and
				// dave take the same path), the current argon2id, the old
				// one, PBKDF2 and bcrypt.
				names := []string{"mallory", "alice", "frank", "grace", "bob"}
				// First show the leak there is to hide: the stored hashes
				// take very different times to check.
				hashTime := func(id string) time.Duration {
					c, err := w.dl.Passwords.Credential(tenant.Default, id)
					if err != nil {
						t.Fatal(err)
					}
					h, err := password.Parse(c.Hash, password.DefaultLimits)
					if err != nil {
						t.Fatal(err)
					}
					var ds []time.Duration
					for range 5 {
						start := time.Now()
						if ok, err := h.Matches(sprayPassword); ok || err != nil {
							t.Fatal(ok, err)
						}
						ds = append(ds, time.Since(start))
					}
					// The quickest of five: other tests running at the
					// same time only ever slow a check down.
					return slices.Min(ds)
				}
				decoy, slow, quick := hashTime("u-alice"), hashTime("u-frank"), hashTime("u-grace")
				if slow < 2*decoy || 2*quick > decoy {
					t.Fatalf("the hashes no longer differ enough to show the leak: decoy %s, old argon2id %s, PBKDF2 %s", decoy, slow, quick)
				}
				// Earlier traffic has timed every kind of hash.
				for range 3 {
					for _, name := range names {
						w.refused(name, w.try(name, sprayPassword, nil), http.StatusUnauthorized)
					}
				}
				took := map[string][]time.Duration{}
				for round := range 7 {
					for i := range names {
						name := names[(i+round)%len(names)]
						a := w.try(name, sprayPassword, nil)
						w.refused(name, a, http.StatusUnauthorized)
						took[name] = append(took[name], a.took)
					}
				}
				lo, hi := time.Duration(1<<62), time.Duration(0)
				var report []string
				for _, name := range names {
					m := median(took[name])
					lo, hi = min(lo, m), max(hi, m)
					report = append(report, name+" "+m.Round(time.Millisecond/10).String())
				}
				t.Logf("hash checks: decoy %s, old argon2id %s, PBKDF2 %s; refusals: %s", decoy, slow, quick, strings.Join(report, ", "))
				if hi*2 > lo*3 {
					t.Fatalf("refusal times tell names apart (slowest median %s, quickest %s): %s", hi, lo, strings.Join(report, ", "))
				}
			}),
		passwordCase(UserEnumeration, "lockout-answers", "authn.lockout-user",
			"Failing until the lockout answers, for an account and for a name nobody has, to tell them apart by when and how they lock",
			func(t *testing.T) {
				w := newPasswordWorld(t, map[string]any{"user_failures": 3, "address_failures": 1000, "lock": "1m"}, false)
				// Retry-After counts down in real time: a lock that is
				// a second older answers one less. So each 429 is written
				// as "lock" when its Retry-After is the minute less the
				// whole seconds that can have passed since the lock (from
				// the start of the try that locked to the end of this
				// one), and as its value otherwise.
				var seqs []string
				for _, name := range []string{"alice", "mallory"} {
					var (
						seq    []string
						locked time.Time
					)
					for range 4 {
						start := time.Now()
						a := w.try(name, sprayPassword, nil)
						ra := a.header.Get("Retry-After")
						if a.status == http.StatusTooManyRequests {
							if locked.IsZero() {
								locked = start
							}
							n, err := strconv.Atoi(ra)
							if since := time.Since(locked); err == nil && n <= 60 && n >= 60-int(since/time.Second)-1 {
								ra = "lock"
							}
						}
						seq = append(seq, strconv.Itoa(a.status)+" "+ra)
					}
					seqs = append(seqs, strings.Join(seq, ", "))
				}
				if seqs[0] != seqs[1] || !strings.HasSuffix(seqs[0], "429 lock") {
					t.Fatalf("an account locks as %q, a name nobody has as %q", seqs[0], seqs[1])
				}
			}),

		// Password spraying: one common password against many accounts.
		passwordCase(PasswordSpraying, "one-address", "authn.lockout-addr",
			"One common password tried against every name from one address, one try per name so that no account locks",
			func(t *testing.T) {
				w := newPasswordWorld(t, map[string]any{"user_failures": 100, "address_failures": 8}, true)
				attacker := from("203.0.113.5")
				for i := range 7 {
					w.refused("spray "+strconv.Itoa(i), w.try("user"+strconv.Itoa(i), sprayPassword, attacker), http.StatusUnauthorized)
				}
				w.refused("eighth name", w.try("alice", sprayPassword, attacker), http.StatusTooManyRequests)
				// Locked for every name: even a right password is not checked.
				w.refused("right password from the address", w.try("erin", rightPassword, attacker), http.StatusTooManyRequests)
				// A success elsewhere does not unlock the address.
				if a := w.try("alice", rightPassword, from("203.0.113.6")); a.status != http.StatusSeeOther || !a.signed {
					t.Fatalf("alice from her own address: %d", a.status)
				}
				w.refused("after alice signed in", w.try("grace", sprayPassword, attacker), http.StatusTooManyRequests)
			}),
		passwordCase(PasswordSpraying, "rotating-addresses", "authn.lockout-user",
			"Guesses at one account, each from a different address of a botnet, so that no address locks",
			func(t *testing.T) {
				w := newPasswordWorld(t, map[string]any{"user_failures": 5, "address_failures": 5}, true)
				for i := range 4 {
					w.refused("guess "+strconv.Itoa(i), w.try("alice", "guess"+strconv.Itoa(i), from("198.51.100."+strconv.Itoa(10+i))), http.StatusUnauthorized)
				}
				w.refused("fifth guess", w.try("alice", "guess4", from("198.51.100.14")), http.StatusTooManyRequests)
				w.refused("the right password from a fresh address", w.try("alice", rightPassword, from("198.51.100.99")), http.StatusTooManyRequests)
			}),
		passwordCase(PasswordSpraying, "ipv6-rotation", "authn.lockout-addr",
			"Spraying from a new IPv6 address for every try, all within the one /64 a subscriber is given",
			func(t *testing.T) {
				w := newPasswordWorld(t, map[string]any{"user_failures": 100, "address_failures": 5}, true)
				for i := range 4 {
					w.refused("spray "+strconv.Itoa(i), w.try("user"+strconv.Itoa(i), sprayPassword, from("2001:db8:5:6::"+strconv.Itoa(i+1))), http.StatusUnauthorized)
				}
				w.refused("fifth address", w.try("user4", sprayPassword, from("2001:db8:5:6:ffff:ffff:ffff:fffe")), http.StatusTooManyRequests)
				w.refused("another address in the /64", w.try("erin", rightPassword, from("2001:db8:5:6:abcd::1")), http.StatusTooManyRequests)
				if a := w.try("erin", rightPassword, from("2001:db8:5:7::1")); a.status != http.StatusSeeOther {
					t.Fatalf("the next /64: %d", a.status)
				}
			}),

		// Lockout bypass: more guesses than the lockout allows.
		passwordCase(LockoutBypass, "name-spellings", "authn.lockout-user",
			"Guessing at one account under each of its names in turn (the username in other cases and with spaces, the email address) for a fresh counter each time",
			func(t *testing.T) {
				w := newPasswordWorld(t, map[string]any{"user_failures": 4, "address_failures": 1000}, false)
				spellings := []string{"alice", " ALICE ", "Alice@Example.com", "alice@example.COM"}
				for i, name := range spellings[:3] {
					w.refused(name, w.try(name, "guess"+strconv.Itoa(i), nil), http.StatusUnauthorized)
				}
				w.refused(spellings[3], w.try(spellings[3], "guess3", nil), http.StatusTooManyRequests)
				for _, name := range spellings {
					w.refused(name+" with the right password", w.try(name, rightPassword, nil), http.StatusTooManyRequests)
				}
			}),
		passwordCase(LockoutBypass, "forged-forwarded-for", "authn.client-ip",
			"A new address in X-Forwarded-For with every try, sent straight to the gateway, or added in front of the one a trusted proxy appends",
			func(t *testing.T) {
				// Straight to a gateway that trusts no proxy.
				w := newPasswordWorld(t, map[string]any{"user_failures": 100, "address_failures": 4}, false)
				for i := range 3 {
					w.refused("forged "+strconv.Itoa(i), w.try("user"+strconv.Itoa(i), sprayPassword, from("192.0.2."+strconv.Itoa(i+1))), http.StatusUnauthorized)
				}
				w.refused("fourth forged address", w.try("user3", sprayPassword, from("192.0.2.4")), http.StatusTooManyRequests)
				// Through a trusted proxy, which appends the address it saw.
				w = newPasswordWorld(t, map[string]any{"user_failures": 100, "address_failures": 4}, true)
				for i := range 3 {
					h := from("192.0.2." + strconv.Itoa(i+1) + ", 203.0.113.77")
					w.refused("forged "+strconv.Itoa(i), w.try("user"+strconv.Itoa(i), sprayPassword, h), http.StatusUnauthorized)
				}
				w.refused("fourth forged address", w.try("user3", sprayPassword, from("10.9.8.7, 203.0.113.77")), http.StatusTooManyRequests)
				w.refused("forged list", w.try("erin", rightPassword, map[string]string{"X-Forwarded-For": "127.0.0.1, 203.0.113.77"}), http.StatusTooManyRequests)
			}),
		passwordCase(LockoutBypass, "concurrent-burst", "authn.lockout-inflight",
			"Forty guesses at one account sent at the same moment, so that all of them are checked before the first failure is counted",
			func(t *testing.T) {
				w := newPasswordWorld(t, map[string]any{"user_failures": 5, "address_failures": 1000}, false)
				type form struct {
					c             *http.Client
					action, state string
				}
				forms := make([]form, 40)
				for i := range forms {
					c, action, state := w.form()
					forms[i] = form{c, action, state}
				}
				var wg sync.WaitGroup
				answers := make([]attempt, len(forms))
				for i, f := range forms {
					wg.Add(1)
					go func() {
						defer wg.Done()
						answers[i] = w.post(f.c, f.action, f.state, "alice", "guess"+strconv.Itoa(i), nil)
					}()
				}
				wg.Wait()
				for i, a := range answers {
					if a.signed || (a.status != http.StatusUnauthorized && a.status != http.StatusTooManyRequests) {
						t.Fatalf("guess %d: %d", i, a.status)
					}
				}
				if n := w.checked(); n != 5 {
					t.Fatalf("%d of %d guesses were checked; the lockout allows 5", n, len(forms))
				}
			}),
	)
}
