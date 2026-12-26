package schema

// Differential tests of the x-path-prefix and x-allowed-hosts decisions
// against the independent oracles in oracle_test.go (#102): for any list of
// entries and any argument, the schema must compile exactly when the oracle
// does, and allow exactly what the oracle allows. FuzzPathPrefixDecision and
// FuzzAllowedHostsDecision run in the CI fuzz shards (scripts/fuzz-short.sh);
// TestPathPrefixDifferential and TestAllowedHostsDifferential run the same
// comparison over inputs built from the pieces that make parsers disagree, so
// every test run covers them too.

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// differentialRounds is how many generated inputs each of
// TestPathPrefixDifferential and TestAllowedHostsDifferential compares. A
// longer campaign than CI's runs with
//
//	go test ./internal/agents/schema -run Differential -differential.rounds 20000000
var differentialRounds = flag.Int("differential.rounds", 200_000, "inputs each generated differential test compares")

// ---- The oracles against hand-checked answers ------------------------------

func TestOraclePOSIX(t *testing.T) {
	for _, c := range []struct {
		p                   string
		canonical, asPrefix bool
		resolved            string
	}{
		{"/", true, true, ""},
		{"/a/b", true, true, "a/b"},
		{"a", true, true, "a"},
		{"a/", false, true, "a"},
		{"/a/b/", false, true, "a/b"},
		{"//", false, false, ""},
		{"//a", false, false, "a"},
		{"///a", false, false, "a"},
		{"/a//b", false, false, "a/b"},
		{".", false, false, ""},
		{"./", false, false, ""},
		{"a/.", false, false, "a"},
		{"a/./b", false, false, "a/b"},
		{"..", false, false, ".."},
		{"/..", false, false, ""},
		{"/a/../b", false, false, "b"},
		{"a/../../b", false, false, "../b"},
		{"...", true, true, "..."},
		{".a/..b", true, true, ".a/..b"},
		{"", false, false, ""},
		{"a\x00b", false, false, ""},
		{"a\\b", false, false, ""},
		{"a\x7f", false, false, ""},
		{"r\u00e9sum\u00e9", true, true, "r\u00e9sum\u00e9"},
		{"\xff\xfe", true, true, "\xff\xfe"},
	} {
		_, canonical := oracleCanonical(c.p, false)
		_, asPrefix := oracleCanonical(c.p, true)
		if canonical != c.canonical || asPrefix != c.asPrefix {
			t.Errorf("%q: canonical %v as prefix %v, want %v %v", c.p, canonical, asPrefix, c.canonical, c.asPrefix)
		}
		if oraclePathBytes(c.p) == nil {
			got, _ := splitPOSIX(c.p).resolve()
			if strings.Join(got, "/") != c.resolved {
				t.Errorf("%q resolves to %q, want %q", c.p, strings.Join(got, "/"), c.resolved)
			}
		}
	}
	pre, ok := oraclePathPrefixes([]string{"/srv/data/", "reports", "/"})
	if !ok {
		t.Fatal("prefixes refused")
	}
	for p, want := range map[string]bool{
		"/srv/data": true, "/srv/data/x": true, "/anything": true, "/": true,
		"reports": true, "reports/q1": true, "reports-old/x": false, "notes": false, "./reports": false,
	} {
		if got := oraclePathAllowed(pre, p); got != want {
			t.Errorf("%q: %v, want %v", p, got, want)
		}
	}
	if _, ok := oraclePathPrefixes(nil); ok {
		t.Error("no prefixes accepted")
	}
}

func TestOracleRFC3986(t *testing.T) {
	// The examples of RFC 3986, sections 1.1.2 and 3, and edge cases of the
	// grammar.
	for _, s := range []string{
		"ftp://ftp.is.co.za/rfc/rfc1808.txt",
		"http://www.ietf.org/rfc/rfc2396.txt",
		"ldap://[2001:db8::7]/c=GB?objectClass?one",
		"mailto:John.Doe@example.com",
		"news:comp.infosystems.www.servers.unix",
		"tel:+1-816-555-1212",
		"telnet://192.0.2.16:80/",
		"urn:oasis:names:specification:docbook:dtd:xml:4.1.2",
		"foo://example.com:8042/over/there?name=ferret#nose",
		"http://[v7.fe80::1+x]/",
		"http://a/b;c=d/%7Euser?q=/?:@#f/?",
		"http://:80/",
		"http://a:/",
		"http://u:p@a/",
		"http://[::]/",
		"http://[1:2:3:4:5:6:7:8]/",
		"http://[::ffff:1.2.3.4]/",
		"http://[1:2:3:4:5:6:1.2.3.4]/",
	} {
		if _, err := parseRFC3986(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{
		"", ":", "1http://a/", "ht tp://a/", "http://a b/", "http://a/b c", "http://a/<x>", "http://a/[x]",
		"http://a/?{q}", "http://a/#a#b", "http://a/%zz", "http://a/?%2", "http://a\\b/", "http://a|b/",
		"http://[::1/", "http://[::1]x/", "http://[::1%25eth0]/", "http://[1::2::3]/", "http://[1:2:3:4:5:6:7:8:9]/",
		"http://[1:2:3:4:5:6:7::8]/", "http://[12345::]/", "http://[::1.2.3.04]/", "http://[1.2.3.4]/",
		"http://[v.x]/", "http://[vg.x]/", "http://[v1.]/", "http://a:8x/", "http://a@b@c/", "http://a:b:80/",
		"http://\u00e9/", "http://a/\x7f",
	} {
		if _, err := parseRFC3986(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
	u, err := parseRFC3986("HTTPS://User@[::FFFF:1.2.3.4]:0443/p?q#f")
	if err != nil || u.scheme != "HTTPS" || !u.hasUserinfo || u.userinfo != "User" || u.kind != hostIPv6 ||
		u.ip != v4mapped([4]byte{1, 2, 3, 4}) || u.port != "0443" || u.path != "/p" || u.query != "q" || u.fragment != "f" {
		t.Errorf("got %+v, %v", u, err)
	}
	if u, _ := parseRFC3986("http://1.2.3.4/"); u.kind != hostIPv4 || u.ip != v4mapped([4]byte{1, 2, 3, 4}) {
		t.Errorf("IPv4 host: %+v", u)
	}
	if u, _ := parseRFC3986("http://1.2.3.04/"); u.kind != hostRegName {
		t.Errorf("1.2.3.04 is a reg-name by the grammar: %+v", u)
	}
	if ip, ok := parseIPv6Grammar("1::"); !ok || ip != [16]byte{0, 1} {
		t.Errorf("1:: = %v %v", ip, ok)
	}
	if ip, ok := parseIPv6Grammar("::abcd:1"); !ok || ip[12] != 0xab || ip[13] != 0xcd || ip[15] != 1 {
		t.Errorf("::abcd:1 = %v %v", ip, ok)
	}
}

func TestOracleHosts(t *testing.T) {
	for _, n := range []string{"a", "example.com", "a-b.c0", "xn--exmple-cua.com", "0x7g", strings.Repeat("a", 63) + ".com"} {
		if !oracleName(n) {
			t.Errorf("name %q refused", n)
		}
	}
	for _, n := range []string{"", "-a", "a-", "a..b", "a.", "a_b", "A", "2852039166", "a.1", "0x7f", "a.0x", "0X1",
		strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 127) + "aa"} {
		if oracleName(n) {
			t.Errorf("name %q accepted", n)
		}
	}
	rules, ok := oracleHostRules([]string{"API.example.com", "*.example.org:8443", "10.0.0.1", "[::1]", "[::2]:9000", "::3"})
	if !ok {
		t.Fatal("rules refused")
	}
	for raw, want := range map[string]bool{
		"https://api.example.com/":           true,
		"HTTP://api.EXAMPLE.com.:80/x":       true,
		"http://api.example.com:443/":        false,
		"https://a.example.org:8443/":        true,
		"https://example.org:8443/":          false,
		"http://10.0.0.1/":                   true,
		"http://[::ffff:10.0.0.1]/":          true,
		"http://[::ffff:a00:1]/":             true,
		"http://[0:0::1]/":                   true,
		"http://[::2]:9000/":                 true,
		"http://[::2]/":                      false,
		"http://[::3]:80/":                   true,
		"http://u@api.example.com/":          false,
		"https://api.example.com:0443/":      false,
		"https://api.example.com:/":          true,
		"https://api.ex%61mple.com/":         false,
		"https://[v1.x]/":                    false,
		"ftp://api.example.com/":             false,
		"https:api.example.com":              false,
		"https://api.example.com/a b":        false,
		"https://api.example.com/?q={1}":     false,
		"https://api.example.com/#a#b":       false,
		"https://api.example.com/%2e%2e/%7e": true,
	} {
		if got := oracleURLAllowed(rules, raw); got != want {
			t.Errorf("%q: %v, want %v", raw, got, want)
		}
	}
	for _, bad := range []string{"", "*.1.2.3.4", "*.1.2.3", "a.com:0", "a.com:080", "a.com:", "a.com.", "[::1", "[1.2.3.4]",
		"[::1]x", "[::1]:", "*", "*.", "*.*.a", "a.com:1:2", "fe80::1%eth0", "0251.0376.0251.0376", "1.2.3.04"} {
		if _, ok := oracleHostRules([]string{bad}); ok {
			t.Errorf("rule %q accepted", bad)
		}
	}
	if _, ok := oracleHostRules(nil); ok {
		t.Error("no rules accepted")
	}
}

// ---- The schema against the oracles ----------------------------------------

func entryValues(entries []string) []any {
	out := make([]any, len(entries))
	for i, e := range entries {
		out[i] = e
	}
	return out
}

// comparePaths compiles entries both ways and, when both compile, checks
// each candidate. It returns a description of the first disagreement.
func comparePaths(entries []string, candidates ...string) string {
	s, err := CompileValue(map[string]any{"x-path-prefix": entryValues(entries)})
	prefixes, ok := oraclePathPrefixes(entries)
	if (err == nil) != ok {
		return fmt.Sprintf("x-path-prefix %q: schema compile error %v, oracle accepts %v", entries, err, ok)
	}
	if !ok {
		return ""
	}
	for _, p := range candidates {
		err := s.Validate(p)
		if want := oraclePathAllowed(prefixes, p); (err == nil) != want {
			return fmt.Sprintf("x-path-prefix %q, path %q: schema says %v, oracle allows %v", entries, p, err, want)
		}
	}
	return ""
}

func compareHosts(entries []string, candidates ...string) string {
	s, err := CompileValue(map[string]any{"x-allowed-hosts": entryValues(entries)})
	rules, ok := oracleHostRules(entries)
	if (err == nil) != ok {
		return fmt.Sprintf("x-allowed-hosts %q: schema compile error %v, oracle accepts %v", entries, err, ok)
	}
	if !ok {
		return ""
	}
	for _, raw := range candidates {
		err := s.Validate(raw)
		if want := oracleURLAllowed(rules, raw); (err == nil) != want {
			return fmt.Sprintf("x-allowed-hosts %q, URL %q: schema says %v, oracle allows %v", entries, raw, err, want)
		}
	}
	return ""
}

// The pieces inputs are built from: separators, dot segments, look-alikes,
// control bytes and invalid UTF-8.
var pathPieces = []string{"/", "/", "/", "a", "b", "srv", "data", ".", "..", "...", ".a", "//", "\\", "\x00", "\t", "\x7f",
	"\u00e9", "\uff0e", "\u2215", "\xff", "-", " ", "%2e", "~", "%2f", "%", ":", "?", "#", "\u0085", "\u200b", "\ufeff"}

func randomPath(r *rand.Rand, n int) string {
	var b strings.Builder
	for range r.IntN(n) + 1 {
		b.WriteString(pathPieces[r.IntN(len(pathPieces))])
	}
	return b.String()
}

func TestPathPrefixDifferential(t *testing.T) {
	r := rand.New(rand.NewPCG(102, 2))
	for i := range *differentialRounds {
		entries := make([]string, r.IntN(3)+1)
		for j := range entries {
			entries[j] = randomPath(r, 5)
		}
		p := randomPath(r, 6)
		if msg := comparePaths(entries, p, entries[0]+p, entries[0]+"/"+p, entries[0]); msg != "" {
			t.Fatalf("input %d: %s", i, msg)
		}
	}
}

var hostPieces = []string{"a", "b", "example", "com", "org", ".", ".", "-", "0", "1", "127", "255", "256", "0x", "7f", "f",
	"xn--", "_", "*.", "[", "]", ":", ":", "::", "ffff", "@", "%", "%2e", "%41", "%zz", "/", "?", "#", "\\", " ",
	"80", "443", "8443", "0443", "65536", "A", "E", "v1", "\u00e9", "|", "{", "!", "$", "'", "~",
	// Whole forms that are rare as random joins: IPv4 and IPv6 literals,
	// IPv4-mapped and IPv4-compatible addresses, a zone, IPvFuture, escapes
	// of a dot, of "%" and of non-ASCII bytes, a sign, and a localhost name.
	"1.2.3.4", "[::1]", "[::ffff:1.2.3.4]", "::1.2.3.4", "fe80::1", "%25", "%25eth0", "v1.x", "%2E", "%c3%a9", "+",
	"localhost", "0x7f", "127.0.0.1", "[", "]:"}

func randomHostish(r *rand.Rand, n int) string {
	var b strings.Builder
	for range r.IntN(n) + 1 {
		b.WriteString(hostPieces[r.IntN(len(hostPieces))])
	}
	return b.String()
}

var schemes = []string{"http://", "https://", "HTTP://", "hTTps://", "ftp://", "http:/", "http:", "//", "", "http:///",
	"file://", "http+s://", "https:\\\\", "http://@", "http://u:p@"}

var urlTails = []string{"", "/", "/x", "/?q", "/#f", ":443/", ":80", ":", ":0", ":65535", ":+80", ":80:80", "?", "#",
	"/a/../b", "/%2e%2e/", "#x#y", "?%", "/[x]", "@b/", ".", "./", ".:80/", "/[", "?]", "#["}

func TestAllowedHostsDifferential(t *testing.T) {
	r := rand.New(rand.NewPCG(102, 3))
	for i := range *differentialRounds {
		entries := make([]string, r.IntN(3)+1)
		for j := range entries {
			entries[j] = randomHostish(r, 4)
			if r.IntN(4) == 0 {
				// A bracketed entry, which only an IPv6 address may be.
				entries[j] = "[" + randomHostish(r, 2) + "]" + []string{"", ":80", ":", ":0443"}[r.IntN(4)]
			}
		}
		host := randomHostish(r, 5)
		if r.IntN(3) == 0 {
			// Reuse an entry, so allowed URLs come up often.
			host = strings.TrimPrefix(entries[r.IntN(len(entries))], "*.")
			if r.IntN(2) == 0 {
				host = randomHostish(r, 2) + "." + host
			}
		}
		u := schemes[r.IntN(len(schemes))] + host + urlTails[r.IntN(len(urlTails))]
		if msg := compareHosts(entries, u, "http://"+host, "https://"+host+"/"); msg != "" {
			t.Fatalf("input %d: %s", i, msg)
		}
	}
}

func splitEntries(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func FuzzPathPrefixDecision(f *testing.F) {
	for _, seed := range [][2]string{
		{"/srv/data/\nreports", "/srv/data/x"}, {"/", "/etc/passwd"}, {"reports", "reports-old/x"},
		{".", "."}, {"//", "/x"}, {"./", "a"}, {"/a", "//a"}, {"a/", "a/b/"}, {"a", "a/./b"}, {"a", "a/../.."},
		{"\xff", "\xff/\xfe"}, {"a\\b", "a"}, {"/a\x00", "/a"}, {"...", ".../.."},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, entries, p string) {
		list := splitEntries(entries)
		first := ""
		if len(list) > 0 {
			first = list[0]
		}
		if msg := comparePaths(list, p, first+p, first+"/"+p, first); msg != "" {
			t.Fatal(msg)
		}
	})
}

func FuzzAllowedHostsDecision(f *testing.F) {
	for _, seed := range [][2]string{
		{"api.example.com\n*.example.org:8443\n127.0.0.1\n[::1]:9000", "https://api.example.com/v1"},
		{"*.example.org", "b.a.example.org/x"}, {"*.1.2.3", "http://4.1.2.3/"}, {"a.0x1", "a.0x1"},
		{"2852039166", "2852039166"}, {"[::1]", "http://[::1]/"}, {"[1.2.3.4]:80", "http://1.2.3.4/"},
		{"1.2.3.4", "http://[::ffff:1.2.3.4]/"}, {"::1", "http://[0:0::1]/"}, {"a.com", "http://a.com/?%zz"},
		{"a.com", "http://a.com/<x>"}, {"a.com", "http://a.com/#a#b"}, {"a.com", "http://a.com/[x]"},
		{strings.Repeat("a", 64) + ".com", "http://" + strings.Repeat("a", 64) + ".com/"}, {"a.com", "http://[v1.x]/"},
		{"a.com", "https://a.com:0443/"}, {"a.com", "http://A.COM.:80"}, {"[::ffff:1.2.3.4]", "http://1.2.3.4/"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, entries, raw string) {
		list := splitEntries(entries)
		if msg := compareHosts(list, raw, "http://"+raw, "https://"+raw); msg != "" {
			t.Fatal(msg)
		}
	})
}

// Every disagreement the differential tests found, with the answer the schema
// now gives. The fuzz corpus in testdata/fuzz keeps the fuzzer's own finds.
func TestDifferentialRegressions(t *testing.T) {
	compileErrs := map[string]string{
		`{"x-path-prefix":["."]}`:                                     "canonical form",
		`{"x-path-prefix":["./"]}`:                                    "canonical form",
		`{"x-path-prefix":["//"]}`:                                    "canonical form",
		`{"x-allowed-hosts":["*.1.2.3"]}`:                             "must be a host name",
		`{"x-allowed-hosts":["2852039166"]}`:                          "must be a host name",
		`{"x-allowed-hosts":["0251.0376.0251.0376"]}`:                 "must be a host name",
		`{"x-allowed-hosts":["a.0x1"]}`:                               "must be a host name",
		`{"x-allowed-hosts":["0x"]}`:                                  "must be a host name",
		`{"x-allowed-hosts":["[1.2.3.4]:80"]}`:                        "only an IPv6 address",
		`{"x-allowed-hosts":["[::1]x"]}`:                              "must be a host name",
		`{"x-allowed-hosts":["[::1"]}`:                                "must be a host name",
		`{"x-allowed-hosts":["[::1]:0"]}`:                             "port must be",
		`{"x-allowed-hosts":["` + strings.Repeat("a", 64) + `.com"]}`: "must be a host name",
	}
	for src, want := range compileErrs {
		if _, err := Compile([]byte(src)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", src, err, want)
		}
	}
	s := mustCompile(t, `{"x-allowed-hosts":["a.com","1.2.3.4","[::1]","::2","[::ffff:5.6.7.8]:8080"]}`)
	for _, ok := range []string{
		`"http://[::1]/"`, `"http://[0:0::1]/"`, `"http://[0:0:0:0:0:0:0:2]/"`, `"http://[::ffff:1.2.3.4]/"`,
		`"http://5.6.7.8:8080/"`, `"http://a.com./"`, `"http://a.com/%7e?q=%2F#f/?"`,
	} {
		if err := check(t, s, ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for v, want := range map[string]string{
		`"http://1.2.3.4./"`:                            "not a valid host name",
		`"http://2852039166/"`:                          "not a valid host name",
		`"http://a.com/?%zz"`:                           `"%" that does not start`,
		`"http://a.com/?%"`:                             `"%" that does not start`,
		`"http://a.com/<x>"`:                            "must not contain",
		`"http://a.com/?q={1}"`:                         "must not contain",
		`"http://a.com/a|b"`:                            "must not contain",
		`"http://a.com/#a#b"`:                           `more than one "#"`,
		`"http://a.com/[x]"`:                            "outside the host",
		`"http://a.com/?[x]"`:                           "outside the host",
		`"https://[::1]:80/"`:                           "not in the allowed list",
		`"http://` + strings.Repeat("a", 64) + `.com/"`: "not a valid host name",
	} {
		if err := check(t, s, v); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", v, err, want)
		}
	}
	p := mustCompile(t, `{"x-path-prefix":["/"]}`)
	for _, v := range []string{`"."`, `"//"`} {
		if err := check(t, p, v); err == nil {
			t.Errorf("%s allowed", v)
		}
	}
}

// TestDifferentialEdges compares the schema with the oracles where random
// joins rarely reach: every length and count limit from one below to one
// above, names of 253 and 254 bytes with and without the root's dot, and
// host forms Go's URL parser reads in its own way (brackets around a name or
// an IPv4 address, IPvFuture, zones, escaped dots, ports after a bracket).
// None of them disagrees; the test keeps it that way.
func TestDifferentialEdges(t *testing.T) {
	label := strings.Repeat("a", 63)
	n253 := label + "." + label + "." + label + "." + strings.Repeat("b", 61)
	n254 := n253 + "c"
	if len(n253) != 253 {
		t.Fatalf("n253 is %d bytes", len(n253))
	}
	for _, e := range [][]string{{n253}, {n254}, {"*." + n253}, {"*." + n254}, {n253 + ":80"}, {n253 + "."}} {
		if msg := compareHosts(e, "http://"+n253, "http://"+n253+".", "http://"+n254, "http://x."+n253,
			"http://"+n253+"./", "http://"+n253+":80/"); msg != "" {
			t.Error(msg)
		}
	}
	base := "http://a.com/"
	for _, n := range []int{MaxURLBytes - 1, MaxURLBytes, MaxURLBytes + 1} {
		if msg := compareHosts([]string{"a.com"}, base+strings.Repeat("x", n-len(base))); msg != "" {
			t.Error(msg)
		}
	}
	for _, n := range []int{MaxPathBytes - 1, MaxPathBytes, MaxPathBytes + 1} {
		p := "/" + strings.Repeat("x", n-1)
		if msg := comparePaths([]string{p}, p, "/"+strings.Repeat("x", n-2)+"/"); msg != "" {
			t.Error(msg)
		}
		if msg := comparePaths([]string{p[:n-1] + "/"}, p[:n-1]+"/y", p); msg != "" {
			t.Error(msg)
		}
		if msg := comparePaths([]string{"/"}, p, p+"/y"); msg != "" {
			t.Error(msg)
		}
	}
	for _, k := range []int{MaxPrefixes, MaxPrefixes + 1} {
		if msg := comparePaths(slices.Repeat([]string{"/a"}, k), "/a"); msg != "" {
			t.Error(msg)
		}
	}
	for _, k := range []int{MaxHosts, MaxHosts + 1} {
		if msg := compareHosts(slices.Repeat([]string{"a.com"}, k), "http://a.com"); msg != "" {
			t.Error(msg)
		}
	}
	for _, c := range []struct {
		entries []string
		urls    []string
	}{
		{[]string{"v1.x"}, []string{"http://[v1.x]/", "http://v1.x/"}},
		{[]string{"a.com"}, []string{"http://[a.com]/", "http://[a.com]:80/", "http://a.com]/", "http://[]a.com/",
			"http://a.com%2e/", "http://a%2ecom/", "http://a.com:80]/", "http://a.com:/", "http://a.com?x", "http://a.com#",
			"http://a.com:80#", "http://a.com/a;b", "http://a.com/%2F", "https://a.com/'", "http://a.com/a[b",
			"http://a.com:443:443", "http://a.com:44a", "http://a.com:+80", "http://a.com\\@b.com/"}},
		{[]string{"1.2.3.4"}, []string{"http://[1.2.3.4]/", "http://[1.2.3.4]:80/", "http://[::ffff:1.2.3.4]/",
			"http://[::1.2.3.4]/", "http://01.2.3.4/", "http://1.2.3.4.5/", "http://0x1.2.3.4/"}},
		{[]string{"::ffff:1.2.3.4"}, []string{"http://[::ffff:1.2.3.4]/", "http://1.2.3.4/", "http://[::FFFF:0102:0304]/"}},
		{[]string{"::1", "[fe80::1]:8080"}, []string{"http://[::1%25x]/", "http://[::1]:/", "http://[fe80::1%25eth0]:8080/",
			"http://[fe80::1]:8080/", "http://[fe80:0::1]:8080", "http://[fe80::1]/"}},
		{[]string{"1:2:3:4:5:6:7::"}, []string{"http://[1:2:3:4:5:6:7:0]/", "http://[1:2:3:4:5:6:7::]/", "http://[1:2:3:4:5:6:7:8::]/"}},
	} {
		if msg := compareHosts(c.entries, c.urls...); msg != "" {
			t.Error(msg)
		}
	}
}
