package config

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/breach"
)

func withPasswords(section string) string {
	return strings.Replace(goodDoc, `"public_url": "https://auth.example.com",`,
		`"public_url": "https://auth.example.com", "passwords": `+section+`,`, 1)
}

func pwnedLine(pw string, n int) string {
	sum := sha1.Sum([]byte(pw))
	return fmt.Sprintf("%s:%d\n", strings.ToUpper(hex.EncodeToString(sum[:])), n)
}

// TestPasswordsBreachOffByDefault: without the section, or with one that
// names no source, nothing is checked.
func TestPasswordsBreachOffByDefault(t *testing.T) {
	r := Check([]byte(goodDoc), getenvSecret)
	expect(t, r.Problems)
	b := r.Config.Passwords.Breach
	if b.Enabled() {
		t.Fatal("breach check enabled without a section")
	}
	ck, closer, err := b.Open(nil)
	if err != nil || ck != nil || ck.Enabled() {
		t.Fatalf("Open without a source: %v %v", ck, err)
	}
	if res, err := ck.Check(context.Background(), "password"); err != nil || res.Checked {
		t.Fatalf("off check: %+v %v", res, err)
	}
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}

	r = Check([]byte(withPasswords(`{"breach": {"min_count": 5}}`)), getenvSecret)
	expect(t, r.Problems, want{"$.passwords.breach", SeverityWarning, "breached passwords are not checked"})
	if r.Config.Passwords.Breach.Enabled() {
		t.Fatal("enabled without a source")
	}
}

func TestPasswordsBreachSection(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pwned.txt")
	// A hash file is in hash order.
	lines := []string{pwnedLine("password", 52), pwnedLine("hunter2", 3)}
	if lines[0] > lines[1] {
		lines[0], lines[1] = lines[1], lines[0]
	}
	if err := os.WriteFile(file, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	ranges := filepath.Join(dir, "ranges")
	if err := os.Mkdir(ranges, 0o700); err != nil {
		t.Fatal(err)
	}
	p, s := breach.Hash("password")
	if err := os.WriteFile(filepath.Join(ranges, p+".txt"), []byte(s+":52\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The fresh passphrase's range holds other hashes only.
	fp, _ := breach.Hash("a long and unusual passphrase")
	if err := os.WriteFile(filepath.Join(ranges, fp+".txt"), []byte(strings.Repeat("0", 35)+":7\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/range/"+p {
			fmt.Fprintf(w, "%s:52\r\n", s)
			return
		}
		fmt.Fprintf(w, "%s:0\r\n", strings.Repeat("0", 35))
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name, section string
		minRefused    bool // refuses "password" (seen 52 times)
	}{
		{"file", `{"breach": {"file": "` + file + `"}}`, true},
		{"dir", `{"breach": {"dir": "` + ranges + `", "min_count": 10, "timeout": "500ms"}}`, true},
		{"url", `{"breach": {"url": "` + srv.URL + `/range/", "on_error": "refuse"}}`, true},
		{"above the count", `{"breach": {"file": "` + file + `", "min_count": 100}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Check([]byte(withPasswords(tc.section)), getenvSecret)
			expect(t, r.Problems)
			b := r.Config.Passwords.Breach
			if !b.Enabled() {
				t.Fatal("not enabled")
			}
			ck, closer, err := b.Open(srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			defer closer.Close()
			_, err = ck.Check(context.Background(), "password")
			if got := errors.Is(err, breach.ErrBreached); got != tc.minRefused {
				t.Fatalf("password refused %v: %v", got, err)
			}
			if res, err := ck.Check(context.Background(), "a long and unusual passphrase"); err != nil || !res.Checked {
				t.Fatalf("fresh password: %+v %v", res, err)
			}
		})
	}

	// on_error decides what an unreadable source does.
	srv.Close()
	for onErr, refuse := range map[string]bool{"": false, "allow": false, "refuse": true} {
		b := Breach{URL: srv.URL + "/range/", OnError: onErr, Timeout: Duration(100e6)}
		ck, _, err := b.Open(srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		res, err := ck.Check(context.Background(), "password")
		if refuse != errors.Is(err, breach.ErrUnavailable) || (!refuse && !errors.Is(res.Err, breach.ErrUnavailable)) {
			t.Fatalf("on_error %q: %+v %v", onErr, res, err)
		}
	}

	// Sources that cannot be opened fail Open, not Check.
	for _, b := range []Breach{
		{File: filepath.Join(dir, "missing.txt")},
		{File: ranges},
		{Dir: filepath.Join(dir, "missing")},
		{URL: "http://insecure.example/range/"},
		{File: file, MinCount: -1},
	} {
		ck, closer, err := b.Open(nil)
		if err == nil || ck != nil || !strings.HasPrefix(err.Error(), "passwords.breach: ") {
			t.Errorf("Open(%+v) = %v, %v", b, ck, err)
		}
		if err := closer.Close(); err != nil {
			t.Errorf("closer of a failed Open: %v", err)
		}
	}
}

func TestPasswordsBreachInvalid(t *testing.T) {
	for _, tc := range []struct {
		section string
		wants   []want
	}{
		{`{"breach": {"file": "/a", "url": "https://x.example/range/"}}`,
			[]want{{"$.passwords.breach", SeverityError, "only one of file, dir and url"}}},
		{`{"breach": {"file": "/a", "dir": "/b", "url": "https://x.example/range/"}}`,
			[]want{{"$.passwords.breach", SeverityError, "only one of file, dir and url"}}},
		{`{"breach": {"url": "http://x.example/range/"}}`,
			[]want{{"$.passwords.breach.url", SeverityError, "absolute https URL"}}},
		{`{"breach": {"url": "https://x.example/range"}}`,
			[]want{{"$.passwords.breach.url", SeverityError, `ends in "/"`}}},
		{`{"breach": {"url": "https://x.example/range/?k=1"}}`,
			[]want{{"$.passwords.breach.url", SeverityError, "without user info, query or fragment"}}},
		{`{"breach": {"file": "/a", "min_count": -1}}`,
			[]want{{"$.passwords.breach.min_count", SeverityError, "between 0 and 1000000"}}},
		{`{"breach": {"file": "/a", "min_count": 1000001}}`,
			[]want{{"$.passwords.breach.min_count", SeverityError, "between 0 and 1000000"}}},
		{`{"breach": {"file": "/a", "timeout": "31s"}}`,
			[]want{{"$.passwords.breach.timeout", SeverityError, "at most 30s"}}},
		{`{"breach": {"file": "/a", "timeout": "1ms"}}`,
			[]want{{"$.passwords.breach.timeout", SeverityError, "at least 10ms"}}},
		{`{"breach": {"file": "/a", "on_error": "ignore"}}`,
			[]want{{"$.passwords.breach.on_error", SeverityError, `must be "allow" or "refuse", not "ignore"`}}},
		{`{"breach": {"file": "/a", "minimum": 3}}`,
			[]want{{"$.passwords.breach.minimum", SeverityError, "unknown field"}}},
		{`{"breach": {"file": "/a", "min_count": "3"}}`,
			[]want{{"$.passwords.breach.min_count", SeverityError, "must be a whole number"}}},
		{`{"breaches": {}}`,
			[]want{{"$.passwords.breaches", SeverityError, `unknown field (did you mean "breach"?)`}}},
	} {
		t.Run(tc.section, func(t *testing.T) {
			r := Check([]byte(withPasswords(tc.section)), getenvSecret)
			expect(t, r.Problems, tc.wants...)
		})
	}
}
