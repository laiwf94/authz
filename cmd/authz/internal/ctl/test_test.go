package ctl

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, dir, name, src string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// authz ctl test runs files in process: no server address, no key.
func TestCtlTest(t *testing.T) {
	dir := t.TempDir()
	pass := writeTestFile(t, dir, "pass.yaml", `schema: |-
  definition user {}
  definition doc {
    relation viewer: user
    permission view = viewer
  }
relationships: doc:a#viewer@user:alice
assertions:
  assertTrue: [doc:a#view@user:alice]
  assertFalse: [doc:a#view@user:bob]
validation:
  doc:a#view: ['[user:alice] is <doc:a#viewer>']
`)
	fail := writeTestFile(t, dir, "fail.yaml", `schema: |-
  definition user {}
  definition doc {
    relation viewer: user
  }
assertions:
  assertTrue: [doc:a#viewer@user:alice]
`)
	broken := writeTestFile(t, dir, "broken.yaml", "schema: [\n")
	env := func(string) string { return "" }
	for _, tc := range []struct {
		name     string
		args     []string
		code     int
		out, err string
	}{
		{"pass", []string{"test", pass}, OK, pass + ": 3 passed, 0 failed\n", ""},
		{"verbose", []string{"test", "-v", pass}, OK,
			"ok   " + pass + ":9: assertion assertTrue doc:a#view@user:alice\n" +
				"ok   " + pass + ":10: assertion assertFalse doc:a#view@user:bob\n" +
				"ok   " + pass + ":12: validation doc:a#view\n" +
				pass + ": 3 passed, 0 failed\n", ""},
		{"fail", []string{"test", pass, fail}, Failed,
			pass + ": 3 passed, 0 failed\n" +
				"FAIL " + fail + ":7: assertion assertTrue doc:a#viewer@user:alice\n" +
				"       want allowed, got denied\n" +
				"       why doc:a#viewer@user:alice: denied (* decided it)\n" +
				"         * doc:a#viewer: denied\n" +
				fail + ": 0 passed, 1 failed\n", ""},
		{"broken file, later files still run", []string{"test", broken, fail}, Usage,
			"FAIL " + fail + ":7: assertion assertTrue doc:a#viewer@user:alice\n       want allowed, got denied\n" +
				"       why doc:a#viewer@user:alice: denied (* decided it)\n         * doc:a#viewer: denied\n" + fail + ": 0 passed, 1 failed\n",
			"authz ctl test: " + broken + ":1: the flow collection is not closed\n"},
		{"missing file", []string{"test", filepath.Join(dir, "nope.yaml")}, Usage, "", "no such file"},
		{"no files", []string{"test"}, Usage, "", "usage: authz ctl test [-v] <file.yaml...>\n"},
		{"bad flag", []string{"test", "-x", pass}, Usage, "", "flag provided but not defined: -x"},
		{"server flags are ignored", []string{"-addr", "ftp://nowhere", "test", pass}, Usage, "", "must be an http:// or https:// URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run(context.Background(), tc.args, env, strings.NewReader(""), &out, &errOut)
			if code != tc.code {
				t.Errorf("exit %d, want %d; stderr %q", code, tc.code, errOut.String())
			}
			if out.String() != tc.out {
				t.Errorf("stdout:\n%s\nwant:\n%s", out.String(), tc.out)
			}
			if !strings.Contains(errOut.String(), tc.err) || (tc.err == "" && errOut.Len() > 0) {
				t.Errorf("stderr %q, want %q", errOut.String(), tc.err)
			}
		})
	}
}
