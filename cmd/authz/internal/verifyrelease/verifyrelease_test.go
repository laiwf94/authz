package verifyrelease

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/release"
)

type fixedRand byte

func (f *fixedRand) Read(p []byte) (int, error) {
	for i := range p {
		*f++
		p[i] = byte(*f)
	}
	return len(p), nil
}

func newKey(t *testing.T, seed byte) *release.PrivateKey {
	t.Helper()
	r := fixedRand(seed)
	k, err := release.GenerateKey(&r)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const version = "v1.4.0"

// writeRelease writes a signed release of authz for linux/amd64 to a new
// directory: the archive, its bill of materials, SHA256SUMS and the
// signature, as authz-release writes them.
func writeRelease(t *testing.T, k *release.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	tg := release.Target{GOOS: "linux", GOARCH: "amd64"}
	base := release.Base("authz", version, tg)
	bin := []byte("\x7fELF the binary")
	var archive bytes.Buffer
	epoch := time.Unix(1766538123, 0)
	if err := release.WriteArchive(&archive, base, []release.File{{Name: "authz", Mode: 0o755, Data: bin}}, epoch); err != nil {
		t.Fatal(err)
	}
	sbom, err := release.SBOM(selfBuildInfo(t), release.SBOMOptions{
		Name: "authz", Version: version, Target: tg, SHA256: release.Sum(bin), License: "MIT",
		Created: epoch, Namespace: "https://example.com/spdx",
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{base + ".tar.gz": archive.Bytes(), base + ".spdx.json": sbom}
	sums := map[string]string{}
	for n, b := range files {
		sums[n] = release.Sum(b)
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var list bytes.Buffer
	if err := release.WriteChecksums(&list, sums); err != nil {
		t.Fatal(err)
	}
	sig, err := release.SignChecksums(k, list.Bytes(), "authz", version, epoch)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, release.ChecksumsFile), list.Bytes(), 0o644)
	os.WriteFile(filepath.Join(dir, release.SignatureFile), sig, 0o644)
	return dir
}

func keys(ks ...release.PublicKey) func() ([]release.PublicKey, error) {
	return func() ([]release.PublicKey, error) { return ks, nil }
}

func runVerify(builtin func() ([]release.PublicKey, error), args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, builtin, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVerifyRelease(t *testing.T) {
	k := newKey(t, 1)
	dir := writeRelease(t, k)
	base := "authz_" + version + "_linux_amd64"

	// With the built-in keys.
	code, out, errOut := runVerify(keys(k.Public()), "-dir", dir, "-version", version)
	want := "OK " + base + ".spdx.json\nOK " + base + ".tar.gz\n" +
		"OK authz " + version + ", built from a commit of 2025-12-24T01:02:03Z, signed by key " + k.ID.String() +
		"; 2 of 2 files verified, 1 binary matches its bill of materials\n"
	if code != OK || out != want || errOut != "" {
		t.Fatalf("exit %d\n%s\nwant\n%s\n%s", code, out, want, errOut)
	}

	// With -key as a file and as its base64 line, which replace the
	// built-in keys; and with one file named.
	pubFile := filepath.Join(t.TempDir(), "release.pub")
	os.WriteFile(pubFile, k.Public().Marshal(), 0o644)
	line := strings.Split(string(k.Public().Marshal()), "\n")[1]
	other := newKey(t, 2).Public()
	for _, keyArg := range []string{pubFile, line} {
		code, out, _ := runVerify(keys(other), "-dir", dir, "-key", keyArg, base+".tar.gz")
		if code != OK || !strings.HasPrefix(out, "OK "+base+".tar.gz\nOK authz") || !strings.Contains(out, "1 of 1 files verified, 0 binaries match their bills of materials") {
			t.Errorf("-key %s: exit %d\n%s", keyArg, code, out)
		}
	}
	// Run from the directory itself, with -dir left at its default.
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runVerify(keys(k.Public()))
	os.Chdir(wd)
	if code != OK {
		t.Fatalf("default -dir: exit %d", code)
	}
}

func TestVerifyReleaseFails(t *testing.T) {
	k := newKey(t, 3)
	base := "authz_" + version + "_linux_amd64"
	cases := map[string]struct {
		change  func(dir string)
		args    []string
		builtin func() ([]release.PublicKey, error)
		want    string
	}{
		"untrusted key": {
			builtin: keys(newKey(t, 4).Public()),
			want:    "FAIL SHA256SUMS: release: the signature is by a key that is not trusted: key id " + k.ID.String() + "\n",
		},
		"older version": {
			args: []string{"-version", "v1.5.0"},
			want: "FAIL SHA256SUMS: release: the signature is for authz " + version + ", not v1.5.0\n",
		},
		"changed checksums": {
			change: func(dir string) {
				p := filepath.Join(dir, release.ChecksumsFile)
				b, _ := os.ReadFile(p)
				os.WriteFile(p, bytes.Replace(b, []byte("0"), []byte("1"), 1), 0o644)
			},
			want: "FAIL SHA256SUMS: release: the signature by key " + k.ID.String() + " does not match the file\n",
		},
		"changed archive": {
			change: func(dir string) {
				os.WriteFile(filepath.Join(dir, base+".tar.gz"), []byte("evil"), 0o644)
			},
			want: "FAIL " + base + ".tar.gz: sha256 " + release.Sum([]byte("evil")),
		},
		"unlisted file": {
			args: []string{"authz_" + version + "_darwin_arm64.tar.gz"},
			want: "FAIL authz_" + version + "_darwin_arm64.tar.gz: not listed in SHA256SUMS\nFAIL authz " + version,
		},
		"missing file": {
			change: func(dir string) { os.Remove(filepath.Join(dir, base+".spdx.json")) },
			want:   "FAIL " + base + ".spdx.json: missing\nOK " + base + ".tar.gz\nFAIL authz " + version,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := writeRelease(t, k)
			if c.change != nil {
				c.change(dir)
			}
			builtin := c.builtin
			if builtin == nil {
				builtin = keys(k.Public())
			}
			code, out, _ := runVerify(builtin, append([]string{"-dir", dir}, c.args...)...)
			if code != Failed || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d\n%s\nwant %q", code, out, c.want)
			}
		})
	}
}

func TestVerifyReleaseUsage(t *testing.T) {
	k := newKey(t, 5)
	dir := writeRelease(t, k)
	pub := keys(k.Public())
	badKey := filepath.Join(t.TempDir(), "bad.pub")
	os.WriteFile(badKey, []byte("untrusted comment: x\nAAAA\n"), 0o644)
	cases := []struct {
		name    string
		args    []string
		builtin func() ([]release.PublicKey, error)
		want    string
	}{
		{"bad flag", []string{"-nope"}, pub, "flag provided but not defined"},
		{"bad version", []string{"-version", "1.4"}, pub, "is not v<major>"},
		{"path as file", []string{"-dir", dir, "sub/file"}, pub, "without a directory"},
		{"windows path", []string{"-dir", dir, `sub\file`}, pub, "without a directory"},
		{"empty file", []string{"-dir", dir, ""}, pub, "without a directory"},
		{"bad key file", []string{"-dir", dir, "-key", badKey}, pub, "-key " + badKey + ": release: public key"},
		{"missing key file", []string{"-dir", dir, "-key", "/no/such.pub"}, pub, "no such file"},
		{"bad key text", []string{"-dir", dir, "-key", "RWQ="}, pub, "not a minisign Ed25519 public key"},
		{"no built-in keys", []string{"-dir", dir}, keys(), "no built-in release keys; give the release key with -key"},
		{"built-in keys broken", []string{"-dir", dir}, func() ([]release.PublicKey, error) { return nil, errors.New("broken") }, "built-in keys: broken"},
	}
	for _, c := range cases {
		code, out, errOut := runVerify(c.builtin, c.args...)
		if code != Usage || !strings.Contains(errOut, c.want) || out != "" {
			t.Errorf("%s: exit %d, want %d with %q\n%s%s", c.name, code, Usage, c.want, out, errOut)
		}
	}
	code, _, errOut := runVerify(pub, "-h")
	if code != OK || !strings.HasPrefix(errOut, "usage: authz verify-release") {
		t.Errorf("-h: exit %d\n%s", code, errOut)
	}
}

// Run uses the keys built into the binary. None are committed yet, so it
// asks for -key; given one, it verifies.
func TestRunUsesBuiltInKeys(t *testing.T) {
	builtin, err := release.TrustedKeys()
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t, 6)
	dir := writeRelease(t, k)
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), []string{"-dir", dir}, nil, nil, &stdout, &stderr)
	switch {
	case len(builtin) == 0 && (code != Usage || !strings.Contains(stderr.String(), "no built-in release keys")):
		t.Fatalf("no built-in keys: exit %d\n%s", code, stderr.String())
	case len(builtin) > 0 && (code != Failed || !strings.Contains(stdout.String(), "not trusted")):
		t.Fatalf("a test key passed the built-in keys: exit %d\n%s", code, stdout.String())
	}
	stdout.Reset()
	line := strings.Split(string(k.Public().Marshal()), "\n")[1]
	if code := Run(t.Context(), []string{"-dir", dir, "-key", line}, nil, nil, &stdout, &stderr); code != OK {
		t.Fatalf("exit %d\n%s", code, stdout.String())
	}
}

// selfBuildInfo is the test binary's build information, for a bill of
// materials.
func selfBuildInfo(t *testing.T) *debug.BuildInfo {
	t.Helper()
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build information")
	}
	return bi
}
