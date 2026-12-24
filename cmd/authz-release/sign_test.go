package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/release"
)

// keygenTo makes a key with keygen and returns the prefix.
func keygenTo(t *testing.T, dir string) string {
	t.Helper()
	prefix := filepath.Join(dir, "release")
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"keygen", "-out", prefix}, noEnv, &stdout, &stderr); code != 0 {
		t.Fatalf("keygen: exit %d\n%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "public key: "+prefix+".pub") {
		t.Fatalf("keygen said %q", stdout.String())
	}
	return prefix
}

func TestKeygen(t *testing.T) {
	dir := t.TempDir()
	prefix := keygenTo(t, dir)
	secret, err := os.ReadFile(prefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	k, err := release.ParsePrivateKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	pubText, err := os.ReadFile(prefix + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := release.ParsePublicKey(pubText)
	if err != nil || pub.ID != k.ID || !pub.Key.Equal(k.Public().Key) {
		t.Fatalf("public key does not match: %v", err)
	}
	if runtime.GOOS != "windows" {
		for name, want := range map[string]os.FileMode{".key": 0o600, ".pub": 0o644} {
			info, err := os.Stat(prefix + name)
			if err != nil {
				t.Fatal(err)
			}
			// The umask may only take bits away.
			if info.Mode().Perm()&^want != 0 || name == ".key" && info.Mode().Perm() != 0o600 {
				t.Errorf("%s: mode %04o", name, info.Mode().Perm())
			}
		}
	}

	// Two keys differ, and keygen replaces neither file.
	var stdout, stderr bytes.Buffer
	other := filepath.Join(dir, "other")
	if code := run(t.Context(), []string{"keygen", "-out", other}, noEnv, &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	k2, _ := os.ReadFile(other + ".key")
	if bytes.Equal(k2, secret) {
		t.Fatal("two keys are the same")
	}
	for _, existing := range []string{".key", ".pub"} {
		p := filepath.Join(dir, "again"+existing)
		os.WriteFile(p, []byte("keep"), 0o600)
		stderr.Reset()
		if code := run(t.Context(), []string{"keygen", "-out", filepath.Join(dir, "again")}, noEnv, &stdout, &stderr); code != 2 {
			t.Errorf("keygen over an existing %s: exit %d", existing, code)
		}
		if b, _ := os.ReadFile(p); string(b) != "keep" {
			t.Errorf("keygen replaced %s", existing)
		}
		// With the .pub there, nothing is written at all.
		if existing == ".pub" {
			if _, err := os.Stat(filepath.Join(dir, "again.key")); err == nil {
				t.Error("a .key written though the .pub exists")
			}
		}
		os.Remove(filepath.Join(dir, "again.key"))
		os.Remove(filepath.Join(dir, "again.pub"))
	}

	for _, args := range [][]string{{"keygen"}, {"keygen", "-out", prefix, "extra"}, {"keygen", "-nope"}} {
		stderr.Reset()
		if code := run(t.Context(), args, noEnv, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "usage: authz-release keygen") && !strings.Contains(stderr.String(), "not defined") {
			t.Errorf("%q: exit %d\n%s", args, code, stderr.String())
		}
	}
	if code := run(t.Context(), []string{"keygen", "-h"}, noEnv, &stdout, &stderr); code != 0 {
		t.Errorf("keygen -h: exit %d", code)
	}
	if code := run(t.Context(), []string{"keygen", "-out", filepath.Join(dir, "no", "such", "dir")}, noEnv, &stdout, &stderr); code != 2 {
		t.Errorf("keygen into a missing directory: exit %d", code)
	}
	if code := keygen([]string{"-out", filepath.Join(dir, "r")}, bytes.NewReader(nil), &stdout, &stderr); code != 1 {
		t.Errorf("keygen without randomness: exit %d", code)
	}
}

// A signed, reproduced build: the signature is written after the second
// build is compared, verifies with the key's public half, is the same for
// another build of the commit, and covers the files SHA256SUMS lists.
func TestReleaseSigned(t *testing.T) {
	src := fixture(t)
	prefix := keygenTo(t, t.TempDir())
	build := func(extra ...string) string {
		out := filepath.Join(t.TempDir(), "dist")
		args := append([]string{"-C", src, "-pkg", "./cmd/hello", "-name", "hello", "-version", "v2.0.0",
			"-targets", "linux/amd64", "-out", out, "-sign-key", prefix + ".key"}, extra...)
		code, _, stderr := runRelease(t, noEnv, args...)
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, stderr)
		}
		if !strings.Contains(stderr, "SHA256SUMS signed by key ") {
			t.Fatalf("stderr:\n%s", stderr)
		}
		return out
	}
	out := build("-reproduce")
	pubText, _ := os.ReadFile(prefix + ".pub")
	pub, err := release.ParsePublicKey(pubText)
	if err != nil {
		t.Fatal(err)
	}
	v, err := release.VerifyDir(out, release.VerifyOptions{Keys: []release.PublicKey{pub}, Name: "hello", Version: "v2.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Failed() != 0 || len(v.Files) != 2 || v.SBOMs != 1 || v.Signed.Unix() != commitTime {
		t.Fatalf("verified %+v", v)
	}
	// SHA256SUMS does not list its signature.
	sums, _ := os.ReadFile(filepath.Join(out, release.ChecksumsFile))
	if strings.Contains(string(sums), release.SignatureFile) {
		t.Fatal("SHA256SUMS lists the signature")
	}
	sig1, _ := os.ReadFile(filepath.Join(out, release.SignatureFile))
	sig2, _ := os.ReadFile(filepath.Join(build(), release.SignatureFile))
	if !bytes.Equal(sig1, sig2) {
		t.Fatal("two builds of the commit have different signatures")
	}
}

func TestSigningKeyRefusals(t *testing.T) {
	src := fixture(t)
	dir := t.TempDir()
	prefix := keygenTo(t, dir)
	secret, _ := os.ReadFile(prefix + ".key")
	pub, _ := os.ReadFile(prefix + ".pub")
	write := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := map[string]struct {
		key  string
		want string
	}{
		"missing":    {filepath.Join(dir, "none.key"), "no such file"},
		"directory":  {dir, "not a regular file"},
		"public key": {write("pub-as-secret.key", pub, 0o600), "not a minisign Ed25519 secret key"},
		"damaged":    {write("damaged.key", bytes.Replace(secret, []byte("\n"), []byte("\nx"), 1), 0o600), "bad base64"},
	}
	if runtime.GOOS != "windows" {
		cases["group readable"] = struct{ key, want string }{write("group.key", secret, 0o640), "mode 0640; it must not be readable by group or others"}
		cases["world readable"] = struct{ key, want string }{write("world.key", secret, 0o604), "mode 0604"}
		if os.Getuid() != 0 {
			cases["unreadable"] = struct{ key, want string }{write("unreadable.key", secret, 0o000), "permission denied"}
		}
	}
	for name, c := range cases {
		out := filepath.Join(t.TempDir(), "dist")
		code, _, stderr := runRelease(t, noEnv, "-C", src, "-pkg", "./cmd/hello", "-name", "hello", "-version", "v1.0.0",
			"-targets", "linux/amd64", "-out", out, "-sign-key", c.key)
		// Refused before anything is built or written.
		if code != 2 || !strings.Contains(stderr, c.want) || strings.Contains(stderr, "built") {
			t.Errorf("%s: exit %d, want 2 with %q:\n%s", name, code, c.want, stderr)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: the output directory was made", name)
		}
	}
}
