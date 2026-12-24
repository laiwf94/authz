package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseTargets(t *testing.T) {
	got, err := ParseTargets(" linux/amd64, windows/arm64 ,,darwin/arm64")
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{{"linux", "amd64"}, {"windows", "arm64"}, {"darwin", "arm64"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	for _, bad := range []string{"", " , ", "linux", "plan9/amd64", "linux/amd64,linux/amd64", "Linux/amd64", "linux/amd64/v3"} {
		if _, err := ParseTargets(bad); err == nil {
			t.Errorf("ParseTargets(%q) accepted", bad)
		}
	}
	if s := targetsString(DefaultTargets); s != "linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64,windows/arm64" {
		t.Errorf("default targets %s", s)
	}
	if _, err := ParseTargets(targetsString(DefaultTargets)); err != nil {
		t.Errorf("default targets do not parse: %v", err)
	}
	if (Target{"windows", "amd64"}).Exe("authz") != "authz.exe" || (Target{"linux", "amd64"}).Exe("authz") != "authz" {
		t.Error("Exe")
	}
	if b := Base("authz", "v1.2.3", Target{"darwin", "arm64"}); b != "authz_v1.2.3_darwin_arm64" {
		t.Errorf("Base %s", b)
	}
}

func targetsString(ts []Target) string {
	s := make([]string, len(ts))
	for i, t := range ts {
		s[i] = t.String()
	}
	return strings.Join(s, ",")
}

func TestCheckVersion(t *testing.T) {
	for _, ok := range []string{"v0.0.0", "v1.2.3", "v10.20.30", "v1.0.0-rc.1", "v0.0.0-ci.g0123abcd", "v1.0.0-alpha-beta.0.x", "v1.0.0-0a"} {
		if err := CheckVersion(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1.2.3", "v1.2", "v01.2.3", "v1.02.3", "v1.2.03", "v1.2.3-", "v1.2.3-01", "v1.2.3+meta",
		"v1.2.3-a..b", "v1.2.3-a_b", "V1.2.3", "v1.2.3 ", "v1.2.3\n", "v1.2.3-ü"} {
		if err := CheckVersion(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

var epoch = time.Date(2026, 12, 24, 1, 2, 3, 0, time.UTC)

func TestArchiveDeterministic(t *testing.T) {
	files := []File{
		{Name: "authz", Mode: 0o755, Data: []byte("\x7fELF binary")},
		{Name: "README.md", Mode: 0o644, Data: []byte("# authz\n")},
		{Name: "docs/a/b.md", Mode: 0o644, Data: []byte("b")},
		{Name: "docs/c.md", Mode: 0o600, Data: nil},
	}
	var a, b bytes.Buffer
	if err := WriteArchive(&a, "authz_v1.2.3_linux_amd64", files, epoch.Add(500*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	rev := []File{files[3], files[1], files[0], files[2]}
	// Another zone and another order give the same bytes.
	if err := WriteArchive(&b, "authz_v1.2.3_linux_amd64", rev, epoch.In(time.FixedZone("x", 3600))); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("same files in another order gave another archive")
	}

	zr, err := gzip.NewReader(bytes.NewReader(a.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if zr.Name != "" || zr.Comment != "" || !zr.ModTime.IsZero() || zr.Extra != nil {
		t.Errorf("gzip header carries %q %q %v %v", zr.Name, zr.Comment, zr.ModTime, zr.Extra)
	}
	tr := tar.NewReader(zr)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s: owner %d:%d %q:%q", h.Name, h.Uid, h.Gid, h.Uname, h.Gname)
		}
		if !h.ModTime.Equal(epoch) {
			t.Errorf("%s: time %v", h.Name, h.ModTime)
		}
		if h.Format != tar.FormatUSTAR {
			t.Errorf("%s: format %v", h.Name, h.Format)
		}
		if h.Typeflag == tar.TypeDir && h.Mode != 0o755 {
			t.Errorf("%s: mode %o", h.Name, h.Mode)
		}
	}
	want := "authz_v1.2.3_linux_amd64/ authz_v1.2.3_linux_amd64/README.md authz_v1.2.3_linux_amd64/authz " +
		"authz_v1.2.3_linux_amd64/docs/ authz_v1.2.3_linux_amd64/docs/a/ authz_v1.2.3_linux_amd64/docs/a/b.md authz_v1.2.3_linux_amd64/docs/c.md"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("entries\n got %s\nwant %s", got, want)
	}

	got, err := ReadArchive(bytes.NewReader(a.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(files) {
		t.Fatalf("read %d files", len(got))
	}
	for _, f := range files {
		g := got["authz_v1.2.3_linux_amd64/"+f.Name]
		if !bytes.Equal(g.Data, f.Data) || g.Mode != f.Mode {
			t.Errorf("%s: read back %q mode %o", f.Name, g.Data, g.Mode)
		}
	}

	// The system's tar reads it too, with the same names, modes and dates.
	if _, err := exec.LookPath("tar"); err == nil {
		dir := t.TempDir()
		p := filepath.Join(dir, "a.tar.gz")
		if err := os.WriteFile(p, a.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("tar", "-xzf", p, "-C", dir).CombinedOutput()
		if err != nil {
			t.Fatalf("tar: %v: %s", err, out)
		}
		fi, err := os.Stat(filepath.Join(dir, "authz_v1.2.3_linux_amd64", "authz"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 || !fi.ModTime().Equal(epoch) {
			t.Errorf("tar extracted mode %v time %v", fi.Mode(), fi.ModTime())
		}
		b, _ := os.ReadFile(filepath.Join(dir, "authz_v1.2.3_linux_amd64", "docs", "a", "b.md"))
		if string(b) != "b" {
			t.Errorf("tar extracted %q", b)
		}
	}
}

func TestArchiveRefusals(t *testing.T) {
	ok := []File{{Name: "a", Mode: 0o644}}
	for _, dir := range []string{"", "a/b", "..", ".", "/a", `a\b`} {
		if err := WriteArchive(io.Discard, dir, ok, epoch); err == nil {
			t.Errorf("directory %q accepted", dir)
		}
	}
	for _, name := range []string{"", "/a", "../a", "a/../b", "a//b", "a/", "./a", "a/.", `a\b`} {
		if err := WriteArchive(io.Discard, "d", []File{{Name: name, Mode: 0o644}}, epoch); err == nil {
			t.Errorf("entry %q accepted", name)
		}
	}
	if err := WriteArchive(io.Discard, "d", []File{{Name: "a", Mode: 0o644}, {Name: "a", Mode: 0o644}}, epoch); err == nil {
		t.Error("an entry given twice was accepted")
	}
	if err := WriteArchive(io.Discard, "d", []File{{Name: "a", Mode: 0o4755}}, epoch); err == nil {
		t.Error("a setuid mode was accepted")
	}
	if _, err := ReadArchive(strings.NewReader("not gzip")); err == nil {
		t.Error("ReadArchive read garbage")
	}
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write([]byte("not a tar stream, but long enough to be read as a header block............"))
	zw.Close()
	if _, err := ReadArchive(&zb); err == nil {
		t.Error("ReadArchive read a gzip stream that is not tar")
	}
}

func TestChecksums(t *testing.T) {
	sums := map[string]string{
		"b.tar.gz":    Sum([]byte("b")),
		"a.spdx.json": Sum([]byte("a")),
	}
	var b bytes.Buffer
	if err := WriteChecksums(&b, sums); err != nil {
		t.Fatal(err)
	}
	want := Sum([]byte("a")) + "  a.spdx.json\n" + Sum([]byte("b")) + "  b.tar.gz\n"
	if b.String() != want {
		t.Fatalf("got\n%s", b.String())
	}
	got, err := ParseChecksums(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["a.spdx.json"] != sums["a.spdx.json"] || got["b.tar.gz"] != sums["b.tar.gz"] {
		t.Fatalf("parsed %v", got)
	}

	// sha256sum, where there is one, checks the files against it.
	if _, err := exec.LookPath("sha256sum"); err == nil {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "a.spdx.json"), []byte("a"), 0o644)
		os.WriteFile(filepath.Join(dir, "b.tar.gz"), []byte("b"), 0o644)
		os.WriteFile(filepath.Join(dir, "SHA256SUMS"), b.Bytes(), 0o644)
		cmd := exec.Command("sha256sum", "--strict", "-c", "SHA256SUMS")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sha256sum -c: %v: %s", err, out)
		}
	}

	h := Sum(nil)
	for name, bad := range map[string]map[string]string{
		"slash":     {"a/b": h},
		"space":     {"a b": h},
		"dotdot":    {"..": h},
		"short sum": {"a": h[:10]},
		"upper":     {"a": strings.ToUpper(h)},
		"not hex":   {"a": strings.Repeat("g", 64)},
	} {
		if err := WriteChecksums(io.Discard, bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, bad := range []string{
		"",
		h + "  a",
		h + " a\n",
		h + " *a\n",
		h + "  a\n" + h + "  a\n",
		strings.ToUpper(h) + "  a\n",
		strings.Repeat("z", 64) + "  a\n",
		h + "  dir/a\n",
		h + "  ..\n",
		h + "  a b\n",
		"\n",
	} {
		if _, err := ParseChecksums([]byte(bad)); err == nil {
			t.Errorf("ParseChecksums(%q) accepted", bad)
		}
	}
}

func TestCompareDirs(t *testing.T) {
	mk := func(files map[string]string) string {
		d := t.TempDir()
		for n, c := range files {
			p := filepath.Join(d, filepath.FromSlash(n))
			os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	base := map[string]string{"SHA256SUMS": "x", "a.tar.gz": "abcdef", "sub/b": "b"}
	a, b := mk(base), mk(base)
	if err := CompareDirs(a, b); err != nil {
		t.Fatal(err)
	}
	c := mk(map[string]string{"SHA256SUMS": "x", "a.tar.gz": "abcXef", "sub/b": "b"})
	if err := CompareDirs(a, c); err == nil || !strings.Contains(err.Error(), "a.tar.gz differs at byte 3") {
		t.Errorf("got %v", err)
	}
	d := mk(map[string]string{"SHA256SUMS": "x", "a.tar.gz": "abcdef"})
	if err := CompareDirs(a, d); err == nil || !strings.Contains(err.Error(), "sub/b is only in "+a) {
		t.Errorf("got %v", err)
	}
	if err := CompareDirs(d, a); err == nil || !strings.Contains(err.Error(), "sub/b is only in "+a) {
		t.Errorf("got %v", err)
	}
	e := mk(map[string]string{"SHA256SUMS": "x", "a.tar.gz": "abcdefg", "sub/b": "b"})
	if err := CompareDirs(a, e); err == nil || !strings.Contains(err.Error(), "differs at byte 6 (6 and 7 bytes") {
		t.Errorf("got %v", err)
	}
	if err := os.Symlink("a.tar.gz", filepath.Join(e, "link")); err != nil {
		t.Fatal(err)
	}
	if err := CompareDirs(a, e); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("got %v", err)
	}
	if err := CompareDirs(a, filepath.Join(a, "missing")); err == nil {
		t.Error("a missing directory compared equal")
	}
	if err := CompareDirs(filepath.Join(a, "missing"), a); err == nil {
		t.Error("a missing directory compared equal")
	}
}
