package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// testRelease is a release written to a directory: an archive and a bill
// of materials for each target, SHA256SUMS and its signature.
type testRelease struct {
	dir     string
	version string
	key     *PrivateKey
	targets []Target
}

// releaseOpts change what writeRelease writes, to make releases that are
// wrong in one way and still correctly listed and signed.
type releaseOpts struct {
	name     string                              // the release name signed; default authz
	sbomSum  func(t Target, real string) string  // the digest a bill of materials gives
	files    func(t Target, files []File) []File // the archive's files
	sums     func(sums map[string]string)        // SHA256SUMS before it is signed
	comment  string                              // a trusted comment instead of SignChecksums'
	sbomName func(t Target, base string) string  // the bill of materials' document name
}

func writeRelease(t *testing.T, key *PrivateKey, version string, o releaseOpts) testRelease {
	t.Helper()
	if o.name == "" {
		o.name = "authz"
	}
	r := testRelease{dir: t.TempDir(), version: version, key: key,
		targets: []Target{{"linux", "amd64"}, {"windows", "arm64"}}}
	sums := map[string]string{}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(r.dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		sums[name] = Sum(b)
	}
	for _, tg := range r.targets {
		base := Base("authz", version, tg)
		bin := []byte("binary for " + tg.String())
		files := []File{{Name: tg.Exe("authz"), Mode: 0o755, Data: bin}, {Name: "LICENSE", Mode: 0o644, Data: []byte("MIT\n")}}
		if o.files != nil {
			files = o.files(tg, files)
		}
		var archive bytes.Buffer
		if err := WriteArchive(&archive, base, files, epoch); err != nil {
			t.Fatal(err)
		}
		opts := testOptions()
		opts.Version, opts.Target, opts.SHA256 = version, tg, Sum(bin)
		if o.sbomSum != nil {
			opts.SHA256 = o.sbomSum(tg, opts.SHA256)
		}
		sbom, err := SBOM(testBuildInfo(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if o.sbomName != nil {
			sbom = bytes.Replace(sbom, []byte(`"name": "`+base+`"`), []byte(`"name": "`+o.sbomName(tg, base)+`"`), 1)
		}
		write(base+".tar.gz", archive.Bytes())
		write(base+".spdx.json", sbom)
	}
	if o.sums != nil {
		o.sums(sums)
	}
	var list bytes.Buffer
	if err := WriteChecksums(&list, sums); err != nil {
		t.Fatal(err)
	}
	var sig []byte
	var err error
	if o.comment != "" {
		sig, err = Sign(key, list.Bytes(), o.comment, "test")
	} else {
		sig, err = SignChecksums(key, list.Bytes(), o.name, version, epoch)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, ChecksumsFile), list.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, SignatureFile), sig, 0o644); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r testRelease) opts(files ...string) VerifyOptions {
	return VerifyOptions{Keys: []PublicKey{r.key.Public()}, Name: "authz", Files: files}
}

func TestVerifyDir(t *testing.T) {
	k := testKey(t, 10)
	r := writeRelease(t, k, "v1.2.3", releaseOpts{})
	v, err := VerifyDir(r.dir, r.opts())
	if err != nil {
		t.Fatal(err)
	}
	if v.Key.ID != k.ID || v.Version != "v1.2.3" || !v.Signed.Equal(epoch) || v.Failed() != 0 || len(v.Files) != 4 || v.SBOMs != 2 {
		t.Fatalf("verified %+v", v)
	}
	for i, f := range v.Files {
		if i > 0 && v.Files[i-1].Name >= f.Name {
			t.Fatal("files not sorted")
		}
		if len(f.SHA256) != 64 {
			t.Fatalf("%s: no digest", f.Name)
		}
	}

	// With the version given, and with only some files, which need not
	// include every bill of materials.
	o := r.opts("authz_v1.2.3_linux_amd64.tar.gz", "authz_v1.2.3_linux_amd64.tar.gz")
	o.Version = "v1.2.3"
	if v, err := VerifyDir(r.dir, o); err != nil || len(v.Files) != 1 || v.Failed() != 0 || v.SBOMs != 0 {
		t.Fatalf("one file: %+v %v", v, err)
	}
	// Among several trusted keys, the one with the signature's id is used.
	o = r.opts()
	o.Keys = []PublicKey{testKey(t, 11).Public(), k.Public()}
	if _, err := VerifyDir(r.dir, o); err != nil {
		t.Fatal(err)
	}
	// Only the listed files are read: another file in the directory is
	// left alone.
	if err := os.WriteFile(filepath.Join(r.dir, "notes.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if v, err := VerifyDir(r.dir, r.opts()); err != nil || v.Failed() != 0 || len(v.Files) != 4 {
		t.Fatalf("extra file: %+v %v", v, err)
	}
}

// Problems with the signature or SHA256SUMS fail the whole release: no
// file is trusted.
func TestVerifyDirRefusesTheRelease(t *testing.T) {
	k := testKey(t, 12)
	good := writeRelease(t, k, "v1.2.3", releaseOpts{})
	cases := map[string]struct {
		dir  func(t *testing.T) string
		opts func(o *VerifyOptions)
		want string
	}{
		"other key": {
			opts: func(o *VerifyOptions) { o.Keys = []PublicKey{testKey(t, 13).Public()} },
			want: "not trusted",
		},
		"no keys": {
			opts: func(o *VerifyOptions) { o.Keys = nil },
			want: "no trusted keys",
		},
		"other version": {
			opts: func(o *VerifyOptions) { o.Version = "v1.2.4" },
			want: "is for authz v1.2.3, not v1.2.4",
		},
		"other name": {
			opts: func(o *VerifyOptions) { o.Name = "other" },
			want: `release of "authz", not "other"`,
		},
		"checksums changed": {
			dir: func(t *testing.T) string {
				dir := copyDir(t, good.dir)
				appendFile(t, filepath.Join(dir, ChecksumsFile), Sum([]byte("x"))+"  authz_v1.2.3_extra\n")
				return dir
			},
			want: "does not match the file",
		},
		"no signature": {
			dir: func(t *testing.T) string {
				dir := copyDir(t, good.dir)
				os.Remove(filepath.Join(dir, SignatureFile))
				return dir
			},
			want: "no such file",
		},
		"no checksums": {
			dir: func(t *testing.T) string {
				dir := copyDir(t, good.dir)
				os.Remove(filepath.Join(dir, ChecksumsFile))
				return dir
			},
			want: "no such file",
		},
		// Another release's signed checksums, renamed: its signature
		// holds, but it is not the version asked for.
		"older release": {
			dir: func(t *testing.T) string {
				return writeRelease(t, k, "v1.2.2", releaseOpts{}).dir
			},
			opts: func(o *VerifyOptions) { o.Version = "v1.2.3" },
			want: "is for authz v1.2.2, not v1.2.3",
		},
		"file of another release listed": {
			dir: func(t *testing.T) string {
				return writeRelease(t, k, "v1.2.3", releaseOpts{sums: func(s map[string]string) {
					s["authz_v1.2.2_linux_amd64.tar.gz"] = Sum([]byte("old"))
				}}).dir
			},
			want: `lists "authz_v1.2.2_linux_amd64.tar.gz", which is not a file of authz v1.2.3`,
		},
		"signed for another name": {
			dir:  func(t *testing.T) string { return writeRelease(t, k, "v1.2.3", releaseOpts{name: "other"}).dir },
			want: `release of "other", not "authz"`,
		},
		"signature of another file": {
			dir: func(t *testing.T) string {
				return writeRelease(t, k, "v1.2.3", releaseOpts{comment: "timestamp:1\tfile:notes.txt\thashed\trelease:authz v1.2.3"}).dir
			},
			want: "not one of a release's SHA256SUMS",
		},
		"no release in the comment": {
			dir: func(t *testing.T) string {
				return writeRelease(t, k, "v1.2.3", releaseOpts{comment: "timestamp:1\tfile:SHA256SUMS\thashed"}).dir
			},
			want: "names no release",
		},
		"bad version in the comment": {
			dir: func(t *testing.T) string {
				return writeRelease(t, k, "v1.2.3", releaseOpts{comment: "timestamp:1\tfile:SHA256SUMS\thashed\trelease:authz 1.2.3"}).dir
			},
			want: "is not v<major>",
		},
		"no timestamp": {
			dir: func(t *testing.T) string {
				return writeRelease(t, k, "v1.2.3", releaseOpts{comment: "file:SHA256SUMS\thashed\trelease:authz v1.2.3"}).dir
			},
			want: "no timestamp",
		},
		"field twice": {
			dir: func(t *testing.T) string {
				return writeRelease(t, k, "v1.2.3", releaseOpts{comment: "timestamp:1\tfile:SHA256SUMS\thashed\trelease:authz v1.2.3\trelease:authz v9.9.9"}).dir
			},
			want: `gives "release" twice`,
		},
		"not hashed": {
			dir: func(t *testing.T) string {
				return writeRelease(t, k, "v1.2.3", releaseOpts{comment: "timestamp:1\tfile:SHA256SUMS\trelease:authz v1.2.3"}).dir
			},
			want: "not one of a release's SHA256SUMS",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := good.dir
			if c.dir != nil {
				dir = c.dir(t)
			}
			o := good.opts()
			if c.opts != nil {
				c.opts(&o)
			}
			v, err := VerifyDir(dir, o)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
			if v != nil {
				t.Fatal("a result with the error")
			}
		})
	}
}

// Problems with single files fail those files, and the rest still verify.
func TestVerifyDirFailsFiles(t *testing.T) {
	k := testKey(t, 14)
	linux := "authz_v1.2.3_linux_amd64"
	cases := map[string]struct {
		release releaseOpts
		change  func(t *testing.T, dir string)
		files   []string
		want    map[string]string // file name to the error it must get
	}{
		"changed archive": {
			change: func(t *testing.T, dir string) { appendFile(t, filepath.Join(dir, linux+".tar.gz"), "x") },
			want:   map[string]string{linux + ".tar.gz": "but SHA256SUMS lists"},
		},
		"missing file": {
			change: func(t *testing.T, dir string) { os.Remove(filepath.Join(dir, linux+".spdx.json")) },
			want:   map[string]string{linux + ".spdx.json": "missing"},
		},
		"file not listed": {
			files: []string{linux + ".tar.gz", "authz_v1.2.3_linux_arm64.tar.gz", "../SHA256SUMS"},
			want: map[string]string{
				"authz_v1.2.3_linux_arm64.tar.gz": "not listed in SHA256SUMS",
				"../SHA256SUMS":                   "not listed in SHA256SUMS",
			},
		},
		"binary other than its bill of materials": {
			release: releaseOpts{sbomSum: func(tg Target, real string) string {
				if tg.GOOS == "linux" {
					return Sum([]byte("another binary"))
				}
				return real
			}},
			want: map[string]string{linux + ".tar.gz": "but its bill of materials gives " + Sum([]byte("another binary"))},
		},
		"archive without the binary": {
			release: releaseOpts{files: func(tg Target, files []File) []File {
				if tg.GOOS == "linux" {
					return files[1:]
				}
				return files
			}},
			want: map[string]string{linux + ".tar.gz": "has no " + linux + "/authz"},
		},
		"bill of materials of another archive": {
			release: releaseOpts{sbomName: func(tg Target, base string) string {
				if tg.GOOS == "linux" {
					return "authz_v1.2.3_windows_arm64"
				}
				return base
			}},
			want: map[string]string{linux + ".tar.gz": `its bill of materials is for "authz_v1.2.3_windows_arm64"`},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := writeRelease(t, k, "v1.2.3", c.release)
			if c.change != nil {
				c.change(t, r.dir)
			}
			v, err := VerifyDir(r.dir, r.opts(c.files...))
			if err != nil {
				t.Fatal(err)
			}
			if v.Failed() != len(c.want) {
				t.Fatalf("%d failed, want %d: %+v", v.Failed(), len(c.want), v.Files)
			}
			for _, f := range v.Files {
				want, bad := c.want[f.Name]
				switch {
				case bad && (f.Err == nil || !strings.Contains(f.Err.Error(), want)):
					t.Errorf("%s: err %v, want %q", f.Name, f.Err, want)
				case !bad && f.Err != nil:
					t.Errorf("%s: %v", f.Name, f.Err)
				}
			}
		})
	}
}

// Bills of materials that are not SPDX documents of a binary are failures
// of their archive, not crashes.
func TestCheckSBOMMalformed(t *testing.T) {
	base := "authz_v1.2.3_linux_amd64"
	for name, doc := range map[string]string{
		"not json":       "{",
		"no binary":      `{"name":"` + base + `","packages":[]}`,
		"no digest":      `{"name":"` + base + `","packages":[{"SPDXID":"SPDXRef-Binary","name":"authz"}]}`,
		"path as binary": `{"name":"` + base + `","packages":[{"SPDXID":"SPDXRef-Binary","name":"../authz","checksums":[{"algorithm":"SHA256","checksumValue":"00"}]}]}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, base+".spdx.json"), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkSBOM(dir, base); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A bill of materials whose archive is not a gzip file.
	dir := t.TempDir()
	doc, _ := json.Marshal(map[string]any{"name": base, "packages": []map[string]any{{
		"SPDXID": "SPDXRef-Binary", "name": "authz",
		"checksums": []map[string]string{{"algorithm": "SHA256", "checksumValue": Sum(nil)}},
	}}})
	os.WriteFile(filepath.Join(dir, base+".spdx.json"), doc, 0o644)
	os.WriteFile(filepath.Join(dir, base+".tar.gz"), []byte("not gzip"), 0o644)
	if err := checkSBOM(dir, base); err == nil {
		t.Error("an archive that is not gzip passed")
	}
}

func TestSignChecksumsRefusals(t *testing.T) {
	k := testKey(t, 15)
	sums := []byte(Sum(nil) + "  authz_v1.2.3_x\n")
	for name, f := range map[string]func() error{
		"version":   func() error { _, err := SignChecksums(k, sums, "authz", "1.2.3", epoch); return err },
		"name":      func() error { _, err := SignChecksums(k, sums, "a z", "v1.2.3", epoch); return err },
		"no name":   func() error { _, err := SignChecksums(k, sums, "", "v1.2.3", epoch); return err },
		"not sums":  func() error { _, err := SignChecksums(k, []byte("hello\n"), "authz", "v1.2.3", epoch); return err },
		"no ending": func() error { _, err := SignChecksums(k, sums[:len(sums)-1], "authz", "v1.2.3", epoch); return err },
	} {
		if f() == nil {
			t.Errorf("%s: signed", name)
		}
	}
	// The trusted comment is minisign's, with the release added.
	sig, err := SignChecksums(k, sums, "authz", "v1.2.3", time.Unix(1766538123, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sig), "\ntrusted comment: timestamp:1766538123\tfile:SHA256SUMS\thashed\trelease:authz v1.2.3\n") {
		t.Fatalf("signature %q", sig)
	}
}

func TestTrustedKeys(t *testing.T) {
	keys, err := TrustedKeys()
	if err != nil {
		t.Fatal(err)
	}
	// Every built-in key file parses (keys/*.pub); README.md is skipped.
	entries, err := fs.ReadDir(keysFS, "keys")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pub") {
			n++
		}
	}
	if len(keys) != n {
		t.Fatalf("%d keys from %d files", len(keys), n)
	}

	a, b := testKey(t, 16).Public(), testKey(t, 17).Public()
	fsys := fstest.MapFS{
		"k/a.pub":     {Data: a.Marshal()},
		"k/b.pub":     {Data: b.Marshal()},
		"k/README.md": {Data: []byte("not a key")},
		"k/sub.pub":   {Mode: fs.ModeDir},
	}
	got, err := readKeys(fsys, "k")
	if err != nil || len(got) != 2 || got[0].ID != a.ID || got[1].ID != b.ID {
		t.Fatalf("keys %+v %v", got, err)
	}
	fsys["k/c.pub"] = &fstest.MapFile{Data: a.Marshal()}
	if _, err := readKeys(fsys, "k"); err == nil || !strings.Contains(err.Error(), "given twice") {
		t.Fatalf("a key twice: %v", err)
	}
	delete(fsys, "k/c.pub")
	fsys["k/d.pub"] = &fstest.MapFile{Data: []byte("garbage")}
	if _, err := readKeys(fsys, "k"); err == nil || !strings.Contains(err.Error(), "d.pub") {
		t.Fatalf("a bad key: %v", err)
	}
	if _, err := readKeys(fsys, "none"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no directory: %v", err)
	}
}

func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func appendFile(t *testing.T, name, s string) {
	t.Helper()
	f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
