// Package release makes the files of an authz release reproducibly: the
// archive of each platform's binary, an SPDX software bill of materials
// for each binary, and the SHA256SUMS file that lists them.
//
// Every byte of the output is a function of its inputs. Archives carry the
// commit's time (SOURCE_DATE_EPOCH) for every entry, no owner names, a
// fixed mode and entries in name order, and their gzip header has no name
// or time. A bill of materials takes its creation time from the same epoch
// and its namespace from the binary's digest. Two builds of one commit with
// the same toolchain therefore give identical files, which CompareDirs
// checks byte for byte. cmd/authz-release drives the build; the release
// workflow (.github/workflows/release.yml) runs it on every change and on
// every tag.
package release

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Target is one platform a release is built for.
type Target struct {
	GOOS, GOARCH string
}

func (t Target) String() string { return t.GOOS + "/" + t.GOARCH }

// Exe is the file name of the binary called name on the target.
func (t Target) Exe(name string) string {
	if t.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// DefaultTargets are the platforms a release is built for: Linux, macOS
// and Windows, each on amd64 and arm64.
var DefaultTargets = []Target{
	{"linux", "amd64"}, {"linux", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

// supported lists the GOOS/GOARCH pairs ParseTargets accepts: the ones a
// pure Go binary (CGO_ENABLED=0) is released for.
var supported = map[string]bool{
	"linux/amd64": true, "linux/arm64": true, "linux/arm": true, "linux/386": true,
	"linux/riscv64": true, "linux/ppc64le": true, "linux/s390x": true,
	"darwin/amd64": true, "darwin/arm64": true,
	"windows/amd64": true, "windows/arm64": true, "windows/386": true,
	"freebsd/amd64": true, "freebsd/arm64": true,
}

// ParseTargets reads a comma-separated list of GOOS/GOARCH pairs. Each pair
// must be supported and appear once; the order is kept.
func ParseTargets(s string) ([]Target, error) {
	var out []Target
	seen := map[string]bool{}
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !supported[f] {
			return nil, fmt.Errorf("release: unsupported target %q", f)
		}
		if seen[f] {
			return nil, fmt.Errorf("release: target %q listed twice", f)
		}
		seen[f] = true
		goos, goarch, _ := strings.Cut(f, "/")
		out = append(out, Target{goos, goarch})
	}
	if len(out) == 0 {
		return nil, errors.New("release: no targets")
	}
	return out, nil
}

// semver is "v" and a semantic version 2.0.0, without build metadata:
// a "+" would end up in file names and URLs.
var semver = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
	`(-((0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?$`)

// CheckVersion reports whether v is a release version: v1.2.3 or
// v1.2.3-rc.1.
func CheckVersion(v string) error {
	if !semver.MatchString(v) {
		return fmt.Errorf("release: version %q is not v<major>.<minor>.<patch>[-<prerelease>]", v)
	}
	return nil
}

// Base is the name shared by a target's archive, its top directory and its
// bill of materials: authz_v1.2.3_linux_amd64.
func Base(name, version string, t Target) string {
	return name + "_" + version + "_" + t.GOOS + "_" + t.GOARCH
}

// File is one regular file in an archive.
type File struct {
	Name string // slash-separated, relative to the archive's top directory
	Mode int64  // permission bits
	Data []byte
}

// WriteArchive writes a gzip-compressed tar archive of files under the
// directory dir, with every entry dated mtime. The bytes depend only on
// the arguments: entries are sorted by name, owners are root without
// names, and the gzip header carries neither a name nor a time.
func WriteArchive(w io.Writer, dir string, files []File, mtime time.Time) error {
	if !validName(dir) || strings.Contains(dir, "/") {
		return fmt.Errorf("release: bad archive directory %q", dir)
	}
	sorted := append([]File(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for i, f := range sorted {
		if !validName(f.Name) {
			return fmt.Errorf("release: bad archive entry %q", f.Name)
		}
		if i > 0 && sorted[i-1].Name == f.Name {
			return fmt.Errorf("release: archive entry %q given twice", f.Name)
		}
		if f.Mode&^0o777 != 0 {
			return fmt.Errorf("release: archive entry %q: mode %o has more than permission bits", f.Name, f.Mode)
		}
	}
	mtime = mtime.UTC().Truncate(time.Second)
	zw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	hdr := func(name string, typ byte, mode, size int64) *tar.Header {
		return &tar.Header{
			Typeflag: typ, Name: name, Mode: mode, Size: size,
			ModTime: mtime, Format: tar.FormatUSTAR,
		}
	}
	// Parent directories, each once, before the files in them.
	dirs := map[string]bool{dir: true}
	if err := tw.WriteHeader(hdr(dir+"/", tar.TypeDir, 0o755, 0)); err != nil {
		return err
	}
	for _, f := range sorted {
		parts := strings.Split(f.Name, "/")
		for i := 1; i < len(parts); i++ {
			d := dir + "/" + strings.Join(parts[:i], "/")
			if !dirs[d] {
				dirs[d] = true
				if err := tw.WriteHeader(hdr(d+"/", tar.TypeDir, 0o755, 0)); err != nil {
					return err
				}
			}
		}
		if err := tw.WriteHeader(hdr(dir+"/"+f.Name, tar.TypeReg, f.Mode, int64(len(f.Data)))); err != nil {
			return err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

// validName accepts a clean, relative, slash-separated name without empty,
// "." or ".." elements.
func validName(n string) bool {
	if n == "" || strings.HasPrefix(n, "/") || strings.Contains(n, `\`) || path.Clean(n) != n {
		return false
	}
	for _, e := range strings.Split(n, "/") {
		if e == "." || e == ".." {
			return false
		}
	}
	return true
}

// ReadArchive reads the regular files of an archive WriteArchive wrote,
// keyed by their full name inside it (dir/name).
func ReadArchive(r io.Reader) (map[string]File, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("release: %w", err)
	}
	tr := tar.NewReader(zr)
	out := map[string]File{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("release: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("release: %w", err)
		}
		out[h.Name] = File{Name: h.Name, Mode: h.Mode, Data: data}
	}
	return out, zr.Close()
}

// Sum is the hex SHA-256 of b.
func Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// WriteChecksums writes sums (file name to hex SHA-256) in the format of
// sha256sum, sorted by name, so "sha256sum -c SHA256SUMS" checks them.
func WriteChecksums(w io.Writer, sums map[string]string) error {
	names := make([]string, 0, len(sums))
	for n, s := range sums {
		if !validName(n) || strings.Contains(n, "/") || strings.ContainsAny(n, " \n") {
			return fmt.Errorf("release: bad checksum file name %q", n)
		}
		if b, err := hex.DecodeString(s); err != nil || len(b) != sha256.Size || strings.ToLower(s) != s {
			return fmt.Errorf("release: bad checksum for %q", n)
		}
		names = append(names, n)
	}
	sort.Strings(names)
	bw := bufio.NewWriter(w)
	for _, n := range names {
		fmt.Fprintf(bw, "%s  %s\n", sums[n], n)
	}
	return bw.Flush()
}

// ParseChecksums reads a file WriteChecksums wrote. It refuses anything
// else: lines in another form, binary-mode markers, names given twice.
func ParseChecksums(b []byte) (map[string]string, error) {
	out := map[string]string{}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return nil, errors.New("release: checksums must end with a newline")
	}
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 || strings.ToLower(sum) != sum {
			return nil, fmt.Errorf("release: checksums line %d is not \"<sha256>  <name>\"", i+1)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return nil, fmt.Errorf("release: checksums line %d: bad digest", i+1)
		}
		if !validName(name) || strings.Contains(name, "/") || strings.ContainsAny(name, " *") {
			return nil, fmt.Errorf("release: checksums line %d: bad file name %q", i+1, name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("release: checksums list %q twice", name)
		}
		out[name] = sum
	}
	return out, nil
}

// CompareDirs reports whether directories a and b hold the same regular
// files with the same bytes. The error names the first difference: a file
// only one side has, or a file and the offset of its first differing byte.
func CompareDirs(a, b string) error {
	fa, err := listFiles(a)
	if err != nil {
		return err
	}
	fb, err := listFiles(b)
	if err != nil {
		return err
	}
	for _, n := range fa {
		if !contains(fb, n) {
			return fmt.Errorf("release: %s is only in %s", n, a)
		}
	}
	for _, n := range fb {
		if !contains(fa, n) {
			return fmt.Errorf("release: %s is only in %s", n, b)
		}
	}
	for _, n := range fa {
		x, err := os.ReadFile(filepath.Join(a, filepath.FromSlash(n)))
		if err != nil {
			return err
		}
		y, err := os.ReadFile(filepath.Join(b, filepath.FromSlash(n)))
		if err != nil {
			return err
		}
		if !bytes.Equal(x, y) {
			off := 0
			for off < len(x) && off < len(y) && x[off] == y[off] {
				off++
			}
			return fmt.Errorf("release: %s differs at byte %d (%d and %d bytes; sha256 %s and %s)",
				n, off, len(x), len(y), Sum(x)[:16], Sum(y)[:16])
		}
	}
	return nil
}

func contains(s []string, v string) bool {
	i := sort.SearchStrings(s, v)
	return i < len(s) && s[i] == v
}

// listFiles lists the regular files under dir, slash-separated and sorted.
// Anything else (a link, a device) is an error: a release holds files only.
func listFiles(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if !d.Type().IsRegular() {
			return fmt.Errorf("release: %s in %s is not a regular file", filepath.ToSlash(rel), dir)
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}
