package release

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ChecksumsFile and SignatureFile are the names of a release's checksums
// and of their signature.
const (
	ChecksumsFile = "SHA256SUMS"
	SignatureFile = ChecksumsFile + ".minisig"
)

// SignChecksums signs a release's SHA256SUMS. The trusted comment, which
// the signature covers, names the file, the release and the commit's time
// (minisign's "timestamp:T\tfile:F\thashed" with "\trelease:NAME VERSION"
// added), so a signature cannot be moved to another release's checksums
// without failing, and the same key and files give the same signature.
func SignChecksums(k *PrivateKey, sums []byte, name, version string, epoch time.Time) ([]byte, error) {
	if err := CheckVersion(version); err != nil {
		return nil, err
	}
	if name == "" || strings.ContainsAny(name, " \t\r\n") {
		return nil, fmt.Errorf("release: bad release name %q", name)
	}
	if _, err := ParseChecksums(sums); err != nil {
		return nil, err
	}
	trusted := fmt.Sprintf("timestamp:%d\tfile:%s\thashed\trelease:%s %s", epoch.Unix(), ChecksumsFile, name, version)
	untrusted := fmt.Sprintf("%s %s %s, key %s; check with \"authz verify-release\" or \"minisign -Vm %s\"",
		name, version, ChecksumsFile, k.ID, ChecksumsFile)
	return Sign(k, sums, trusted, untrusted)
}

// signedRelease is what a trusted comment SignChecksums wrote says.
type signedRelease struct {
	name, version string
	at            time.Time
}

func parseTrustedComment(c string) (signedRelease, error) {
	var r signedRelease
	fields := map[string]string{}
	hashed := false
	for _, f := range strings.Split(c, "\t") {
		if f == "hashed" {
			hashed = true
			continue
		}
		k, v, ok := strings.Cut(f, ":")
		if !ok {
			continue // minisign allows any text; only the fields below matter
		}
		if _, dup := fields[k]; dup {
			return r, fmt.Errorf("release: the trusted comment gives %q twice", k)
		}
		fields[k] = v
	}
	if fields["file"] != ChecksumsFile || !hashed {
		return r, fmt.Errorf("release: the signature is not one of a release's %s (trusted comment %q)", ChecksumsFile, c)
	}
	var ok bool
	r.name, r.version, ok = strings.Cut(fields["release"], " ")
	if !ok || r.name == "" {
		return r, fmt.Errorf("release: the trusted comment names no release (%q)", c)
	}
	if err := CheckVersion(r.version); err != nil {
		return r, err
	}
	ts, err := strconv.ParseInt(fields["timestamp"], 10, 64)
	if err != nil || ts < 0 {
		return r, fmt.Errorf("release: the trusted comment has no timestamp (%q)", c)
	}
	r.at = time.Unix(ts, 0).UTC()
	return r, nil
}

// VerifyOptions say what VerifyDir must find.
type VerifyOptions struct {
	Keys    []PublicKey // the keys a release may be signed by
	Name    string      // the release's name, such as authz
	Version string      // if set, the version the release must be
	// Files, if set, are the only files checked: each must be listed in
	// SHA256SUMS and present. Otherwise every listed file must be present.
	Files []string
}

// FileResult is the outcome for one file.
type FileResult struct {
	Name   string
	SHA256 string // the digest found, when the file could be read
	Err    error  // nil when the file matches SHA256SUMS
}

// Verified describes a release VerifyDir checked.
type Verified struct {
	Key     PublicKey
	Version string
	Signed  time.Time // the commit time the signature carries
	Files   []FileResult
	// SBOMs counts the archives whose binary has the digest their bill of
	// materials gives, both files having been checked.
	SBOMs int
}

// Failed is the number of files that did not verify.
func (v *Verified) Failed() int {
	n := 0
	for _, f := range v.Files {
		if f.Err != nil {
			n++
		}
	}
	return n
}

// VerifyDir checks a downloaded release in dir: that SHA256SUMS.minisig
// is a signature of SHA256SUMS by one of opts.Keys, for a release of
// opts.Name (and opts.Version, if given); that every file SHA256SUMS
// lists belongs to that release by its name; and that each file checked
// has its listed digest. For each archive checked together with its bill
// of materials, the binary in the archive must have the digest the bill
// of materials gives.
//
// The error is about the signature or SHA256SUMS: then no file was
// trusted. Otherwise the result lists each file, and Failed counts those
// that did not match.
func VerifyDir(dir string, opts VerifyOptions) (*Verified, error) {
	if len(opts.Keys) == 0 {
		return nil, errors.New("release: no trusted keys")
	}
	sums, err := os.ReadFile(filepath.Join(dir, ChecksumsFile))
	if err != nil {
		return nil, err
	}
	sigText, err := os.ReadFile(filepath.Join(dir, SignatureFile))
	if err != nil {
		return nil, err
	}
	key, sig, err := Verify(opts.Keys, sums, sigText)
	if err != nil {
		return nil, err
	}
	rel, err := parseTrustedComment(sig.TrustedComment)
	if err != nil {
		return nil, err
	}
	if rel.name != opts.Name {
		return nil, fmt.Errorf("release: the signature is for a release of %q, not %q", rel.name, opts.Name)
	}
	if opts.Version != "" && rel.version != opts.Version {
		return nil, fmt.Errorf("release: the signature is for %s %s, not %s", rel.name, rel.version, opts.Version)
	}
	listed, err := ParseChecksums(sums)
	if err != nil {
		return nil, err
	}
	prefix := rel.name + "_" + rel.version + "_"
	for n := range listed {
		if !strings.HasPrefix(n, prefix) {
			return nil, fmt.Errorf("release: %s lists %q, which is not a file of %s %s", ChecksumsFile, n, rel.name, rel.version)
		}
	}

	names := opts.Files
	if len(names) == 0 {
		for n := range listed {
			names = append(names, n)
		}
	}
	names = append([]string(nil), names...)
	sort.Strings(names)
	v := &Verified{Key: key, Version: rel.version, Signed: rel.at}
	ok := map[string]bool{}
	for i, n := range names {
		if i > 0 && names[i-1] == n {
			continue
		}
		r := FileResult{Name: n}
		want, isListed := listed[n]
		switch {
		case !isListed:
			r.Err = fmt.Errorf("not listed in %s", ChecksumsFile)
		default:
			r.SHA256, r.Err = sumFile(filepath.Join(dir, n))
			if r.Err == nil && r.SHA256 != want {
				r.Err = fmt.Errorf("sha256 %s, but %s lists %s", r.SHA256, ChecksumsFile, want)
			}
		}
		ok[n] = r.Err == nil
		v.Files = append(v.Files, r)
	}
	for i, r := range v.Files {
		base, isArchive := strings.CutSuffix(r.Name, ".tar.gz")
		if !isArchive || !ok[r.Name] || !ok[base+".spdx.json"] {
			continue
		}
		if err := checkSBOM(dir, base); err != nil {
			v.Files[i].Err = err
			continue
		}
		v.SBOMs++
	}
	return v, nil
}

func sumFile(name string) (string, error) {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", errors.New("missing")
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkSBOM checks that the binary in base.tar.gz is the one base.spdx.json
// describes. Both have been checked against SHA256SUMS.
func checkSBOM(dir, base string) error {
	raw, err := os.ReadFile(filepath.Join(dir, base+".spdx.json"))
	if err != nil {
		return err
	}
	var doc spdxDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("its bill of materials: %w", err)
	}
	if doc.Name != base {
		return fmt.Errorf("its bill of materials is for %q", doc.Name)
	}
	var bin *spdxPackage
	for i := range doc.Packages {
		if doc.Packages[i].SPDXID == "SPDXRef-Binary" {
			bin = &doc.Packages[i]
		}
	}
	want := ""
	if bin != nil {
		for _, c := range bin.Checksums {
			if c.Algorithm == "SHA256" {
				want = c.ChecksumValue
			}
		}
	}
	if want == "" || !validName(bin.Name) || strings.Contains(bin.Name, "/") {
		return errors.New("its bill of materials gives no binary and digest")
	}
	f, err := os.Open(filepath.Join(dir, base+".tar.gz"))
	if err != nil {
		return err
	}
	defer f.Close()
	files, err := ReadArchive(f)
	if err != nil {
		return err
	}
	exe, found := files[base+"/"+bin.Name]
	if !found {
		return fmt.Errorf("the archive has no %s/%s, the binary its bill of materials describes", base, bin.Name)
	}
	if got := Sum(exe.Data); got != want {
		return fmt.Errorf("the archive's %s has sha256 %s, but its bill of materials gives %s", bin.Name, got, want)
	}
	return nil
}

// keysFS holds the project's release verification keys, keys/*.pub.
//
//go:embed keys
var keysFS embed.FS

// TrustedKeys are the keys authz releases are signed with, built into the
// binary from internal/platform/release/keys/*.pub. "authz verify-release"
// uses them when no -key is given.
func TrustedKeys() ([]PublicKey, error) {
	return readKeys(keysFS, "keys")
}

func readKeys(fsys fs.FS, dir string) ([]PublicKey, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var keys []PublicKey
	seen := map[KeyID]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		b, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		k, err := ParsePublicKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if seen[k.ID] {
			return nil, fmt.Errorf("%s: key id %s given twice", e.Name(), k.ID)
		}
		seen[k.ID] = true
		keys = append(keys, k)
	}
	return keys, nil
}
