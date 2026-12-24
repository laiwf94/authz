// Package verifyrelease implements "authz verify-release": check a
// downloaded authz release before trusting it.
//
//	authz verify-release [-dir DIR] [-key KEY]... [-version V] [FILE...]
//
// It checks that SHA256SUMS.minisig is a minisign signature of SHA256SUMS
// by a trusted key, over the file and over the trusted comment that names
// the release; that every file SHA256SUMS lists belongs to that release;
// that each file checked (every listed one, or the FILEs named) has its
// listed SHA-256; and that the binary in each archive checked together
// with its bill of materials has the digest the bill of materials gives.
package verifyrelease

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/laiwf94/authz/internal/platform/release"
)

// Summary is the one-line description shown in "authz help".
const Summary = "check a downloaded release: the signature of SHA256SUMS, every file's digest and each binary against its bill of materials"

// Exit codes of "authz verify-release".
const (
	OK     = 0 // the signature and every file checked verified
	Failed = 1 // the signature, SHA256SUMS or a file did not verify
	Usage  = 2 // bad flags or arguments, or an unreadable key
)

const usage = `usage: authz verify-release [-dir DIR] [-key KEY]... [-version V] [FILE...]

Checks a downloaded authz release in DIR before it is trusted:

  1. SHA256SUMS.minisig is a minisign signature of SHA256SUMS by a trusted
     key, and its trusted comment, which the signature covers, names an
     authz release (and V, with -version);
  2. every file SHA256SUMS lists belongs to that release by its name;
  3. each file checked has the SHA-256 SHA256SUMS lists: every listed
     file, or only the FILEs named, each of which must be listed;
  4. for each archive checked together with its .spdx.json, the binary in
     the archive has the digest its bill of materials gives.

  -dir DIR      the directory holding the downloaded files (default .)
  -key KEY      a trusted minisign public key: a .pub file or its base64
                line; repeat for several. Default: the release keys built
                into this binary
  -version V    the release the files must be, such as v1.2.3; without
                it an older signed release passes, reported by version

Prints "OK FILE" or "FAIL FILE: reason" for each file, then a summary
naming the key and the release. A clean machine without authz can check
the signature with "minisign -Vm SHA256SUMS -P KEY" and the files with
"sha256sum -c SHA256SUMS". Exit codes: 0 verified, 1 a check failed,
2 usage error or unreadable key.
`

// keyFlag collects -key values.
type keyFlag []string

func (k *keyFlag) String() string     { return strings.Join(*k, ",") }
func (k *keyFlag) Set(v string) error { *k = append(*k, v); return nil }

// Run runs "authz verify-release".
func Run(_ context.Context, args []string, _ func(string) string, _ io.Reader, stdout, stderr io.Writer) int {
	return run(args, release.TrustedKeys, stdout, stderr)
}

func run(args []string, builtin func() ([]release.PublicKey, error), stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("authz verify-release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "the directory holding the release files")
	version := fs.String("version", "", "the release version the files must be")
	var keyArgs keyFlag
	fs.Var(&keyArgs, "key", "a trusted minisign public key, file or base64; repeatable")
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return OK
		}
		return Usage
	}
	if *version != "" {
		if err := release.CheckVersion(*version); err != nil {
			fmt.Fprintln(stderr, "authz verify-release:", err)
			return Usage
		}
	}
	for _, f := range fs.Args() {
		if f == "" || strings.ContainsAny(f, `/\`) {
			fmt.Fprintf(stderr, "authz verify-release: %q: name a file in -dir, without a directory\n", f)
			return Usage
		}
	}
	var keys []release.PublicKey
	for _, a := range keyArgs {
		k, err := readKey(a)
		if err != nil {
			fmt.Fprintf(stderr, "authz verify-release: -key %s: %v\n", a, err)
			return Usage
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		var err error
		if keys, err = builtin(); err != nil {
			fmt.Fprintln(stderr, "authz verify-release: built-in keys:", err)
			return Usage
		}
		if len(keys) == 0 {
			fmt.Fprintln(stderr, "authz verify-release: this binary has no built-in release keys; give the release key with -key")
			return Usage
		}
	}

	v, err := release.VerifyDir(*dir, release.VerifyOptions{
		Keys: keys, Name: "authz", Version: *version, Files: fs.Args(),
	})
	if err != nil {
		fmt.Fprintf(stdout, "FAIL %s: %v\n", release.ChecksumsFile, err)
		return Failed
	}
	for _, f := range v.Files {
		if f.Err != nil {
			fmt.Fprintf(stdout, "FAIL %s: %v\n", f.Name, f.Err)
		} else {
			fmt.Fprintf(stdout, "OK %s\n", f.Name)
		}
	}
	matched := fmt.Sprintf("%d binaries match their bills of materials", v.SBOMs)
	if v.SBOMs == 1 {
		matched = "1 binary matches its bill of materials"
	}
	summary := fmt.Sprintf("authz %s, built from a commit of %s, signed by key %s; %d of %d files verified, %s",
		v.Version, v.Signed.Format("2006-01-02T15:04:05Z"), v.Key.ID, len(v.Files)-v.Failed(), len(v.Files), matched)
	if n := v.Failed(); n > 0 {
		fmt.Fprintf(stdout, "FAIL %s\n", summary)
		return Failed
	}
	fmt.Fprintf(stdout, "OK %s\n", summary)
	return OK
}

// readKey reads a public key from a file or, if no such file exists, from
// the argument itself (base64 may hold a slash, so it cannot tell them
// apart by form).
func readKey(a string) (release.PublicKey, error) {
	b, err := os.ReadFile(a)
	if err == nil {
		return release.ParsePublicKey(b)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return release.PublicKey{}, err
	}
	k, perr := release.ParsePublicKey([]byte(a))
	if perr != nil {
		return release.PublicKey{}, fmt.Errorf("no such file, and %w", perr)
	}
	return k, nil
}
