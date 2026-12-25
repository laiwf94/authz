package config

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"
)

// checkModes is false where file modes say nothing about who may read a
// file: Windows reports only the read-only attribute as mode bits.
var checkModes = runtime.GOOS != "windows"

// CheckSecretMode refuses a secret file that someone other than its owner
// and group could read or change: it must be a regular file (a symbolic
// link is followed, as a mounted secret's are), not writable by its group
// or by others, and not readable by others. A file only its group may read
// (0640, 0440) is allowed, so a secret owned by root and the service's
// group, or mounted with a group the process runs under, can be read. The
// error names the file and its mode, never its content. On Windows only
// the regular-file check applies.
func CheckSecretMode(path string, fi fs.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	if !checkModes {
		return nil
	}
	perm := fi.Mode().Perm()
	switch {
	case perm&0o022 != 0:
		return fmt.Errorf("%s: mode %04o lets others than its owner change the secret; chmod go-w %s", path, perm, path)
	case perm&0o004 != 0:
		return fmt.Errorf("%s: mode %04o lets every user read the secret; chmod o-r %s (0600 or 0640)", path, perm, path)
	}
	return nil
}

// ReadSecretFile reads a secret from the file at path, of at most limit
// bytes (MaxSecretBytes when limit is 0 or larger), after CheckSecretMode
// accepts the opened file. Surrounding white space is trimmed; an empty
// secret is an error. The _FILE spelling of every secret variable, and
// every {"file": ...} secret in the configuration file, is read with it.
func ReadSecretFile(path string, limit int64) (string, error) {
	b, err := readSecret(path, limit)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return v, nil
}

// readSecret is ReadSecretFile without the trimming, for the loader, which
// records the raw bytes' digest so a Watcher sees the file change.
func readSecret(path string, limit int64) ([]byte, error) {
	if limit <= 0 || limit > MaxSecretBytes {
		limit = MaxSecretBytes
	}
	// Stat before opening, so a named pipe is refused rather than blocking
	// the open, then check the opened file again in case path changed.
	fi, err := os.Stat(path)
	if pe, ok := err.(*fs.PathError); ok {
		pe.Op = "open" // as reading any other file reports it
		return nil, pe
	} else if err != nil {
		return nil, err
	}
	if err := CheckSecretMode(path, fi); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if err := CheckSecretMode(path, fi); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: file larger than %d bytes", path, limit)
	}
	return b, nil
}

// SecretFileEnv returns a getenv that also reads the _FILE spelling of
// each of names: when NAME_FILE is set, a lookup of NAME answers with the
// content of that file, read by ReadSecretFile. Every file is read once,
// now, so a bad one stops the start with an error naming the variable;
// NAME and NAME_FILE both set is an error too. Names not listed, and
// listed names whose _FILE spelling is unset, pass through to getenv.
func SecretFileEnv(getenv func(string) string, names ...string) (func(string) string, error) {
	read := map[string]string{}
	for _, name := range names {
		fileVar := name + SecretFileSuffix
		file := getenv(fileVar)
		if file == "" {
			continue
		}
		if getenv(name) != "" {
			return nil, fmt.Errorf("%s: set by both %s and %s; unset one", name, name, fileVar)
		}
		v, err := ReadSecretFile(file, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", fileVar, err)
		}
		read[name] = v
	}
	if len(read) == 0 {
		return getenv, nil
	}
	return func(k string) string {
		if v, ok := read[k]; ok {
			return v
		}
		return getenv(k)
	}, nil
}
