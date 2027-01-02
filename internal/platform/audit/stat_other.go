//go:build !linux

package audit

import "os"

// statSize returns the size of f (see stat_linux.go for why Linux asks for
// less).
func statSize(f *os.File) (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// samePath reports whether path names the file f. A missing path is an
// error that matches os.ErrNotExist.
func samePath(f *os.File, path string) (bool, error) {
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	pi, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return os.SameFile(fi, pi), nil
}
