//go:build linux

package audit

import (
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// The stats an append makes ask statx(2) for the size and the inode number
// alone. A stat that asks for the file's times makes Linux (6.13 on, with
// multigrain timestamps) give the next write a fine-grained change time,
// which dirties the inode, so the append's fsync commits the inode as well
// as the data: on a preallocated file (prealloc.go) that undoes the saving
// (BenchmarkAppendPreallocated: about 105 µs a durable append either way
// with full stats on the bench disk, 63 µs preallocated with these).

// statSize returns the size of f without asking for its times.
func statSize(f *os.File) (int64, error) {
	var sx unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_SIZE, &sx); err != nil {
		return 0, &fs.PathError{Op: "statx", Path: f.Name(), Err: err}
	}
	return int64(sx.Size), nil
}

// samePath reports whether path names the file f, without asking for
// either's times. A missing path is an error that matches os.ErrNotExist.
func samePath(f *os.File, path string) (bool, error) {
	var a, b unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_INO, &a); err != nil {
		return false, &fs.PathError{Op: "statx", Path: f.Name(), Err: err}
	}
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_INO, &b); err != nil {
		return false, &fs.PathError{Op: "statx", Path: path, Err: err}
	}
	return a.Ino == b.Ino && a.Dev_major == b.Dev_major && a.Dev_minor == b.Dev_minor, nil
}
