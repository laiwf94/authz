//go:build linux

package audit

import (
	"os"
	"syscall"
)

// fallocate gives f the bytes from off to off+n with fallocate(2) in its
// default mode, which allocates them (reading as zeros) and grows the
// file's size to off+n if it was smaller. errNoFallocate means the file
// system lacks it.
func fallocate(f *os.File, off, n int64) error {
	for {
		err := syscall.Fallocate(int(f.Fd()), 0, off, n)
		switch err {
		case nil:
			return nil
		case syscall.EINTR:
			continue
		case syscall.EOPNOTSUPP, syscall.ENOSYS:
			return errNoFallocate
		}
		return err
	}
}
