//go:build !linux

package audit

import "os"

// fallocate is Linux's; elsewhere the preallocated space is written as
// zeros.
func fallocate(*os.File, int64, int64) error { return errNoFallocate }
