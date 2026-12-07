//go:build !unix

package diskstore

import "os"

// lockFile: without flock, keeping one store per directory is the caller's
// job.
func lockFile(*os.File) error { return nil }
