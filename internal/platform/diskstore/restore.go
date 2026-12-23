package diskstore

import (
	"fmt"
	"iter"
	"os"
	"path/filepath"

	"github.com/laiwf94/authz/internal/platform/segment"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// Restore writes items to dir as a store at revision rev, which is both
// its head and its minimum revision, and opens it: a follower's copy of a
// leader's checkpoint. Items must come in ascending key order, each with
// a value and the revision that last wrote it, from 1 to rev
// (storage.CheckRestoreItem); an item's error is returned as it is.
//
// The items go straight to segments in the bottom level, cut near
// Options.TargetFileSize, one version per key, so a restore holds no more
// than a block of them in memory and writes no log. The manifest is
// written last: until it is, the directory is not a store. dir must not
// hold one already (Holds). When Restore fails it removes what it wrote;
// a directory a crash left half restored fails to open, so a follower
// restores into a new directory and renames it into place.
func Restore(dir string, opts Options, rev storage.Revision, items iter.Seq2[storage.Item, error]) (*Store, error) {
	if held, err := Holds(dir); err != nil {
		return nil, err
	} else if held {
		return nil, fmt.Errorf("diskstore: restoring into %s: the directory already holds a store", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	w := &Store{dir: dir, opts: opts.withDefaults()}
	w.nextSeq.Store(1)
	if err := w.restore(rev, items); err != nil {
		return nil, fmt.Errorf("diskstore: restoring revision %d: %w", rev, err)
	}
	return Open(dir, opts)
}

func (w *Store) restore(rev storage.Revision, items iter.Seq2[storage.Item, error]) (err error) {
	lock, err := os.OpenFile(filepath.Join(w.dir, "LOCK"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockFile(lock); err != nil {
		return err
	}
	var (
		out   *output
		outs  []*table
		paths []string
		size  int64
	)
	defer func() {
		if out != nil {
			out.abort()
		}
		for _, t := range outs {
			t.f.Close()
		}
		if err != nil {
			for _, p := range paths {
				removeFile(p)
			}
			removeFile(filepath.Join(w.dir, manifestName))
			// Without its lock file the directory holds no store again.
			removeFile(filepath.Join(w.dir, "LOCK"))
		}
	}()
	finish := func() error {
		t, err := out.finish(nil)
		out = nil
		if err != nil {
			return err
		}
		outs = append(outs, t)
		paths = append(paths, t.path)
		return nil
	}
	var prev []byte
	for it, ierr := range items {
		if ierr != nil {
			return ierr
		}
		if err := storage.CheckRestoreItem(prev, it, rev); err != nil {
			return err
		}
		if out != nil && size >= w.opts.TargetFileSize {
			if err := finish(); err != nil {
				return err
			}
		}
		if out == nil {
			if out, err = w.newOutput(); err != nil {
				return err
			}
			size = 0
		}
		e := segment.Entry{Key: it.Key, Rev: uint64(it.ModRevision), Value: it.Value}
		if err := out.w.Add(e); err != nil {
			return err
		}
		size += int64(len(e.Key) + len(e.Value) + 8)
		prev = append(prev[:0], it.Key...)
	}
	if out != nil {
		if err := finish(); err != nil {
			return err
		}
	}
	if err := syncDir(w.dir); err != nil {
		return err
	}
	man := manifest{segRev: rev, gcRev: rev}
	for _, t := range outs {
		man.files = append(man.files, manifestFile{level: w.opts.MaxLevels, seq: t.seq})
	}
	// A manifest that was renamed into place but not synced is removed
	// with the segments by the deferred cleanup.
	_, err = writeManifest(w.dir, man)
	return err
}
