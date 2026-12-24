package diskstore

import (
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// A replica directory holds a follower's copy of a leader's store, kept
// across restarts:
//
//	REPLICA.LOCK            held while a Replica has the directory open
//	CURRENT                 the name of the copy in use, replaced by rename
//	copy-<20-digit seq>/    a store; the one CURRENT names is in use
//
// The follower applies the leader's stream to the copy in use, and when it
// falls behind the leader's retention window it restores a checkpoint
// into a new copy directory (Replica.Restore); once that restore is
// complete CURRENT names it, so a crash at any point leaves CURRENT naming
// a whole store: the old one until the rename, the new one after it.
// The superseded copy is removed when it is closed, and OpenReplica
// removes every copy directory CURRENT does not name, which a crash may
// have left.

// Replica file names.
const (
	replicaLock    = "REPLICA.LOCK"
	replicaCurrent = "CURRENT"
	copyPrefix     = "copy-"
)

// Replica is a directory holding a follower's copy of a leader's store.
// OpenReplica opens the copy in use; Restore puts a checkpoint in a new
// copy and makes it the one in use.
type Replica struct {
	dir  string
	opts Options
	lock *os.File

	mu      sync.Mutex
	current string // the copy CURRENT names
	next    uint64 // the sequence number of the next copy
	// unsure is set when CURRENT was renamed but the directory not
	// synced: after a power cut it may name either copy, so none is
	// removed until OpenReplica sees which.
	unsure bool
	opened map[string]bool // the copies open now
}

// HoldsReplica reports whether dir holds a replica: its lock, its
// CURRENT file or a copy directory. A directory that does not exist holds
// none.
func HoldsReplica(dir string) (bool, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, e := range ents {
		if name := e.Name(); name == replicaLock || name == replicaCurrent {
			return true, nil
		} else if _, ok := copySeq(name); ok && e.IsDir() {
			return true, nil
		}
	}
	return false, nil
}

// copySeq parses a copy directory's name.
func copySeq(name string) (uint64, bool) {
	s, ok := strings.CutPrefix(name, copyPrefix)
	if !ok || len(s) != 20 {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

func copyName(seq uint64) string { return fmt.Sprintf("%s%020d", copyPrefix, seq) }

// OpenReplica opens the replica in dir, creating it when dir holds none,
// and opens its copy in use with opts: a new replica starts with an empty
// copy. It removes the copy directories CURRENT does not name. dir must
// not hold a store of its own (Holds). Close the store before the
// replica.
func OpenReplica(dir string, opts Options) (*Replica, storage.MVCC, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	if held, err := Holds(dir); err != nil {
		return nil, nil, err
	} else if held {
		return nil, nil, fmt.Errorf("diskstore: %s holds a store, not a replica", dir)
	}
	lock, err := os.OpenFile(filepath.Join(dir, replicaLock), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, nil, err
	}
	if err := lockFile(lock); err != nil {
		lock.Close()
		return nil, nil, fmt.Errorf("%s: %w", dir, err)
	}
	r := &Replica{dir: dir, opts: opts, lock: lock, opened: map[string]bool{}}
	s, err := r.open()
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	return r, s, nil
}

func (r *Replica) open() (storage.MVCC, error) {
	b, err := os.ReadFile(filepath.Join(r.dir, replicaCurrent))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		name := strings.TrimSpace(string(b))
		if _, ok := copySeq(name); !ok {
			return nil, fmt.Errorf("%w: %s names %q, not a copy", ErrCorrupt, filepath.Join(r.dir, replicaCurrent), name)
		}
		r.current = name
	}
	ents, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		name := e.Name()
		if seq, ok := copySeq(name); ok {
			r.next = max(r.next, seq+1)
			if name != r.current {
				// A copy restored but never named, or one a newer copy
				// replaced before it was removed.
				if err := os.RemoveAll(filepath.Join(r.dir, name)); err != nil {
					return nil, err
				}
			}
		} else if strings.HasSuffix(name, ".tmp") {
			removeFile(filepath.Join(r.dir, name))
		}
	}
	r.next = max(r.next, 1)
	if r.current == "" {
		// A new replica: an empty copy, named before anything is applied
		// to it.
		name := copyName(r.next)
		r.next++
		s, err := Open(filepath.Join(r.dir, name), r.opts)
		if err != nil {
			return nil, err
		}
		if renamed, err := r.setCurrent(name); err != nil {
			s.Close()
			if !renamed {
				os.RemoveAll(filepath.Join(r.dir, name))
			}
			return nil, err
		}
		return r.wrap(s, name), nil
	}
	if held, err := Holds(filepath.Join(r.dir, r.current)); err != nil {
		return nil, err
	} else if !held {
		return nil, fmt.Errorf("%w: %s names %s, which holds no store", ErrCorrupt, filepath.Join(r.dir, replicaCurrent), r.current)
	}
	s, err := Open(filepath.Join(r.dir, r.current), r.opts)
	if err != nil {
		return nil, err
	}
	return r.wrap(s, r.current), nil
}

func (r *Replica) wrap(s *Store, name string) *replicaStore {
	r.mu.Lock()
	r.opened[name] = true
	r.mu.Unlock()
	return &replicaStore{Store: s, r: r, name: name}
}

// setCurrent makes name the copy in use: CURRENT is written to a
// temporary file, synced and renamed over the old one, and the directory
// synced. When only the directory sync fails, name is the copy in use but
// CURRENT may still name the old one after a power cut; renamed says so.
func (r *Replica) setCurrent(name string) (renamed bool, err error) {
	final := filepath.Join(r.dir, replicaCurrent)
	tmp := final + ".tmp"
	removeFile(tmp)
	f, err := createFile(tmp)
	if err != nil {
		return false, fmt.Errorf("diskstore: naming the replica's copy: %w", err)
	}
	_, err = f.WriteString(name + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = renameFile(tmp, final)
	}
	if err != nil {
		removeFile(tmp)
		return false, fmt.Errorf("diskstore: naming the replica's copy: %w", err)
	}
	serr := syncDir(r.dir)
	r.mu.Lock()
	old := r.current
	r.current = name
	r.unsure = r.unsure || serr != nil
	// A replaced copy still open is removed when it is closed.
	drop := old != "" && !r.opened[old] && !r.unsure
	r.mu.Unlock()
	if drop {
		os.RemoveAll(filepath.Join(r.dir, old))
	}
	if serr != nil {
		return true, fmt.Errorf("diskstore: naming the replica's copy: %w", serr)
	}
	return true, nil
}

// Restore writes a leader's checkpoint, the state at revision rev, into a
// new copy (Restore's rules for items apply), makes it the copy in use
// and returns it open. The copy it replaces is removed when it is closed.
// When it fails, the copy in use stays as it was and nothing of the new
// one is left, except when only the directory sync after renaming
// CURRENT failed: then CURRENT names the new copy, which is kept, and
// neither copy is removed until the replica is opened again, which keeps
// the one CURRENT names. Its signature is a replication.Follower's
// Restore.
func (r *Replica) Restore(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
	r.mu.Lock()
	name := copyName(r.next)
	r.next++
	r.mu.Unlock()
	path := filepath.Join(r.dir, name)
	s, err := Restore(path, r.opts, rev, items)
	renamed := false
	if err == nil {
		if renamed, err = r.setCurrent(name); err != nil {
			s.Close()
		}
	}
	if err != nil {
		if !renamed {
			os.RemoveAll(path)
		}
		return nil, err
	}
	return r.wrap(s, name), nil
}

// Dir is the directory of the copy in use.
func (r *Replica) Dir() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return filepath.Join(r.dir, r.current)
}

// Close lets go of the directory. Close the copies first.
func (r *Replica) Close() error { return r.lock.Close() }

// replicaStore is a copy of a replica: closing one that is no longer in
// use removes it.
type replicaStore struct {
	*Store
	r    *Replica
	name string
}

func (s *replicaStore) Close() error {
	err := s.Store.Close()
	s.r.mu.Lock()
	delete(s.r.opened, s.name)
	superseded := s.r.current != s.name && !s.r.unsure
	s.r.mu.Unlock()
	if superseded {
		if rerr := os.RemoveAll(filepath.Join(s.r.dir, s.name)); err == nil {
			err = rerr
		}
	}
	return err
}
