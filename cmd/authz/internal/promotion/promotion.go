// Package promotion is what the subcommands that replicate a disk store
// (authz serve, authz gateway, authz mcp) share to promote a stopped
// follower's copy of its leader's store and to lead from it.
//
// A follower that keeps its copy on disk holds a replica directory
// (diskstore.OpenReplica) in its data_dir. Promote commits a new epoch to
// the copy (replication.Promote) and writes File beside it; the
// subcommand then tells the old leader the epoch with a fence request
// (Finish), so the old leader refuses writes from then on. The same
// subcommand started on that data_dir without follow leads from the copy
// in place (OpenLeader): the replica directory stays as it is, and the
// leader opens the copy CURRENT names. A leader on disk writes through a
// replication.Fence, so it refuses writes once a newer epoch has fenced
// it, also after a restart.
package promotion

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// File, in a follower's data_dir, says its copy was promoted: a leader
// opens the copy, and a follower refuses the directory. It holds the
// epoch the promotion committed, for the operator; the copy's own
// history is what counts.
const File = "PROMOTED"

// FenceTimeout bounds the fence request to the old leader.
const FenceTimeout = 10 * time.Second

// Exit codes of the promote subcommands.
const (
	OK = 0
	// Fail: nothing was promoted.
	Fail  = 1
	Usage = 2
	// Unfenced: the copy was promoted, but the old leader could not be
	// told. It is fenced when the first follower of the new epoch reaches
	// it; running promote again retries the fence request.
	Unfenced = 3
)

// Result is what a promote subcommand prints.
type Result struct {
	DataDir string `json:"data_dir"`
	Epoch   uint64 `json:"epoch"`
	// Base is the newest revision of the log the new epoch shares with
	// the old leader's.
	Base     uint64 `json:"base"`
	Already  bool   `json:"already_promoted"`
	Leader   string `json:"old_leader"`
	Fenced   bool   `json:"old_leader_fenced"`
	FencedBy uint64 `json:"old_leader_fenced_by,omitempty"`
	Error    string `json:"fence_error,omitempty"`
}

// Promote promotes the follower's copy in dir, or reads the epoch of one
// promoted before. The replica's lock is held throughout, so it fails
// while the follower runs.
func Promote(dir string) (Result, error) {
	res := Result{DataDir: dir}
	held, err := diskstore.HoldsReplica(dir)
	if err != nil {
		return res, err
	}
	if !held {
		return res, fmt.Errorf("%s holds no follower's copy to promote", dir)
	}
	r, m, err := diskstore.OpenReplica(dir, diskstore.Options{})
	if err != nil {
		if errors.Is(err, diskstore.ErrLocked) {
			return res, fmt.Errorf("%s is in use: stop the follower before promoting its copy (%w)", dir, err)
		}
		return res, err
	}
	defer r.Close()
	defer m.Close()
	already, err := Is(dir)
	if err != nil {
		return res, err
	}
	var e replication.EpochStart
	if already {
		e, err = replication.StoreEpoch(m)
		if err == nil && e.Epoch == 0 {
			err = fmt.Errorf("%s says the copy was promoted, but the copy holds no epoch", filepath.Join(dir, File))
		}
	} else if e, err = replication.Promote(m); err == nil {
		err = write(dir, e.Epoch)
	}
	if err != nil {
		return res, err
	}
	res.Epoch, res.Base, res.Already = e.Epoch, uint64(e.Base), already
	return res, nil
}

// Finish tells the old leader at leader (its base URL) the epoch res
// promoted, with a fence request to path presenting key, prints res as
// JSON on stdout and returns the exit code: OK when the old leader is
// fenced by the epoch, Unfenced when it could not be told or is in a
// newer epoch already. prog names the subcommand in messages.
func Finish(ctx context.Context, prog string, res Result, leader, path, key string, stdout, stderr io.Writer) int {
	res.Leader = strings.TrimRight(leader, "/")
	fctx, cancel := context.WithTimeout(ctx, FenceTimeout)
	defer cancel()
	client := &replication.Client{URL: res.Leader + path, Token: key}
	st, ferr := client.Fence(fctx, res.Epoch)
	code := OK
	switch {
	case ferr != nil:
		res.Error = ferr.Error()
		code = Unfenced
		fmt.Fprintf(stderr, "%s: the copy is promoted to epoch %d, but the old leader at %s was not told: %v; it is fenced when the first follower of epoch %d reaches it, or run promote again\n",
			prog, res.Epoch, res.Leader, ferr, res.Epoch)
	case st.Fenced < res.Epoch:
		// The old leader is already in this epoch or a newer one: a
		// promotion of its own, or of another copy.
		res.FencedBy = st.Fenced
		res.Error = fmt.Sprintf("the old leader is in epoch %d and fenced by epoch %d, not by %d", st.Epoch, st.Fenced, res.Epoch)
		code = Unfenced
		fmt.Fprintf(stderr, "%s: the copy is promoted to epoch %d, but %s\n", prog, res.Epoch, res.Error)
	default:
		res.Fenced, res.FencedBy = true, st.Fenced
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintln(stderr, prog+":", err)
		return Fail
	}
	return code
}

// Is reports whether dir holds File.
func Is(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, File))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	}
	return false, err
}

// write writes File durably: to a temporary file, synced, renamed into
// place, and the directory synced. A crash before the rename leaves the
// copy promoted but unmarked; promoting it again commits one more epoch,
// which is harmless.
func write(dir string, epoch uint64) error {
	final := filepath.Join(dir, File)
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("marking the copy promoted: %w", err)
	}
	_, err = f.WriteString(strconv.FormatUint(epoch, 10) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, final)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("marking the copy promoted: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("marking the copy promoted: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("marking the copy promoted: %w", err)
	}
	return nil
}

// Epoch reads the epoch File records, for messages and logs.
func Epoch(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, File))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

// OpenCopy opens the promoted copy in dir for a leader: it syncs every
// commit, as a leader's disk store does. The function returned closes the
// copy and lets go of the directory.
func OpenCopy(dir string) (storage.MVCC, func() error, error) {
	r, m, err := diskstore.OpenReplica(dir, diskstore.Options{})
	if err != nil {
		return nil, nil, err
	}
	return m, func() error {
		err := m.Close()
		if rerr := r.Close(); err == nil {
			err = rerr
		}
		return err
	}, nil
}

// CheckLayout refuses a data directory of a subcommand that keeps only a
// disk store (authz gateway, authz mcp) when it holds the wrong thing for
// the role: a follower needs a directory holding nothing or a copy that
// was not promoted, and a leader one holding nothing, its own disk store
// or a promoted copy. promoteCmd names the subcommand's promote command,
// such as "authz gateway promote".
func CheckLayout(dir string, follower bool, promoteCmd string) error {
	hasDisk, err := diskstore.Holds(dir)
	if err != nil {
		return err
	}
	hasReplica, err := diskstore.HoldsReplica(dir)
	if err != nil {
		return err
	}
	promoted := false
	if hasReplica {
		if promoted, err = Is(dir); err != nil {
			return err
		}
	}
	switch {
	case follower && hasDisk:
		return fmt.Errorf("%s holds a store of its own, not a follower's copy of its leader's store; a follower needs a directory of its own", dir)
	case follower && promoted:
		return fmt.Errorf("%s holds a follower's copy that was promoted (epoch %s); it leads now: start it without follow, or follow with a new directory", dir, Epoch(dir))
	case !follower && hasReplica && !promoted:
		return fmt.Errorf("%s holds a follower's copy of its leader's store; it is read with follow, promoted with %q, or use a new directory", dir, promoteCmd)
	}
	return nil
}

// Leader is a leader's disk store, opened by OpenLeader.
type Leader struct {
	// Disk is the store itself, which the replication server serves.
	Disk storage.MVCC
	// Fence guards it: the leader writes through Fence.Store().
	Fence *replication.Fence
	// Promoted is set when Disk is a follower's promoted copy.
	Promoted bool
	close    func() error
}

// OpenLeader opens a leader's disk store in dir, which CheckLayout has
// accepted for a leader: the promoted copy when dir holds one, otherwise
// a disk store of its own, created when dir holds none, which syncs every
// commit. It builds the fence the leader's writes go through.
func OpenLeader(dir string) (*Leader, error) {
	promoted, err := Is(dir)
	if err != nil {
		return nil, err
	}
	l := &Leader{Promoted: promoted}
	if promoted {
		l.Disk, l.close, err = OpenCopy(dir)
	} else {
		var d *diskstore.Store
		if d, err = diskstore.Open(dir, diskstore.Options{}); err == nil {
			l.Disk, l.close = d, d.Close
		}
	}
	if err != nil {
		return nil, err
	}
	if l.Fence, err = replication.NewFence(l.Disk); err != nil {
		l.close()
		return nil, err
	}
	return l, nil
}

// Close closes the store and lets go of the directory.
func (l *Leader) Close() error { return l.close() }
