package serve

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	pcfg "github.com/laiwf94/authz/internal/platform/config"
	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// Promotion: "authz serve promote" makes a stopped follower's copy on
// disk its leader's successor. It commits a new epoch to the copy
// (replication.Promote), writes PromotedFile beside the copy, and tells
// the old leader the epoch with a fence request, so the old leader
// refuses writes from then on. "authz serve" started on that data_dir
// without follow then leads from the copy, in place: the replica
// directory stays as it is, and the leader opens the copy CURRENT names.
// A leader on disk writes through a replication.Fence, so it refuses
// writes once a newer epoch has fenced it, also after a restart.

// PromotedFile, in a follower's data_dir, says its copy was promoted: a
// leader opens the copy, and a follower refuses the directory. It holds
// the epoch the promotion committed, for the operator; the copy's own
// history is what counts.
const PromotedFile = "PROMOTED"

// promoteFenceTimeout bounds the fence request to the old leader.
const promoteFenceTimeout = 10 * time.Second

// Exit codes of "authz serve promote".
const (
	promoteOK = 0
	// promoteFail: nothing was promoted.
	promoteFail  = 1
	promoteUsage = 2
	// promoteUnfenced: the copy was promoted, but the old leader could
	// not be told. It is fenced when the first follower of the new epoch
	// reaches it; running promote again retries the fence request.
	promoteUnfenced = 3
)

const promoteUsageText = `usage: authz serve promote [-config file] [-leader url]

Promotes a stopped follower's copy of its leader's store, kept on disk in
data_dir, and fences the old leader.

Stop the follower first ("authz serve" with follow), then run promote with
the same configuration: the serve section of -config (default
$AUTHZ_CONFIG), or the GRANTD_ variables. It needs follow, storage "disk",
data_dir and replication_keys. Promote commits a new epoch to the copy and
writes data_dir/PROMOTED, then sends the epoch to the old leader at follow
(or -leader) with the first replication key. From then on the old leader
refuses writes (503 "fenced"), streams and checkpoints, also after a
restart, and its /readyz answers 503 with status "fenced".

Then start "authz serve" on the same data_dir without follow: it leads
from the promoted copy. Point the other followers' follow at it; one that
took writes from the old leader after the promotion replaces its copy with
a checkpoint. Run promote again to repeat the fence request: a promoted
copy is not promoted twice.

It prints the epoch as JSON on standard output. The exit code is 0 when the
copy is promoted and the old leader fenced, 1 when nothing was promoted, 2
for a usage error, and 3 when the copy is promoted but the old leader could
not be told: it is fenced when the first follower of the new epoch reaches
it, or by running promote again.

  -config file  the follower's platform configuration file
  -leader url   the old leader's base URL, instead of follow
`

// promoteResult is what promote prints.
type promoteResult struct {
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

// promoteCmd is "authz serve promote".
func promoteCmd(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), promoteUsageText) }
	file := fs.String("config", "", "the follower's platform configuration file (default $AUTHZ_CONFIG)")
	leader := fs.String("leader", "", "the old leader's base URL (default: follow)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return promoteOK
		}
		return promoteUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "authz serve promote: unexpected argument %q\n", fs.Arg(0))
		return promoteUsage
	}
	if *file == "" {
		*file = getenv(ConfigEnv)
	}
	cfg, err := promoteConfig(*file, getenv)
	if err != nil {
		fmt.Fprintln(stderr, "authz serve promote:", err)
		return promoteUsage
	}
	if *leader != "" {
		if err := checkLeaderURL(*leader); err != nil {
			fmt.Fprintln(stderr, "authz serve promote: -leader:", err)
			return promoteUsage
		}
		cfg.follow = *leader
	}
	if err := checkPromote(cfg); err != nil {
		fmt.Fprintln(stderr, "authz serve promote:", err)
		return promoteUsage
	}
	res, err := promote(cfg.dataDir)
	if err != nil {
		fmt.Fprintln(stderr, "authz serve promote:", err)
		return promoteFail
	}
	res.Leader = leaderURL(cfg.follow)
	fctx, cancel := context.WithTimeout(ctx, promoteFenceTimeout)
	defer cancel()
	client := &replication.Client{URL: res.Leader + ReplicationPath, Token: cfg.replKeys[0]}
	st, ferr := client.Fence(fctx, res.Epoch)
	code := promoteOK
	switch {
	case ferr != nil:
		res.Error = ferr.Error()
		code = promoteUnfenced
		fmt.Fprintf(stderr, "authz serve promote: the copy is promoted to epoch %d, but the old leader at %s was not told: %v; it is fenced when the first follower of epoch %d reaches it, or run promote again\n",
			res.Epoch, res.Leader, ferr, res.Epoch)
	case st.Fenced < res.Epoch:
		// The old leader is already in this epoch or a newer one: a
		// promotion of its own, or of another copy.
		res.FencedBy = st.Fenced
		res.Error = fmt.Sprintf("the old leader is in epoch %d and fenced by epoch %d, not by %d", st.Epoch, st.Fenced, res.Epoch)
		code = promoteUnfenced
		fmt.Fprintf(stderr, "authz serve promote: the copy is promoted to epoch %d, but %s\n", res.Epoch, res.Error)
	default:
		res.Fenced, res.FencedBy = true, st.Fenced
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintln(stderr, "authz serve promote:", err)
		return promoteFail
	}
	return code
}

// promoteConfig loads the follower's configuration: the serve section of
// the file at path, or the GRANTD_ variables when path is empty.
func promoteConfig(path string, getenv func(string) string) (config, error) {
	if path == "" {
		return loadConfig(getenv)
	}
	sc := Schema()
	c, err := sc.Load(path, sc.Environ(getenv))
	if err != nil {
		return config{}, err
	}
	if err := validateFile(c); err != nil {
		return config{}, err
	}
	return settingsConfig(pcfg.Get[Settings](c, SectionName))
}

// checkPromote applies promote's rules to a follower's configuration.
func checkPromote(cfg config) error {
	switch {
	case cfg.follow == "":
		return errors.New("follow is not set: promote runs with the stopped follower's configuration, which names its leader (or give -leader)")
	case cfg.storage != StorageDisk || cfg.dataDir == "":
		return fmt.Errorf("only a follower that keeps its copy on disk can be promoted: it needs storage %q and data_dir", StorageDisk)
	case len(cfg.replKeys) == 0:
		return errors.New("replication_keys is not set: the fence request presents the first key to the old leader")
	}
	return nil
}

// promote promotes the follower's copy in dir, or reads the epoch of one
// promoted before. The replica's lock is held throughout, so it fails
// while the follower runs.
func promote(dir string) (promoteResult, error) {
	res := promoteResult{DataDir: dir}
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
	already, err := isPromoted(dir)
	if err != nil {
		return res, err
	}
	var e replication.EpochStart
	if already {
		e, err = replication.StoreEpoch(m)
		if err == nil && e.Epoch == 0 {
			err = fmt.Errorf("%s says the copy was promoted, but the copy holds no epoch", filepath.Join(dir, PromotedFile))
		}
	} else if e, err = replication.Promote(m); err == nil {
		err = writePromoted(dir, e.Epoch)
	}
	if err != nil {
		return res, err
	}
	res.Epoch, res.Base, res.Already = e.Epoch, uint64(e.Base), already
	return res, nil
}

// isPromoted reports whether dir holds PromotedFile.
func isPromoted(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, PromotedFile))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	}
	return false, err
}

// writePromoted writes PromotedFile durably: to a temporary file, synced,
// renamed into place, and the directory synced. A crash before the rename
// leaves the copy promoted but unmarked; promoting it again commits one
// more epoch, which is harmless.
func writePromoted(dir string, epoch uint64) error {
	final := filepath.Join(dir, PromotedFile)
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

// promotedEpoch reads the epoch PromotedFile records, for the log.
func promotedEpoch(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, PromotedFile))
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

// openPromoted opens the promoted copy in dir for a leader: it syncs every
// commit, as a leader's disk store does. The function returned closes the
// copy and lets go of the directory.
func openPromoted(dir string) (storage.MVCC, func() error, error) {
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
