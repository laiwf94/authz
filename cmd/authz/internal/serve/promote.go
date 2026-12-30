package serve

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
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
// leader opens the copy, and a follower refuses the directory.
const PromotedFile = promotion.File

// Exit codes of "authz serve promote".
const (
	promoteOK       = promotion.OK
	promoteFail     = promotion.Fail
	promoteUsage    = promotion.Usage
	promoteUnfenced = promotion.Unfenced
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
	res, err := promotion.Promote(cfg.dataDir)
	if err != nil {
		fmt.Fprintln(stderr, "authz serve promote:", err)
		return promoteFail
	}
	return promotion.Finish(ctx, "authz serve promote", res, leaderURL(cfg.follow), ReplicationPath, cfg.replKeys[0], stdout, stderr)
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
