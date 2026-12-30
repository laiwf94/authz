package mcp

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/promotion"
	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/pins"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The data directory. With data_dir (AUTHZ_MCP_DATA_DIR), the gateway
// keeps its tool and prompt pins and its approval requests in a disk store
// there (internal/platform/diskstore), in the default tenant's rows of
// storage.SpacePins and storage.SpaceApprovals, the layout package pins
// and package approval define, instead of state_dir's pins.json and
// approvals.wal. state_dir still holds static-keys.json.
//
// The first time a data directory is opened, a pins.json or approvals.wal
// left in state_dir is copied into it (pins.Store.CopyTo,
// approval.Store.CopyTo) and renamed with ".imported" added, so trusted
// definitions, quarantines, pending requests and unused grants carry over,
// and the old files are not read again. A copy into a store that already
// holds pins or requests writes nothing.
//
// With replication_keys (AUTHZ_MCP_REPLICATION_KEYS) as well, the gateway
// is a leader: it serves the disk store to followers at ReplicationPath on
// its agent listener (internal/platform/replication), to callers that
// present one of the keys as their bearer token.
//
// The disk store is opened with promotion.OpenLeader: the data directory
// holds the gateway's own store, or a follower's copy that "authz mcp
// promote" promoted (promote.go). Every write goes through the store's
// replication.Fence, so once a newer epoch has fenced the leader its
// writes fail, also after a restart.

// ReplicationPath is where a leader serves its replication stream and
// checkpoints, the path every leader of the platform uses.
const ReplicationPath = "/v1/replication"

// minReplicationKey is the shortest replication key accepted, as for
// authz gateway's.
const minReplicationKey = 16

// importedSuffix is added to a state_dir file once it is copied into the
// data directory.
const importedSuffix = ".imported"

// dataStore is the disk store under data_dir and the stores the gateway
// keeps in it.
type dataStore struct {
	// m is the disk store itself, which the replication server serves.
	m storage.MVCC
	// fence guards m: the stores write through fence.Store(), so once a
	// newer epoch promoted elsewhere fences this leader their writes
	// fail with replication.ErrFenced.
	fence     *replication.Fence
	leader    *promotion.Leader
	ts        *tenant.Store
	pins      *pins.Store
	approvals *approval.Store
}

// openDataStore opens the disk store under dir, registers the default
// tenant, moves state_dir's pin file and approval log into it when it has
// none of either, and opens the pins and approvals in it. acfg configures
// the approval store.
func openDataStore(dir, stateDir string, acfg approval.Config, log *slog.Logger) (*dataStore, error) {
	start := time.Now()
	if err := promotion.CheckLayout(dir, false, PromoteCommand); err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	leader, err := promotion.OpenLeader(dir)
	if err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	ds := &dataStore{m: leader.Disk, fence: leader.Fence, leader: leader}
	if err := ds.open(stateDir, acfg, log); err != nil {
		return nil, errors.Join(err, ds.close())
	}
	attrs := []any{"data_dir", dir, "revision", uint64(ds.m.Head()), "epoch", ds.fence.Epoch().Epoch}
	if leader.Promoted {
		attrs = append(attrs, "promoted_copy", true)
	}
	log.Info("pins and approvals on disk", append(attrs, "open_seconds", time.Since(start).Seconds(),
		"pins", len(ds.pins.List())+len(ds.pins.Prompts().List()), "approvals", len(ds.approvals.List()))...)
	if by, ok := ds.fence.Fenced(); ok {
		log.Warn("this leader was fenced by a newer epoch promoted elsewhere; it refuses agents and writes",
			"epoch", ds.fence.Epoch().Epoch, "fenced_by", by)
	}
	return ds, nil
}

func (ds *dataStore) open(stateDir string, acfg approval.Config, log *slog.Logger) error {
	ts, err := tenant.New(ds.fence.Store(), tenant.Options{Spaces: []storage.Space{storage.SpacePins, storage.SpaceApprovals}})
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	if _, err := ts.EnsureTenant(tenant.Default); err != nil {
		return fmt.Errorf("data directory: default tenant: %w", err)
	}
	ds.ts = ts
	scope := tenant.In(tenant.Default)
	if stateDir != "" {
		if err := importPins(ts, scope, filepath.Join(stateDir, "pins.json"), log); err != nil {
			return err
		}
		if err := importApprovals(ts, scope, filepath.Join(stateDir, "approvals.wal"), acfg, log); err != nil {
			return err
		}
	}
	if ds.pins, err = pins.OpenStorage(ts, scope, nil); err != nil {
		return err
	}
	if ds.approvals, err = approval.OpenStorage(ts, scope, acfg); err != nil {
		return err
	}
	return nil
}

// importPins copies the pin file at path, when there is one, into scope,
// then renames it.
func importPins(ts *tenant.Store, scope tenant.Scope, path string, log *slog.Logger) error {
	return importFile(path, log, "pins", func() (int, error) {
		src, err := pins.Open(path, nil)
		if err != nil {
			return 0, err
		}
		n, err := src.CopyTo(ts, scope)
		return n, errors.Join(err, src.Close())
	})
}

// importApprovals copies the approval log at path, when there is one,
// into scope, then renames it.
func importApprovals(ts *tenant.Store, scope tenant.Scope, path string, acfg approval.Config, log *slog.Logger) error {
	return importFile(path, log, "approvals", func() (int, error) {
		src, err := approval.Open(path, acfg)
		if err != nil {
			return 0, err
		}
		n, err := src.CopyTo(ts, scope)
		return n, errors.Join(err, src.Close())
	})
}

// importFile runs copyFile for the file at path when it exists, and renames
// the file once copyFile has made the data directory hold what it held. A
// failed copy leaves the file where it was, so the next start tries again.
func importFile(path string, log *slog.Logger, what string, copyFile func() (int, error)) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	n, err := copyFile()
	if err != nil {
		return fmt.Errorf("moving %s into the data directory: %w", path, err)
	}
	if err := os.Rename(path, path+importedSuffix); err != nil {
		return fmt.Errorf("moving %s into the data directory: %w", path, err)
	}
	if n == 0 {
		log.Warn("the data directory already held "+what+", so "+path+" was not copied; it is no longer read",
			"renamed_to", path+importedSuffix)
		return nil
	}
	log.Info("moved "+what+" from the state directory into the data directory", "from", path, "count", n,
		"renamed_to", path+importedSuffix)
	return nil
}

// close closes the stores and then the disk store.
func (ds *dataStore) close() error {
	var err error
	if ds.approvals != nil {
		err = ds.approvals.Close()
	}
	if ds.pins != nil {
		err = errors.Join(err, ds.pins.Close())
	}
	return errors.Join(err, ds.leader.Close())
}

// newReplicationServer serves m to followers presenting one of keys,
// guarded by the leader's fence: a fence request or a follower of a newer
// epoch fences it.
func newReplicationServer(m storage.MVCC, fence *replication.Fence, keys []string, log *slog.Logger) (*replication.Server, error) {
	return replication.NewServer(replication.ServerOptions{Source: m, Fence: fence, Tokens: keys, Logger: log.With("component", "replication")})
}
