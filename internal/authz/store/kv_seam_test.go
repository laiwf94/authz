package store

import (
	"os"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// storageEnv names the MVCC every Open in this test binary uses instead of
// the in-memory index: "memstore" (a disk store when the test gives a
// directory, so restarts keep their state) or "diskstore". TestOnStorage
// sets it for the child runs it starts.
const storageEnv = "AUTHZ_STORE_TEST_STORAGE"

var _ = useTestStorage(os.Getenv(storageEnv))

func useTestStorage(kind string) bool {
	switch kind {
	case "memstore":
		testStorage = func(dir string) (storage.MVCC, error) {
			if dir == "" {
				return memstore.New(), nil
			}
			return diskstore.Open(dir, diskstore.Options{})
		}
	case "diskstore":
		testStorage = func(dir string) (storage.MVCC, error) {
			tmp := ""
			if dir == "" {
				d, err := os.MkdirTemp("", "authz-store-*")
				if err != nil {
					return nil, err
				}
				dir, tmp = d, d
			}
			m, err := diskstore.Open(dir, smallDisk)
			if err != nil || tmp == "" {
				return m, err
			}
			return tempDisk{m, tmp}, nil
		}
	}
	return testStorage != nil
}

// smallDisk makes a disk store flush and compact after a few kilobytes, so
// short tests read through segments and levels, not only the memtable.
var smallDisk = diskstore.Options{MemtableSize: 64 << 10, L0Trigger: 2, L0Stop: 8, TargetFileSize: 32 << 10, BaseLevelSize: 128 << 10}

// tempDisk is a disk store in a directory of its own, removed on Close.
type tempDisk struct {
	*diskstore.Store
	dir string
}

func (d tempDisk) Close() error {
	err := d.Store.Close()
	os.RemoveAll(d.dir)
	return err
}
