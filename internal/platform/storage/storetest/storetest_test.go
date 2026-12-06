package storetest_test

import (
	"testing"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/storetest"
)

// durable is a memory store that survives Close by handing its contents to
// the next Open of the same directory, so the suite's reopen test runs here
// too: a store the suite calls durable must keep everything it committed.
type durable struct {
	*memstore.Store
	dir  string
	keep map[string]*memstore.Store
}

func (d durable) Close() error {
	d.keep[d.dir] = d.Store
	return nil
}

func TestSuiteOnMemory(t *testing.T) {
	storetest.Run(t, storetest.Factory{
		Open: func(testing.TB, string) storage.MVCC { return memstore.New() },
	})
}

func TestReopenSuite(t *testing.T) {
	keep := map[string]*memstore.Store{}
	f := storetest.Factory{
		Open: func(_ testing.TB, dir string) storage.MVCC {
			if s, ok := keep[dir]; ok {
				delete(keep, dir)
				return durable{s, dir, keep}
			}
			return durable{memstore.New(), dir, keep}
		},
		Durable: true,
	}
	t.Run("Reopen", func(t *testing.T) {
		// Only the reopen test: a durable wrapper's Close does not close.
		storetest.RunReopen(t, f)
	})
}

func TestSuiteKV(t *testing.T) {
	storetest.RunKV(t, func(testing.TB, string) storage.KV { return storage.Head(memstore.New()) })
}
