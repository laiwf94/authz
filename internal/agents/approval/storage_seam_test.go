package approval

import (
	"os"
	"sync"

	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
)

// storageEnv, set to "memstore", makes New and Open in this test binary
// keep their requests in a memory store instead of memory and the log:
// New gets a fresh one, and Open the one kept for its path, so a restart
// finds what the store before it wrote. TestOnStorage sets it for the
// child run it starts.
const storageEnv = "AUTHZ_APPROVAL_TEST_STORAGE"

var _ = useTestStorage(os.Getenv(storageEnv))

func useTestStorage(kind string) bool {
	if kind != "memstore" {
		return false
	}
	var mu sync.Mutex
	byPath := map[string]*memstore.Store{}
	testStorage = func(path string) (storage.MVCC, error) {
		if path == "" {
			return memstore.New(), nil
		}
		mu.Lock()
		defer mu.Unlock()
		m, ok := byPath[path]
		if !ok {
			m = memstore.New()
			byPath[path] = m
		}
		return kept{m}, nil
	}
	return true
}

// kept is a memory store that outlives the store using it, as a file does.
type kept struct{ *memstore.Store }

func (kept) Close() error { return nil }
