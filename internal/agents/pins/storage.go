package pins

import (
	"bytes"
	"fmt"
	"time"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Pins in a storage.MVCC. This layout is part of the on-disk format.
//
// Each pin is one key in storage.SpacePins, the tuple (kind, name) with a
// tool's kind empty, whose value is the pin as one pin log record holds it:
// compact JSON without HTML escaping, so each definition is stored as the
// exact bytes its hash covers. Every change to a pin is one commit of its
// key, as durable as the MVCC makes a commit (a disk store fsyncs it unless
// told otherwise). A commit that fails writes nothing; a pin whose change
// memory kept anyway (a quarantine) is written again by the next commit,
// as the pin log's resync does. Pins are never deleted. The store never compacts the
// MVCC: whoever owns it does, since other key spaces may share it.

// pinKey is the key of the pin for kind and name.
func pinKey(k key) []byte { return storage.SpacePins.Key(string(k.kind), k.name) }

// testStorage, when set by a test, gives Open an MVCC in place of memory
// and the pin log at path, owned by the store, so the package's tests run
// on storage as well.
var testStorage func(path string) (storage.MVCC, error)

// OpenStorage returns a store kept in m's pins key space, loading the pins
// already there. The store must be the only writer of the pins key space
// and does not close m.
func OpenStorage(m storage.MVCC, now func() time.Time) (*Store, error) {
	return openStorage(m, now, false)
}

func openStorage(m storage.MVCC, now func() time.Time, own bool) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	s := &Store{pins: map[key]*Pin{}, now: now, kv: m, ownKV: own, unsaved: map[key]struct{}{}}
	if err := s.load(); err != nil {
		if own {
			m.Close()
		}
		return nil, err
	}
	return s, nil
}

// load reads every pin in the key space at the head.
func (s *Store) load() error {
	r, err := s.kv.Snapshot(s.kv.Head())
	if err != nil {
		return fmt.Errorf("pins: %w", err)
	}
	var bad error
	err = r.Scan(storage.SpacePins.Range(), func(it storage.Item) bool {
		p, err := decodePin(it.Key, it.Value)
		if err != nil {
			bad = fmt.Errorf("pins: the pins key space is damaged: %w", err)
			return false
		}
		s.pins[keyOf(&p)] = &p
		return true
	})
	if bad != nil {
		return bad
	}
	if err != nil {
		return fmt.Errorf("pins: %w", err)
	}
	return nil
}

// decodePin reads one stored pin and checks it against its key.
func decodePin(k, value []byte) (Pin, error) {
	p, err := codec{}.Unmarshal(value)
	if err != nil {
		return Pin{}, fmt.Errorf("key %q: %w", k, err)
	}
	if err := valid(p); err != nil {
		return Pin{}, fmt.Errorf("key %q: %w", k, err)
	}
	if !p.Kind.valid() {
		return Pin{}, fmt.Errorf("key %q: an entry has an unknown kind %q", k, p.Kind)
	}
	if !bytes.Equal(k, pinKey(keyOf(&p))) {
		return Pin{}, fmt.Errorf("key %q holds the %s %q", k, p.Kind, p.Tool)
	}
	return p, nil
}

// commitLocked makes p, the new state of one pin, durable, with every pin
// an earlier failed commit left unsaved. When it fails, p's key joins
// those: whatever memory then holds for it is written next time.
func (s *Store) commitLocked(p *Pin) error {
	k := keyOf(p)
	s.unsaved[k] = struct{}{}
	var b storage.Batch
	for k := range s.unsaved {
		cur, ok := s.pins[k]
		if k == keyOf(p) {
			cur, ok = p, true
		}
		if !ok {
			continue // a new pin whose first write failed is forgotten
		}
		v, err := codec{}.Marshal(*cur)
		if err != nil {
			return fmt.Errorf("pins: %w", err)
		}
		b.Put(pinKey(k), v)
	}
	if _, err := s.kv.Commit(&b); err != nil {
		return fmt.Errorf("pins: %w", err)
	}
	clear(s.unsaved)
	return nil
}
