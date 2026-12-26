// Package argmac keys the argument digests of the agents audit log.
//
// A tool call's or prompt's arguments are never written to the audit log.
// The record carries args_hmac instead: an HMAC-SHA256 of the canonical
// encoding of the arguments (jsonrpc.Canonical) under the audit key, so that
// records with the same arguments can be found without the log holding the
// values. When the key is named, the record also carries args_key, the
// key's id, so that a log written across a rotation of the key says which
// key each digest is under.
//
// A Ring holds the key the gateway writes with and the keys it replaced.
// Only the current key ever digests; the previous ones are kept so that
// digests written under them can still be checked.
package argmac

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// KeyBytes is the size of an audit argument key.
const KeyBytes = 32

// MaxIDLen is the longest key id.
const MaxIDLen = 64

// MaxPrevious is the most previous keys a ring keeps.
const MaxPrevious = 16

// Key is one audit argument key. An empty ID is the unnamed key of a
// gateway that writes no args_key.
type Key struct {
	ID     string
	Secret []byte
}

// CheckID reports whether id can name a key: 1 to 64 characters from
// letters, digits, '.', '_' and '-', starting with a letter or digit.
func CheckID(id string) error {
	if id == "" {
		return errors.New("key id is empty")
	}
	if len(id) > MaxIDLen {
		return fmt.Errorf("key id is longer than %d characters", MaxIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return fmt.Errorf("key id %q may hold only letters, digits, '.', '_' and '-', and must start with a letter or digit", id)
		}
	}
	return nil
}

// ParseKey reads a key of 64 hex characters.
func ParseKey(s string) ([]byte, error) {
	k, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != KeyBytes {
		return nil, errors.New("must be 64 hex characters")
	}
	return k, nil
}

// ParseKeys reads a list of named keys, "id:hex" separated by commas or
// newlines, as a secret file holds them. Blank entries are skipped. It
// does not check the list as a whole; NewRing does.
func ParseKeys(s string) ([]Key, error) {
	var out []Key
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		id, hx, ok := strings.Cut(f, ":")
		if !ok {
			return nil, errors.New(`each entry must be "id:key"`)
		}
		id = strings.TrimSpace(id)
		if err := CheckID(id); err != nil {
			return nil, err
		}
		k, err := ParseKey(hx)
		if err != nil {
			return nil, fmt.Errorf("key %q %v", id, err)
		}
		out = append(out, Key{ID: id, Secret: k})
	}
	return out, nil
}

// Ring is the current key and the keys it replaced.
type Ring struct {
	cur  Key
	prev []Key
}

// NewRing checks a current key and its previous keys. The current key may
// be unnamed; previous keys must be named, with distinct ids, none the
// current key's id and none the current key's secret under another name
// (a key that is still in use was not replaced).
func NewRing(cur Key, prev []Key) (*Ring, error) {
	if len(cur.Secret) != KeyBytes {
		return nil, fmt.Errorf("the current key must be %d bytes", KeyBytes)
	}
	if cur.ID != "" {
		if err := CheckID(cur.ID); err != nil {
			return nil, err
		}
	}
	if len(prev) > MaxPrevious {
		return nil, fmt.Errorf("more than %d previous keys", MaxPrevious)
	}
	seen := map[string]bool{cur.ID: true}
	for _, k := range prev {
		if err := CheckID(k.ID); err != nil {
			return nil, fmt.Errorf("previous %v", err)
		}
		if len(k.Secret) != KeyBytes {
			return nil, fmt.Errorf("previous key %q must be %d bytes", k.ID, KeyBytes)
		}
		if seen[k.ID] {
			if k.ID == cur.ID {
				return nil, fmt.Errorf("previous key %q has the current key's id", k.ID)
			}
			return nil, fmt.Errorf("key id %q is given twice", k.ID)
		}
		seen[k.ID] = true
		if hmac.Equal(k.Secret, cur.Secret) {
			return nil, fmt.Errorf("previous key %q is the current key", k.ID)
		}
	}
	r := &Ring{cur: Key{ID: cur.ID, Secret: append([]byte(nil), cur.Secret...)}}
	for _, k := range prev {
		r.prev = append(r.prev, Key{ID: k.ID, Secret: append([]byte(nil), k.Secret...)})
	}
	return r, nil
}

// CurrentID is the id the ring writes as args_key; empty for an unnamed
// key.
func (r *Ring) CurrentID() string { return r.cur.ID }

// IDs lists the ids of the ring's keys, the current one first; an unnamed
// current key is listed as "".
func (r *Ring) IDs() []string {
	out := []string{r.cur.ID}
	for _, k := range r.prev {
		out = append(out, k.ID)
	}
	return out
}

// Sum is the args_hmac of canonical arguments under the current key, in
// hex.
func (r *Ring) Sum(canon []byte) string { return Sum(r.cur.Secret, canon) }

// Sum is the args_hmac of canonical arguments under key, in hex.
func Sum(key, canon []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write(canon)
	return hex.EncodeToString(m.Sum(nil))
}

// Check is what Verify found for one record.
type Check int

const (
	// Mismatch: the record's digest is not of these arguments under any key
	// the record could be under.
	Mismatch Check = iota
	// Match: the digest is of these arguments under the key Verify names.
	Match
	// UnknownKey: the record names a key the ring does not hold, so its
	// digest cannot be checked.
	UnknownKey
)

// Verify checks a record's args_hmac (mac, hex) against canonical
// arguments. A record that names its key (id) is checked under that key
// only. A record without args_key was written before keys were named, or
// by a gateway with an unnamed key, so it is checked under every key of
// the ring. It returns the id of the key that matched.
func (r *Ring) Verify(id, mac string, canon []byte) (Check, string) {
	return r.Matcher(canon).Check(id, mac)
}

// Matcher checks many records against one set of arguments, digesting
// them once under each key of the ring.
type Matcher struct {
	ids  []string // the ring's ids, the current one first
	sums [][]byte
}

// Matcher digests canonical arguments under every key of the ring.
func (r *Ring) Matcher(canon []byte) *Matcher {
	m := &Matcher{ids: r.IDs()}
	for _, k := range append([]Key{r.cur}, r.prev...) {
		h := hmac.New(sha256.New, k.Secret)
		h.Write(canon)
		m.sums = append(m.sums, h.Sum(nil))
	}
	return m
}

// Check is Ring.Verify for the matcher's arguments.
func (m *Matcher) Check(id, mac string) (Check, string) {
	want, err := hex.DecodeString(mac)
	if err != nil || len(want) != sha256.Size {
		return Mismatch, ""
	}
	if id != "" {
		for i, kid := range m.ids {
			if kid == id {
				if hmac.Equal(m.sums[i], want) {
					return Match, id
				}
				return Mismatch, ""
			}
		}
		return UnknownKey, ""
	}
	for i, sum := range m.sums {
		if hmac.Equal(sum, want) {
			return Match, m.ids[i]
		}
	}
	return Mismatch, ""
}
