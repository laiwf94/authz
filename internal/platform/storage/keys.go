package storage

import (
	"encoding/binary"
	"fmt"
)

// Space is a key space: the first byte of every key a track writes, so the
// tracks share one store without their keys meeting. Values are part of
// the on-disk format and never change meaning.
type Space byte

const (
	// SpaceMeta holds a store's own records (format version, settings).
	SpaceMeta Space = 0x01
	// SpaceTenants holds the tenant and organization registry
	// (internal/platform/tenant).
	SpaceTenants Space = 0x02
	// SpaceEvents holds event subscriptions and their delivery queues
	// (internal/platform/events).
	SpaceEvents Space = 0x03
	// SpaceIdempotency holds idempotency records: which revision a
	// retried write's key committed (see Idempotent).
	SpaceIdempotency Space = 0x04

	// SpaceRelationships holds authz relationships.
	SpaceRelationships Space = 0x10
	// SpaceSchemas holds authz schemas.
	SpaceSchemas Space = 0x11

	// SpaceSessions holds authn sign-in sessions.
	SpaceSessions Space = 0x20
	// SpaceDirectory holds the authn user and group directory.
	SpaceDirectory Space = 0x21
	// SpaceConfig holds each tenant's own authn configuration objects:
	// its identity providers and apps (internal/authn/tenantconfig).
	SpaceConfig Space = 0x22
	// SpaceMembers holds organizations' members and invitations
	// (internal/authn/orgs).
	SpaceMembers Space = 0x23

	// SpaceApprovals holds agents' tool-call approvals.
	SpaceApprovals Space = 0x30
	// SpacePins holds agents' pinned tool and prompt definitions.
	SpacePins Space = 0x31
	// SpaceAudit holds the agents audit index.
	SpaceAudit Space = 0x32
)

var spaceNames = map[Space]string{
	SpaceMeta:          "meta",
	SpaceTenants:       "tenants",
	SpaceEvents:        "events",
	SpaceIdempotency:   "idempotency",
	SpaceRelationships: "relationships",
	SpaceSchemas:       "schemas",
	SpaceSessions:      "sessions",
	SpaceDirectory:     "directory",
	SpaceConfig:        "config",
	SpaceMembers:       "members",
	SpaceApprovals:     "approvals",
	SpacePins:          "pins",
	SpaceAudit:         "audit",
}

func (s Space) String() string {
	if n, ok := spaceNames[s]; ok {
		return n
	}
	return fmt.Sprintf("Space(0x%02x)", byte(s))
}

// Key encodes parts as a tuple key in the space (see AppendString).
func (s Space) Key(parts ...string) []byte {
	n := 1
	for _, p := range parts {
		n += len(p) + 2
	}
	k := make([]byte, 1, n)
	k[0] = byte(s)
	for _, p := range parts {
		k = AppendString(k, p)
	}
	return k
}

// Range is every key in the space, or with parts every key whose tuple
// starts with them.
func (s Space) Range(parts ...string) Range {
	k := s.Key(parts...)
	return Range{Start: k, End: PrefixEnd(k)}
}

// Tuple keys. AppendString and AppendUint64 encode a sequence of strings
// and integers so that byte order of the keys is the order of the tuples,
// element by element: a scan over a prefix of the elements visits every
// key that shares them, in order. A string is its bytes with each 0x00
// written as 0x00 0xff, then the terminator 0x00 0x01, so a string sorts
// before every longer string it is a prefix of. An integer is eight bytes,
// big-endian.

// AppendString appends s's tuple encoding to dst.
func AppendString(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		dst = append(dst, s[i])
		if s[i] == 0 {
			dst = append(dst, 0xff)
		}
	}
	return append(dst, 0x00, 0x01)
}

// AppendUint64 appends v's tuple encoding to dst.
func AppendUint64(dst []byte, v uint64) []byte {
	return binary.BigEndian.AppendUint64(dst, v)
}

// ReadString decodes a string from the front of b and returns the rest.
func ReadString(b []byte) (string, []byte, error) {
	var out []byte
	for i := 0; i < len(b); i++ {
		if b[i] != 0 {
			continue
		}
		if i+1 >= len(b) {
			break
		}
		switch b[i+1] {
		case 0x01:
			if out == nil {
				return string(b[:i]), b[i+2:], nil
			}
			out = append(out, b[:i]...)
			return string(out), b[i+2:], nil
		case 0xff:
			out = append(out, b[:i+1]...)
			b = b[i+2:]
			i = -1
		default:
			return "", nil, fmt.Errorf("%w: bad escape 0x00 0x%02x in tuple string", ErrInvalid, b[i+1])
		}
	}
	return "", nil, fmt.Errorf("%w: unterminated tuple string", ErrInvalid)
}

// ReadUint64 decodes an integer from the front of b and returns the rest.
func ReadUint64(b []byte) (uint64, []byte, error) {
	if len(b) < 8 {
		return 0, nil, fmt.Errorf("%w: tuple integer needs 8 bytes, have %d", ErrInvalid, len(b))
	}
	return binary.BigEndian.Uint64(b), b[8:], nil
}

// SplitKey decodes a key written by Space.Key into its space and parts.
func SplitKey(k []byte) (Space, []string, error) {
	if len(k) == 0 {
		return 0, nil, fmt.Errorf("%w: empty key", ErrInvalid)
	}
	sp, rest := Space(k[0]), k[1:]
	var parts []string
	for len(rest) > 0 {
		s, r, err := ReadString(rest)
		if err != nil {
			return 0, nil, err
		}
		parts = append(parts, s)
		rest = r
	}
	return sp, parts, nil
}
