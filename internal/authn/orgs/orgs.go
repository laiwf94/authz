// Package orgs keeps the members of organizations and the invitations
// that make people members, in the platform store, scoped by tenant and
// organization (internal/platform/tenant).
//
// A member is a user of one of the tenant's identity providers, named by
// the provider's ID and the subject it asserts, with the roles they hold
// in the organization. Roles are names the organization's access rules
// and apps give meaning to; the package only stores them.
//
// An invitation offers membership with a set of roles, to anyone holding
// its link or, when it names an email address, only to a user whose
// provider asserts that address. Its link carries a token sealed with the
// gateway's key ring (internal/platform/seal), which authenticates the
// tenant, organization and invitation it names and its expiry; the token
// also carries a random secret whose SHA-256 the invitation keeps, so a
// token can be accepted only while its invitation is stored, pending and
// unexpired, and only by someone who was given the link, not by one who
// can read the store. Accepting is single use: the invitation is marked
// accepted in the same commit that adds the member, so two acceptances of
// one link cannot both succeed. A token is refused once the keys that
// sealed it are rotated out, once its invitation is revoked, accepted or
// past its expiry, and once its organization is deleted (which deletes
// the invitation with every other row of the organization).
//
// Keys, in storage.SpaceMembers under the organization's scope:
//
//	"member" provider subject -> Member as JSON
//	"invite" id               -> Invitation and its secret's hash, as JSON
package orgs

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Limits on what is stored.
const (
	// MaxRoles is the most roles a member or an invitation holds.
	MaxRoles = 32
	// MaxRoleLen is the longest role name.
	MaxRoleLen = 64
	// MaxUserLen is the longest provider ID or subject.
	MaxUserLen = 255
	// MaxEmailLen is the longest email address.
	MaxEmailLen = 320
	// MaxInvitedByLen is the longest note of who made an invitation.
	MaxInvitedByLen = 255
	// DefaultInviteTTL is how long an invitation is valid when its
	// options give no TTL.
	DefaultInviteTTL = 7 * 24 * time.Hour
	// MaxInviteTTL is the longest an invitation may be valid.
	MaxInviteTTL = 30 * 24 * time.Hour
	// MaxPrune is the most invitations one Prune deletes.
	MaxPrune = 1000
)

const (
	kindMember    = "member"
	kindInvite    = "invite"
	purposeInvite = "org_invitation"
	secretSize    = 32
	idSize        = 16
)

// Errors returned by the package, wrapped with detail. Errors of the
// tenant registry (tenant.ErrNotFound and tenant.ErrDisabled for a missing
// or disabled tenant or organization) are returned as they are.
var (
	// ErrInvalid is a malformed scope, user, role, email or option.
	ErrInvalid = errors.New("orgs: invalid argument")
	// ErrNotFound is a member or invitation that does not exist.
	ErrNotFound = errors.New("orgs: not found")
	// ErrInvalidToken is an invitation link that does not open, or names
	// an invitation that is not stored with its secret: tampered with,
	// sealed by keys no longer held, or of a deleted organization. One
	// error for all of these gives a holder nothing to tell apart.
	ErrInvalidToken = errors.New("orgs: invalid invitation link")
	// ErrExpired is an invitation past its expiry.
	ErrExpired = errors.New("orgs: invitation expired")
	// ErrAccepted is an invitation that was already accepted.
	ErrAccepted = errors.New("orgs: invitation already accepted")
	// ErrRevoked is an invitation that was revoked.
	ErrRevoked = errors.New("orgs: invitation revoked")
	// ErrWrongUser is an invitation for an email address the accepting
	// user's sign-in does not assert.
	ErrWrongUser = errors.New("orgs: invitation is for another email address")
)

// User is who signs in: a provider's ID, the subject it asserts and the
// email address it asserts, if any.
type User struct {
	Provider string `json:"provider"`
	Subject  string `json:"sub"`
	Email    string `json:"email,omitempty"`
}

// Member is a user's membership of an organization.
type Member struct {
	Provider string   `json:"provider"`
	Subject  string   `json:"sub"`
	Email    string   `json:"email,omitempty"`
	Roles    []string `json:"roles,omitempty"`
	// Added is when the user first became a member.
	Added time.Time `json:"added"`
	// Invitation is the ID of the invitation the user joined with, if
	// they joined with one.
	Invitation string `json:"invitation,omitempty"`
}

// HasRole reports whether the member holds role.
func (m Member) HasRole(role string) bool {
	_, ok := slices.BinarySearch(m.Roles, role)
	return ok
}

// States of an invitation.
const (
	StatePending  = "pending"
	StateAccepted = "accepted"
	StateRevoked  = "revoked"
	StateExpired  = "expired"
)

// Invitation is an offer of membership.
type Invitation struct {
	ID string `json:"id"`
	// Email, when set, is the only address that can accept, in lower
	// case.
	Email     string    `json:"email,omitempty"`
	Roles     []string  `json:"roles,omitempty"`
	InvitedBy string    `json:"invited_by,omitempty"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	// Accepted and AcceptedBy say when and by whom an accepted
	// invitation was accepted.
	Accepted   time.Time `json:"accepted,omitzero"`
	AcceptedBy User      `json:"accepted_by,omitzero"`
	// Revoked says when a revoked invitation was revoked.
	Revoked time.Time `json:"revoked,omitzero"`
}

// State is the invitation's state at now: accepted and revoked are final;
// a pending invitation past its expiry is expired.
func (in Invitation) State(now time.Time) string {
	switch {
	case !in.Accepted.IsZero():
		return StateAccepted
	case !in.Revoked.IsZero():
		return StateRevoked
	case !now.Before(in.Expires):
		return StateExpired
	}
	return StatePending
}

// settled is when an invitation that is no longer pending at now stopped
// being pending, and false for one that is pending.
func (in Invitation) settled(now time.Time) (time.Time, bool) {
	switch in.State(now) {
	case StateAccepted:
		return in.Accepted, true
	case StateRevoked:
		return in.Revoked, true
	case StateExpired:
		return in.Expires, true
	}
	return time.Time{}, false
}

// record is a stored invitation.
type record struct {
	Invitation
	SecretHash []byte `json:"secret_hash"`
}

// token is what an invitation link seals.
type token struct {
	Tenant  string `json:"t"`
	Org     string `json:"o"`
	ID      string `json:"i"`
	Secret  []byte `json:"s"`
	Expires int64  `json:"e"`
}

// InviteOptions say what an invitation offers.
type InviteOptions struct {
	// Email, when set, limits acceptance to a user whose provider
	// asserts this address, compared case-insensitively.
	Email string
	// Roles are given to the user who accepts, in addition to any they
	// already hold.
	Roles []string
	// TTL is how long the invitation is valid: zero is
	// DefaultInviteTTL, and more than MaxInviteTTL is refused.
	TTL time.Duration
	// InvitedBy notes who made the invitation, for the record.
	InvitedBy string
}

// Options configures a Store.
type Options struct {
	// Clock stamps members and invitations and judges expiry. Nil is the
	// wall clock.
	Clock clock.Clock
	// Random is the source of invitation IDs and secrets. Nil is
	// crypto/rand.
	Random io.Reader
}

// Store keeps organizations' members and invitations in a tenant.Store,
// which must scope storage.SpaceMembers. It is safe for concurrent use.
type Store struct {
	ts   *tenant.Store
	keys *seal.Keyring
	clk  clock.Clock
	rand io.Reader
}

// New returns a Store over ts that seals invitation links with keys.
func New(ts *tenant.Store, keys *seal.Keyring, o Options) (*Store, error) {
	if ts == nil {
		return nil, fmt.Errorf("%w: nil tenant store", ErrInvalid)
	}
	if keys == nil {
		return nil, fmt.Errorf("%w: nil key ring", ErrInvalid)
	}
	// A store that does not scope the space refuses every transaction on
	// it; find that out now rather than at the first request.
	if err := ts.View(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
		_, _, err := tx.Get(storage.SpaceMembers, kindMember)
		return err
	}); err != nil && !errors.Is(err, tenant.ErrNotFound) {
		return nil, fmt.Errorf("orgs: %w", err)
	}
	s := &Store{ts: ts, keys: keys, clk: clock.Or(o.Clock), rand: o.Random}
	if s.rand == nil {
		s.rand = rand.Reader
	}
	return s, nil
}

// orgScope checks that sc is an organization's scope.
func orgScope(sc tenant.Scope) error {
	if err := sc.Validate(); err != nil {
		return err
	}
	if !sc.IsOrg() {
		return fmt.Errorf("%w: scope %s is a tenant, not an organization", ErrInvalid, sc)
	}
	return nil
}

func validText(what, s string, max int) error {
	if s == "" {
		return fmt.Errorf("%w: empty %s", ErrInvalid, what)
	}
	if len(s) > max {
		return fmt.Errorf("%w: %s of %d bytes exceeds %d", ErrInvalid, what, len(s), max)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: %s is not UTF-8", ErrInvalid, what)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %s holds a control character", ErrInvalid, what)
		}
	}
	return nil
}

func validUser(provider, subject string) error {
	if err := validText("provider", provider, MaxUserLen); err != nil {
		return err
	}
	return validText("subject", subject, MaxUserLen)
}

// normalEmail checks an address and returns it in lower case; empty stays
// empty.
func normalEmail(e string) (string, error) {
	if e == "" {
		return "", nil
	}
	if err := validText("email", e, MaxEmailLen); err != nil {
		return "", err
	}
	at := strings.IndexByte(e, '@')
	if at <= 0 || at == len(e)-1 || strings.IndexByte(e[at+1:], '@') >= 0 || strings.ContainsAny(e, " \t") {
		return "", fmt.Errorf("%w: email %q is not an address", ErrInvalid, e)
	}
	return strings.ToLower(e), nil
}

// ValidRole checks a role name: 1 to MaxRoleLen letters, digits and
// '-', '_', '.' or ':'.
func ValidRole(r string) error {
	if r == "" || len(r) > MaxRoleLen {
		return fmt.Errorf("%w: role %q: use 1 to %d characters", ErrInvalid, r, MaxRoleLen)
	}
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == ':':
		default:
			return fmt.Errorf("%w: role %q: use letters, digits, '-', '_', '.' and ':'", ErrInvalid, r)
		}
	}
	return nil
}

// normalRoles checks roles and returns them sorted without repeats.
func normalRoles(roles []string) ([]string, error) {
	for _, r := range roles {
		if err := ValidRole(r); err != nil {
			return nil, err
		}
	}
	out := slices.Compact(slices.Sorted(slices.Values(roles)))
	if len(out) > MaxRoles {
		return nil, fmt.Errorf("%w: %d roles exceed %d", ErrInvalid, len(out), MaxRoles)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// Organization returns the registry's record of organization sc, for a
// page that names it: its display name and whether it is disabled.
func (s *Store) Organization(sc tenant.Scope) (tenant.Organization, error) {
	if err := orgScope(sc); err != nil {
		return tenant.Organization{}, err
	}
	return s.ts.Org(sc.Tenant, sc.Org)
}

// PutMember makes m a member of organization sc with exactly m's roles,
// replacing what an existing membership holds except when it was added
// and the invitation it came with. Added is set from the clock for a new
// member when zero.
func (s *Store) PutMember(sc tenant.Scope, m Member) (Member, error) {
	if err := orgScope(sc); err != nil {
		return Member{}, err
	}
	if err := validUser(m.Provider, m.Subject); err != nil {
		return Member{}, err
	}
	var err error
	if m.Email, err = normalEmail(m.Email); err != nil {
		return Member{}, err
	}
	if m.Roles, err = normalRoles(m.Roles); err != nil {
		return Member{}, err
	}
	if m.Invitation != "" {
		if err := validID(m.Invitation); err != nil {
			return Member{}, err
		}
	}
	var out Member
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		out = m
		old, ok, err := getMember(tx, m.Provider, m.Subject)
		if err != nil {
			return err
		}
		if ok {
			out.Added, out.Invitation = old.Added, old.Invitation
		} else if out.Added.IsZero() {
			out.Added = s.clk.Now().UTC()
		}
		return putMember(tx, out)
	})
	if err != nil {
		return Member{}, err
	}
	return out, nil
}

// Member returns the membership of provider's subject in organization sc,
// or an error wrapping ErrNotFound.
func (s *Store) Member(sc tenant.Scope, provider, subject string) (Member, error) {
	if err := orgScope(sc); err != nil {
		return Member{}, err
	}
	if err := validUser(provider, subject); err != nil {
		return Member{}, err
	}
	var m Member
	err := s.ts.View(sc, func(tx *tenant.Tx) error {
		var ok bool
		var err error
		if m, ok, err = getMember(tx, provider, subject); err == nil && !ok {
			err = fmt.Errorf("%w: member %s/%s of %s", ErrNotFound, provider, subject, sc)
		}
		return err
	})
	return m, err
}

// Members returns organization sc's members, by provider and subject.
func (s *Store) Members(sc tenant.Scope) ([]Member, error) {
	if err := orgScope(sc); err != nil {
		return nil, err
	}
	var out []Member
	err := s.ts.View(sc, func(tx *tenant.Tx) error {
		var derr error
		err := tx.Scan(storage.SpaceMembers, []string{kindMember}, func(parts []string, v []byte) bool {
			var m Member
			if derr = decode(v, &m); derr != nil {
				derr = fmt.Errorf("member record %q: %w", parts, derr)
				return false
			}
			out = append(out, m)
			return true
		})
		if err == nil {
			err = derr
		}
		return err
	})
	return out, err
}

// RemoveMember ends the membership of provider's subject in organization
// sc, or returns an error wrapping ErrNotFound.
func (s *Store) RemoveMember(sc tenant.Scope, provider, subject string) error {
	if err := orgScope(sc); err != nil {
		return err
	}
	if err := validUser(provider, subject); err != nil {
		return err
	}
	_, err := s.ts.Update(sc, func(tx *tenant.Tx) error {
		_, ok, err := getMember(tx, provider, subject)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: member %s/%s of %s", ErrNotFound, provider, subject, sc)
		}
		return tx.Delete(storage.SpaceMembers, kindMember, provider, subject)
	})
	return err
}

// Invite stores an invitation to organization sc and returns it with the
// token its link carries. The token is a secret: whoever holds it can
// accept (as the invitation's email address, when it names one).
func (s *Store) Invite(sc tenant.Scope, o InviteOptions) (Invitation, string, error) {
	if err := orgScope(sc); err != nil {
		return Invitation{}, "", err
	}
	ttl := o.TTL
	switch {
	case ttl == 0:
		ttl = DefaultInviteTTL
	case ttl < 0 || ttl > MaxInviteTTL:
		return Invitation{}, "", fmt.Errorf("%w: invitation TTL %s is outside (0, %s]", ErrInvalid, ttl, MaxInviteTTL)
	}
	email, err := normalEmail(o.Email)
	if err != nil {
		return Invitation{}, "", err
	}
	roles, err := normalRoles(o.Roles)
	if err != nil {
		return Invitation{}, "", err
	}
	if o.InvitedBy != "" {
		if err := validText("invited_by", o.InvitedBy, MaxInvitedByLen); err != nil {
			return Invitation{}, "", err
		}
	}
	var raw [idSize + secretSize]byte
	if _, err := io.ReadFull(s.rand, raw[:]); err != nil {
		return Invitation{}, "", fmt.Errorf("orgs: random: %w", err)
	}
	secret := raw[idSize:]
	hash := sha256.Sum256(secret)
	now := s.clk.Now().UTC()
	rec := record{
		Invitation: Invitation{ID: hex.EncodeToString(raw[:idSize]), Email: email, Roles: roles,
			InvitedBy: o.InvitedBy, Created: now, Expires: now.Add(ttl)},
		SecretHash: hash[:],
	}
	v, err := json.Marshal(rec)
	if err != nil {
		return Invitation{}, "", err
	}
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		if _, ok, err := tx.Get(storage.SpaceMembers, kindInvite, rec.ID); err != nil || ok {
			if err == nil {
				err = fmt.Errorf("%w: invitation ID %s is taken", ErrInvalid, rec.ID)
			}
			return err
		}
		return tx.Put(storage.SpaceMembers, v, kindInvite, rec.ID)
	})
	if err != nil {
		return Invitation{}, "", err
	}
	tok, err := json.Marshal(token{Tenant: sc.Tenant, Org: sc.Org, ID: rec.ID, Secret: secret, Expires: rec.Expires.Unix()})
	if err != nil {
		return Invitation{}, "", err
	}
	return rec.Invitation, s.keys.Seal(purposeInvite, tok), nil
}

// Invitation returns organization sc's invitation id, in any state, or an
// error wrapping ErrNotFound.
func (s *Store) Invitation(sc tenant.Scope, id string) (Invitation, error) {
	if err := orgScope(sc); err != nil {
		return Invitation{}, err
	}
	if err := validID(id); err != nil {
		return Invitation{}, err
	}
	var rec record
	err := s.ts.View(sc, func(tx *tenant.Tx) error {
		var err error
		rec, err = getInvite(tx, sc, id)
		return err
	})
	return rec.Invitation, err
}

// Invitations returns organization sc's invitations in every state, the
// oldest first.
func (s *Store) Invitations(sc tenant.Scope) ([]Invitation, error) {
	if err := orgScope(sc); err != nil {
		return nil, err
	}
	var out []Invitation
	err := s.ts.View(sc, func(tx *tenant.Tx) error {
		var derr error
		err := tx.Scan(storage.SpaceMembers, []string{kindInvite}, func(parts []string, v []byte) bool {
			var rec record
			if derr = decode(v, &rec); derr != nil {
				derr = fmt.Errorf("invitation record %q: %w", parts, derr)
				return false
			}
			out = append(out, rec.Invitation)
			return true
		})
		if err == nil {
			err = derr
		}
		return err
	})
	slices.SortFunc(out, func(a, b Invitation) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, err
}

// Revoke withdraws organization sc's pending invitation id, so its link
// no longer accepts. Revoking a revoked invitation returns it unchanged;
// an accepted one is an error wrapping ErrAccepted. An expired invitation
// can be revoked.
func (s *Store) Revoke(sc tenant.Scope, id string) (Invitation, error) {
	if err := orgScope(sc); err != nil {
		return Invitation{}, err
	}
	if err := validID(id); err != nil {
		return Invitation{}, err
	}
	var out Invitation
	_, err := s.ts.Update(sc, func(tx *tenant.Tx) error {
		rec, err := getInvite(tx, sc, id)
		if err != nil {
			return err
		}
		switch {
		case !rec.Accepted.IsZero():
			return fmt.Errorf("%w: invitation %s of %s", ErrAccepted, id, sc)
		case !rec.Revoked.IsZero():
			out = rec.Invitation
			return nil
		}
		rec.Revoked = s.clk.Now().UTC()
		out = rec.Invitation
		return putInvite(tx, rec)
	})
	if err != nil {
		return Invitation{}, err
	}
	return out, nil
}

// LinkScope returns the organization a link's token names, from the
// token alone: no row is read and the expiry is not checked, so a page
// served in another scope can send the link to its organization's
// address, or refuse it, knowing nothing of the invitation's state. A
// token that does not open is ErrInvalidToken.
func (s *Store) LinkScope(tok string) (tenant.Scope, error) {
	_, sc, err := s.unseal(tok)
	return sc, err
}

// Open returns the organization and the pending invitation a link's token
// names, for a page that asks the user to accept it. A token that does
// not open, or whose invitation is gone or holds another secret, is an
// error wrapping ErrInvalidToken; an invitation that is not pending is
// ErrExpired, ErrAccepted or ErrRevoked.
func (s *Store) Open(tok string) (tenant.Scope, Invitation, error) {
	t, sc, err := s.parse(tok)
	if err != nil {
		return tenant.Scope{}, Invitation{}, err
	}
	var rec record
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		var err error
		rec, err = s.pending(tx, sc, t)
		return err
	})
	if err != nil {
		return tenant.Scope{}, Invitation{}, err
	}
	return sc, rec.Invitation, nil
}

// Accept makes u a member of the organization a link's token names, with
// the invitation's roles added to any u already holds, and marks the
// invitation accepted by u, in one commit: of two acceptances of one
// link, one succeeds and the other gets ErrAccepted. An invitation that
// names an email address is accepted only by a user whose Email is that
// address, compared case-insensitively; anyone else gets ErrWrongUser and
// the invitation stays pending. Errors are Open's, and the tenant
// registry's for an organization that is disabled.
func (s *Store) Accept(tok string, u User) (tenant.Scope, Member, error) {
	if err := validUser(u.Provider, u.Subject); err != nil {
		return tenant.Scope{}, Member{}, err
	}
	email, err := normalEmail(u.Email)
	if err != nil {
		return tenant.Scope{}, Member{}, err
	}
	t, sc, err := s.parse(tok)
	if err != nil {
		return tenant.Scope{}, Member{}, err
	}
	var out Member
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		rec, err := s.pending(tx, sc, t)
		if err != nil {
			return err
		}
		if rec.Email != "" && rec.Email != email {
			return fmt.Errorf("%w: invitation %s of %s", ErrWrongUser, rec.ID, sc)
		}
		now := s.clk.Now().UTC()
		m, ok, err := getMember(tx, u.Provider, u.Subject)
		if err != nil {
			return err
		}
		if !ok {
			m = Member{Provider: u.Provider, Subject: u.Subject, Added: now, Invitation: rec.ID}
		}
		if email != "" {
			m.Email = email
		}
		if m.Roles, err = normalRoles(append(slices.Clone(m.Roles), rec.Roles...)); err != nil {
			return err
		}
		rec.Accepted = now
		rec.AcceptedBy = User{Provider: u.Provider, Subject: u.Subject, Email: email}
		if err := putInvite(tx, rec); err != nil {
			return err
		}
		out = m
		return putMember(tx, m)
	})
	if err != nil {
		return tenant.Scope{}, Member{}, err
	}
	return sc, out, nil
}

// Prune deletes organization sc's invitations that stopped being pending
// (accepted, revoked or expired) before before, up to MaxPrune of them,
// and returns how many it deleted. Pending invitations are kept.
func (s *Store) Prune(sc tenant.Scope, before time.Time) (int, error) {
	if err := orgScope(sc); err != nil {
		return 0, err
	}
	var n int
	_, err := s.ts.Update(sc, func(tx *tenant.Tx) error {
		n = 0
		now := s.clk.Now()
		var ids []string
		var derr error
		err := tx.Scan(storage.SpaceMembers, []string{kindInvite}, func(parts []string, v []byte) bool {
			var rec record
			if derr = decode(v, &rec); derr != nil {
				derr = fmt.Errorf("invitation record %q: %w", parts, derr)
				return false
			}
			if at, ok := rec.settled(now); ok && at.Before(before) {
				ids = append(ids, rec.ID)
			}
			return len(ids) < MaxPrune
		})
		if err == nil {
			err = derr
		}
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := tx.Delete(storage.SpaceMembers, kindInvite, id); err != nil {
				return err
			}
		}
		n = len(ids)
		return nil
	})
	return n, err
}

// parse opens a link's token and checks what it names, and its expiry.
func (s *Store) parse(tok string) (token, tenant.Scope, error) {
	t, sc, err := s.unseal(tok)
	if err != nil {
		return token{}, tenant.Scope{}, err
	}
	if !s.clk.Now().Before(time.Unix(t.Expires, 0)) {
		return token{}, tenant.Scope{}, fmt.Errorf("%w: invitation %s of %s", ErrExpired, t.ID, sc)
	}
	return t, sc, nil
}

// unseal opens a link's token and checks its form, reading nothing.
func (s *Store) unseal(tok string) (token, tenant.Scope, error) {
	var t token
	b, err := s.keys.Open(purposeInvite, tok)
	if err != nil {
		return token{}, tenant.Scope{}, ErrInvalidToken
	}
	if err := decode(b, &t); err != nil || len(t.Secret) != secretSize || validID(t.ID) != nil {
		return token{}, tenant.Scope{}, ErrInvalidToken
	}
	sc := tenant.InOrg(t.Tenant, t.Org)
	if orgScope(sc) != nil {
		return token{}, tenant.Scope{}, ErrInvalidToken
	}
	return t, sc, nil
}

// pending reads the invitation t names in tx and checks that it holds t's
// secret and is pending. In an Update, the read makes the commit
// conditional on the invitation being unchanged.
func (s *Store) pending(tx *tenant.Tx, sc tenant.Scope, t token) (record, error) {
	rec, err := getInvite(tx, sc, t.ID)
	if errors.Is(err, ErrNotFound) {
		return record{}, ErrInvalidToken
	}
	if err != nil {
		return record{}, err
	}
	h := sha256.Sum256(t.Secret)
	if subtle.ConstantTimeCompare(h[:], rec.SecretHash) != 1 {
		return record{}, ErrInvalidToken
	}
	switch rec.State(s.clk.Now()) {
	case StateAccepted:
		return record{}, fmt.Errorf("%w: invitation %s of %s", ErrAccepted, rec.ID, sc)
	case StateRevoked:
		return record{}, fmt.Errorf("%w: invitation %s of %s", ErrRevoked, rec.ID, sc)
	case StateExpired:
		return record{}, fmt.Errorf("%w: invitation %s of %s", ErrExpired, rec.ID, sc)
	}
	return rec, nil
}

// validID checks an invitation ID: idSize bytes in lower-case hex.
func validID(id string) error {
	if len(id) != 2*idSize {
		return fmt.Errorf("%w: invitation ID %q", ErrInvalid, id)
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("%w: invitation ID %q", ErrInvalid, id)
		}
	}
	return nil
}

func getMember(tx *tenant.Tx, provider, subject string) (Member, bool, error) {
	v, ok, err := tx.Get(storage.SpaceMembers, kindMember, provider, subject)
	if err != nil || !ok {
		return Member{}, false, err
	}
	var m Member
	if err := decode(v, &m); err != nil {
		return Member{}, false, fmt.Errorf("member record %s/%s: %w", provider, subject, err)
	}
	return m, true, nil
}

func putMember(tx *tenant.Tx, m Member) error {
	v, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return tx.Put(storage.SpaceMembers, v, kindMember, m.Provider, m.Subject)
}

func getInvite(tx *tenant.Tx, sc tenant.Scope, id string) (record, error) {
	v, ok, err := tx.Get(storage.SpaceMembers, kindInvite, id)
	if err != nil {
		return record{}, err
	}
	if !ok {
		return record{}, fmt.Errorf("%w: invitation %s of %s", ErrNotFound, id, sc)
	}
	var rec record
	if err := decode(v, &rec); err != nil {
		return record{}, fmt.Errorf("invitation record %s: %w", id, err)
	}
	return rec, nil
}

func putInvite(tx *tenant.Tx, rec record) error {
	v, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return tx.Put(storage.SpaceMembers, v, kindInvite, rec.ID)
}

// decode reads one JSON value, refusing unknown members and anything
// after it.
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if d.More() {
		return fmt.Errorf("%w: data after the value", ErrInvalid)
	}
	return nil
}
