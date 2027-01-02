// Package directory is the authn user and group directory: the users a
// tenant signs in itself, rather than through an upstream identity
// provider, the groups they belong to, and the custom attributes both
// carry, checked against a schema each tenant keeps. Everything lives in
// the platform store under storage.SpaceDirectory, scoped by tenant
// (internal/platform/tenant), so one tenant's directory can neither read
// nor change another's.
//
// A user has an ID that never changes, a username that is unique in its
// tenant and an email address that, when set, is unique too; both are
// compared in lower case, and lookups by either go through an index row
// written in the same commit as the user, so two users can never hold one
// name. Passwords and other credentials are not kept here: they are rows
// of their own, keyed by the user's ID (PasswordRow, written by
// internal/authn/password), and deleting a user deletes its password and
// its password history.
//
// A group holds users and other groups. Membership through nested groups
// is transitive: a user in group A, which is a member of group B, is in B
// as well. Adding a group to another is refused when it would make a
// cycle, or a chain of nested groups deeper than MaxDepth, and every
// change to how groups nest goes through one row per tenant, so two
// concurrent changes that would together make a cycle cannot both
// commit.
//
// A tenant's attribute schema (one for users, one for groups) names the
// custom attributes a record may carry, with each one's type and
// constraints. Without a schema, attributes are free-form within the size
// limits. Setting a schema checks every existing record against it and is
// refused, naming a record, if any does not fit; while it checks, writes
// are held to both the old and the new schema, so no record that the new
// schema refuses can slip in during the check.
//
// Keys, in storage.SpaceDirectory under the tenant's scope:
//
//	"u" id                -> User as JSON
//	"n" username          -> user ID
//	"e" email             -> user ID
//	"g" id                -> Group as JSON
//	"m" group kind id     -> empty: kind id is a direct member of group
//	"o" kind id group     -> empty: the same membership, by member
//	"s" kind              -> the kind's attribute schema, as JSON
//	"x"                   -> the tenant's nesting generation
//	"p" id                -> the user's password (internal/authn/password)
//	"q"                   -> the tenant's password parameters (same)
//	"l" "u"|"i" hash      -> a sign-in failure counter, of a username or a
//	                         client address (internal/authn/lockout)
//	"c" id                -> the consents the user gave, as JSON
//	"v" id purpose        -> the user's outstanding email link of purpose
//	                         "verify" or "change" (internal/authn/emailtoken)
//
// where kind is "user" or "group".
package directory

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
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
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Limits on what is stored.
const (
	// MaxIDLen is the longest user or group ID.
	MaxIDLen = 64
	// MaxUsernameLen is the longest username.
	MaxUsernameLen = 128
	// MaxEmailLen is the longest email address.
	MaxEmailLen = 320
	// MaxNameLen is the longest display name or group description.
	MaxNameLen = 256
	// MaxDepth is the most groups in a chain of nested groups, counting
	// both ends: with 8, a user's group can sit 7 levels below the top.
	MaxDepth = 8
	// MaxAttributes is the most custom attributes a record carries, and
	// the most a schema declares.
	MaxAttributes = 64
	// MaxAttributeNameLen is the longest attribute name.
	MaxAttributeNameLen = 64
	// MaxAttributesSize is the most bytes a record's attributes take as
	// JSON.
	MaxAttributesSize = 16 << 10
	// MaxListItems is the most items of a string list attribute.
	MaxListItems = 64
	// MaxPage is the most records one page of a listing returns.
	MaxPage = 1000
	// DefaultPage is a listing's page size when its options give none.
	DefaultPage = 100
	// SchemaCheckTTL is how long a schema being checked holds writes to
	// it: a check that does not finish in time, because its process
	// stopped, stops counting, and the schema is not set.
	SchemaCheckTTL = 5 * time.Minute
)

// Kinds of member and of attribute schema.
const (
	KindUser  = "user"
	KindGroup = "group"
)

const (
	rowUser    = "u"
	rowName    = "n"
	rowEmail   = "e"
	rowGroup   = "g"
	rowMember  = "m"
	rowOf      = "o"
	rowSchema  = "s"
	rowNest    = "x"
	rowConsent = "c"
	idSize     = 16
)

// Rows of storage.SpaceDirectory that internal/authn/password keeps: a
// user's password and the hashes of the passwords it had before (its
// password history), keyed by user ID, and the tenant's hash parameters
// and password policy.
const (
	PasswordRow        = "p"
	PasswordParamsRow  = "q"
	PasswordHistoryRow = "h"
	PasswordPolicyRow  = "r"
)

// EmailTokenRow starts the rows of storage.SpaceDirectory that
// internal/authn/emailtoken keeps: a user's outstanding email
// verification and change-of-email links, keyed by user ID and purpose,
// each holding the hash of its link's secret. Deleting a user deletes
// them.
const EmailTokenRow = "v"

// LockoutRow starts the rows of storage.SpaceDirectory that
// internal/authn/lockout keeps: failed sign-in counters, by the hash of
// a username or of a client address.
const LockoutRow = "l"

// MailQueueRow starts the rows of storage.SpaceDirectory that
// internal/authn/mail's Queue keeps: the tenant's messages waiting to be
// delivered, keyed by when each is next tried and its ID.
const MailQueueRow = "d"

// HasUser reports whether user id exists, read in tx: a package that
// keeps rows keyed by user ID checks the user in the same transaction
// it writes them.
func HasUser(tx *tenant.Tx, id string) (bool, error) {
	_, ok, err := tx.Get(storage.SpaceDirectory, rowUser, id)
	return ok, err
}

// UserIn returns user id, read in tx, or an error wrapping ErrNotFound:
// a package that checks a write against the user's record (a password
// against its username and email address) reads it in the transaction
// it writes in.
func UserIn(tx *tenant.Tx, id string) (User, error) {
	return getUser(tx, id)
}

// Errors returned by the package, wrapped with detail. Errors of the
// tenant registry (tenant.ErrNotFound and tenant.ErrDisabled for a
// missing or disabled tenant) are returned as they are.
var (
	// ErrInvalid is a malformed scope, ID, name, attribute or option.
	ErrInvalid = errors.New("directory: invalid argument")
	// ErrNotFound is a user, group or membership that does not exist.
	ErrNotFound = errors.New("directory: not found")
	// ErrExists is an ID, username or email address already taken, or a
	// membership that already exists.
	ErrExists = errors.New("directory: already exists")
	// ErrCycle is a group added to a group nested in it, or to itself.
	ErrCycle = errors.New("directory: groups would nest in a cycle")
	// ErrTooDeep is a group added where the chain of nested groups would
	// be longer than MaxDepth.
	ErrTooDeep = errors.New("directory: groups would nest too deep")
	// ErrSchema is a record whose attributes do not fit its schema, or a
	// schema that an existing record does not fit.
	ErrSchema = errors.New("directory: attributes do not fit the schema")
	// ErrBusy is a schema change that another one overtook while it was
	// checking records.
	ErrBusy = errors.New("directory: another schema change is in progress")
)

// User is a person or service account that signs in to a tenant.
type User struct {
	// ID names the user for good. Empty on create means a random one.
	ID string `json:"id"`
	// Username is unique in the tenant, stored in lower case.
	Username string `json:"username"`
	// Email, when set, is unique in the tenant, stored in lower case.
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
	DisplayName   string `json:"display_name,omitempty"`
	// Disabled users keep their record but cannot sign in.
	Disabled   bool           `json:"disabled,omitempty"`
	Attributes map[string]any `json:"attributes,omitempty"`
	Created    time.Time      `json:"created"`
	Updated    time.Time      `json:"updated"`
}

// Consent is a user's acceptance of one version of a document, such as
// terms of service or a privacy notice, recorded when it was given.
type Consent struct {
	// ID names the document, such as "terms"; Version is the version
	// accepted, such as "2026-12".
	ID      string    `json:"id"`
	Version string    `json:"version"`
	Given   time.Time `json:"given"`
}

// MaxConsents is the most consents a user has recorded.
const MaxConsents = 32

// MaxConsentLen is the longest consent ID or version.
const MaxConsentLen = 64

func validConsents(cs []Consent) error {
	if len(cs) > MaxConsents {
		return fmt.Errorf("%w: %d consents exceed %d", ErrInvalid, len(cs), MaxConsents)
	}
	seen := make(map[string]bool, len(cs))
	for _, c := range cs {
		if c.ID == "" || c.Version == "" {
			return fmt.Errorf("%w: a consent needs an ID and a version", ErrInvalid)
		}
		if err := validText("consent ID", c.ID, MaxConsentLen); err != nil {
			return err
		}
		if err := validText("consent version", c.Version, MaxConsentLen); err != nil {
			return err
		}
		if seen[c.ID] {
			return fmt.Errorf("%w: consent %s given twice", ErrInvalid, c.ID)
		}
		seen[c.ID] = true
	}
	return nil
}

// Group is a named set of users and other groups.
type Group struct {
	// ID names the group for good: letters, digits and '-', '_', '.' or
	// ':', like a role, since apps and rules refer to it.
	ID          string         `json:"id"`
	DisplayName string         `json:"display_name,omitempty"`
	Description string         `json:"description,omitempty"`
	Attributes  map[string]any `json:"attributes,omitempty"`
	Created     time.Time      `json:"created"`
	Updated     time.Time      `json:"updated"`
}

// Member is a direct member of a group: a user or a group.
type Member struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

func (m Member) String() string { return m.Kind + ":" + m.ID }

// UserMember is user id as a member.
func UserMember(id string) Member { return Member{Kind: KindUser, ID: id} }

// GroupMember is group id as a member.
func GroupMember(id string) Member { return Member{Kind: KindGroup, ID: id} }

// Page asks for one page of a listing.
type Page struct {
	// After is the ID of the last record of the previous page; empty for
	// the first page.
	After string
	// Limit is the most records to return: zero is DefaultPage, and it
	// is capped at MaxPage.
	Limit int
}

func (p Page) limit() int {
	switch {
	case p.Limit <= 0:
		return DefaultPage
	case p.Limit > MaxPage:
		return MaxPage
	}
	return p.Limit
}

// Options configures a Directory.
type Options struct {
	// Clock stamps records. Nil is the wall clock.
	Clock clock.Clock
	// Random is the source of user IDs. Nil is crypto/rand.
	Random io.Reader
}

// Directory keeps tenants' users and groups in a tenant.Store, which must
// scope storage.SpaceDirectory. It is safe for concurrent use.
type Directory struct {
	ts       *tenant.Store
	clk      clock.Clock
	rand     io.Reader
	compiled compiledCache
	// afterHold, when set, runs in SetSchema between holding writes to
	// the new schema and checking the records, for tests.
	afterHold func()
}

// New returns a Directory over ts.
func New(ts *tenant.Store, o Options) (*Directory, error) {
	if ts == nil {
		return nil, fmt.Errorf("%w: nil tenant store", ErrInvalid)
	}
	if err := ts.View(tenant.In(tenant.Default), func(tx *tenant.Tx) error {
		_, _, err := tx.Get(storage.SpaceDirectory, rowNest)
		return err
	}); err != nil && !errors.Is(err, tenant.ErrNotFound) {
		return nil, fmt.Errorf("directory: %w", err)
	}
	d := &Directory{ts: ts, clk: clock.Or(o.Clock), rand: o.Random}
	if d.rand == nil {
		d.rand = rand.Reader
	}
	return d, nil
}

func scopeOf(tenantID string) (tenant.Scope, error) {
	if err := tenant.ValidID(tenantID); err != nil {
		return tenant.Scope{}, fmt.Errorf("%w: tenant %q", ErrInvalid, tenantID)
	}
	return tenant.In(tenantID), nil
}

// Validation.

func validText(what, s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("%w: %s of %d bytes exceeds %d", ErrInvalid, what, len(s), max)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: %s is not UTF-8", ErrInvalid, what)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' {
			return fmt.Errorf("%w: %s holds a control character", ErrInvalid, what)
		}
	}
	return nil
}

// ValidUserID checks a user ID: 1 to MaxIDLen letters, digits and '-',
// '_' or '.', so IDs carried over from another directory fit.
func ValidUserID(id string) error {
	if id == "" || len(id) > MaxIDLen {
		return fmt.Errorf("%w: user ID %q: use 1 to %d characters", ErrInvalid, id, MaxIDLen)
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !alnum(c) && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("%w: user ID %q: use letters, digits, '-', '_' and '.'", ErrInvalid, id)
		}
	}
	return nil
}

// ValidGroupID checks a group ID: 1 to MaxIDLen letters, digits and '-',
// '_', '.' or ':'.
func ValidGroupID(id string) error {
	if id == "" || len(id) > MaxIDLen {
		return fmt.Errorf("%w: group ID %q: use 1 to %d characters", ErrInvalid, id, MaxIDLen)
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !alnum(c) && c != '-' && c != '_' && c != '.' && c != ':' {
			return fmt.Errorf("%w: group ID %q: use letters, digits, '-', '_', '.' and ':'", ErrInvalid, id)
		}
	}
	return nil
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// NormalUsername checks a username and returns it in lower case: 1 to
// MaxUsernameLen ASCII letters, digits and '.', '_', '-', '@' or '+'.
// Usernames are kept to ASCII so two that look the same are the same.
func NormalUsername(u string) (string, error) {
	if u == "" || len(u) > MaxUsernameLen {
		return "", fmt.Errorf("%w: username: use 1 to %d characters", ErrInvalid, MaxUsernameLen)
	}
	for i := 0; i < len(u); i++ {
		switch c := u[i]; {
		case alnum(c), c == '.', c == '_', c == '-', c == '@', c == '+':
		default:
			return "", fmt.Errorf("%w: username %q: use letters, digits, '.', '_', '-', '@' and '+'", ErrInvalid, u)
		}
	}
	return strings.ToLower(u), nil
}

// NormalEmail checks an email address and returns it in lower case; empty
// stays empty.
func NormalEmail(e string) (string, error) {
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

func validMember(m Member) error {
	switch m.Kind {
	case KindUser:
		return ValidUserID(m.ID)
	case KindGroup:
		return ValidGroupID(m.ID)
	}
	return fmt.Errorf("%w: member kind %q", ErrInvalid, m.Kind)
}

// normalUser checks u's fields and returns it with its names in lower
// case and its attributes in their stored form.
func normalUser(u User) (User, error) {
	var err error
	if err = ValidUserID(u.ID); err != nil {
		return User{}, err
	}
	if u.Username, err = NormalUsername(u.Username); err != nil {
		return User{}, err
	}
	if u.Email, err = NormalEmail(u.Email); err != nil {
		return User{}, err
	}
	if u.Email == "" && u.EmailVerified {
		return User{}, fmt.Errorf("%w: a verified email needs an address", ErrInvalid)
	}
	if err = validText("display name", u.DisplayName, MaxNameLen); err != nil {
		return User{}, err
	}
	if u.Attributes, err = normalAttributes(u.Attributes); err != nil {
		return User{}, err
	}
	return u, nil
}

func normalGroup(g Group) (Group, error) {
	var err error
	if err = ValidGroupID(g.ID); err != nil {
		return Group{}, err
	}
	if err = validText("display name", g.DisplayName, MaxNameLen); err != nil {
		return Group{}, err
	}
	if err = validText("description", g.Description, MaxNameLen); err != nil {
		return Group{}, err
	}
	if g.Attributes, err = normalAttributes(g.Attributes); err != nil {
		return Group{}, err
	}
	return g, nil
}

// Users.

// CreateUser adds u to tenantID's directory and returns it as stored.
// An empty ID gets a random one; Created and Updated are set from the
// clock. A taken ID, username or email address is ErrExists; attributes
// that do not fit the tenant's user schema are ErrSchema.
func (d *Directory) CreateUser(tenantID string, u User) (User, error) {
	return d.CreateUserConsenting(tenantID, u, nil)
}

// CreateUserConsenting is CreateUser for a user who gave consents as
// they were made, such as at registration: the user and its consents are
// written in one commit, so neither is ever stored without the other. A
// consent without an ID or a version, or given twice, is ErrInvalid; one
// without a time is given now.
func (d *Directory) CreateUserConsenting(tenantID string, u User, consents []Consent) (User, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return User{}, err
	}
	if err := validConsents(consents); err != nil {
		return User{}, err
	}
	if u.ID == "" {
		var raw [idSize]byte
		if _, err := io.ReadFull(d.rand, raw[:]); err != nil {
			return User{}, fmt.Errorf("directory: random: %w", err)
		}
		u.ID = hex.EncodeToString(raw[:])
	}
	if u, err = normalUser(u); err != nil {
		return User{}, err
	}
	now := d.clk.Now().UTC()
	u.Created, u.Updated = now, now
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		if _, ok, err := tx.Get(storage.SpaceDirectory, rowUser, u.ID); err != nil || ok {
			if err == nil {
				err = fmt.Errorf("%w: user ID %s", ErrExists, u.ID)
			}
			return err
		}
		if err := d.checkSchema(tx, KindUser, u.ID, u.Attributes); err != nil {
			return err
		}
		if err := claim(tx, rowName, u.Username, u.ID); err != nil {
			return err
		}
		if u.Email != "" {
			if err := claim(tx, rowEmail, u.Email, u.ID); err != nil {
				return err
			}
		}
		if len(consents) > 0 {
			cs := slices.Clone(consents)
			for i := range cs {
				if cs[i].Given.IsZero() {
					cs[i].Given = now
				}
				cs[i].Given = cs[i].Given.UTC()
			}
			if err := putJSON(tx, cs, rowConsent, u.ID); err != nil {
				return err
			}
		}
		return putJSON(tx, u, rowUser, u.ID)
	})
	if err != nil {
		return User{}, err
	}
	return u, nil
}

// Consents returns the consents user id gave, in the order they were
// recorded, or an error wrapping ErrNotFound for a user that does not
// exist. A user who gave none has none.
func (d *Directory) Consents(tenantID, id string) ([]Consent, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return nil, err
	}
	if err := ValidUserID(id); err != nil {
		return nil, err
	}
	var cs []Consent
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		if _, err := getUser(tx, id); err != nil {
			return err
		}
		_, err := getJSON(tx, &cs, rowConsent, id)
		return err
	})
	return cs, err
}

// claim writes index row kind/key -> id, or fails with ErrExists if it
// names another user.
func claim(tx *tenant.Tx, kind, key, id string) error {
	v, ok, err := tx.Get(storage.SpaceDirectory, kind, key)
	if err != nil {
		return err
	}
	if ok && string(v) != id {
		what := "username"
		if kind == rowEmail {
			what = "email"
		}
		return fmt.Errorf("%w: %s %s", ErrExists, what, key)
	}
	return tx.Put(storage.SpaceDirectory, []byte(id), kind, key)
}

// User returns tenantID's user id, or an error wrapping ErrNotFound.
func (d *Directory) User(tenantID, id string) (User, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return User{}, err
	}
	if err := ValidUserID(id); err != nil {
		return User{}, err
	}
	var u User
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		u, err = getUser(tx, id)
		return err
	})
	return u, err
}

// UserByUsername returns the user whose username is name, compared in
// lower case, or an error wrapping ErrNotFound.
func (d *Directory) UserByUsername(tenantID, name string) (User, error) {
	n, err := NormalUsername(name)
	if err != nil {
		return User{}, err
	}
	return d.userBy(tenantID, rowName, n)
}

// UserByEmail returns the user whose email address is email, compared in
// lower case, or an error wrapping ErrNotFound.
func (d *Directory) UserByEmail(tenantID, email string) (User, error) {
	e, err := NormalEmail(email)
	if err != nil {
		return User{}, err
	}
	if e == "" {
		return User{}, fmt.Errorf("%w: empty email", ErrInvalid)
	}
	return d.userBy(tenantID, rowEmail, e)
}

func (d *Directory) userBy(tenantID, kind, key string) (User, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return User{}, err
	}
	var u User
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		v, ok, err := tx.Get(storage.SpaceDirectory, kind, key)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: user %s", ErrNotFound, key)
		}
		u, err = getUser(tx, string(v))
		return err
	})
	return u, err
}

// UpdateUser changes tenantID's user id through fn, which may change
// every field but ID, Created and Updated, and returns the user as
// stored. A username or email address another user holds is ErrExists;
// attributes that do not fit the schema are ErrSchema. An error from fn
// is returned as it is, and nothing changes.
func (d *Directory) UpdateUser(tenantID, id string, fn func(*User) error) (User, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return User{}, err
	}
	if err := ValidUserID(id); err != nil {
		return User{}, err
	}
	var out User
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		var err error
		out, err = d.UpdateUserIn(tx, id, fn)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// UpdateUserIn is UpdateUser in tx, a transaction of the user's tenant:
// a package that changes a user together with rows of its own, such as
// an email link used up in the commit that verifies the address, does
// both in one commit. Nothing is written if fn or a check fails, but tx
// is the caller's to abandon.
func (d *Directory) UpdateUserIn(tx *tenant.Tx, id string, fn func(*User) error) (User, error) {
	return d.updateIn(tx, id, fn, false)
}

// VerifyEmailIn sets user id's email address to email, verified, in tx,
// a transaction of the user's tenant, and returns the user as stored:
// for a package that has just proved the user holds the address, such as
// by an email link used up in the same commit. The address may be the
// user's own or a new one; one another user holds is ErrExists.
func (d *Directory) VerifyEmailIn(tx *tenant.Tx, id, email string) (User, error) {
	e, err := NormalEmail(email)
	if err != nil {
		return User{}, err
	}
	if e == "" {
		return User{}, fmt.Errorf("%w: empty email", ErrInvalid)
	}
	return d.updateIn(tx, id, func(u *User) error {
		u.Email, u.EmailVerified = e, true
		return nil
	}, true)
}

// updateIn is UpdateUserIn; verified says the caller proved the address
// fn sets, so a new address keeps the flag fn gives it.
func (d *Directory) updateIn(tx *tenant.Tx, id string, fn func(*User) error, verified bool) (User, error) {
	if err := ValidUserID(id); err != nil {
		return User{}, err
	}
	old, err := getUser(tx, id)
	if err != nil {
		return User{}, err
	}
	u := old
	u.Attributes = cloneAttributes(old.Attributes)
	if err := fn(&u); err != nil {
		return User{}, err
	}
	u.ID, u.Created, u.Updated = old.ID, old.Created, d.clk.Now().UTC()
	if e, err := NormalEmail(u.Email); err == nil && !verified && e != old.Email && u.EmailVerified == old.EmailVerified {
		// A new address is not verified because the old one was; a
		// caller that verified it says so by setting the flag.
		u.EmailVerified = false
	}
	if u, err = normalUser(u); err != nil {
		return User{}, err
	}
	if err := d.checkSchema(tx, KindUser, u.ID, u.Attributes); err != nil {
		return User{}, err
	}
	if u.Username != old.Username {
		if err := claim(tx, rowName, u.Username, u.ID); err != nil {
			return User{}, err
		}
		if err := tx.Delete(storage.SpaceDirectory, rowName, old.Username); err != nil {
			return User{}, err
		}
	}
	if u.Email != old.Email {
		if u.Email != "" {
			if err := claim(tx, rowEmail, u.Email, u.ID); err != nil {
				return User{}, err
			}
		}
		if old.Email != "" {
			if err := tx.Delete(storage.SpaceDirectory, rowEmail, old.Email); err != nil {
				return User{}, err
			}
		}
	}
	return u, putJSON(tx, u, rowUser, u.ID)
}

// DeleteUser removes tenantID's user id, its username and email address
// (free for another user from then on), its group memberships and its
// password and password history, its consents and its outstanding
// email links, or returns an error wrapping ErrNotFound.
func (d *Directory) DeleteUser(tenantID, id string) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := ValidUserID(id); err != nil {
		return err
	}
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		u, err := getUser(tx, id)
		if err != nil {
			return err
		}
		groups, err := scanTail(tx, rowOf, KindUser, id)
		if err != nil {
			return err
		}
		for _, g := range groups {
			if err := unlink(tx, g, UserMember(id)); err != nil {
				return err
			}
		}
		if err := tx.Delete(storage.SpaceDirectory, rowName, u.Username); err != nil {
			return err
		}
		if u.Email != "" {
			if err := tx.Delete(storage.SpaceDirectory, rowEmail, u.Email); err != nil {
				return err
			}
		}
		if err := tx.Delete(storage.SpaceDirectory, PasswordRow, id); err != nil {
			return err
		}
		if err := tx.Delete(storage.SpaceDirectory, PasswordHistoryRow, id); err != nil {
			return err
		}
		if err := tx.Delete(storage.SpaceDirectory, rowConsent, id); err != nil {
			return err
		}
		links, err := scanTail(tx, EmailTokenRow, id)
		if err != nil {
			return err
		}
		for _, p := range links {
			if err := tx.Delete(storage.SpaceDirectory, EmailTokenRow, id, p); err != nil {
				return err
			}
		}
		return tx.Delete(storage.SpaceDirectory, rowUser, id)
	})
	return err
}

// Users returns a page of tenantID's users by ID, and the After of the
// next page, empty after the last.
func (d *Directory) Users(tenantID string, p Page) ([]User, string, error) {
	return list[User](d, tenantID, rowUser, p, func(u User) string { return u.ID })
}

// Groups.

// CreateGroup adds g to tenantID's directory and returns it as stored. A
// taken ID is ErrExists; attributes that do not fit the tenant's group
// schema are ErrSchema.
func (d *Directory) CreateGroup(tenantID string, g Group) (Group, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Group{}, err
	}
	if g, err = normalGroup(g); err != nil {
		return Group{}, err
	}
	now := d.clk.Now().UTC()
	g.Created, g.Updated = now, now
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		if _, ok, err := tx.Get(storage.SpaceDirectory, rowGroup, g.ID); err != nil || ok {
			if err == nil {
				err = fmt.Errorf("%w: group %s", ErrExists, g.ID)
			}
			return err
		}
		if err := d.checkSchema(tx, KindGroup, g.ID, g.Attributes); err != nil {
			return err
		}
		return putJSON(tx, g, rowGroup, g.ID)
	})
	if err != nil {
		return Group{}, err
	}
	return g, nil
}

// Group returns tenantID's group id, or an error wrapping ErrNotFound.
func (d *Directory) Group(tenantID, id string) (Group, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Group{}, err
	}
	if err := ValidGroupID(id); err != nil {
		return Group{}, err
	}
	var g Group
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		g, err = getGroup(tx, id)
		return err
	})
	return g, err
}

// UpdateGroup changes tenantID's group id through fn, which may change
// its display name, description and attributes, and returns the group as
// stored.
func (d *Directory) UpdateGroup(tenantID, id string, fn func(*Group) error) (Group, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Group{}, err
	}
	if err := ValidGroupID(id); err != nil {
		return Group{}, err
	}
	var out Group
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		old, err := getGroup(tx, id)
		if err != nil {
			return err
		}
		g := old
		g.Attributes = cloneAttributes(old.Attributes)
		if err := fn(&g); err != nil {
			return err
		}
		g.ID, g.Created, g.Updated = old.ID, old.Created, d.clk.Now().UTC()
		if g, err = normalGroup(g); err != nil {
			return err
		}
		if err := d.checkSchema(tx, KindGroup, g.ID, g.Attributes); err != nil {
			return err
		}
		out = g
		return putJSON(tx, g, rowGroup, g.ID)
	})
	if err != nil {
		return Group{}, err
	}
	return out, nil
}

// DeleteGroup removes tenantID's group id with its memberships both
// ways: its members are no longer in it, and it is no longer in the
// groups it was a member of. Users and groups that were members stay.
func (d *Directory) DeleteGroup(tenantID, id string) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := ValidGroupID(id); err != nil {
		return err
	}
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		if _, err := getGroup(tx, id); err != nil {
			return err
		}
		if err := bumpNesting(tx); err != nil {
			return err
		}
		members, err := directMembers(tx, id)
		if err != nil {
			return err
		}
		for _, m := range members {
			if err := unlink(tx, id, m); err != nil {
				return err
			}
		}
		parents, err := scanTail(tx, rowOf, KindGroup, id)
		if err != nil {
			return err
		}
		for _, p := range parents {
			if err := unlink(tx, p, GroupMember(id)); err != nil {
				return err
			}
		}
		return tx.Delete(storage.SpaceDirectory, rowGroup, id)
	})
	return err
}

// Groups returns a page of tenantID's groups by ID, and the After of the
// next page, empty after the last.
func (d *Directory) Groups(tenantID string, p Page) ([]Group, string, error) {
	return list[Group](d, tenantID, rowGroup, p, func(g Group) string { return g.ID })
}

func list[T any](d *Directory, tenantID, row string, p Page, id func(T) string) ([]T, string, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return nil, "", err
	}
	n := p.limit()
	var out []T
	more := false
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		var derr error
		err := tx.ScanAfter(storage.SpaceDirectory, []string{row}, p.After, func(parts []string, v []byte) bool {
			if len(out) == n {
				more = true
				return false
			}
			var r T
			if derr = decode(v, &r); derr != nil {
				derr = fmt.Errorf("directory record %q: %w", parts, derr)
				return false
			}
			out = append(out, r)
			return true
		})
		if err == nil {
			err = derr
		}
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if more {
		next = id(out[len(out)-1])
	}
	return out, next, nil
}

// Membership.

// AddMember makes m a direct member of tenantID's group. Both must
// exist (ErrNotFound); a membership that exists is ErrExists. A group
// added to itself or to a group nested in it is ErrCycle, and one that
// would make a chain of nested groups longer than MaxDepth is ErrTooDeep.
func (d *Directory) AddMember(tenantID, group string, m Member) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := ValidGroupID(group); err != nil {
		return err
	}
	if err := validMember(m); err != nil {
		return err
	}
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		if _, err := getGroup(tx, group); err != nil {
			return err
		}
		if m.Kind == KindUser {
			if _, err := getUser(tx, m.ID); err != nil {
				return err
			}
		} else {
			if _, err := getGroup(tx, m.ID); err != nil {
				return err
			}
		}
		if _, ok, err := tx.Get(storage.SpaceDirectory, rowMember, group, m.Kind, m.ID); err != nil || ok {
			if err == nil {
				err = fmt.Errorf("%w: %s in group %s", ErrExists, m, group)
			}
			return err
		}
		if m.Kind == KindGroup {
			// Reading and writing the nesting generation makes this commit
			// conflict with every other change to how groups nest, so the
			// checks below hold for the graph it commits into.
			if err := bumpNesting(tx); err != nil {
				return err
			}
			if err := checkNesting(tx, group, m.ID); err != nil {
				return err
			}
		}
		return link(tx, group, m)
	})
	return err
}

// RemoveMember ends m's direct membership of tenantID's group, or
// returns an error wrapping ErrNotFound.
func (d *Directory) RemoveMember(tenantID, group string, m Member) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := ValidGroupID(group); err != nil {
		return err
	}
	if err := validMember(m); err != nil {
		return err
	}
	_, err = d.ts.Update(sc, func(tx *tenant.Tx) error {
		if _, ok, err := tx.Get(storage.SpaceDirectory, rowMember, group, m.Kind, m.ID); err != nil || !ok {
			if err == nil {
				err = fmt.Errorf("%w: %s in group %s", ErrNotFound, m, group)
			}
			return err
		}
		if m.Kind == KindGroup {
			if err := bumpNesting(tx); err != nil {
				return err
			}
		}
		return unlink(tx, group, m)
	})
	return err
}

// Members returns the direct members of tenantID's group: users first,
// then groups, each by ID.
func (d *Directory) Members(tenantID, group string) ([]Member, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return nil, err
	}
	if err := ValidGroupID(group); err != nil {
		return nil, err
	}
	var out []Member
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		if _, err := getGroup(tx, group); err != nil {
			return err
		}
		out, err = directMembers(tx, group)
		return err
	})
	return out, err
}

// UsersIn returns the IDs of every user in tenantID's group, directly or
// through groups nested in it, sorted.
func (d *Directory) UsersIn(tenantID, group string) ([]string, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return nil, err
	}
	if err := ValidGroupID(group); err != nil {
		return nil, err
	}
	var out []string
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		if _, err := getGroup(tx, group); err != nil {
			return err
		}
		users := map[string]bool{}
		seen := map[string]bool{group: true}
		queue := []string{group}
		for len(queue) > 0 {
			g := queue[0]
			queue = queue[1:]
			ms, err := directMembers(tx, g)
			if err != nil {
				return err
			}
			for _, m := range ms {
				switch {
				case m.Kind == KindUser:
					users[m.ID] = true
				case !seen[m.ID]:
					seen[m.ID] = true
					queue = append(queue, m.ID)
				}
			}
		}
		out = slices.Sorted(func(yield func(string) bool) {
			for u := range users {
				if !yield(u) {
					return
				}
			}
		})
		return nil
	})
	return out, err
}

// GroupsOf returns the IDs of the groups m is a member of in tenantID's
// directory, sorted: only those it is directly in, or with transitive,
// also every group those are nested in.
func (d *Directory) GroupsOf(tenantID string, m Member, transitive bool) ([]string, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return nil, err
	}
	if err := validMember(m); err != nil {
		return nil, err
	}
	var out []string
	err = d.ts.View(sc, func(tx *tenant.Tx) error {
		var err error
		if m.Kind == KindUser {
			_, err = getUser(tx, m.ID)
		} else {
			_, err = getGroup(tx, m.ID)
		}
		if err != nil {
			return err
		}
		direct, err := scanTail(tx, rowOf, m.Kind, m.ID)
		if err != nil || !transitive {
			out = direct
			return err
		}
		up, err := ancestors(tx, direct)
		if err != nil {
			return err
		}
		out = slices.Sorted(func(yield func(string) bool) {
			for g := range up {
				if !yield(g) {
					return
				}
			}
		})
		return nil
	})
	return out, err
}

// ancestors is every group in start and every group those are nested in.
func ancestors(tx *tenant.Tx, start []string) (map[string]bool, error) {
	seen := map[string]bool{}
	queue := []string{}
	for _, g := range start {
		if !seen[g] {
			seen[g] = true
			queue = append(queue, g)
		}
	}
	for len(queue) > 0 {
		g := queue[0]
		queue = queue[1:]
		ps, err := scanTail(tx, rowOf, KindGroup, g)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			if !seen[p] {
				seen[p] = true
				queue = append(queue, p)
			}
		}
	}
	return seen, nil
}

// checkNesting checks that putting child in parent makes no cycle and no
// chain longer than MaxDepth. The graph is acyclic before the change, so
// the longest chains above parent and below child are finite.
func checkNesting(tx *tenant.Tx, parent, child string) error {
	if parent == child {
		return fmt.Errorf("%w: group %s in itself", ErrCycle, parent)
	}
	up, err := height(tx, parent, func(g string) ([]string, error) { return scanTail(tx, rowOf, KindGroup, g) })
	if err != nil {
		return err
	}
	if _, ok := up.memo[child]; ok {
		return fmt.Errorf("%w: group %s is already above group %s", ErrCycle, child, parent)
	}
	down, err := height(tx, child, func(g string) ([]string, error) { return subgroups(tx, g) })
	if err != nil {
		return err
	}
	if n := up.memo[parent] + down.memo[child]; n > MaxDepth {
		return fmt.Errorf("%w: a chain of %d groups through %s and %s exceeds %d", ErrTooDeep, n, parent, child, MaxDepth)
	}
	return nil
}

type heights struct{ memo map[string]int }

// height computes, for g and every group reachable from it through next,
// the number of groups in the longest chain starting there.
func height(tx *tenant.Tx, g string, next func(string) ([]string, error)) (heights, error) {
	h := heights{memo: map[string]int{}}
	var walk func(string, int) (int, error)
	walk = func(g string, depth int) (int, error) {
		if n, ok := h.memo[g]; ok {
			return n, nil
		}
		if depth > MaxDepth+1 {
			// The graph is held to MaxDepth; a longer walk means rows
			// written outside this package.
			return 0, fmt.Errorf("%w: groups nest deeper than %d at %s", ErrTooDeep, MaxDepth, g)
		}
		ns, err := next(g)
		if err != nil {
			return 0, err
		}
		best := 0
		for _, n := range ns {
			k, err := walk(n, depth+1)
			if err != nil {
				return 0, err
			}
			best = max(best, k)
		}
		h.memo[g] = best + 1
		return best + 1, nil
	}
	_, err := walk(g, 1)
	return h, err
}

func subgroups(tx *tenant.Tx, g string) ([]string, error) {
	return scanTail(tx, rowMember, g, KindGroup)
}

// bumpNesting reads and rewrites the tenant's nesting generation.
func bumpNesting(tx *tenant.Tx) error {
	v, ok, err := tx.Get(storage.SpaceDirectory, rowNest)
	if err != nil {
		return err
	}
	var n uint64
	if ok && len(v) == 8 {
		n = binary.BigEndian.Uint64(v)
	}
	return tx.Put(storage.SpaceDirectory, binary.BigEndian.AppendUint64(nil, n+1), rowNest)
}

func link(tx *tenant.Tx, group string, m Member) error {
	if err := tx.Put(storage.SpaceDirectory, nil, rowMember, group, m.Kind, m.ID); err != nil {
		return err
	}
	return tx.Put(storage.SpaceDirectory, nil, rowOf, m.Kind, m.ID, group)
}

func unlink(tx *tenant.Tx, group string, m Member) error {
	if err := tx.Delete(storage.SpaceDirectory, rowMember, group, m.Kind, m.ID); err != nil {
		return err
	}
	return tx.Delete(storage.SpaceDirectory, rowOf, m.Kind, m.ID, group)
}

func directMembers(tx *tenant.Tx, group string) ([]Member, error) {
	var out []Member
	err := tx.Scan(storage.SpaceDirectory, []string{rowMember, group}, func(parts []string, _ []byte) bool {
		if len(parts) == 2 {
			out = append(out, Member{Kind: parts[0], ID: parts[1]})
		}
		return true
	})
	// Kind sorts "group" before "user"; users come first.
	slices.SortStableFunc(out, func(a, b Member) int {
		if a.Kind == b.Kind {
			return 0
		}
		if a.Kind == KindUser {
			return -1
		}
		return 1
	})
	return out, err
}

// scanTail returns the last part of every row whose parts are prefix
// and one more.
func scanTail(tx *tenant.Tx, prefix ...string) ([]string, error) {
	var out []string
	err := tx.Scan(storage.SpaceDirectory, prefix, func(parts []string, _ []byte) bool {
		if len(parts) == 1 {
			out = append(out, parts[0])
		}
		return true
	})
	return out, err
}

// Records.

func getUser(tx *tenant.Tx, id string) (User, error) {
	var u User
	ok, err := getJSON(tx, &u, rowUser, id)
	if err == nil && !ok {
		err = fmt.Errorf("%w: user %s", ErrNotFound, id)
	}
	return u, err
}

func getGroup(tx *tenant.Tx, id string) (Group, error) {
	var g Group
	ok, err := getJSON(tx, &g, rowGroup, id)
	if err == nil && !ok {
		err = fmt.Errorf("%w: group %s", ErrNotFound, id)
	}
	return g, err
}

func getJSON(tx *tenant.Tx, v any, parts ...string) (bool, error) {
	b, ok, err := tx.Get(storage.SpaceDirectory, parts...)
	if err != nil || !ok {
		return false, err
	}
	if err := decode(b, v); err != nil {
		return false, fmt.Errorf("directory record %q: %w", parts, err)
	}
	return true, nil
}

func putJSON(tx *tenant.Tx, v any, parts ...string) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Put(storage.SpaceDirectory, b, parts...)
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
