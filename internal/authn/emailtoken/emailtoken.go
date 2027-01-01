// Package emailtoken keeps the links the gateway mails to directory
// users to prove they hold an email address: a verification link for the
// address a user already has, a change-of-email link that moves the
// user to a new address once it is followed, and the two links of account
// recovery: a password reset link and a magic sign-in link.
//
// A link carries a token sealed with the gateway's key ring
// (internal/platform/seal) for its purpose, which authenticates the
// tenant, the user, the link's ID and its expiry, and a random secret.
// Only the SHA-256 of the secret is stored, in one row per user and
// purpose, so a user has at most one live link of each kind: a new link
// replaces the last, which stops working. Someone who can read the store
// cannot make a working link from it, and a link cannot be forged or
// moved to another user, tenant or purpose without the keys.
//
// Following a link is single use. Use deletes the link's row in the
// commit that marks the address verified or moves the user to the new
// one (directory.Directory.VerifyEmailIn), so of two uses of one link
// exactly one succeeds and the other finds no row. A link is refused once
// it expires, once a newer link of its kind replaced it, once it was
// used, once its user is deleted (which deletes its rows), and once the
// keys that sealed it are rotated out. A verification link is also
// refused once the user's address is no longer the one it was sent to.
//
// A reset or magic link (Recover) is used in the caller's commit
// (Redemption.In), so a reset uses up its link in the commit that stores
// the new password. Both are refused once the user's address is no longer
// the one the link was sent to, and once the user is disabled; both, being
// followed from the mailbox, verify the address. A reset also ends the
// user's magic link. Verify and Change links are never taken for a
// recovery link, nor the other way round: the purpose is part of the
// seal.
//
// Keys, in storage.SpaceDirectory under the tenant's scope:
//
//	"v" user purpose -> the outstanding link, with its secret's hash, as JSON
package emailtoken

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
	"time"

	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/platform/clock"
	"github.com/laiwf94/authz/internal/platform/seal"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// Purposes of a link.
const (
	// Verify proves the user holds the address it has.
	Verify = "verify"
	// Change proves the user holds a new address, and moves it there.
	Change = "change"
	// Reset lets the user holding the address choose a new password.
	Reset = "reset"
	// Magic signs in the user holding the address, without a password.
	Magic = "magic"
)

// Lifetimes and pacing.
const (
	// VerifyTTL is how long a verification link works.
	VerifyTTL = 24 * time.Hour
	// ChangeTTL is how long a change-of-email link works: shorter, since
	// it changes where the account's mail, and its recovery, goes.
	ChangeTTL = time.Hour
	// ResetTTL is how long a password reset link works.
	ResetTTL = 30 * time.Minute
	// MagicTTL is how long a magic sign-in link works: it is a sign-in,
	// so it lasts no longer than it takes to open the mail.
	MagicTTL = 15 * time.Minute
	// ResendAfter is the least time between two links of one purpose for
	// one user, so a form cannot be used to flood a mailbox.
	ResendAfter = time.Minute
)

const (
	secretSize = 32
	idSize     = 16
	sealPrefix = "email_link_"
)

// Errors returned by the package. A link that does not open, or that
// names no stored link with its secret, is ErrInvalidToken whatever the
// cause, so its holder learns nothing more from the refusal.
var (
	// ErrInvalid is a malformed tenant, user, purpose or address.
	ErrInvalid = errors.New("emailtoken: invalid argument")
	// ErrInvalidToken is a link that is tampered with, sealed by keys no
	// longer held, for another tenant, already used, or replaced by a
	// newer link.
	ErrInvalidToken = errors.New("emailtoken: invalid link")
	// ErrExpired is a link past its expiry.
	ErrExpired = errors.New("emailtoken: link expired")
	// ErrStale is a verification link for an address the user no longer
	// has.
	ErrStale = errors.New("emailtoken: the address changed since the link was sent")
	// ErrVerified is a verification link asked for an address that is
	// already verified.
	ErrVerified = errors.New("emailtoken: address already verified")
	// ErrNoEmail is a verification link asked for a user with no address.
	ErrNoEmail = errors.New("emailtoken: user has no email address")
	// ErrSameEmail is a change to the address the user already has.
	ErrSameEmail = errors.New("emailtoken: that is the user's address already")
	// ErrTaken is a change to an address another user holds, found when
	// the link is used.
	ErrTaken = errors.New("emailtoken: address taken")
	// ErrDisabled is a recovery link asked for, or used by, a disabled
	// user.
	ErrDisabled = errors.New("emailtoken: user disabled")
)

// TooSoonError is a link asked for less than ResendAfter after the last
// one of its purpose: Retry is when one can be asked for.
type TooSoonError struct{ Retry time.Time }

func (e *TooSoonError) Error() string {
	return "emailtoken: a link was sent moments ago; ask again after " + e.Retry.UTC().Format(time.RFC3339)
}

// Link is a link issued: the token it carries, the address it is for and
// when it stops working.
type Link struct {
	Token   string
	Purpose string
	Email   string
	Expires time.Time
}

// Target is where a recovery link leads once used: the password provider
// it was asked from, and the app and return address of the sign-in it
// came from. It is stored with the link, never in it.
type Target struct {
	Provider string
	App      string
	Return   string
}

// Pending is what a link names, for a page that asks its holder to
// confirm before it is used.
type Pending struct {
	User    string
	Purpose string
	Email   string
	Expires time.Time
	// Target is a recovery link's.
	Target Target
}

// Result is a link used: the user as stored after it, and for a change
// the address it had before.
type Result struct {
	Purpose  string
	User     directory.User
	Previous string
}

// record is a stored link.
type record struct {
	ID         string    `json:"id"`
	Email      string    `json:"email"`
	SecretHash []byte    `json:"secret_hash"`
	Created    time.Time `json:"created"`
	Expires    time.Time `json:"expires"`
	Provider   string    `json:"provider,omitempty"`
	App        string    `json:"app,omitempty"`
	Return     string    `json:"return,omitempty"`
}

func (r record) target() Target { return Target{Provider: r.Provider, App: r.App, Return: r.Return} }

// token is what a link seals.
type token struct {
	Tenant  string `json:"t"`
	User    string `json:"u"`
	ID      string `json:"i"`
	Secret  []byte `json:"s"`
	Expires int64  `json:"e"`
}

// Options configures a Store.
type Options struct {
	// Clock stamps links and judges expiry. Nil is the wall clock.
	Clock clock.Clock
	// Random is the source of link IDs and secrets. Nil is crypto/rand.
	Random io.Reader
}

// Store keeps the links of the users of a directory.Directory over the
// same tenant.Store. It is safe for concurrent use.
type Store struct {
	ts   *tenant.Store
	keys *seal.Keyring
	dir  *directory.Directory
	clk  clock.Clock
	rand io.Reader
}

// New returns a Store over ts, sealing links with keys, for the users of
// dir, which must keep them in ts.
func New(ts *tenant.Store, keys *seal.Keyring, dir *directory.Directory, o Options) (*Store, error) {
	if ts == nil || keys == nil || dir == nil {
		return nil, fmt.Errorf("%w: a tenant store, a key ring and a directory are required", ErrInvalid)
	}
	s := &Store{ts: ts, keys: keys, dir: dir, clk: clock.Or(o.Clock), rand: o.Random}
	if s.rand == nil {
		s.rand = rand.Reader
	}
	return s, nil
}

func validPurpose(p string) error {
	if p != Verify && p != Change && p != Reset && p != Magic {
		return fmt.Errorf("%w: purpose %q", ErrInvalid, p)
	}
	return nil
}

func scopeOf(tenantID string) (tenant.Scope, error) {
	if err := tenant.ValidID(tenantID); err != nil {
		return tenant.Scope{}, fmt.Errorf("%w: tenant %q", ErrInvalid, tenantID)
	}
	return tenant.In(tenantID), nil
}

// Issue stores a new link of purpose for user id of tenantID, replacing
// the user's last one of that purpose, and returns it. A verification
// link is for the user's own address, which must be set and unverified
// (ErrNoEmail, ErrVerified); email is ignored. A change-of-email link is
// for email, which must be a valid address other than the user's
// (ErrInvalid, ErrSameEmail); whether another user holds it is judged
// when the link is used, so asking says nothing about other accounts. A
// link asked for within ResendAfter of the last is a *TooSoonError.
func (s *Store) Issue(tenantID, id, purpose, email string) (Link, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Link{}, err
	}
	if purpose != Verify && purpose != Change {
		return Link{}, fmt.Errorf("%w: purpose %q", ErrInvalid, purpose)
	}
	if err := directory.ValidUserID(id); err != nil {
		return Link{}, err
	}
	if purpose == Change {
		if email, err = directory.NormalEmail(email); err != nil || email == "" {
			return Link{}, fmt.Errorf("%w: email address", ErrInvalid)
		}
	}
	ttl := VerifyTTL
	if purpose == Change {
		ttl = ChangeTTL
	}
	return s.issue(sc, tenantID, id, purpose, ttl, record{}, func(u directory.User, rec *record) error {
		rec.Email = email
		switch {
		case purpose == Verify && u.Email == "":
			return fmt.Errorf("%w: user %s", ErrNoEmail, id)
		case purpose == Verify && u.EmailVerified:
			return fmt.Errorf("%w: user %s", ErrVerified, id)
		case purpose == Verify:
			rec.Email = u.Email
		case email == u.Email:
			return fmt.Errorf("%w: user %s", ErrSameEmail, id)
		}
		return nil
	})
}

// Recover stores a new recovery link of purpose (Reset or Magic) for user
// id of tenantID, to the user's own address, replacing the user's last one
// of that purpose, and returns it. The link leads to to once used, which
// the caller has checked. A user with no address is ErrNoEmail and a
// disabled one ErrDisabled; a link asked for within ResendAfter of the
// last is a *TooSoonError. The address need not be verified: using the
// link, which only its mailbox can, verifies it.
func (s *Store) Recover(tenantID, id, purpose string, to Target) (Link, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Link{}, err
	}
	if purpose != Reset && purpose != Magic {
		return Link{}, fmt.Errorf("%w: purpose %q", ErrInvalid, purpose)
	}
	if err := directory.ValidUserID(id); err != nil {
		return Link{}, err
	}
	ttl := ResetTTL
	if purpose == Magic {
		ttl = MagicTTL
	}
	base := record{Provider: to.Provider, App: to.App, Return: to.Return}
	return s.issue(sc, tenantID, id, purpose, ttl, base, func(u directory.User, rec *record) error {
		switch {
		case u.Disabled:
			return fmt.Errorf("%w: user %s", ErrDisabled, id)
		case u.Email == "":
			return fmt.Errorf("%w: user %s", ErrNoEmail, id)
		}
		rec.Email = u.Email
		return nil
	})
}

// issue stores rec, completed by fill from the user as stored, as user
// id's link of purpose lasting ttl, unless the last one is younger than
// ResendAfter, and returns it sealed.
func (s *Store) issue(sc tenant.Scope, tenantID, id, purpose string, ttl time.Duration, rec record,
	fill func(directory.User, *record) error) (Link, error) {
	var raw [idSize + secretSize]byte
	if _, err := io.ReadFull(s.rand, raw[:]); err != nil {
		return Link{}, fmt.Errorf("emailtoken: random: %w", err)
	}
	secret := raw[idSize:]
	hash := sha256.Sum256(secret)
	now := s.clk.Now().UTC()
	rec.ID, rec.SecretHash, rec.Created, rec.Expires = hex.EncodeToString(raw[:idSize]), hash[:], now, now.Add(ttl)
	_, err := s.ts.Update(sc, func(tx *tenant.Tx) error {
		u, err := directory.UserIn(tx, id)
		if err != nil {
			return err
		}
		if err := fill(u, &rec); err != nil {
			return err
		}
		last, ok, err := get(tx, id, purpose)
		if err != nil {
			return err
		}
		if ok && now.Before(last.Created.Add(ResendAfter)) {
			return &TooSoonError{Retry: last.Created.Add(ResendAfter)}
		}
		return put(tx, id, purpose, rec)
	})
	if err != nil {
		return Link{}, err
	}
	tok, err := json.Marshal(token{Tenant: tenantID, User: id, ID: rec.ID, Secret: secret, Expires: rec.Expires.Unix()})
	if err != nil {
		return Link{}, err
	}
	return Link{Token: s.keys.Seal(sealPrefix+purpose, tok), Purpose: purpose, Email: rec.Email, Expires: rec.Expires}, nil
}

// Redemption is a recovery link checked to be well formed, for tenantID
// and unexpired, ready to be used in a commit.
type Redemption struct {
	s       *Store
	purpose string
	t       token
	// User is the user the link is for.
	User string
}

// Redeem opens a recovery link of purpose (Reset or Magic) of tenantID
// for use, reading nothing: a link that does not open as purpose, or is
// for another tenant, is ErrInvalidToken, and one past its expiry
// ErrExpired. Redemption.In uses it.
func (s *Store) Redeem(tenantID, purpose, tok string) (*Redemption, error) {
	if purpose != Reset && purpose != Magic {
		return nil, fmt.Errorf("%w: purpose %q", ErrInvalid, purpose)
	}
	p, t, _, err := s.parse(tenantID, tok, purpose)
	if err != nil {
		return nil, err
	}
	return &Redemption{s: s, purpose: p, t: t, User: t.User}, nil
}

// OpenRecovery returns what a recovery link of purpose names, without
// using it, for the page that asks its holder to confirm. Errors are
// Redemption.In's.
func (s *Store) OpenRecovery(tenantID, purpose, tok string) (Pending, error) {
	rd, err := s.Redeem(tenantID, purpose, tok)
	if err != nil {
		return Pending{}, err
	}
	sc, _ := scopeOf(tenantID)
	var out Pending
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		rec, _, err := rd.check(tx)
		out = Pending{User: rd.User, Purpose: rd.purpose, Email: rec.Email, Expires: rec.Expires, Target: rec.target()}
		return err
	})
	if err != nil {
		return Pending{}, err
	}
	return out, nil
}

// check reads the link in tx and the user it is for, and holds them to
// what a recovery link needs.
func (rd *Redemption) check(tx *tenant.Tx) (record, directory.User, error) {
	rec, err := rd.s.live(tx, rd.purpose, rd.t)
	if err != nil {
		return record{}, directory.User{}, err
	}
	u, err := directory.UserIn(tx, rd.User)
	switch {
	case errors.Is(err, directory.ErrNotFound):
		return record{}, directory.User{}, ErrInvalidToken
	case err != nil:
		return record{}, directory.User{}, err
	case u.Disabled:
		return record{}, directory.User{}, fmt.Errorf("%w: user %s", ErrDisabled, rd.User)
	case u.Email != rec.Email:
		return record{}, directory.User{}, fmt.Errorf("%w: user %s", ErrStale, rd.User)
	}
	return rec, u, nil
}

// In uses the link in tx, the caller's commit: it deletes the link (for
// a reset, the user's magic link too) and marks the user's address
// verified, and returns the user as stored after it and where the link
// leads. The link must still be the user's live link of its purpose
// (else ErrInvalidToken, or ErrExpired), the user enabled (ErrDisabled)
// and its address the one the link was sent to (ErrStale). In an Update
// the read makes the commit conditional on the link being unchanged, so
// of two uses of one link one succeeds.
func (rd *Redemption) In(tx *tenant.Tx) (directory.User, Target, error) {
	rec, u, err := rd.check(tx)
	if err != nil {
		return directory.User{}, Target{}, err
	}
	if err := tx.Delete(storage.SpaceDirectory, directory.EmailTokenRow, rd.User, rd.purpose); err != nil {
		return directory.User{}, Target{}, err
	}
	if rd.purpose == Reset {
		if err := tx.Delete(storage.SpaceDirectory, directory.EmailTokenRow, rd.User, Magic); err != nil {
			return directory.User{}, Target{}, err
		}
	}
	if !u.EmailVerified {
		if u, err = rd.s.dir.VerifyEmailIn(tx, rd.User, rec.Email); err != nil {
			return directory.User{}, Target{}, err
		}
		// A verification link left for this address has done its job.
		if err := tx.Delete(storage.SpaceDirectory, directory.EmailTokenRow, rd.User, Verify); err != nil {
			return directory.User{}, Target{}, err
		}
	}
	return u, rec.target(), nil
}

// Use uses the link in a commit of its own, for a magic link, which
// changes nothing else.
func (rd *Redemption) Use() (directory.User, Target, error) {
	sc, _ := scopeOf(rd.t.Tenant)
	var (
		u  directory.User
		to Target
	)
	_, err := rd.s.ts.Update(sc, func(tx *tenant.Tx) error {
		var err error
		u, to, err = rd.In(tx)
		return err
	})
	if err != nil {
		return directory.User{}, Target{}, err
	}
	return u, to, nil
}

// Open returns what a link of tenantID names, without using it: for a
// page that asks its holder to confirm, since mail scanners and link
// previews fetch links nobody clicked. Errors are Use's, but for those
// that only using it finds (ErrStale, ErrTaken).
func (s *Store) Open(tenantID, tok string) (Pending, error) {
	purpose, t, sc, err := s.parse(tenantID, tok, Verify, Change)
	if err != nil {
		return Pending{}, err
	}
	var rec record
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		var err error
		rec, err = s.live(tx, purpose, t)
		return err
	})
	if err != nil {
		return Pending{}, err
	}
	return Pending{User: t.User, Purpose: purpose, Email: rec.Email, Expires: rec.Expires}, nil
}

// Use follows a link of tenantID: it deletes the link and, in the same
// commit, marks the user's address verified or moves the user to the
// link's new address, verified, dropping any verification link left for
// the old one. Of two uses of one link, one succeeds and the other gets
// ErrInvalidToken. A link that does not open, is for another tenant, or
// names no stored link with its secret is ErrInvalidToken; one past its
// expiry ErrExpired; a verification link for an address the user no
// longer has ErrStale; a change to an address another user took since
// ErrTaken. A refused link stays as it was.
func (s *Store) Use(tenantID, tok string) (Result, error) {
	purpose, t, sc, err := s.parse(tenantID, tok, Verify, Change)
	if err != nil {
		return Result{}, err
	}
	var out Result
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		rec, err := s.live(tx, purpose, t)
		if err != nil {
			return err
		}
		if err := tx.Delete(storage.SpaceDirectory, directory.EmailTokenRow, t.User, purpose); err != nil {
			return err
		}
		out = Result{Purpose: purpose}
		cur, err := directory.UserIn(tx, t.User)
		if errors.Is(err, directory.ErrNotFound) {
			return ErrInvalidToken
		}
		if err != nil {
			return err
		}
		if purpose == Verify && cur.Email != rec.Email {
			return fmt.Errorf("%w: user %s", ErrStale, t.User)
		}
		if purpose == Change {
			out.Previous = cur.Email
		}
		u, err := s.dir.VerifyEmailIn(tx, t.User, rec.Email)
		switch {
		case errors.Is(err, directory.ErrExists):
			return fmt.Errorf("%w: %s", ErrTaken, rec.Email)
		case errors.Is(err, directory.ErrNotFound):
			return ErrInvalidToken
		case err != nil:
			return err
		}
		out.User = u
		if purpose == Change {
			// The old address's verification link must not verify the
			// new one, or anything else.
			return tx.Delete(storage.SpaceDirectory, directory.EmailTokenRow, t.User, Verify)
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return out, nil
}

// Revoke deletes user id's outstanding link of purpose, if there is one:
// for a change the user cancels, or an address an admin set.
func (s *Store) Revoke(tenantID, id, purpose string) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := validPurpose(purpose); err != nil {
		return err
	}
	if err := directory.ValidUserID(id); err != nil {
		return err
	}
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		return tx.Delete(storage.SpaceDirectory, directory.EmailTokenRow, id, purpose)
	})
	return err
}

// Outstanding returns user id's live link of purpose, without its token,
// and whether there is one: for a page that says a change is waiting.
func (s *Store) Outstanding(tenantID, id, purpose string) (Pending, bool, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Pending{}, false, err
	}
	if err := validPurpose(purpose); err != nil {
		return Pending{}, false, err
	}
	if err := directory.ValidUserID(id); err != nil {
		return Pending{}, false, err
	}
	var rec record
	var ok bool
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		var err error
		rec, ok, err = get(tx, id, purpose)
		return err
	})
	if err != nil || !ok || !s.clk.Now().Before(rec.Expires) {
		return Pending{}, false, err
	}
	return Pending{User: id, Purpose: purpose, Email: rec.Email, Expires: rec.Expires}, true, nil
}

// parse opens a link's token as one of purposes, checks that it is for
// tenantID and its expiry, reading nothing.
func (s *Store) parse(tenantID, tok string, purposes ...string) (string, token, tenant.Scope, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return "", token{}, tenant.Scope{}, err
	}
	for _, purpose := range purposes {
		b, err := s.keys.Open(sealPrefix+purpose, tok)
		if err != nil {
			continue
		}
		var t token
		if decode(b, &t) != nil || len(t.Secret) != secretSize || len(t.ID) != 2*idSize ||
			directory.ValidUserID(t.User) != nil || t.Tenant != tenantID {
			return "", token{}, tenant.Scope{}, ErrInvalidToken
		}
		if !s.clk.Now().Before(time.Unix(t.Expires, 0)) {
			return "", token{}, tenant.Scope{}, fmt.Errorf("%w: link %s", ErrExpired, t.ID)
		}
		return purpose, t, sc, nil
	}
	return "", token{}, tenant.Scope{}, ErrInvalidToken
}

// live reads the link t names in tx and checks that it is the stored one,
// holds t's secret and is unexpired. In an Update, the read makes the
// commit conditional on the link being unchanged.
func (s *Store) live(tx *tenant.Tx, purpose string, t token) (record, error) {
	rec, ok, err := get(tx, t.User, purpose)
	if err != nil {
		return record{}, err
	}
	if !ok || subtle.ConstantTimeCompare([]byte(rec.ID), []byte(t.ID)) != 1 {
		return record{}, ErrInvalidToken
	}
	h := sha256.Sum256(t.Secret)
	if subtle.ConstantTimeCompare(h[:], rec.SecretHash) != 1 {
		return record{}, ErrInvalidToken
	}
	if !s.clk.Now().Before(rec.Expires) {
		return record{}, fmt.Errorf("%w: link %s", ErrExpired, rec.ID)
	}
	return rec, nil
}

func get(tx *tenant.Tx, id, purpose string) (record, bool, error) {
	v, ok, err := tx.Get(storage.SpaceDirectory, directory.EmailTokenRow, id, purpose)
	if err != nil || !ok {
		return record{}, false, err
	}
	var rec record
	if err := decode(v, &rec); err != nil {
		return record{}, false, fmt.Errorf("emailtoken: link record of %s: %w", id, err)
	}
	return rec, true, nil
}

func put(tx *tenant.Tx, id, purpose string, rec record) error {
	v, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return tx.Put(storage.SpaceDirectory, v, directory.EmailTokenRow, id, purpose)
}

func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(v)
}
