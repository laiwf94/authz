package password

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/tenant"
)

// The password policy, following NIST SP 800-63B (5.1.1.2): a length
// range counted in Unicode code points, no composition rules, refusal of
// passwords known from breaches, of the user's own username and email
// address, and (where a tenant asks for it) of the user's recent
// passwords.
const (
	// DefaultMinLength is the shortest password a policy that does not
	// set min_length accepts: NIST's floor for any memorized secret.
	// NIST asks for 15 where the password is the only factor.
	DefaultMinLength = 8
	// DefaultMaxLength is the longest password a policy that does not
	// set max_length accepts.
	DefaultMaxLength = 128
	// MinMaxLength is the lowest max_length allowed: NIST asks that at
	// least 64 characters be accepted.
	MinMaxLength = 64
	// MaxMaxLength is the highest max_length allowed: MaxLen bytes hold
	// at least this many code points of any kind.
	MaxMaxLength = MaxLen / utf8.UTFMax
	// MaxHistory is the most passwords a policy can remember. Checking
	// a new password against each one costs a hash.
	MaxHistory = 24
)

// Reasons a password policy refuses a password (PolicyError.Reason). The
// admin API answers with them.
const (
	ReasonTooShort    = "password_too_short"
	ReasonTooLong     = "password_too_long"
	ReasonMatchesUser = "password_matches_user"
	ReasonBreached    = "password_breached"
	ReasonReused      = "password_reused"
)

// ErrPolicy is a password the tenant's password policy refuses. The error
// is a *PolicyError, which says why.
var ErrPolicy = errors.New("password: refused by the password policy")

// PolicyError is a password refused by the policy: Reason is one of the
// Reason constants, and the message says what the policy asks for. It
// never holds the password.
type PolicyError struct {
	Reason string
	msg    string
}

func (e *PolicyError) Error() string { return "password: " + e.msg }

// Is makes errors.Is(err, ErrPolicy) true.
func (e *PolicyError) Is(target error) bool { return target == ErrPolicy }

func refuse(reason, format string, a ...any) error {
	return &PolicyError{Reason: reason, msg: fmt.Sprintf(format, a...)}
}

// Policy is the rules a new password must meet in a tenant. Zero
// MinLength and MaxLength are DefaultMinLength and DefaultMaxLength;
// zero History remembers no passwords.
type Policy struct {
	// MinLength and MaxLength bound the length of a password in Unicode
	// code points.
	MinLength int `json:"min_length,omitempty"`
	MaxLength int `json:"max_length,omitempty"`
	// History is how many of the user's passwords, the current one
	// included, a new one may not repeat. 1 refuses only the current
	// password.
	History int `json:"history,omitempty"`
}

// Resolved is p with its zero lengths replaced by the defaults.
func (p Policy) Resolved() Policy {
	if p.MinLength == 0 {
		p.MinLength = DefaultMinLength
	}
	if p.MaxLength == 0 {
		p.MaxLength = DefaultMaxLength
	}
	return p
}

// Validate reports whether p is a policy a tenant may have: lengths of 1
// to MaxMaxLength with a maximum of at least MinMaxLength and not below
// the minimum, and a history of 0 to MaxHistory.
func (p Policy) Validate() error {
	r := p.Resolved()
	switch {
	case p.MinLength < 0 || p.MinLength > MaxMaxLength:
		return fmt.Errorf("%w: min_length must be between 1 and %d", ErrInvalid, MaxMaxLength)
	case p.MaxLength != 0 && (p.MaxLength < MinMaxLength || p.MaxLength > MaxMaxLength):
		return fmt.Errorf("%w: max_length must be between %d and %d", ErrInvalid, MinMaxLength, MaxMaxLength)
	case r.MinLength > r.MaxLength:
		return fmt.Errorf("%w: min_length %d is above max_length %d", ErrInvalid, r.MinLength, r.MaxLength)
	case p.History < 0 || p.History > MaxHistory:
		return fmt.Errorf("%w: history must be between 0 and %d", ErrInvalid, MaxHistory)
	}
	return nil
}

// TenantPolicy is a tenant's password policy as Policy returns it.
type TenantPolicy struct {
	// Policy is the policy in force, resolved.
	Policy Policy
	// Own is set when the tenant has a policy of its own; otherwise
	// Policy is the Store's default.
	Own bool
}

// Policy returns tenantID's password policy: its own, or the Store's
// default.
func (s *Store) Policy(tenantID string) (TenantPolicy, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return TenantPolicy{}, err
	}
	var tp TenantPolicy
	err = s.ts.View(sc, func(tx *tenant.Tx) error {
		tp, err = s.policy(tx)
		return err
	})
	return tp, err
}

func (s *Store) policy(tx *tenant.Tx) (TenantPolicy, error) {
	b, ok, err := tx.Get(storage.SpaceDirectory, directory.PasswordPolicyRow)
	if err != nil || !ok {
		return TenantPolicy{Policy: s.policyDefault}, err
	}
	var p Policy
	if err := decodeJSON(b, &p); err != nil {
		return TenantPolicy{}, fmt.Errorf("password policy: %w", err)
	}
	return TenantPolicy{Policy: p.Resolved(), Own: true}, nil
}

// SetPolicy gives tenantID a password policy of its own, which must pass
// Validate. It applies to passwords set from then on; passwords already
// set stay. A lower History forgets the older passwords at each user's
// next change. The zero Policy goes back to the Store's default.
func (s *Store) SetPolicy(tenantID string, p Policy) error {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return err
	}
	if err := p.Validate(); err != nil {
		return err
	}
	_, err = s.ts.Update(sc, func(tx *tenant.Tx) error {
		if p == (Policy{}) {
			return tx.Delete(storage.SpaceDirectory, directory.PasswordPolicyRow)
		}
		b, err := json.Marshal(p.Resolved())
		if err != nil {
			return err
		}
		return tx.Put(storage.SpaceDirectory, b, directory.PasswordPolicyRow)
	})
	return err
}

// Changed is what Change did besides storing the password.
type Changed struct {
	// Breach is what the breached-password check found; zero when the
	// Store has none. Breach.Err is set when the data could not be read
	// and the password was allowed regardless: log it.
	Breach breach.Result
}

// Change holds password to tenantID's password policy and, when it
// passes, stores it as user id's password as Set does. It is what every
// flow that changes a user's password calls: the admin API, and a reset
// through ChangeWith (registration, whose user does not exist yet, calls
// CheckNew). A refusal is a *PolicyError (ErrPolicy) saying why,
// checked in order of cost: length, the user's username and email
// address, the breached-password check, then the user's last History
// passwords, each a hash. A breached-password source that cannot
// be read refuses with breach.ErrUnavailable when the check fails closed.
// A user that does not exist is ErrNotFound.
func (s *Store) Change(ctx context.Context, tenantID, id, password string) (Changed, error) {
	return s.ChangeWith(ctx, tenantID, id, password, nil)
}

// ChangeWith is Change that also runs also, when set, in the commit that
// stores the password: an error from it stores nothing and is returned.
// A password reset uses up its link there, so a link works once and a
// password refused by the policy leaves the link working.
func (s *Store) ChangeWith(ctx context.Context, tenantID, id, password string, also func(*tenant.Tx) error) (Changed, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Changed{}, err
	}
	if err := validUser(id); err != nil {
		return Changed{}, err
	}
	if password == "" || !utf8.ValidString(password) {
		return Changed{}, fmt.Errorf("%w: a password is valid UTF-8 of 1 to %d bytes", ErrInvalid, MaxLen)
	}
	var (
		tp   TenantPolicy
		u    directory.User
		p    Params
		prev []string
	)
	if err := s.ts.View(sc, func(tx *tenant.Tx) error {
		if tp, err = s.policy(tx); err != nil {
			return err
		}
		if p, err = s.params(tx); err != nil {
			return err
		}
		if u, err = directory.UserIn(tx, id); err != nil {
			if errors.Is(err, directory.ErrNotFound) {
				return fmt.Errorf("%w: %s", ErrNotFound, id)
			}
			return err
		}
		prev, err = previous(tx, id, tp.Policy.History)
		return err
	}); err != nil {
		return Changed{}, err
	}
	pol := tp.Policy
	out, err := s.checkFresh(ctx, pol, u, password)
	if err != nil {
		return out, err
	}
	for _, encoded := range prev {
		same, err := s.matchesOld(ctx, encoded, password)
		if err != nil {
			return out, fmt.Errorf("password history of %s: %w", id, err)
		}
		if same {
			return out, refuse(ReasonReused, "a password may not repeat any of the user's last %d", pol.History)
		}
	}
	encoded, err := s.hash(ctx, tenantID, password, p)
	if err != nil {
		return out, err
	}
	return out, s.put(sc, id, Credential{Hash: encoded}, also)
}

// CheckNew holds password to tenantID's policy for u, a user about to be
// made with it (at registration, say), before anything is written: the
// checks of Change but history, which a new user has none of. A refusal
// is a *PolicyError; a breached-password source that cannot be read is
// breach.ErrUnavailable when the check fails closed.
func (s *Store) CheckNew(ctx context.Context, tenantID string, u directory.User, password string) (Changed, error) {
	sc, err := scopeOf(tenantID)
	if err != nil {
		return Changed{}, err
	}
	if password == "" || !utf8.ValidString(password) {
		return Changed{}, fmt.Errorf("%w: a password is valid UTF-8 of 1 to %d bytes", ErrInvalid, MaxLen)
	}
	var tp TenantPolicy
	if err := s.ts.View(sc, func(tx *tenant.Tx) error {
		tp, err = s.policy(tx)
		return err
	}); err != nil {
		return Changed{}, err
	}
	return s.checkFresh(ctx, tp.Policy, u, password)
}

// checkFresh holds password to pol for user u, in order of cost: length,
// u's names, then the breached-password check.
func (s *Store) checkFresh(ctx context.Context, pol Policy, u directory.User, password string) (Changed, error) {
	if n := utf8.RuneCountInString(password); n < pol.MinLength {
		return Changed{}, refuse(ReasonTooShort, "a password needs at least %d characters", pol.MinLength)
	} else if n > pol.MaxLength || len(password) > MaxLen {
		return Changed{}, refuse(ReasonTooLong, "a password may have at most %d characters", pol.MaxLength)
	}
	if what := matchesUser(password, u); what != "" {
		return Changed{}, refuse(ReasonMatchesUser, "a password may not be the user's %s", what)
	}
	var out Changed
	res, err := s.breach.Check(ctx, password)
	out.Breach = res
	switch {
	case errors.Is(err, breach.ErrBreached):
		return out, refuse(ReasonBreached, "this password has appeared in a data breach; choose another")
	case err != nil:
		return out, err
	}
	return out, nil
}

// matchesUser names the part of u's record password is, ignoring case:
// its username, email address or the part of the address before the @;
// "" when it is none of them.
func matchesUser(password string, u directory.User) string {
	switch {
	case strings.EqualFold(password, u.Username):
		return "username"
	case u.Email == "":
		return ""
	case strings.EqualFold(password, u.Email):
		return "email address"
	}
	if local, _, ok := strings.Cut(u.Email, "@"); ok && strings.EqualFold(password, local) {
		return "email address"
	}
	return ""
}

// matchesOld checks password against encoded, a hash from the user's
// history, in a hashing slot.
func (s *Store) matchesOld(ctx context.Context, encoded, password string) (bool, error) {
	h, err := Parse(encoded, s.limits)
	if err != nil {
		return false, err
	}
	if err := s.acquire(ctx); err != nil {
		return false, err
	}
	defer s.release()
	return h.Matches(password)
}

// previous returns the hashes a new password of user id is checked
// against under a history of n: the current password's, then up to n-1
// before it, newest first.
func previous(tx *tenant.Tx, id string, n int) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	c, ok, err := getCredential(tx, id)
	if err != nil {
		return nil, err
	}
	hist, err := getHistory(tx, id)
	if err != nil {
		return nil, err
	}
	var out []string
	if ok {
		out = append(out, c.Hash)
	}
	out = append(out, hist...)
	return out[:min(len(out), n)], nil
}

// history is the row of a user's earlier password hashes, newest first.
type history struct {
	Hashes []string `json:"hashes"`
}

func getHistory(tx *tenant.Tx, id string) ([]string, error) {
	b, ok, err := tx.Get(storage.SpaceDirectory, directory.PasswordHistoryRow, id)
	if err != nil || !ok {
		return nil, err
	}
	var h history
	if err := decodeJSON(b, &h); err != nil {
		return nil, fmt.Errorf("password history of %s: %w", id, err)
	}
	return h.Hashes, nil
}

// retire moves user id's current hash, old, into its history when it is
// replaced, keeping as many earlier hashes as the tenant's policy checks
// besides the current one, and dropping the history when it checks none.
func (s *Store) retire(tx *tenant.Tx, id, old string) error {
	tp, err := s.policy(tx)
	if err != nil {
		return err
	}
	keep := tp.Policy.History - 1
	if keep <= 0 || old == "" {
		return tx.Delete(storage.SpaceDirectory, directory.PasswordHistoryRow, id)
	}
	hist, err := getHistory(tx, id)
	if err != nil {
		return err
	}
	hashes := append([]string{old}, hist...)
	b, err := json.Marshal(history{Hashes: hashes[:min(len(hashes), keep)]})
	if err != nil {
		return err
	}
	return tx.Put(storage.SpaceDirectory, b, directory.PasswordHistoryRow, id)
}
