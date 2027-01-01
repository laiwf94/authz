package config

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/lockout"
	"github.com/laiwf94/authz/internal/authn/password"
)

// Breached-password check values.
const (
	BreachAllow  = "allow"
	BreachRefuse = "refuse"
	// MaxBreachMinCount bounds min_count: a password seen more often than
	// this is common by any measure.
	MaxBreachMinCount = 1_000_000
	// MaxConcurrentHashes bounds max_concurrent_hashes.
	MaxConcurrentHashes = 1024
)

// Passwords configures the passwords of directory users
// (docs/DIRECTORY.md).
type Passwords struct {
	// Policy is the password policy of tenants that have not set their
	// own: what a new password must meet wherever one is chosen.
	Policy Policy `json:"policy"`
	// Breach refuses passwords found in breached password data. Off
	// unless it names a source.
	Breach Breach `json:"breach"`
	// Lockout throttles password sign-ins that keep failing, per
	// username and per client address.
	Lockout Lockout `json:"lockout"`
	// Argon2id are the parameters new hashes take in tenants that have
	// not chosen their own; zero is password.DefaultParams. "authz
	// gateway tune-passwords" prints the ones for this machine.
	Argon2id Argon2id `json:"argon2id"`
	// MaxConcurrentHashes is the most password hashes computed at once,
	// others waiting their turn; it bounds the memory hashing takes to
	// this many times argon2id's memory_kib. Zero is the number of CPUs.
	MaxConcurrentHashes int `json:"max_concurrent_hashes"`
}

// Argon2id are argon2id's cost parameters (password.Params). Either all
// three members are set or none is.
type Argon2id struct {
	// Time is the number of passes over memory.
	Time int `json:"time"`
	// MemoryKiB is the memory one hash takes, in KiB.
	MemoryKiB int `json:"memory_kib"`
	// Threads is the number of lanes.
	Threads int `json:"threads"`
}

// Params is a as password.Params; zero when a is unset. Members out of
// range, which validation refuses, are clamped.
func (a Argon2id) Params() password.Params {
	return password.Params{Time: uint32(min(max(a.Time, 0), password.MaxTime)),
		MemoryKiB: uint32(min(max(a.MemoryKiB, 0), password.MaxMemoryKiB)), Threads: uint8(min(max(a.Threads, 0), password.MaxThreads))}
}

func (a Argon2id) validate(pc *Result) {
	const path = "$.passwords.argon2id"
	if a == (Argon2id{}) {
		return
	}
	bad := false
	for _, m := range []struct {
		name     string
		v        int
		min, max int
	}{
		{"time", a.Time, 1, password.MaxTime},
		{"memory_kib", a.MemoryKiB, password.MinMemoryKiB, password.MaxMemoryKiB},
		{"threads", a.Threads, 1, password.MaxThreads},
	} {
		if m.v < m.min || m.v > m.max {
			pc.Errorf(path+"."+m.name, "must be between %d and %d (set time, memory_kib and threads together)", m.min, m.max)
			bad = true
		}
	}
	if bad {
		return
	}
	if err := a.Params().Validate(); err != nil {
		pc.Errorf(path+".time", "memory_kib x time must be at least %d, the least work OWASP allows", password.MinWorkKiB)
	}
}

// StoreOptions are p's settings of a password store. The breached
// password check, which opens files, is Breach.Open's.
func (p Passwords) StoreOptions() password.Options {
	return password.Options{Defaults: p.Argon2id.Params(), MaxConcurrent: p.MaxConcurrentHashes, Policy: p.Policy.Policy()}
}

// Policy is the password policy (password.Policy): zero lengths are 8
// and 128 code points, and zero history remembers no passwords.
type Policy struct {
	// MinLength and MaxLength bound a password's length in Unicode code
	// points.
	MinLength int `json:"min_length"`
	MaxLength int `json:"max_length"`
	// History is how many of a user's passwords, the current one
	// included, a new one may not repeat.
	History int `json:"history"`
}

// Policy is p as a password.Policy.
func (p Policy) Policy() password.Policy {
	return password.Policy{MinLength: p.MinLength, MaxLength: p.MaxLength, History: p.History}
}

func (p Policy) validate(pc *Result) {
	const path = "$.passwords.policy"
	r := p.Policy().Resolved()
	switch {
	case p.MinLength < 0 || p.MinLength > password.MaxMaxLength:
		pc.Errorf(path+".min_length", "must be between 1 and %d", password.MaxMaxLength)
	case p.MaxLength != 0 && (p.MaxLength < password.MinMaxLength || p.MaxLength > password.MaxMaxLength):
		pc.Errorf(path+".max_length", "must be between %d and %d (NIST SP 800-63B asks that at least 64 characters be allowed)",
			password.MinMaxLength, password.MaxMaxLength)
	case r.MinLength > r.MaxLength:
		pc.Errorf(path+".min_length", "must not be above max_length (%d)", r.MaxLength)
	}
	if p.History < 0 || p.History > password.MaxHistory {
		pc.Errorf(path+".history", "must be between 0 and %d", password.MaxHistory)
	}
}

// Lockout is how failed password sign-ins are throttled (package
// lockout). Zero members take lockout's defaults.
type Lockout struct {
	// UserFailures is how many failures of one username in a row lock
	// it; at most 100, NIST SP 800-63B's limit.
	UserFailures int `json:"user_failures"`
	// AddrFailures is how many failures from one client address (an
	// IPv6 /64) lock it, whatever usernames they tried.
	AddrFailures int `json:"address_failures"`
	// Window is how long a counter lasts without a failure.
	Window Duration `json:"window"`
	// Lock is how long the first lock lasts; each further one doubles,
	// up to MaxLock.
	Lock    Duration `json:"lock"`
	MaxLock Duration `json:"max_lock"`
}

// Policy is l as a lockout.Policy.
func (l Lockout) Policy() lockout.Policy {
	return lockout.Policy{UserFailures: l.UserFailures, AddrFailures: l.AddrFailures, Window: time.Duration(l.Window),
		BaseLock: time.Duration(l.Lock), MaxLock: time.Duration(l.MaxLock)}
}

func (l Lockout) validate(pc *Result) {
	const path = "$.passwords.lockout"
	p := l.Policy()
	for _, m := range []struct {
		name     string
		set      bool
		min, max int64
		v        int64
		unit     time.Duration
	}{
		{"user_failures", l.UserFailures != 0, 1, lockout.MaxUserFailures, int64(l.UserFailures), 0},
		{"address_failures", l.AddrFailures != 0, 1, lockout.MaxIPFailures, int64(l.AddrFailures), 0},
		{"window", l.Window != 0, int64(lockout.MinWindow), int64(lockout.MaxWindow), int64(l.Window), 1},
		{"lock", l.Lock != 0, int64(lockout.MinLock), int64(lockout.MaxLock), int64(l.Lock), 1},
		{"max_lock", l.MaxLock != 0, int64(lockout.MinLock), int64(lockout.MaxLock), int64(l.MaxLock), 1},
	} {
		if !m.set || (m.v >= m.min && m.v <= m.max) {
			continue
		}
		if m.unit != 0 {
			pc.Errorf(path+"."+m.name, "must be between %s and %s", time.Duration(m.min), time.Duration(m.max))
		} else {
			pc.Errorf(path+"."+m.name, "must be between %d and %d", m.min, m.max)
		}
		return
	}
	if err := p.Validate(); err != nil {
		pc.Errorf(path+".max_lock", "must be at least lock (%s by default)", lockout.DefaultBaseLock)
	}
}

// validatePassword refuses every setting of an identity provider on a
// password provider: it has an id, a type, a display name and perhaps a
// registration and a recovery, and its users and their passwords are the
// directory's.
func (p *Provider) validatePassword(path string, pc *Result) {
	v := reflect.ValueOf(*p)
	t := v.Type()
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		switch name {
		case "", "-", "id", "type", "display_name", "registration", "recovery":
			continue
		}
		if !v.Field(i).IsZero() {
			pc.Errorf(path+"."+name, "identity provider setting on a password provider")
		}
	}
}

// Breach is the breached-password check: at most one of File, Dir and URL
// names where the k-anonymity ranges are (see package breach).
type Breach struct {
	// File is a file of "HASH:COUNT" lines ordered by hash.
	File string `json:"file"`
	// Dir is a directory of PREFIX.txt range files.
	Dir string `json:"dir"`
	// URL is an HTTPS range API's base, ending in "/", such as
	// https://api.pwnedpasswords.com/range/.
	URL string `json:"url"`
	// MinCount is how many times a password must have been seen to be
	// refused; 0 is 1.
	MinCount int `json:"min_count"`
	// Timeout bounds one lookup; 0 is breach.DefaultTimeout.
	Timeout Duration `json:"timeout"`
	// OnError is what happens to a password when the data cannot be
	// read: "allow" (the default) or "refuse".
	OnError string `json:"on_error"`
}

// Enabled reports whether b names a source.
func (b Breach) Enabled() bool { return b.File != "" || b.Dir != "" || b.URL != "" }

// set reports whether any member of b is set.
func (b Breach) set() bool { return b != Breach{} }

func (c *Config) validatePasswords(pc *Result) {
	c.Passwords.Policy.validate(pc)
	c.Passwords.Lockout.validate(pc)
	c.Passwords.Argon2id.validate(pc)
	if n := c.Passwords.MaxConcurrentHashes; n < 0 || n > MaxConcurrentHashes {
		pc.Errorf("$.passwords.max_concurrent_hashes", "must be between 0 and %d", MaxConcurrentHashes)
	}
	b := &c.Passwords.Breach
	const path = "$.passwords.breach"
	n := 0
	for _, s := range []string{b.File, b.Dir, b.URL} {
		if s != "" {
			n++
		}
	}
	if n > 1 {
		pc.Errorf(path, "set only one of file, dir and url")
	}
	if b.URL != "" {
		if err := breach.CheckURL(b.URL); err != nil {
			pc.Errorf(path+".url", "%q must be an absolute https URL whose path ends in \"/\", without user info, query or fragment", b.URL)
		}
	}
	if b.MinCount < 0 || b.MinCount > MaxBreachMinCount {
		pc.Errorf(path+".min_count", "must be between 0 and %d", MaxBreachMinCount)
	}
	if b.Timeout > Duration(breach.MaxTimeout) {
		pc.Errorf(path+".timeout", "must be at most %s", breach.MaxTimeout)
	} else if b.Timeout != 0 && b.Timeout < Duration(10*time.Millisecond) {
		pc.Errorf(path+".timeout", "must be at least 10ms")
	}
	switch b.OnError {
	case "", BreachAllow, BreachRefuse:
	default:
		pc.Errorf(path+".on_error", "must be %q or %q, not %q", BreachAllow, BreachRefuse, b.OnError)
	}
	if b.set() && !b.Enabled() {
		pc.Warnf(path, "has no file, dir or url: breached passwords are not checked")
	}
}

// Open builds the check b describes, opening its file or directory, and
// returns it with what closes them. Without a source it returns a nil
// Checker, which allows every password, and a no-op closer. client sends
// range API requests; nil is a default client.
func (b Breach) Open(client *http.Client) (*breach.Checker, io.Closer, error) {
	var (
		src    breach.Source
		closer io.Closer = nopCloser{}
		err    error
	)
	switch {
	case b.File != "":
		var f *breach.File
		f, err = breach.OpenFile(b.File)
		src, closer = f, f
	case b.Dir != "":
		var d *breach.Dir
		d, err = breach.OpenDir(b.Dir)
		src, closer = d, d
	case b.URL != "":
		src, err = breach.NewAPI(breach.APIOptions{URL: b.URL, Client: client})
	default:
		return nil, closer, nil
	}
	if err != nil {
		return nil, nopCloser{}, fmt.Errorf("passwords.breach: %w", err)
	}
	ck, err := breach.New(breach.Options{Source: src, MinCount: int64(b.MinCount), Timeout: time.Duration(b.Timeout),
		FailClosed: b.OnError == BreachRefuse})
	if err != nil {
		return nil, nopCloser{}, errors.Join(fmt.Errorf("passwords.breach: %w", err), closer.Close())
	}
	return ck, closer, nil
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }
