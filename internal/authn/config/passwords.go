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
)

// Breached-password check values.
const (
	BreachAllow  = "allow"
	BreachRefuse = "refuse"
	// MaxBreachMinCount bounds min_count: a password seen more often than
	// this is common by any measure.
	MaxBreachMinCount = 1_000_000
)

// Passwords configures the passwords of directory users
// (docs/DIRECTORY.md).
type Passwords struct {
	// Breach refuses passwords found in breached password data. Off
	// unless it names a source.
	Breach Breach `json:"breach"`
	// Lockout throttles password sign-ins that keep failing, per
	// username and per client address.
	Lockout Lockout `json:"lockout"`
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
// password provider: it has an id, a type and a display name, and its
// users and their passwords are the directory's.
func (p *Provider) validatePassword(path string, pc *Result) {
	v := reflect.ValueOf(*p)
	t := v.Type()
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		switch name {
		case "", "-", "id", "type", "display_name":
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
	c.Passwords.Lockout.validate(pc)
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
