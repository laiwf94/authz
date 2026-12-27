package config

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/laiwf94/authz/internal/authn/breach"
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
