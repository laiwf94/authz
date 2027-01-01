package config

// Recovery lets the users of a password provider recover their account by
// email, from its sign-in form (docs/DIRECTORY.md, "Password reset and
// magic links"). Its presence turns on password reset; the links need the
// gateway's mail settings, without which the form offers none.
type Recovery struct {
	// MagicLink also offers sign-in with a single-use link mailed to the
	// user's address, instead of the password.
	MagicLink bool `json:"magic_link"`
	// RequestsPerHour is how many reset and magic link requests one
	// client address may make to the provider in an hour, in a burst or
	// spread out (DefaultRecoveryRequests when zero). One user is sent at
	// most one link of each kind a minute whatever the address.
	RequestsPerHour int `json:"requests_per_hour"`
}

// Limits on recovery requests.
const (
	DefaultRecoveryRequests = 10
	MaxRecoveryRequests     = 1000
)

// Requests is RequestsPerHour resolved.
func (r *Recovery) Requests() int {
	if r.RequestsPerHour == 0 {
		return DefaultRecoveryRequests
	}
	return r.RequestsPerHour
}

func (r *Recovery) validate(path string, pc *Result) {
	if r.RequestsPerHour < 0 || r.RequestsPerHour > MaxRecoveryRequests {
		pc.Errorf(path+".requests_per_hour", "must be 1 to %d, or 0 for %d", MaxRecoveryRequests, DefaultRecoveryRequests)
	}
}
