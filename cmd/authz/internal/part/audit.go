package part

import (
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
)

// The serve, gateway and mcp sections each have audit_log and the two
// rotation members beside it, audit_rotate_bytes and audit_rotate_age, with
// the same rules.

// CheckAuditRotation applies the rules on a section's audit_rotate_bytes
// and audit_rotate_age: each within audit.Rotation's limits, and only with
// audit_log.
func CheckAuditRotation(c *pcfg.Checker, auditLog string, bytes int64, age pcfg.Duration) {
	if err := (audit.Rotation{MaxBytes: bytes}).Validate(); err != nil {
		c.Errorf(c.Field("audit_rotate_bytes"), "%v", err)
	}
	if err := (audit.Rotation{MaxAge: time.Duration(age)}).Validate(); err != nil {
		c.Errorf(c.Field("audit_rotate_age"), "%v", err)
	}
	if auditLog == "" {
		if bytes != 0 {
			c.Errorf(c.Field("audit_rotate_bytes"), "needs audit_log")
		}
		if age != 0 {
			c.Errorf(c.Field("audit_rotate_age"), "needs audit_log")
		}
	}
}

// AuditRotation is the rotation a checked section's members configure.
func AuditRotation(bytes int64, age pcfg.Duration) audit.Rotation {
	return audit.Rotation{MaxBytes: bytes, MaxAge: time.Duration(age)}
}

// AuditRotationChanges names the rotation members that differ between a
// running configuration and a reloaded one; they apply on restart.
func AuditRotationChanges(a, b audit.Rotation) []string {
	var out []string
	if a.MaxBytes != b.MaxBytes {
		out = append(out, "audit_rotate_bytes")
	}
	if a.MaxAge != b.MaxAge {
		out = append(out, "audit_rotate_age")
	}
	return out
}

// The variables that make every subcommand sign checkpoints of its audit
// log. They are the platform's, not a section's: authz serve, gateway and
// mcp writing one file sign it with one key.
const (
	// AuditSigningKeyEnv holds the Ed25519 signing key in note form,
	// PRIVATE+KEY+<name>+<hash>+<key> ("authz audit keygen" makes one);
	// AuditSigningKeyEnv+"_FILE" names a file holding it instead.
	AuditSigningKeyEnv = "AUTHZ_AUDIT_SIGNING_KEY"
	// AuditCheckpointIntervalEnv is how often the state is signed when
	// records were added, a duration of at least audit.MinCheckpointEvery
	// (default audit.DefaultCheckpointEvery).
	AuditCheckpointIntervalEnv = "AUTHZ_AUDIT_CHECKPOINT_INTERVAL"
	// AuditRetainBytesEnv and AuditRetainAgeEnv are audit.Retention's
	// limits: rotated-out segments past them are removed once an
	// exported checkpoint covers them. They need the signing key.
	AuditRetainBytesEnv = "AUTHZ_AUDIT_RETAIN_BYTES"
	AuditRetainAgeEnv   = "AUTHZ_AUDIT_RETAIN_AGE"
	// AuditPreviousKeyEnv is, while the signing key is rotated, the
	// public key of the one it replaced (<name>+<hash>+<key>, as "authz
	// audit keygen" prints it), and AuditPreviousKeyUntilEnv the RFC 3339
	// time the overlap ends. Until then a checkpoint the old key signed
	// counts as the log's own (audit.Options.Previous).
	AuditPreviousKeyEnv      = "AUTHZ_AUDIT_PREVIOUS_KEY"
	AuditPreviousKeyUntilEnv = "AUTHZ_AUDIT_PREVIOUS_KEY_UNTIL"
)

// AuditSigning is the checkpoint configuration the environment gives.
// Signer is nil when no key is set.
type AuditSigning struct {
	Signer *audit.Signer
	Every  time.Duration
	Retain audit.Retention
	// Previous and PreviousUntil are the replaced key and the end of
	// its overlap; Previous is nil outside a rotation.
	Previous      *audit.Verifier
	PreviousUntil time.Time
}

// AuditSigningFromEnv reads AUTHZ_AUDIT_SIGNING_KEY (or its _FILE
// spelling), AUTHZ_AUDIT_CHECKPOINT_INTERVAL and the retention limits
// AUTHZ_AUDIT_RETAIN_BYTES and AUTHZ_AUDIT_RETAIN_AGE, and during a key
// rotation AUTHZ_AUDIT_PREVIOUS_KEY and AUTHZ_AUDIT_PREVIOUS_KEY_UNTIL. A
// malformed key,
// interval or limit, both spellings of the key, a key file that cannot be
// read, or an interval or a limit without a key is an error that starts
// with the variable's name and a colon; no error repeats the key.
func AuditSigningFromEnv(getenv func(string) string) (AuditSigning, error) {
	var out AuditSigning
	fileVar := AuditSigningKeyEnv + pcfg.SecretFileSuffix
	key, file := getenv(AuditSigningKeyEnv), getenv(fileVar)
	switch {
	case key != "" && file != "":
		return out, fmt.Errorf("%s: set by both %s and %s; unset one", AuditSigningKeyEnv, AuditSigningKeyEnv, fileVar)
	case file != "":
		var err error
		if key, err = pcfg.ReadSecretFile(file, 0); err != nil {
			return out, fmt.Errorf("%s: %v", fileVar, err)
		}
	}
	every := getenv(AuditCheckpointIntervalEnv)
	retainBytes, retainAge := getenv(AuditRetainBytesEnv), getenv(AuditRetainAgeEnv)
	prev, prevUntil := getenv(AuditPreviousKeyEnv), getenv(AuditPreviousKeyUntilEnv)
	if _, err := audit.ParseRetention(retainBytes, ""); err != nil {
		return out, fmt.Errorf("%s: %v", AuditRetainBytesEnv, err)
	}
	if _, err := audit.ParseRetention("", retainAge); err != nil {
		return out, fmt.Errorf("%s: %v", AuditRetainAgeEnv, err)
	}
	if key == "" {
		for _, v := range []struct{ name, val string }{
			{AuditCheckpointIntervalEnv, every}, {AuditRetainBytesEnv, retainBytes}, {AuditRetainAgeEnv, retainAge},
			{AuditPreviousKeyEnv, prev}, {AuditPreviousKeyUntilEnv, prevUntil},
		} {
			if v.val != "" {
				return out, fmt.Errorf("%s: needs %s", v.name, AuditSigningKeyEnv)
			}
		}
		return out, nil
	}
	out.Retain, _ = audit.ParseRetention(retainBytes, retainAge)
	name := AuditSigningKeyEnv
	if file != "" {
		name = fileVar
	}
	var err error
	if out.Signer, err = audit.ParseSigner(key); err != nil {
		return out, fmt.Errorf("%s: %s", name, strings.TrimPrefix(err.Error(), "audit: "))
	}
	if out.Every, err = audit.ParseCheckpointEvery(every); err != nil {
		return AuditSigning{}, fmt.Errorf("%s: %v", AuditCheckpointIntervalEnv, err)
	}
	if out.Previous, out.PreviousUntil, err = previousAuditKey(out.Signer, prev, prevUntil); err != nil {
		return AuditSigning{}, err
	}
	return out, nil
}

// previousAuditKey reads the replaced checkpoint key and the end of its
// overlap: both or neither, a public key that is not the signer's own,
// and an RFC 3339 time.
func previousAuditKey(s *audit.Signer, key, until string) (*audit.Verifier, time.Time, error) {
	switch {
	case key == "" && until == "":
		return nil, time.Time{}, nil
	case key == "":
		return nil, time.Time{}, fmt.Errorf("%s: needs %s", AuditPreviousKeyUntilEnv, AuditPreviousKeyEnv)
	case until == "":
		return nil, time.Time{}, fmt.Errorf("%s: needs %s, the RFC 3339 time the previous key stops counting", AuditPreviousKeyEnv, AuditPreviousKeyUntilEnv)
	}
	v, err := audit.ParseVerifier(key)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%s: %s", AuditPreviousKeyEnv, strings.TrimPrefix(err.Error(), "audit: "))
	}
	if v.String() == s.Verifier().String() {
		return nil, time.Time{}, fmt.Errorf("%s: is the public key of %s itself; a rotation needs a new signing key", AuditPreviousKeyEnv, AuditSigningKeyEnv)
	}
	t, err := time.Parse(time.RFC3339, until)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%s: %q is not an RFC 3339 time such as 2027-01-08T00:00:00Z", AuditPreviousKeyUntilEnv, until)
	}
	return v, t, nil
}

// Options adds the signer, its interval and a reporter of failed
// checkpoints to o. The reporter logs at warning level: a checkpoint that
// could not be written does not stop the subcommand, and the next one
// tries again.
func (s AuditSigning) Options(o audit.Options, log *slog.Logger) audit.Options {
	if s.Signer == nil {
		return o
	}
	o.Signer, o.CheckpointEvery, o.Retention = s.Signer, s.Every, s.Retain
	o.Previous, o.PreviousUntil = s.Previous, s.PreviousUntil
	o.OnCheckpointError = func(err error) {
		log.Warn("audit checkpoint not written; the next one tries again", "err", err.Error())
	}
	o.OnRetainError = func(err error) {
		log.Warn("audit segments not removed; the next rotation tries again", "err", err.Error())
	}
	return o
}
