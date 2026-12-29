package password_test

import (
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/laiwf94/authz/internal/authn/password"
)

// BenchmarkMatches is checking one password against each kind of hash a
// directory holds: argon2id with DefaultParams, RFC 9106's second option
// and OWASP's lowest, and imported hashes at the costs their systems
// write today. docs/DIRECTORY.md, "Cost of a sign-in", has the numbers.
func BenchmarkMatches(b *testing.B) {
	argon := func(p password.Params) string {
		enc, err := password.New(horse, p, rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		return enc
	}
	bc := func(cost int) string {
		enc, err := bcrypt.GenerateFromPassword([]byte(horse), cost)
		if err != nil {
			b.Fatal(err)
		}
		return string(enc)
	}
	for _, c := range []struct{ name, encoded string }{
		{"argon2id-default", argon(password.DefaultParams)},
		{"argon2id-rfc9106", argon(password.Params{Time: 3, MemoryKiB: 64 * 1024, Threads: 4})},
		{"argon2id-owasp", argon(password.Params{Time: 2, MemoryKiB: 19 * 1024, Threads: 1})},
		{"bcrypt-10", bc(10)},
		{"bcrypt-12", bc(12)},
		// passlib's scrypt default (ln=16, r=8, p=1) and Django's PBKDF2
		// (1,000,000 rounds in 5.2), with hashlib's results for horse.
		{"scrypt-ln16", "$scrypt$ln=16,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA$4V1NaoRk5KJdVRaYmauQtAfj.wehqePdsxc6pUIURXU"},
		{"pbkdf2-sha256-1m", "pbkdf2_sha256$1000000$djsalt1234$BeGNbcihYmcwOIKPoY6iiBJW44qROq6F5TcRm4v4F00="},
	} {
		h, err := password.Parse(c.encoded, password.DefaultLimits)
		if err != nil {
			b.Fatalf("%s: %v", c.name, err)
		}
		if ok, err := h.Matches(horse); !ok || err != nil {
			b.Fatalf("%s does not match: %v", c.name, err)
		}
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				if _, err := h.Matches(horse); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
