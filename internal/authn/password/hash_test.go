package password_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/laiwf94/authz/internal/authn/password"
)

const horse = "correct horse battery staple"

// Hashes written by other implementations: the argon2 reference
// implementation's test vector, bcrypt's from OpenBSD and John the Ripper,
// and scrypt and PBKDF2 from Python's hashlib in each format's encoding.
var vectors = []struct {
	name, encoded, password string
	alg                     password.Algorithm
}{
	{"argon2id reference", "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "password", password.Argon2id},
	{"argon2i reference", "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA", "password", password.Argon2i},
	{"bcrypt 2a", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U", password.Bcrypt},
	{"bcrypt 2b", "$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U", password.Bcrypt},
	{"bcrypt 2y", "$2y$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U", password.Bcrypt},
	{"bcrypt cost 10", "$2a$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga", "allmine", password.Bcrypt},
	{"scrypt passlib", "$scrypt$ln=10,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", horse, password.Scrypt},
	{"pbkdf2 django sha256", "pbkdf2_sha256$1000$djsalt1234$XUJ5KljA6WWNV3ofeVJzMBWj+rS2FFvOO5jQg+FX//4=", horse, password.PBKDF2},
	{"pbkdf2 django sha1", "pbkdf2_sha1$1000$djsalt1234$2YvLtHnnueLyEUJlr7Ke+9C5O38=", horse, password.PBKDF2},
	{"pbkdf2 passlib sha1", "$pbkdf2$1000$AAECAwQFBgcICQoLDA0ODw$AOm/kOb/.YAZ3ZwSogYgNu9fO1g", horse, password.PBKDF2},
	{"pbkdf2 passlib sha256", "$pbkdf2-sha256$1000$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", horse, password.PBKDF2},
	{"pbkdf2 passlib sha512", "$pbkdf2-sha512$1000$AAECAwQFBgcICQoLDA0ODw$A6AmFIti7CKlYdoPiV9jf1d9llp37o27Wms8Zx8fwMJGCOigJzAthOW3Pg.XF5PnNiYnsQsIz1N5NtynrEm78w", horse, password.PBKDF2},
	{"pbkdf2 phc sha256", "$pbkdf2-sha256$i=1000,l=32$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", horse, password.PBKDF2},
}

func TestVectors(t *testing.T) {
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			h, err := password.Parse(v.encoded, password.DefaultLimits)
			if err != nil {
				t.Fatal(err)
			}
			if h.Algorithm != v.alg {
				t.Errorf("algorithm %s, want %s", h.Algorithm, v.alg)
			}
			for pw, want := range map[string]bool{v.password: true, v.password + "x": false, "": false, strings.ToUpper(v.password): false} {
				if pw == v.password && !want {
					continue
				}
				got, err := h.Matches(pw)
				if err != nil || got != want {
					t.Errorf("Matches(%d bytes) = %v, %v; want %v", len(pw), got, err, want)
				}
			}
			if h.Current(password.DefaultParams) {
				t.Error("an imported hash counts as current")
			}
		})
	}
}

func TestBcryptReadsSeventyTwoBytes(t *testing.T) {
	pw := strings.Repeat("a", 71) + "b"
	enc, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	h, err := password.Parse(string(enc), password.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if h.Cost != bcrypt.MinCost {
		t.Errorf("cost %d", h.Cost)
	}
	for pw, want := range map[string]bool{pw: true, pw + "anything": true, pw[:71]: false, pw[:71] + "c": false} {
		if got, err := h.Matches(pw); err != nil || got != want {
			t.Errorf("Matches(%d bytes) = %v, %v; want %v", len(pw), got, err, want)
		}
	}
}

var cheap = password.Params{Time: 1, MemoryKiB: 64, Threads: 1}

func TestNewRoundTrip(t *testing.T) {
	a, err := password.New(horse, cheap, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Errorf("encoded %q", a)
	}
	b, err := password.New(horse, cheap, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("two hashes of one password are equal: the salt is not random")
	}
	h, err := password.Parse(a, password.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if h.Argon2 != cheap || len(h.Salt) != password.SaltLen || len(h.Key) != password.KeyLen {
		t.Errorf("parsed %+v", h)
	}
	if !h.Current(cheap) || h.Current(password.Params{Time: 2, MemoryKiB: 64, Threads: 1}) {
		t.Error("Current")
	}
	if ok, err := h.Matches(horse); !ok || err != nil {
		t.Errorf("Matches = %v, %v", ok, err)
	}
	if ok, err := h.Matches(horse[1:]); ok || err != nil {
		t.Errorf("Matches(wrong) = %v, %v", ok, err)
	}
	// A hash with the package's parameters but another salt length is
	// not current either.
	short := strings.Replace(a, "$"+strings.Split(a, "$")[4]+"$", "$c29tZXNhbHQ$", 1)
	if h, err := password.Parse(short, password.DefaultLimits); err != nil || h.Current(cheap) {
		t.Errorf("8-byte salt: %v, current %v", err, h.Current(cheap))
	}
}

func TestNewDefaultParams(t *testing.T) {
	enc, err := password.New(horse, password.DefaultParams, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=65536,t=5,p=1$") {
		t.Errorf("encoded %q", enc)
	}
	h, err := password.Parse(enc, password.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.Matches(horse); !ok || err != nil {
		t.Errorf("Matches = %v, %v", ok, err)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestNewRefuses(t *testing.T) {
	if _, err := password.New(strings.Repeat("x", password.MaxLen+1), cheap, rand.Reader); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("long password: %v", err)
	}
	if _, err := password.New(horse, password.Params{Time: 1, MemoryKiB: 4, Threads: 1}, rand.Reader); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("4 KiB: %v", err)
	}
	if _, err := password.New(horse, cheap, failReader{}); err == nil || errors.Is(err, password.ErrInvalid) {
		t.Errorf("random failure: %v", err)
	}
}

func TestParamsValidate(t *testing.T) {
	for _, tc := range []struct {
		p  password.Params
		ok bool
	}{
		{password.DefaultParams, true},
		{password.Params{Time: 1, MemoryKiB: 46 * 1024, Threads: 1}, true},
		{password.Params{Time: 2, MemoryKiB: 19 * 1024, Threads: 1}, true},
		{password.Params{Time: 3, MemoryKiB: 12 * 1024, Threads: 1}, true},
		{password.Params{Time: 4, MemoryKiB: 9 * 1024, Threads: 1}, true},
		{password.Params{Time: 5, MemoryKiB: 7 * 1024, Threads: 1}, true},
		{password.Params{Time: 1, MemoryKiB: 19 * 1024, Threads: 1}, false},
		{password.Params{Time: 16, MemoryKiB: 6 * 1024, Threads: 1}, false},
		{password.Params{Time: 0, MemoryKiB: 64 * 1024, Threads: 1}, false},
		{password.Params{Time: 17, MemoryKiB: 64 * 1024, Threads: 1}, false},
		{password.Params{Time: 3, MemoryKiB: 64 * 1024, Threads: 0}, false},
		{password.Params{Time: 3, MemoryKiB: 64 * 1024, Threads: 17}, false},
		{password.Params{Time: 3, MemoryKiB: 1<<20 + 1, Threads: 4}, false},
		{password.Params{Time: 1, MemoryKiB: 1 << 20, Threads: 16}, true},
	} {
		if err := tc.p.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok %v", tc.p, err, tc.ok)
		} else if err != nil && !errors.Is(err, password.ErrInvalid) {
			t.Errorf("%s: %v is not ErrInvalid", tc.p, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	small := password.Limits{MemoryBytes: 1 << 20, Argon2Time: 2, BcryptCost: 6, ScryptP: 1, PBKDF2Iterations: 999}
	for _, tc := range []struct {
		name, encoded string
		want          error
	}{
		{"empty", "", password.ErrUnsupported},
		{"md5 crypt", "$1$saltsalt$qjXMvbEw8oaL.CzflDugX/", password.ErrUnsupported},
		{"sha512 crypt", "$6$salt$hash", password.ErrUnsupported},
		{"plain", "hunter2", password.ErrUnsupported},
		{"huge", "$argon2id$" + strings.Repeat("a", 5000), password.ErrInvalid},
		{"argon2 fields", "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ", password.ErrInvalid},
		{"argon2 v16", "$argon2id$v=16$m=64,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrUnsupported},
		{"argon2 no version", "$argon2id$m=64,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 order", "$argon2id$v=19$t=1,m=64,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 extra", "$argon2id$v=19$m=64,t=1,p=1,k=2$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 zero lead", "$argon2id$v=19$m=064,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 sign", "$argon2id$v=19$m=+64,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 overflow", "$argon2id$v=19$m=4294967296,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 no value", "$argon2id$v=19$m=,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 p=0", "$argon2id$v=19$m=64,t=1,p=0$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 p=256", "$argon2id$v=19$m=4096,t=1,p=256$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 t=0", "$argon2id$v=19$m=64,t=0,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 m<8p", "$argon2id$v=19$m=15,t=1,p=2$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 short salt", "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 padded salt", "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ=$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrInvalid},
		{"argon2 short key", "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1a", password.ErrInvalid},
		{"argon2 memory", "$argon2id$v=19$m=2048,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrTooCostly},
		{"argon2 time", "$argon2i$v=19$m=64,t=3,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", password.ErrTooCostly},
		{"bcrypt short", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOe", password.ErrInvalid},
		{"bcrypt layout", "$2a$5$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeWW", password.ErrInvalid},
		{"bcrypt cost 3", "$2a$03$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", password.ErrInvalid},
		{"bcrypt cost 32", "$2a$32$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", password.ErrInvalid},
		{"bcrypt cost x", "$2a$1x$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", password.ErrInvalid},
		{"bcrypt character", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOe+", password.ErrInvalid},
		{"bcrypt 2x", "$2x$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", password.ErrUnsupported},
		{"bcrypt cost", "$2b$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga", password.ErrTooCostly},
		{"scrypt fields", "$scrypt$ln=10,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA", password.ErrInvalid},
		{"scrypt names", "$scrypt$n=1024,r=8,p=1$c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrInvalid},
		{"scrypt ln=0", "$scrypt$ln=0,r=8,p=1$c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrInvalid},
		{"scrypt ln=31", "$scrypt$ln=31,r=8,p=1$c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrInvalid},
		{"scrypt rp", "$scrypt$ln=4,r=65536,p=16384$c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrInvalid},
		{"scrypt salt", "$scrypt$ln=4,r=8,p=1$$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrInvalid},
		{"scrypt key", "$scrypt$ln=4,r=8,p=1$c2FsdA$bHXo!ks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrInvalid},
		{"scrypt memory", "$scrypt$ln=11,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrTooCostly},
		{"scrypt memory r", "$scrypt$ln=30,r=1073741823,p=1$c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrTooCostly},
		{"scrypt p", "$scrypt$ln=4,r=8,p=2$c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ", password.ErrTooCostly},
		{"pbkdf2 digest", "$pbkdf2-md5$1000$AAECAwQFBgcICQoLDA0ODw$AOm/kOb/.YAZ3ZwSogYgNu9fO1g", password.ErrUnsupported},
		{"pbkdf2 fields", "$pbkdf2-sha256$1000$AAECAwQFBgcICQoLDA0ODw", password.ErrInvalid},
		{"pbkdf2 rounds", "$pbkdf2-sha256$x$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", password.ErrInvalid},
		{"pbkdf2 zero", "$pbkdf2-sha256$0$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", password.ErrInvalid},
		{"pbkdf2 phc names", "$pbkdf2-sha256$i=1000,k=32$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", password.ErrInvalid},
		{"pbkdf2 phc length", "$pbkdf2-sha256$i=1000,l=31$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", password.ErrInvalid},
		{"pbkdf2 phc ab64", "$pbkdf2-sha256$i=1000,l=32$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8.Z4", password.ErrInvalid},
		{"pbkdf2 salt", "$pbkdf2-sha256$1000$AA!CAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", password.ErrInvalid},
		{"pbkdf2 key", "$pbkdf2-sha256$1000$AAECAwQFBgcICQoLDA0ODw$ppsX", password.ErrInvalid},
		{"pbkdf2 long key", "$pbkdf2$1000$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", password.ErrInvalid},
		{"pbkdf2 iterations", "$pbkdf2-sha256$1000$AAECAwQFBgcICQoLDA0ODw$ppsXnjrdPB4KryJ6DrOqKqhkWrhv7PbKAMF1Eml8cZ4", password.ErrTooCostly},
		{"django fields", "pbkdf2_sha256$1000$djsalt1234", password.ErrInvalid},
		{"django digest", "pbkdf2_sha512$1000$djsalt1234$XUJ5KljA6WWNV3ofeVJzMBWj+rS2FFvOO5jQg+FX//4=", password.ErrUnsupported},
		{"django rounds", "pbkdf2_sha256$01000$djsalt1234$XUJ5KljA6WWNV3ofeVJzMBWj+rS2FFvOO5jQg+FX//4=", password.ErrInvalid},
		{"django salt", "pbkdf2_sha256$1000$$XUJ5KljA6WWNV3ofeVJzMBWj+rS2FFvOO5jQg+FX//4=", password.ErrInvalid},
		{"django unpadded", "pbkdf2_sha256$1000$djsalt1234$XUJ5KljA6WWNV3ofeVJzMBWj+rS2FFvOO5jQg+FX//4", password.ErrInvalid},
		{"django short", "pbkdf2_sha256$1000$djsalt1234$XUJ5KljA6WWNV3of", password.ErrInvalid},
		{"django long key", "pbkdf2_sha1$1000$djsalt1234$XUJ5KljA6WWNV3ofeVJzMBWj+rS2FFvOO5jQg+FX//4=", password.ErrInvalid},
		{"django iterations", "pbkdf2_sha256$1000$djsalt1234$XUJ5KljA6WWNV3ofeVJzMBWj+rS2FFvOO5jQg+FX//4=", password.ErrTooCostly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := password.Parse(tc.encoded, small); !errors.Is(err, tc.want) {
				t.Errorf("Parse = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestMatchesUnknown(t *testing.T) {
	if _, err := (password.Hash{}).Matches("x"); !errors.Is(err, password.ErrUnsupported) {
		t.Errorf("zero Hash: %v", err)
	}
	if _, err := (password.Hash{Algorithm: password.PBKDF2, Digest: "md5", Cost: 1, Key: make([]byte, 16)}).Matches("x"); err == nil {
		t.Error("PBKDF2 with an unknown digest matched")
	}
	if _, err := (password.Hash{Algorithm: password.Scrypt, Cost: 1, R: 1 << 20, P: 1 << 20, Key: make([]byte, 16)}).Matches("x"); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("scrypt beyond its own limits: %v", err)
	}
	if _, err := (password.Hash{Algorithm: password.Bcrypt}).Matches("x"); !errors.Is(err, password.ErrInvalid) {
		t.Errorf("bcrypt without a hash: %v", err)
	}
}

// FuzzParse holds Parse to its limits: whatever it accepts names a known
// algorithm within them, can be checked without error, and parses the
// same again.
func FuzzParse(f *testing.F) {
	for _, v := range vectors {
		f.Add(v.encoded)
	}
	f.Add("$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc")
	f.Add("$scrypt$ln=4,r=8,p=1$c2FsdA$bHXojks4sm1uMH4CDw9EcLZ/muyLxbYYc9xGzvNAnuQ")
	f.Add("$pbkdf2-sha512$i=10,l=64$AAECAwQFBgcICQoLDA0ODw$A6AmFIti7CKlYdoPiV9jf1d9llp37o27Wms8Zx8fwMJGCOigJzAthOW3Pg/XF5PnNiYnsQsIz1N5NtynrEm78w")
	lim := password.Limits{MemoryBytes: 1 << 20, Argon2Time: 2, BcryptCost: 5, ScryptP: 2, PBKDF2Iterations: 2000}
	f.Fuzz(func(t *testing.T, s string) {
		h, err := password.Parse(s, lim)
		if err != nil {
			if !errors.Is(err, password.ErrInvalid) && !errors.Is(err, password.ErrUnsupported) && !errors.Is(err, password.ErrTooCostly) {
				t.Fatalf("Parse(%q): untyped error %v", s, err)
			}
			return
		}
		switch h.Algorithm {
		case password.Argon2id, password.Argon2i, password.Bcrypt, password.Scrypt, password.PBKDF2:
		default:
			t.Fatalf("Parse(%q): algorithm %q", s, h.Algorithm)
		}
		if _, err := h.Matches("password"); err != nil {
			t.Fatalf("Parse(%q) accepted a hash Matches refuses: %v", s, err)
		}
		again, err := password.Parse(s, lim)
		if err != nil || again.Algorithm != h.Algorithm || !bytes.Equal(again.Key, h.Key) || !bytes.Equal(again.Salt, h.Salt) {
			t.Fatalf("Parse(%q) is not stable: %v", s, err)
		}
	})
}
