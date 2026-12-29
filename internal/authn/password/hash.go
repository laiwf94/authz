// Package password keeps the passwords of a tenant's directory users and
// checks them at sign-in.
//
// New passwords are hashed with argon2id (RFC 9106) and written in the
// PHC string format, $argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>$<key>,
// with a 16-byte random salt and a 32-byte key. Each tenant chooses its own
// parameters (Params); a tenant that has not chosen any uses the Store's
// defaults, DefaultParams (64 MiB, 7 passes, 1 lane), which Tune chose
// for a 250 ms hash on the reference machine. Parameters below OWASP's
// equivalent argon2id configurations are refused.
//
// Hashes brought from another system are accepted as they are and checked
// with the algorithm they name:
//
//	$argon2id$v=19$m=..,t=..,p=..$salt$key   argon2id, also $argon2i$
//	$2a$, $2b$, $2y$ cost $ salt+hash         bcrypt
//	$scrypt$ln=..,r=..,p=..$salt$key          scrypt (passlib)
//	$pbkdf2-sha256$i=..,l=..$salt$key         PBKDF2, PHC form (sha1, sha256, sha512)
//	$pbkdf2-sha256$rounds$salt$key            PBKDF2, passlib form ($pbkdf2$ is SHA-1)
//	pbkdf2_sha256$rounds$salt$key             PBKDF2, Django form (sha1, sha256)
//
// The cost an imported hash names is bounded (Limits), so a hostile
// import file cannot make one sign-in take minutes or gigabytes. The
// first time a user signs in with a password whose hash is not argon2id
// with the tenant's current parameters, the Store hashes it again with
// them and replaces the stored hash: imported and outdated hashes move to
// the current ones without anyone resetting a password.
package password

import (
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// Errors returned by the package, wrapped with detail. Errors of the
// tenant registry (tenant.ErrNotFound, tenant.ErrDisabled) are returned
// as they are.
var (
	// ErrInvalid is a malformed argument, hash or parameter set.
	ErrInvalid = errors.New("password: invalid argument")
	// ErrUnsupported is a hash in a format the package does not read.
	ErrUnsupported = errors.New("password: unsupported hash format")
	// ErrTooCostly is a hash whose parameters are beyond Limits.
	ErrTooCostly = errors.New("password: hash parameters beyond limits")
	// ErrMismatch is a password that does not match the stored hash.
	ErrMismatch = errors.New("password: does not match")
	// ErrNoPassword is a user without a password, or with no such user.
	// Verify spends the time a real check would before returning it.
	ErrNoPassword = errors.New("password: no password set")
	// ErrNotFound is a user that is not in the directory.
	ErrNotFound = errors.New("password: no such user")
	// ErrRehash is a password that matched but whose new hash could not
	// be stored: the sign-in may go ahead.
	ErrRehash = errors.New("password matched; rehash")
)

// Fixed sizes of the hashes the package writes.
const (
	SaltLen = 16
	KeyLen  = 32
	// MaxLen is the longest password accepted, in bytes. NIST SP 800-63B
	// asks for at least 64 characters; 1 KiB leaves room for any
	// passphrase while keeping the hash input bounded.
	MaxLen = 1024
)

// Params are argon2id's cost parameters.
type Params struct {
	// Time is the number of passes over memory.
	Time uint32 `json:"time"`
	// MemoryKiB is the memory used, in KiB.
	MemoryKiB uint32 `json:"memory_kib"`
	// Threads is the degree of parallelism (lanes).
	Threads uint8 `json:"threads"`
}

// DefaultParams are 64 MiB, 7 passes and 1 lane: RFC 9106's second
// recommended memory, with the passes Tune finds for DefaultTarget (250
// ms) on the reference machine, the 4-vCPU runner class CI and the
// benchmarks run on (265 ms there; docs/DIRECTORY.md, "Cost of a
// sign-in"). Against RFC 9106's own option (3 passes over 4 lanes) a
// guess costs an attacker 7/3 as much work, and a busy server signs in
// four times as many users a second for the same time per hash, since
// one lane keeps a sign-in on one core.
var DefaultParams = Params{Time: 7, MemoryKiB: 64 * 1024, Threads: 1}

// Bounds on the parameters a tenant may choose.
const (
	// MinMemoryKiB is the least memory, OWASP's lowest argon2id option
	// (7 MiB with 5 passes).
	MinMemoryKiB = 7 * 1024
	// MinWorkKiB is the least memory times passes: OWASP's equivalent
	// options (46 MiB x 1, 19 MiB x 2, 12 MiB x 3, 9 MiB x 4, 7 MiB x 5)
	// all reach it.
	MinWorkKiB = 7 * 1024 * 5
	// MaxMemoryKiB is the most memory one hash may take, 1 GiB.
	MaxMemoryKiB = 1 << 20
	// MaxTime is the most passes.
	MaxTime = 16
	// MaxThreads is the most lanes.
	MaxThreads = 16
)

// String is the parameters as PHC writes them.
func (p Params) String() string {
	return fmt.Sprintf("m=%d,t=%d,p=%d", p.MemoryKiB, p.Time, p.Threads)
}

// Validate refuses parameters outside the bounds above.
func (p Params) Validate() error { return p.validate(MinMemoryKiB, MinWorkKiB) }

func (p Params) validate(minMem, minWork uint64) error {
	switch {
	case p.Time < 1 || p.Time > MaxTime:
		return fmt.Errorf("%w: argon2id time %d not in 1..%d", ErrInvalid, p.Time, MaxTime)
	case p.Threads < 1 || p.Threads > MaxThreads:
		return fmt.Errorf("%w: argon2id threads %d not in 1..%d", ErrInvalid, p.Threads, MaxThreads)
	case uint64(p.MemoryKiB) < minMem || p.MemoryKiB > MaxMemoryKiB:
		return fmt.Errorf("%w: argon2id memory %d KiB not in %d..%d", ErrInvalid, p.MemoryKiB, minMem, MaxMemoryKiB)
	case uint64(p.MemoryKiB) < 8*uint64(p.Threads):
		return fmt.Errorf("%w: argon2id memory %d KiB below 8 KiB per thread", ErrInvalid, p.MemoryKiB)
	case uint64(p.MemoryKiB)*uint64(p.Time) < minWork:
		return fmt.Errorf("%w: argon2id memory x time %d below %d", ErrInvalid, uint64(p.MemoryKiB)*uint64(p.Time), minWork)
	}
	return nil
}

// Limits bound the cost of checking a hash, whatever wrote it.
type Limits struct {
	// MemoryBytes is the most memory one check may take (argon2 and
	// scrypt).
	MemoryBytes uint64
	// Argon2Time is the most argon2 passes.
	Argon2Time uint32
	// BcryptCost is the highest bcrypt cost (2^cost rounds).
	BcryptCost int
	// ScryptP is the highest scrypt parallelism.
	ScryptP int
	// PBKDF2Iterations is the most PBKDF2 iterations.
	PBKDF2Iterations int
}

// DefaultLimits allow every cost a deployment uses in practice: 1 GiB,
// 16 argon2 passes, bcrypt cost 16 (several seconds), scrypt p 16 and
// 10 million PBKDF2 iterations.
var DefaultLimits = Limits{
	MemoryBytes:      1 << 30,
	Argon2Time:       MaxTime,
	BcryptCost:       16,
	ScryptP:          16,
	PBKDF2Iterations: 10_000_000,
}

// Algorithm names a hash's algorithm.
type Algorithm string

// Algorithms the package reads.
const (
	Argon2id Algorithm = "argon2id"
	Argon2i  Algorithm = "argon2i"
	Bcrypt   Algorithm = "bcrypt"
	Scrypt   Algorithm = "scrypt"
	PBKDF2   Algorithm = "pbkdf2"
)

// Hash is a parsed password hash.
type Hash struct {
	Algorithm Algorithm
	// Digest is PBKDF2's hash function: sha1, sha256 or sha512.
	Digest string
	// Argon2 parameters, for Argon2id and Argon2i.
	Argon2 Params
	// Cost is the bcrypt cost, the scrypt log2(N) or the PBKDF2
	// iterations.
	Cost int
	// R and P are scrypt's block size and parallelism.
	R, P int
	Salt []byte
	Key  []byte
	// bcrypt is the encoded bcrypt hash, which bcrypt checks itself.
	bcrypt []byte
}

var (
	b64    = base64.RawStdEncoding
	b64pad = base64.StdEncoding
)

// Parse reads an encoded hash in one of the formats the package
// supports and checks its parameters against lim.
func Parse(encoded string, lim Limits) (Hash, error) {
	if len(encoded) > 4096 {
		return Hash{}, fmt.Errorf("%w: hash longer than 4096 bytes", ErrInvalid)
	}
	var (
		h   Hash
		err error
	)
	switch {
	case strings.HasPrefix(encoded, "$argon2id$"):
		h, err = parseArgon2(Argon2id, encoded)
	case strings.HasPrefix(encoded, "$argon2i$"):
		h, err = parseArgon2(Argon2i, encoded)
	case strings.HasPrefix(encoded, "$2a$"), strings.HasPrefix(encoded, "$2b$"), strings.HasPrefix(encoded, "$2y$"):
		h, err = parseBcrypt(encoded)
	case strings.HasPrefix(encoded, "$scrypt$"):
		h, err = parseScrypt(encoded)
	case strings.HasPrefix(encoded, "$pbkdf2"):
		h, err = parsePBKDF2Dollar(encoded)
	case strings.HasPrefix(encoded, "pbkdf2_"):
		h, err = parseDjango(encoded)
	default:
		return Hash{}, ErrUnsupported
	}
	if err != nil {
		return Hash{}, err
	}
	return h, h.within(lim)
}

// fields splits "$a$b$c" into a, b, c, wanting exactly n fields.
func fields(encoded string, n int) ([]string, error) {
	f := strings.Split(strings.TrimPrefix(encoded, "$"), "$")
	if len(f) != n {
		return nil, fmt.Errorf("%w: want %d $-separated fields, have %d", ErrInvalid, n, len(f))
	}
	return f, nil
}

// kv reads "a=1,b=2" whose keys are exactly names, in order.
func kv(s string, names ...string) ([]uint64, error) {
	parts := strings.Split(s, ",")
	if len(parts) != len(names) {
		return nil, fmt.Errorf("%w: parameters %q, want %s", ErrInvalid, s, strings.Join(names, ","))
	}
	out := make([]uint64, len(parts))
	for i, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k != names[i] {
			return nil, fmt.Errorf("%w: parameters %q, want %s", ErrInvalid, s, strings.Join(names, ","))
		}
		n, err := number(v)
		if err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

// number reads a decimal without sign or leading zeros, below 2^32.
func number(s string) (uint64, error) {
	if s == "" || len(s) > 10 || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("%w: number %q", ErrInvalid, s)
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: number %q", ErrInvalid, s)
	}
	return n, nil
}

// decode reads unpadded standard base64; with ab64, passlib's variant
// that writes '.' for '+'.
func decode(what, s string, ab64 bool, minLen, maxLen int) ([]byte, error) {
	if ab64 {
		s = strings.ReplaceAll(s, ".", "+")
	}
	b, err := b64.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not base64", ErrInvalid, what)
	}
	if len(b) < minLen || len(b) > maxLen {
		return nil, fmt.Errorf("%w: %s of %d bytes, want %d..%d", ErrInvalid, what, len(b), minLen, maxLen)
	}
	return b, nil
}

// Lengths accepted in imported hashes.
const (
	minSalt, maxSalt = 1, 1024
	minKey, maxKey   = 16, 512
)

func parseArgon2(alg Algorithm, encoded string) (Hash, error) {
	f, err := fields(encoded, 5)
	if err != nil {
		return Hash{}, err
	}
	if f[1] != "v=19" {
		return Hash{}, fmt.Errorf("%w: argon2 version %q, only v=19", ErrUnsupported, f[1])
	}
	v, err := kv(f[2], "m", "t", "p")
	if err != nil {
		return Hash{}, err
	}
	if v[2] < 1 || v[2] > 255 || v[1] < 1 || v[0] < 8*v[2] {
		return Hash{}, fmt.Errorf("%w: argon2 parameters %s", ErrInvalid, f[2])
	}
	h := Hash{Algorithm: alg, Argon2: Params{MemoryKiB: uint32(v[0]), Time: uint32(v[1]), Threads: uint8(v[2])}}
	if h.Salt, err = decode("salt", f[3], false, 8, maxSalt); err != nil {
		return Hash{}, err
	}
	if h.Key, err = decode("key", f[4], false, minKey, maxKey); err != nil {
		return Hash{}, err
	}
	return h, nil
}

func parseBcrypt(encoded string) (Hash, error) {
	// $2b$10$ + 22 characters of salt + 31 of hash.
	if len(encoded) != 60 || encoded[3] != '$' || encoded[6] != '$' {
		return Hash{}, fmt.Errorf("%w: bcrypt hash is 60 characters", ErrInvalid)
	}
	cost, err := number(encoded[4:6])
	if err != nil && encoded[4] == '0' && encoded[5] >= '0' && encoded[5] <= '9' {
		cost, err = uint64(encoded[5]-'0'), nil
	}
	if err != nil || cost < uint64(bcrypt.MinCost) || cost > uint64(bcrypt.MaxCost) {
		return Hash{}, fmt.Errorf("%w: bcrypt cost %q", ErrInvalid, encoded[4:6])
	}
	for i := 7; i < 60; i++ {
		if !bcryptChar(encoded[i]) {
			return Hash{}, fmt.Errorf("%w: bcrypt hash character %q", ErrInvalid, encoded[i])
		}
	}
	return Hash{Algorithm: Bcrypt, Cost: int(cost), bcrypt: []byte(encoded)}, nil
}

func bcryptChar(c byte) bool {
	return c == '.' || c == '/' || ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9')
}

func parseScrypt(encoded string) (Hash, error) {
	f, err := fields(encoded, 4)
	if err != nil {
		return Hash{}, err
	}
	v, err := kv(f[1], "ln", "r", "p")
	if err != nil {
		return Hash{}, err
	}
	if v[0] < 1 || v[0] > 30 || v[1] < 1 || v[2] < 1 || v[1]*v[2] >= 1<<30 {
		return Hash{}, fmt.Errorf("%w: scrypt parameters %s", ErrInvalid, f[1])
	}
	h := Hash{Algorithm: Scrypt, Cost: int(v[0]), R: int(v[1]), P: int(v[2])}
	if h.Salt, err = decode("salt", f[2], true, minSalt, maxSalt); err != nil {
		return Hash{}, err
	}
	if h.Key, err = decode("key", f[3], true, minKey, maxKey); err != nil {
		return Hash{}, err
	}
	return h, nil
}

// digests maps the names the formats use to PBKDF2 hash functions.
var digests = map[string]int{"sha1": 20, "sha256": 32, "sha512": 64}

func parsePBKDF2Dollar(encoded string) (Hash, error) {
	f, err := fields(encoded, 4)
	if err != nil {
		return Hash{}, err
	}
	h := Hash{Algorithm: PBKDF2}
	switch f[0] {
	case "pbkdf2":
		h.Digest = "sha1"
	case "pbkdf2-sha1", "pbkdf2-sha256", "pbkdf2-sha512":
		h.Digest = strings.TrimPrefix(f[0], "pbkdf2-")
	default:
		return Hash{}, fmt.Errorf("%w: %q", ErrUnsupported, f[0])
	}
	keyLen := 0
	ab64 := true
	if strings.HasPrefix(f[1], "i=") {
		// PHC: i=rounds,l=length, unpadded standard base64.
		v, err := kv(f[1], "i", "l")
		if err != nil {
			return Hash{}, err
		}
		h.Cost, keyLen, ab64 = int(v[0]), int(v[1]), false
	} else {
		n, err := number(f[1])
		if err != nil {
			return Hash{}, err
		}
		h.Cost = int(n)
	}
	if h.Salt, err = decode("salt", f[2], ab64, minSalt, maxSalt); err != nil {
		return Hash{}, err
	}
	if h.Key, err = decode("key", f[3], ab64, minKey, maxKey); err != nil {
		return Hash{}, err
	}
	if keyLen != 0 && keyLen != len(h.Key) {
		return Hash{}, fmt.Errorf("%w: PBKDF2 key of %d bytes, l=%d", ErrInvalid, len(h.Key), keyLen)
	}
	return h, h.checkPBKDF2()
}

// parseDjango reads Django's pbkdf2_<digest>$iterations$salt$key, whose
// salt is used as written and whose key is padded standard base64.
func parseDjango(encoded string) (Hash, error) {
	f := strings.Split(encoded, "$")
	if len(f) != 4 {
		return Hash{}, fmt.Errorf("%w: want 4 $-separated fields, have %d", ErrInvalid, len(f))
	}
	h := Hash{Algorithm: PBKDF2, Digest: strings.TrimPrefix(f[0], "pbkdf2_")}
	if h.Digest != "sha1" && h.Digest != "sha256" {
		return Hash{}, fmt.Errorf("%w: %q", ErrUnsupported, f[0])
	}
	n, err := number(f[1])
	if err != nil {
		return Hash{}, err
	}
	h.Cost = int(n)
	if len(f[2]) < minSalt || len(f[2]) > maxSalt {
		return Hash{}, fmt.Errorf("%w: salt of %d bytes", ErrInvalid, len(f[2]))
	}
	h.Salt = []byte(f[2])
	if h.Key, err = b64pad.Strict().DecodeString(f[3]); err != nil {
		return Hash{}, fmt.Errorf("%w: key is not base64", ErrInvalid)
	}
	if len(h.Key) < minKey || len(h.Key) > maxKey {
		return Hash{}, fmt.Errorf("%w: key of %d bytes", ErrInvalid, len(h.Key))
	}
	return h, h.checkPBKDF2()
}

func (h Hash) checkPBKDF2() error {
	if h.Cost < 1 {
		return fmt.Errorf("%w: PBKDF2 iterations %d", ErrInvalid, h.Cost)
	}
	// A key longer than the digest costs one more full run per block
	// while adding nothing; formats write one block.
	if len(h.Key) > digests[h.Digest] {
		return fmt.Errorf("%w: PBKDF2 key of %d bytes, longer than %s", ErrInvalid, len(h.Key), h.Digest)
	}
	return nil
}

// within checks h's cost against lim.
func (h Hash) within(lim Limits) error {
	switch h.Algorithm {
	case Argon2id, Argon2i:
		if uint64(h.Argon2.MemoryKiB)*1024 > lim.MemoryBytes || h.Argon2.Time > lim.Argon2Time {
			return fmt.Errorf("%w: argon2 %s", ErrTooCostly, h.Argon2)
		}
	case Bcrypt:
		if h.Cost > lim.BcryptCost {
			return fmt.Errorf("%w: bcrypt cost %d", ErrTooCostly, h.Cost)
		}
	case Scrypt:
		// scrypt takes 128 * r * N bytes, and p sequential runs.
		if uint64(128)*uint64(h.R) > lim.MemoryBytes>>h.Cost || h.P > lim.ScryptP {
			return fmt.Errorf("%w: scrypt ln=%d,r=%d,p=%d", ErrTooCostly, h.Cost, h.R, h.P)
		}
	case PBKDF2:
		if h.Cost > lim.PBKDF2Iterations {
			return fmt.Errorf("%w: PBKDF2 %d iterations", ErrTooCostly, h.Cost)
		}
	}
	return nil
}

// Matches reports whether password matches h, in time that depends on
// h's parameters and not on how much of the password is right.
func (h Hash) Matches(password string) (bool, error) {
	var got []byte
	switch h.Algorithm {
	case Argon2id:
		got = argon2.IDKey([]byte(password), h.Salt, h.Argon2.Time, h.Argon2.MemoryKiB, h.Argon2.Threads, uint32(len(h.Key)))
	case Argon2i:
		got = argon2.Key([]byte(password), h.Salt, h.Argon2.Time, h.Argon2.MemoryKiB, h.Argon2.Threads, uint32(len(h.Key)))
	case Bcrypt:
		// bcrypt reads the first 72 bytes of a password, as every
		// implementation that wrote these hashes did.
		err := bcrypt.CompareHashAndPassword(h.bcrypt, []byte(password))
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("%w: bcrypt: %v", ErrInvalid, err)
		}
		return true, nil
	case Scrypt:
		var err error
		got, err = scrypt.Key([]byte(password), h.Salt, 1<<h.Cost, h.R, h.P, len(h.Key))
		if err != nil {
			return false, fmt.Errorf("%w: scrypt: %v", ErrInvalid, err)
		}
	case PBKDF2:
		var err error
		got, err = pbkdf2Key(h.Digest, password, h.Salt, h.Cost, len(h.Key))
		if err != nil {
			return false, fmt.Errorf("%w: pbkdf2: %v", ErrInvalid, err)
		}
	default:
		return false, ErrUnsupported
	}
	return subtle.ConstantTimeCompare(got, h.Key) == 1, nil
}

func pbkdf2Key(digest, password string, salt []byte, iter, n int) ([]byte, error) {
	var fn func() hash.Hash
	switch digest {
	case "sha1":
		fn = sha1.New
	case "sha256":
		fn = sha256.New
	case "sha512":
		fn = sha512.New
	default:
		return nil, ErrUnsupported
	}
	return pbkdf2.Key(fn, password, salt, iter, n)
}

// Current reports whether h is argon2id with exactly p and the package's
// salt and key lengths: a hash that is not needs hashing again.
func (h Hash) Current(p Params) bool {
	return h.Algorithm == Argon2id && h.Argon2 == p && len(h.Salt) == SaltLen && len(h.Key) == KeyLen
}

// New hashes password with argon2id and p, with a salt read from rand,
// and returns it in the PHC string format. It does not check p against
// the tenant bounds; Store does.
func New(password string, p Params, rand io.Reader) (string, error) {
	if len(password) > MaxLen {
		return "", fmt.Errorf("%w: password longer than %d bytes", ErrInvalid, MaxLen)
	}
	if err := p.validate(8*uint64(p.Threads), 1); err != nil {
		return "", err
	}
	salt := make([]byte, SaltLen)
	if _, err := io.ReadFull(rand, salt); err != nil {
		return "", fmt.Errorf("password: random: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, KeyLen)
	return "$argon2id$v=19$" + p.String() + "$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(key), nil
}
