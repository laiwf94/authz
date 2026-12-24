package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Release signatures are minisign's: Ed25519 over the BLAKE2b-512 digest
// of the file (minisign's default, prehashed form), with a trusted comment
// that a second signature covers. Keys and signatures are minisign's text
// files, so "minisign -Vm SHA256SUMS -P <key>" checks a release on a
// machine that has no authz yet, and "authz verify-release" checks the
// same signature and then every file SHA256SUMS lists.
//
//	public key  untrusted comment line, then base64 of
//	            "Ed" | key id (8) | Ed25519 public key (32)
//	secret key  untrusted comment line, then base64 of
//	            "Ed" | kdf (2) | "B2" | salt (32) | ops (8) | mem (8) |
//	            key id (8) | Ed25519 secret key (64) | checksum (32)
//	signature   untrusted comment line, base64 of "ED" | key id (8) |
//	            Ed25519(BLAKE2b-512(file)), then "trusted comment: TEXT"
//	            and base64 of Ed25519(signature | TEXT)
//
// The checksum of a secret key is BLAKE2b-256 of "Ed" | key id | secret
// key. Only unencrypted secret keys (kdf zero, as "authz-release keygen"
// writes them) are read: the release workflow takes the key from a
// repository secret, and a passphrase would sit beside it.

const (
	untrustedPrefix = "untrusted comment: "
	trustedPrefix   = "trusted comment: "
	maxComment      = 1024

	algEd     = "Ed" // a key, and a legacy signature over the raw file
	algHashed = "ED" // a signature over the file's BLAKE2b-512 digest
	kdfNone   = "\x00\x00"
	kdfScrypt = "Sc"
	cksumB2   = "B2"

	publicKeyLen = 2 + 8 + ed25519.PublicKeySize
	secretKeyLen = 2 + 2 + 2 + 32 + 8 + 8 + 8 + ed25519.PrivateKeySize + 32
	signatureLen = 2 + 8 + ed25519.SignatureSize
)

// KeyID names a key. It is printed as minisign prints it: the eight bytes
// read as a little-endian integer, in upper-case hex.
type KeyID [8]byte

func (id KeyID) String() string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(id[:]))
}

// PublicKey is a release verification key.
type PublicKey struct {
	ID  KeyID
	Key ed25519.PublicKey
}

// PrivateKey is a release signing key.
type PrivateKey struct {
	ID  KeyID
	Key ed25519.PrivateKey
}

// GenerateKey makes a signing key with a random key id, as minisign does.
func GenerateKey(rand io.Reader) (*PrivateKey, error) {
	_, sk, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	k := &PrivateKey{Key: sk}
	if _, err := io.ReadFull(rand, k.ID[:]); err != nil {
		return nil, err
	}
	return k, nil
}

// Public is the key's verification half.
func (k *PrivateKey) Public() PublicKey {
	return PublicKey{ID: k.ID, Key: k.Key.Public().(ed25519.PublicKey)}
}

// Marshal is the public key file, in minisign's format.
func (k PublicKey) Marshal() []byte {
	b := make([]byte, 0, publicKeyLen)
	b = append(b, algEd...)
	b = append(b, k.ID[:]...)
	b = append(b, k.Key...)
	return encodeBlock("minisign public key "+k.ID.String(), b)
}

// Marshal is the secret key file, in minisign's format, unencrypted. It
// holds the key itself: write it with mode 0600.
func (k *PrivateKey) Marshal() []byte {
	b := make([]byte, 0, secretKeyLen)
	b = append(b, algEd...)
	b = append(b, kdfNone...)
	b = append(b, cksumB2...)
	b = append(b, make([]byte, 32+8+8)...) // no salt or scrypt limits
	b = append(b, k.ID[:]...)
	b = append(b, k.Key...)
	b = append(b, secretKeyChecksum(k.ID, k.Key)...)
	return encodeBlock("minisign secret key, unencrypted, for authz-release -sign-key", b)
}

func secretKeyChecksum(id KeyID, sk []byte) []byte {
	return blake2bSum(32, []byte(algEd), id[:], sk)
}

// ParsePublicKey reads a public key file, or its base64 line alone (the
// form "minisign -P" takes).
func ParsePublicKey(text []byte) (PublicKey, error) {
	s := strings.TrimSpace(string(text))
	var raw []byte
	var err error
	if strings.HasPrefix(s, untrustedPrefix) {
		_, raw, err = decodeBlock([]byte(s + "\n"))
	} else {
		raw, err = decodeBase64(s)
	}
	if err != nil {
		return PublicKey{}, fmt.Errorf("release: public key: %w", err)
	}
	if len(raw) != publicKeyLen || string(raw[:2]) != algEd {
		return PublicKey{}, errors.New("release: public key: not a minisign Ed25519 public key")
	}
	k := PublicKey{Key: ed25519.PublicKey(bytes.Clone(raw[10:]))}
	copy(k.ID[:], raw[2:10])
	return k, nil
}

// ParsePrivateKey reads an unencrypted secret key file. It checks the
// checksum and that the key's public half is the one its seed makes, so a
// damaged key is refused before it signs anything.
func ParsePrivateKey(text []byte) (*PrivateKey, error) {
	_, raw, err := decodeBlock(text)
	if err != nil {
		return nil, fmt.Errorf("release: secret key: %w", err)
	}
	if len(raw) != secretKeyLen || string(raw[:2]) != algEd {
		return nil, errors.New("release: secret key: not a minisign Ed25519 secret key")
	}
	switch string(raw[2:4]) {
	case kdfNone:
	case kdfScrypt:
		return nil, errors.New("release: secret key: it is encrypted with a password; make an unencrypted one with \"authz-release keygen\"")
	default:
		return nil, errors.New("release: secret key: unknown key derivation")
	}
	if string(raw[4:6]) != cksumB2 {
		return nil, errors.New("release: secret key: unknown checksum algorithm")
	}
	rest := raw[54:]
	k := &PrivateKey{}
	copy(k.ID[:], rest[:8])
	sk := rest[8 : 8+ed25519.PrivateKeySize]
	sum := rest[8+ed25519.PrivateKeySize:]
	if subtle.ConstantTimeCompare(sum, secretKeyChecksum(k.ID, sk)) != 1 {
		return nil, errors.New("release: secret key: the checksum does not match; the file is damaged")
	}
	k.Key = ed25519.NewKeyFromSeed(sk[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(k.Key[ed25519.SeedSize:], sk[ed25519.SeedSize:]) != 1 {
		return nil, errors.New("release: secret key: its public half is not the one its seed makes")
	}
	return k, nil
}

// Signature is a parsed signature file.
type Signature struct {
	KeyID            KeyID
	UntrustedComment string
	TrustedComment   string // covered by the signature
	sig              []byte // Ed25519 over BLAKE2b-512 of the file
	global           []byte // Ed25519 over sig | TrustedComment
}

// Sign signs msg with k, in minisign's prehashed form, with the two
// comments. Ed25519 is deterministic, so the same key, message and
// comments always give the same bytes.
func Sign(k *PrivateKey, msg []byte, trusted, untrusted string) ([]byte, error) {
	for _, c := range []string{trusted, untrusted} {
		if err := checkComment(c); err != nil {
			return nil, err
		}
	}
	sig := ed25519.Sign(k.Key, blake2bSum(64, msg))
	global := ed25519.Sign(k.Key, append(bytes.Clone(sig), trusted...))
	b := make([]byte, 0, signatureLen)
	b = append(b, algHashed...)
	b = append(b, k.ID[:]...)
	b = append(b, sig...)
	out := encodeBlock(untrusted, b)
	out = append(out, trustedPrefix+trusted+"\n"...)
	out = append(out, base64.StdEncoding.EncodeToString(global)+"\n"...)
	return out, nil
}

// ParseSignature reads a signature file: exactly its four lines, the last
// one ending in a newline or not. It checks the form only; Verify checks
// the signatures.
func ParseSignature(text []byte) (Signature, error) {
	s := string(text)
	s = strings.TrimSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	if len(lines) != 4 {
		return Signature{}, errors.New("release: signature: not the four lines of a minisign signature")
	}
	untrusted, raw, err := decodeBlock([]byte(lines[0] + "\n" + lines[1] + "\n"))
	if err != nil {
		return Signature{}, fmt.Errorf("release: signature: %w", err)
	}
	if len(raw) != signatureLen {
		return Signature{}, errors.New("release: signature: wrong length")
	}
	switch string(raw[:2]) {
	case algHashed:
	case algEd:
		return Signature{}, errors.New("release: signature: a legacy signature over the raw file; releases are signed over its BLAKE2b-512 digest")
	default:
		return Signature{}, errors.New("release: signature: not an Ed25519 signature")
	}
	trusted, ok := strings.CutPrefix(lines[2], trustedPrefix)
	if !ok {
		return Signature{}, errors.New("release: signature: the third line is not a trusted comment")
	}
	if err := checkComment(trusted); err != nil {
		return Signature{}, fmt.Errorf("release: signature: %w", err)
	}
	global, err := decodeBase64(lines[3])
	if err != nil || len(global) != ed25519.SignatureSize {
		return Signature{}, errors.New("release: signature: the comment signature is not 64 bytes of base64")
	}
	sig := Signature{UntrustedComment: untrusted, TrustedComment: trusted, sig: raw[10:], global: global}
	copy(sig.KeyID[:], raw[2:10])
	return sig, nil
}

// ErrUnknownKey is returned by Verify when no trusted key has the
// signature's key id.
var ErrUnknownKey = errors.New("release: the signature is by a key that is not trusted")

// Verify checks that sigText is a signature of msg by one of keys, over
// both the file and the trusted comment, and returns the key and the
// parsed signature.
func Verify(keys []PublicKey, msg, sigText []byte) (PublicKey, Signature, error) {
	sig, err := ParseSignature(sigText)
	if err != nil {
		return PublicKey{}, Signature{}, err
	}
	var key PublicKey
	found := false
	for _, k := range keys {
		if k.ID == sig.KeyID {
			key, found = k, true
			break
		}
	}
	if !found {
		return PublicKey{}, sig, fmt.Errorf("%w: key id %s", ErrUnknownKey, sig.KeyID)
	}
	if !ed25519.Verify(key.Key, blake2bSum(64, msg), sig.sig) {
		return key, sig, fmt.Errorf("release: the signature by key %s does not match the file", key.ID)
	}
	if !ed25519.Verify(key.Key, append(bytes.Clone(sig.sig), sig.TrustedComment...), sig.global) {
		return key, sig, fmt.Errorf("release: the trusted comment is not the one key %s signed", key.ID)
	}
	return key, sig, nil
}

func checkComment(c string) error {
	if len(c) > maxComment || strings.ContainsAny(c, "\r\n") {
		return errors.New("release: a comment must be one line of at most 1024 bytes")
	}
	return nil
}

func encodeBlock(comment string, raw []byte) []byte {
	return []byte(untrustedPrefix + comment + "\n" + base64.StdEncoding.EncodeToString(raw) + "\n")
}

// decodeBlock reads the two lines of a key file or the first two of a
// signature: an untrusted comment and base64. The final newline may be
// missing, as it often is from a pasted repository secret.
func decodeBlock(text []byte) (string, []byte, error) {
	s := strings.TrimSuffix(string(text), "\n")
	comment, b64, ok := strings.Cut(s, "\n")
	if !ok || strings.Contains(b64, "\n") {
		return "", nil, errors.New("not two lines: an untrusted comment and base64")
	}
	comment, ok = strings.CutPrefix(comment, untrustedPrefix)
	if !ok {
		return "", nil, errors.New("the first line is not an untrusted comment")
	}
	if err := checkComment(comment); err != nil {
		return "", nil, err
	}
	raw, err := decodeBase64(b64)
	if err != nil {
		return "", nil, err
	}
	return comment, raw, nil
}

func decodeBase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n \t") {
		return nil, errors.New("bad base64")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("bad base64")
	}
	return b, nil
}
