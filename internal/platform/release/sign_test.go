package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// detRand is a deterministic randomness source for keys made in tests.
type detRand byte

func (d *detRand) Read(p []byte) (int, error) {
	for i := range p {
		*d++
		p[i] = byte(*d)
	}
	return len(p), nil
}

func testKey(t *testing.T, seed byte) *PrivateKey {
	t.Helper()
	r := detRand(seed)
	k, err := GenerateKey(&r)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeyFiles(t *testing.T) {
	k := testKey(t, 1)
	pubText := k.Public().Marshal()
	if !strings.HasPrefix(string(pubText), "untrusted comment: minisign public key "+k.ID.String()+"\n") || !strings.HasSuffix(string(pubText), "\n") {
		t.Fatalf("public key file %q", pubText)
	}
	pub, err := ParsePublicKey(pubText)
	if err != nil || !pub.Key.Equal(k.Public().Key) || pub.ID != k.ID {
		t.Fatalf("public key round trip: %v", err)
	}
	// The base64 line alone, as minisign -P takes it.
	line := strings.Split(string(pubText), "\n")[1]
	if pub2, err := ParsePublicKey([]byte(line)); err != nil || pub2.ID != k.ID || !pub2.Key.Equal(pub.Key) {
		t.Fatalf("base64 line: %v", err)
	}

	secText := k.Marshal()
	for _, text := range [][]byte{secText, bytes.TrimSuffix(secText, []byte("\n"))} {
		k2, err := ParsePrivateKey(text)
		if err != nil {
			t.Fatal(err)
		}
		if k2.ID != k.ID || !k2.Key.Equal(k.Key) {
			t.Fatal("secret key round trip differs")
		}
	}
}

// The key ID prints as minisign prints it: little-endian, upper-case hex.
func TestKeyIDString(t *testing.T) {
	id := KeyID{0x69, 0xb6, 0xdc, 0xe5, 0xef, 0x72, 0x7b, 0x8f}
	if got := id.String(); got != "8F7B72EFE5DCB669" {
		t.Fatalf("key id %s", got)
	}
}

func rawBlock(t *testing.T, text []byte) []byte {
	t.Helper()
	lines := strings.SplitAfter(string(text), "\n")
	_, raw, err := decodeBlock([]byte(strings.Join(lines[:min(2, len(lines))], "")))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSecretKeyRefusals(t *testing.T) {
	k := testKey(t, 2)
	good := rawBlock(t, k.Marshal())
	mutate := func(f func(b []byte) []byte) []byte {
		b := f(bytes.Clone(good))
		return encodeBlock("x", b)
	}
	cases := map[string]struct {
		text []byte
		want string
	}{
		"encrypted":        {mutate(func(b []byte) []byte { copy(b[2:], "Sc"); return b }), "encrypted with a password"},
		"unknown kdf":      {mutate(func(b []byte) []byte { copy(b[2:], "Zz"); return b }), "unknown key derivation"},
		"unknown checksum": {mutate(func(b []byte) []byte { copy(b[4:], "S2"); return b }), "unknown checksum"},
		"not Ed25519":      {mutate(func(b []byte) []byte { copy(b, "PQ"); return b }), "not a minisign Ed25519 secret key"},
		"short":            {mutate(func(b []byte) []byte { return b[:len(b)-1] }), "not a minisign Ed25519 secret key"},
		"damaged key":      {mutate(func(b []byte) []byte { b[70] ^= 1; return b }), "checksum does not match"},
		"damaged checksum": {mutate(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }), "checksum does not match"},
		"wrong key id":     {mutate(func(b []byte) []byte { b[54] ^= 1; return b }), "checksum does not match"},
		"public half": {mutate(func(b []byte) []byte {
			// Another public half with a checksum that matches it.
			b[54+8+40] ^= 1
			var id KeyID
			copy(id[:], b[54:62])
			copy(b[54+8+64:], secretKeyChecksum(id, b[62:126]))
			return b
		}), "public half"},
		"one line":        {[]byte("untrusted comment: x\n"), "not two lines"},
		"three lines":     {append(bytes.Clone(k.Marshal()), "more\n"...), "not two lines"},
		"no comment":      {[]byte("comment: x\n" + base64.StdEncoding.EncodeToString(good) + "\n"), "not an untrusted comment"},
		"bad base64":      {[]byte("untrusted comment: x\n!!!!\n"), "bad base64"},
		"crlf":            {[]byte("untrusted comment: x\r\n" + base64.StdEncoding.EncodeToString(good) + "\r\n"), "one line"},
		"long comment":    {encodeBlock(strings.Repeat("c", 1025), good), "at most 1024"},
		"public key":      {k.Public().Marshal(), "not a minisign Ed25519 secret key"},
		"unpadded base64": {[]byte("untrusted comment: x\n" + base64.RawStdEncoding.EncodeToString(good) + "\n"), "bad base64"},
		"space in base64": {[]byte("untrusted comment: x\n " + base64.StdEncoding.EncodeToString(good) + "\n"), "bad base64"},
	}
	for name, c := range cases {
		_, err := ParsePrivateKey(c.text)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want %q", name, err, c.want)
		}
	}
}

func TestPublicKeyRefusals(t *testing.T) {
	k := testKey(t, 3)
	raw := rawBlock(t, k.Public().Marshal())
	for name, text := range map[string][]byte{
		"secret key": k.Marshal(),
		"short":      encodeBlock("x", raw[:len(raw)-1]),
		"other alg":  encodeBlock("x", append([]byte("ED"), raw[2:]...)),
		"garbage":    []byte("not a key"),
		"empty":      nil,
	} {
		if _, err := ParsePublicKey(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSignVerify(t *testing.T) {
	k := testKey(t, 4)
	other := testKey(t, 5)
	msg := []byte("the checksums\n")
	sig, err := Sign(k, msg, "trusted text", "untrusted text")
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(string(sig), "\n"); len(lines) != 5 || lines[4] != "" ||
		lines[0] != "untrusted comment: untrusted text" || lines[2] != "trusted comment: trusted text" {
		t.Fatalf("signature file %q", sig)
	}
	again, _ := Sign(k, msg, "trusted text", "untrusted text")
	if !bytes.Equal(sig, again) {
		t.Fatal("signing twice gave different bytes")
	}
	keys := []PublicKey{other.Public(), k.Public()}
	key, s, err := Verify(keys, msg, sig)
	if err != nil || key.ID != k.ID || s.TrustedComment != "trusted text" || s.UntrustedComment != "untrusted text" {
		t.Fatalf("verify: %v %+v", err, s)
	}

	// The untrusted comment is not covered: changing it keeps the signature.
	lines := strings.Split(string(sig), "\n")
	lines[0] = "untrusted comment: anything"
	if _, _, err := Verify(keys, msg, []byte(strings.Join(lines, "\n"))); err != nil {
		t.Fatalf("untrusted comment changed: %v", err)
	}
	// Without the final newline it is still the same signature.
	if _, _, err := Verify(keys, msg, bytes.TrimSuffix(sig, []byte("\n"))); err != nil {
		t.Fatalf("no final newline: %v", err)
	}

	replace := func(i int, v string) []byte {
		l := strings.Split(string(sig), "\n")
		l[i] = v
		return []byte(strings.Join(l, "\n"))
	}
	raw := rawBlock(t, sig)
	flip := func(off int) []byte {
		b := bytes.Clone(raw)
		b[off] ^= 1
		return replace(1, base64.StdEncoding.EncodeToString(b))
	}
	sameID := *other
	sameID.ID = k.ID
	cases := map[string]struct {
		keys []PublicKey
		msg  []byte
		sig  []byte
		want string
	}{
		"other file":        {keys, []byte("the checksumz\n"), sig, "does not match the file"},
		"trusted comment":   {keys, msg, replace(2, "trusted comment: trusted texT"), "trusted comment is not the one"},
		"comment signature": {keys, msg, replace(3, base64.StdEncoding.EncodeToString(make([]byte, 64))), "trusted comment is not the one"},
		"signature bit":     {keys, msg, flip(20), "does not match the file"},
		"key id":            {keys, msg, flip(2), "not trusted"},
		"untrusted key":     {[]PublicKey{other.Public()}, msg, sig, "not trusted"},
		"same id other key": {[]PublicKey{sameID.Public()}, msg, sig, "does not match the file"},
		"legacy":            {keys, msg, replace(1, base64.StdEncoding.EncodeToString(append([]byte("Ed"), raw[2:]...))), "legacy"},
		"other algorithm":   {keys, msg, replace(1, base64.StdEncoding.EncodeToString(append([]byte("PQ"), raw[2:]...))), "not an Ed25519"},
		"short":             {keys, msg, replace(1, base64.StdEncoding.EncodeToString(raw[:70])), "wrong length"},
		"no trusted prefix": {keys, msg, replace(2, "trusted text"), "not a trusted comment"},
		"short global":      {keys, msg, replace(3, "AAAA"), "not 64 bytes"},
		"three lines":       {keys, msg, []byte(strings.Join(strings.Split(string(sig), "\n")[:3], "\n") + "\n"), "four lines"},
		"extra line":        {keys, msg, append(bytes.Clone(sig), "x\n"...), "four lines"},
		"empty":             {keys, msg, nil, "four lines"},
	}
	for name, c := range cases {
		_, _, err := Verify(c.keys, c.msg, c.sig)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want %q", name, err, c.want)
		}
	}
	if _, _, err := Verify([]PublicKey{other.Public()}, msg, sig); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("untrusted key: %v is not ErrUnknownKey", err)
	}
	for _, c := range []string{"a\nb", "a\rb", strings.Repeat("x", 1025)} {
		if _, err := Sign(k, msg, c, "u"); err == nil {
			t.Errorf("trusted comment %q accepted", c)
		}
		if _, err := Sign(k, msg, "t", c); err == nil {
			t.Errorf("untrusted comment %q accepted", c)
		}
	}
}

// A signature made by another minisign implementation (aead.dev/minisign
// v0.4.0, testdata/minisign) verifies, and its public key file parses.
func TestVerifyIndependentSignature(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", "minisign", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub, err := ParsePublicKey(read("minisign.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if pub.ID.String() != "53A3788D71916729" {
		t.Fatalf("key id %s", pub.ID)
	}
	sums := read("SHA256SUMS")
	key, sig, err := Verify([]PublicKey{pub}, sums, read("SHA256SUMS.minisig"))
	if err != nil || key.ID != pub.ID {
		t.Fatal(err)
	}
	rel, err := parseTrustedComment(sig.TrustedComment)
	if err != nil || rel.name != "authz" || rel.version != "v1.2.3" || rel.at.Unix() != 1766538123 {
		t.Fatalf("trusted comment %q: %+v %v", sig.TrustedComment, rel, err)
	}
	if _, _, err := Verify([]PublicKey{pub}, append(bytes.Clone(sums), ' '), read("SHA256SUMS.minisig")); err == nil {
		t.Fatal("a changed file verified")
	}
}

// The Ed25519 signature in the file is a plain Ed25519 signature of the
// file's BLAKE2b-512 digest: OpenSSL, another Ed25519 implementation,
// accepts it.
func TestSignatureVerifiesWithOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("needs openssl")
	}
	k := testKey(t, 6)
	msg := []byte("abc\n")
	sigText, err := Sign(k, msg, "t", "u")
	if err != nil {
		t.Fatal(err)
	}
	raw := rawBlock(t, sigText)
	dir := t.TempDir()
	spki, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(k.Public().Key))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"pub.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}),
		"digest":  blake2bSum(64, msg),
		"sig":     raw[10:],
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(sig string) ([]byte, error) {
		cmd := exec.Command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin", "-in", "digest", "-sigfile", sig)
		cmd.Dir = dir
		return cmd.CombinedOutput()
	}
	if out, err := verify("sig"); err != nil {
		if strings.Contains(string(out), "rawin") || strings.Contains(string(out), "nknown") {
			t.Skipf("this openssl cannot verify raw Ed25519: %s", out)
		}
		t.Fatalf("openssl refused the signature: %v: %s", err, out)
	}
	bad := bytes.Clone(raw[10:])
	bad[0] ^= 1
	if err := os.WriteFile(filepath.Join(dir, "bad"), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := verify("bad"); err == nil {
		t.Fatalf("openssl accepted a damaged signature: %s", out)
	}
}
