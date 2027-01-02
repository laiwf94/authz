package mail

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DKIM signing (RFC 6376), with rsa-sha256 (RFC 8301) or ed25519-sha256
// (RFC 8463) keys and relaxed canonicalization of both the header and the
// body, which survives the rewrapping and whitespace changes relays make.

// MinDKIMRSABits is the smallest RSA key DKIM takes (RFC 8301, 3.2).
const MinDKIMRSABits = 1024

// SignedHeaders are the header fields a DKIM signature covers, each
// listed once more than the message has it (RFC 6376, 8.15), so a relay
// cannot add a second From, To or Subject that a reader would see in
// place of the signed one.
var SignedHeaders = []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type",
	"Content-Transfer-Encoding", "Auto-Submitted"}

// ErrDKIM is a DKIM key, signer or signature that is not usable.
var ErrDKIM = errors.New("mail: dkim")

// DKIM signs messages for Domain with the key published under Selector
// (Selector._domainkey.Domain).
type DKIM struct {
	Domain   string
	Selector string
	// Key is an *rsa.PrivateKey of at least MinDKIMRSABits, or an
	// ed25519.PrivateKey.
	Key crypto.Signer
}

// ParseDKIMKey reads a PEM private key for DKIM: PKCS #8 (RSA or
// Ed25519) or PKCS #1 (RSA).
func ParseDKIMKey(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("%w: no PEM block", ErrDKIM)
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("%w: PEM block %q is not a private key", ErrDKIM, block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDKIM, err)
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < MinDKIMRSABits {
			return nil, fmt.Errorf("%w: an RSA key of %d bits is shorter than %d", ErrDKIM, k.N.BitLen(), MinDKIMRSABits)
		}
		return k, nil
	case ed25519.PrivateKey:
		return k, nil
	}
	return nil, fmt.Errorf("%w: a %T key is neither RSA nor Ed25519", ErrDKIM, key)
}

// algorithm is the a= tag for d's key, and the key type for its DNS record.
func (d *DKIM) algorithm() (a, k string, err error) {
	switch key := d.Key.(type) {
	case *rsa.PrivateKey:
		if key.N.BitLen() < MinDKIMRSABits {
			return "", "", fmt.Errorf("%w: RSA key shorter than %d bits", ErrDKIM, MinDKIMRSABits)
		}
		return "rsa-sha256", "rsa", nil
	case ed25519.PrivateKey:
		return "ed25519-sha256", "ed25519", nil
	}
	return "", "", fmt.Errorf("%w: a %T key is neither RSA nor Ed25519", ErrDKIM, d.Key)
}

// Check reports whether d can sign: a domain, a selector and a key.
func (d *DKIM) Check() error {
	if !validDNSName(d.Domain) {
		return fmt.Errorf("%w: domain %q", ErrDKIM, d.Domain)
	}
	if strings.Contains(d.Selector, ".") || !validDNSName(d.Selector) {
		return fmt.Errorf("%w: selector %q", ErrDKIM, d.Selector)
	}
	_, _, err := d.algorithm()
	return err
}

// Record is the TXT record to publish at Selector._domainkey.Domain.
func (d *DKIM) Record() (string, error) {
	_, k, err := d.algorithm()
	if err != nil {
		return "", err
	}
	var pub []byte
	switch key := d.Key.(type) {
	case *rsa.PrivateKey:
		if pub, err = x509.MarshalPKIXPublicKey(&key.PublicKey); err != nil {
			return "", err
		}
	case ed25519.PrivateKey:
		pub = key.Public().(ed25519.PublicKey)
	}
	return "v=DKIM1; k=" + k + "; p=" + base64.StdEncoding.EncodeToString(pub), nil
}

// Sign returns raw, an RFC 5322 message with CRLF line ends, with a
// DKIM-Signature header field in front, dated now.
func (d *DKIM) Sign(raw []byte, now time.Time) ([]byte, error) {
	if err := d.Check(); err != nil {
		return nil, err
	}
	a, _, _ := d.algorithm()
	fields, body, err := splitMessage(raw)
	if err != nil {
		return nil, err
	}
	bh := sha256.Sum256(relaxedBody(body))
	var names []string
	for _, h := range SignedHeaders {
		for range count(fields, h) + 1 {
			names = append(names, strings.ToLower(h))
		}
	}
	head := fold("DKIM-Signature: v=1; a=" + a + "; c=relaxed/relaxed; d=" + d.Domain + "; s=" + d.Selector +
		"; t=" + strconv.FormatInt(now.Unix(), 10) + "; h=" + strings.Join(names, ": ") +
		"; bh=" + base64.StdEncoding.EncodeToString(bh[:]) + "; b=")
	// The signature covers its own field as it is written, folded, with
	// an empty b=.
	b, err := d.sign(signingInput(fields, names, head))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Grow(len(raw) + len(head) + len(b) + 16)
	out.WriteString(head)
	line := len(head) - strings.LastIndexByte(head, '\n') - 1
	for len(b) > 0 {
		n := min(max(78-line, 1), len(b))
		out.WriteString(b[:n])
		if b = b[n:]; b != "" {
			out.WriteString("\r\n ")
			line = 1
		}
	}
	out.WriteString("\r\n")
	out.Write(raw)
	return out.Bytes(), nil
}

func (d *DKIM) sign(input []byte) (string, error) {
	var sig []byte
	var err error
	switch key := d.Key.(type) {
	case ed25519.PrivateKey:
		h := sha256.Sum256(input)
		sig = ed25519.Sign(key, h[:])
	default:
		h := sha256.Sum256(input)
		sig, err = d.Key.Sign(rand.Reader, h[:], crypto.SHA256)
	}
	if err != nil {
		return "", fmt.Errorf("%w: signing: %v", ErrDKIM, err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyDKIM checks the first DKIM-Signature of raw, which must use
// relaxed/relaxed canonicalization, against key, the public key its
// selector publishes. It is what a receiver does, for tests and for
// checking a deployment's key before it is published.
func VerifyDKIM(raw []byte, key crypto.PublicKey) error {
	fields, body, err := splitMessage(raw)
	if err != nil {
		return err
	}
	var sigField string
	var rest []string
	for i, f := range fields {
		if strings.EqualFold(fieldName(f), "DKIM-Signature") {
			sigField, rest = f, append(append([]string{}, fields[:i]...), fields[i+1:]...)
			break
		}
	}
	if sigField == "" {
		return fmt.Errorf("%w: no signature", ErrDKIM)
	}
	tags, err := parseTags(sigField[strings.IndexByte(sigField, ':')+1:])
	if err != nil {
		return err
	}
	if tags["v"] != "1" || tags["c"] != "relaxed/relaxed" {
		return fmt.Errorf("%w: version %q or canonicalization %q not supported", ErrDKIM, tags["v"], tags["c"])
	}
	bh := sha256.Sum256(relaxedBody(body))
	if tags["bh"] != base64.StdEncoding.EncodeToString(bh[:]) {
		return fmt.Errorf("%w: body hash mismatch", ErrDKIM)
	}
	sig, err := base64.StdEncoding.DecodeString(tags["b"])
	if err != nil {
		return fmt.Errorf("%w: b= is not base64", ErrDKIM)
	}
	var names []string
	for n := range strings.SplitSeq(tags["h"], ":") {
		names = append(names, strings.ToLower(strings.TrimSpace(n)))
	}
	input := signingInput(rest, names, stripB(sigField))
	h := sha256.Sum256(input)
	switch tags["a"] {
	case "ed25519-sha256":
		pub, ok := key.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, h[:], sig) {
			return fmt.Errorf("%w: signature mismatch", ErrDKIM)
		}
	case "rsa-sha256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) != nil {
			return fmt.Errorf("%w: signature mismatch", ErrDKIM)
		}
	default:
		return fmt.Errorf("%w: algorithm %q not supported", ErrDKIM, tags["a"])
	}
	return nil
}

// splitMessage splits raw into its header fields, each with its folding
// and without its final CRLF, and its body.
func splitMessage(raw []byte) ([]string, []byte, error) {
	head, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		if !bytes.HasSuffix(raw, []byte("\r\n")) {
			return nil, nil, fmt.Errorf("%w: no end to the header", ErrInvalid)
		}
		head, body = raw[:len(raw)-2], nil
	}
	var fields []string
	for line := range strings.SplitSeq(string(head), "\r\n") {
		switch {
		case line == "":
			return nil, nil, fmt.Errorf("%w: empty header line", ErrInvalid)
		case line[0] == ' ' || line[0] == '\t':
			if len(fields) == 0 {
				return nil, nil, fmt.Errorf("%w: continuation before any header field", ErrInvalid)
			}
			fields[len(fields)-1] += "\r\n" + line
		case !strings.Contains(line, ":"):
			return nil, nil, fmt.Errorf("%w: header line without a colon", ErrInvalid)
		default:
			fields = append(fields, line)
		}
	}
	return fields, body, nil
}

func fieldName(f string) string {
	n, _, _ := strings.Cut(f, ":")
	return strings.TrimRight(n, " \t")
}

func count(fields []string, name string) int {
	n := 0
	for _, f := range fields {
		if strings.EqualFold(fieldName(f), name) {
			n++
		}
	}
	return n
}

// signingInput is the relaxed canonical form of the fields names picks,
// each taken from the bottom up as RFC 6376, 5.4.2 says (a name listed
// more often than it occurs contributes nothing for the extra times),
// then the signature field itself with no CRLF.
func signingInput(fields, names []string, sigField string) []byte {
	used := map[string]int{}
	var b bytes.Buffer
	for _, n := range names {
		seen := 0
		for i := len(fields) - 1; i >= 0; i-- {
			if strings.ToLower(fieldName(fields[i])) != n {
				continue
			}
			if seen == used[n] {
				b.WriteString(relaxedHeader(fields[i]))
				b.WriteString("\r\n")
				break
			}
			seen++
		}
		used[n]++
	}
	b.WriteString(relaxedHeader(sigField))
	return b.Bytes()
}

// relaxedHeader is RFC 6376, 3.4.2: the name in lower case, unfolded,
// runs of white space made one space, and none around the colon or at
// the end.
func relaxedHeader(f string) string {
	name, value, _ := strings.Cut(f, ":")
	value = strings.ReplaceAll(value, "\r\n", "")
	return strings.ToLower(strings.TrimRight(name, " \t")) + ":" + strings.TrimSpace(collapse(value))
}

// relaxedBody is RFC 6376, 3.4.4: white space at the end of each line
// removed, runs of it made one space, empty lines at the end removed,
// and a non-empty body ending in CRLF.
func relaxedBody(body []byte) []byte {
	lines := strings.Split(string(body), "\r\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(collapse(l), " ")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}

func collapse(s string) string {
	var b strings.Builder
	space := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == ' ' || c == '\t' {
			space = true
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteByte(s[i])
	}
	if space {
		b.WriteByte(' ')
	}
	return b.String()
}

// parseTags reads a tag list (RFC 6376, 3.2), with folding white space
// removed from the values.
func parseTags(s string) (map[string]string, error) {
	tags := map[string]string{}
	for part := range strings.SplitSeq(s, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, fmt.Errorf("%w: malformed tag %q", ErrDKIM, part)
		}
		if _, dup := tags[k]; dup {
			return nil, fmt.Errorf("%w: tag %q twice", ErrDKIM, k)
		}
		tags[k] = strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, v)
	}
	return tags, nil
}

// stripB is a signature field with the value of its b= tag removed.
func stripB(f string) string {
	name, value, _ := strings.Cut(f, ":")
	parts := strings.Split(value, ";")
	for i, p := range parts {
		k, _, ok := strings.Cut(p, "=")
		if ok && strings.TrimSpace(k) == "b" {
			parts[i] = p[:strings.IndexByte(p, '=')+1]
		}
	}
	return name + ":" + strings.Join(parts, ";")
}

// fold breaks a header field, with no CRLF at its end, into lines of at
// most 78 bytes at its spaces.
func fold(f string) string {
	var b strings.Builder
	line := 0
	for i, word := range strings.Split(f, " ") {
		if i > 0 {
			if line+1+len(word) > 78 {
				b.WriteString("\r\n")
				line = 0
			}
			b.WriteByte(' ')
			line++
		}
		b.WriteString(word)
		line += len(word)
	}
	return b.String()
}

func validDNSName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
