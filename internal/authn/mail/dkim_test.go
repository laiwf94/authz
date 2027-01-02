package mail_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/mail"
)

// The example of RFC 8463, appendix A: one message with an Ed25519 and an
// RSA signature, and the keys that made them.
func rfcMessage(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/rfc8463.eml")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rfcEd25519(t *testing.T) ed25519.PrivateKey {
	seed, err := base64.StdEncoding.DecodeString("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=")
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func rfcRSA(t *testing.T) *rsa.PrivateKey {
	b, err := os.ReadFile("testdata/rfc8463-rsa.pem")
	if err != nil {
		t.Fatal(err)
	}
	k, err := mail.ParseDKIMKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return k.(*rsa.PrivateKey)
}

// dropFirstField removes raw's first header field with its folding.
func dropFirstField(raw []byte) []byte {
	i := 0
	for {
		j := bytes.Index(raw[i:], []byte("\r\n"))
		i += j + 2
		if raw[i] != ' ' && raw[i] != '\t' {
			return raw[i:]
		}
	}
}

// TestDKIMRFC8463 checks the canonicalization and hashing against the
// RFC's own signatures: both verify, with the RFC's public keys, and fail
// with the other key or a changed message.
func TestDKIMRFC8463(t *testing.T) {
	raw := rfcMessage(t)
	edPub := rfcEd25519(t).Public().(ed25519.PublicKey)
	if got := base64.StdEncoding.EncodeToString(edPub); got != "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=" {
		t.Fatalf("public key %s", got)
	}
	if err := mail.VerifyDKIM(raw, edPub); err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	// Without the first signature, the RSA one is first.
	rsaOnly := dropFirstField(raw)
	rsaPub := &rfcRSA(t).PublicKey
	if err := mail.VerifyDKIM(rsaOnly, rsaPub); err != nil {
		t.Fatalf("rsa: %v", err)
	}
	// The RFC's DNS record for the RSA key is what Record publishes.
	d := &mail.DKIM{Domain: "football.example.com", Selector: "test", Key: rfcRSA(t)}
	rec, err := d.Record()
	if err != nil || rec != "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR"+
		"iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC"+
		"DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3"+
		"Ip3G+2kryOTIKT+l/K4w3QIDAQAB" {
		t.Fatalf("record %q %v", rec, err)
	}
	d = &mail.DKIM{Domain: "football.example.com", Selector: "brisbane", Key: rfcEd25519(t)}
	if rec, err := d.Record(); err != nil || rec != "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=" {
		t.Fatalf("record %q %v", rec, err)
	}
	// Relaxed canonicalization takes changed white space and case in a
	// header name...
	loose := bytes.Replace(raw, []byte("Subject: Is dinner ready?"), []byte("SUBJECT:   Is   dinner ready?  "), 1)
	if err := mail.VerifyDKIM(loose, edPub); err != nil {
		t.Fatalf("relaxed: %v", err)
	}
	// ...but not a changed word, body or key.
	for name, c := range map[string]struct {
		raw []byte
		key any
	}{
		"subject":       {bytes.Replace(raw, []byte("dinner"), []byte("lunch"), 1), edPub},
		"body":          {bytes.Replace(raw, []byte("lost"), []byte("won"), 1), edPub},
		"other key":     {raw, ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))},
		"wrong type":    {raw, rsaPub},
		"rsa other key": {rsaOnly, &rsa.PublicKey{N: rsaPub.N, E: 3}},
	} {
		if err := mail.VerifyDKIM(c.raw, c.key); !errors.Is(err, mail.ErrDKIM) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDKIMSign(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		key mail.DKIM
		pub any
		alg string
	}{
		"ed25519": {mail.DKIM{Key: rfcEd25519(t)}, rfcEd25519(t).Public(), "a=ed25519-sha256"},
		"rsa":     {mail.DKIM{Key: rsaKey}, &rsaKey.PublicKey, "a=rsa-sha256"},
	} {
		t.Run(name, func(t *testing.T) {
			d := c.key
			d.Domain, d.Selector = "example.com", "s2027"
			raw, err := msg().Encode(t0, bytes.NewReader(make([]byte, 16)))
			if err != nil {
				t.Fatal(err)
			}
			signed, err := d.Sign(raw, t0)
			if err != nil {
				t.Fatal(err)
			}
			unfolded := bytes.ReplaceAll(signed, []byte("\r\n "), []byte(" "))
			if !bytes.HasSuffix(signed, raw) || !bytes.HasPrefix(unfolded, []byte("DKIM-Signature: v=1; "+c.alg+"; c=relaxed/relaxed; d=example.com; s=s2027; t=1798707600; h=")) {
				t.Fatalf("signed:\n%s", signed[:len(signed)-len(raw)])
			}
			for line := range strings.SplitSeq(string(signed[:len(signed)-len(raw)]), "\r\n") {
				if len(line) > 78 {
					t.Errorf("line of %d bytes: %q", len(line), line)
				}
			}
			if err := mail.VerifyDKIM(signed, c.pub); err != nil {
				t.Fatalf("verify: %v", err)
			}
			// Every header the message has is signed once more than it
			// occurs, so a second From, put on top or at the bottom, breaks
			// the signature.
			_, h, _ := strings.Cut(string(unfolded[:len(unfolded)-len(raw)]), "; h=")
			h, _, _ = strings.Cut(h, ";")
			signedNames := map[string]int{}
			for n := range strings.SplitSeq(h, ":") {
				signedNames[strings.TrimSpace(n)]++
			}
			for _, n := range []string{"from", "to", "subject", "date", "message-id", "mime-version", "content-type",
				"content-transfer-encoding", "auto-submitted"} {
				if signedNames[n] != 2 {
					t.Errorf("%s signed %d times in %q", n, signedNames[n], h)
				}
			}
			if len(signedNames) != 9 {
				t.Errorf("signed %v", signedNames)
			}
			head, body, _ := bytes.Cut(signed, []byte("\r\n\r\n"))
			for name, changed := range map[string][]byte{
				"from added at the bottom": append(append(append([]byte{}, head...), "\r\nFrom: mallory@example.net\r\n\r\n"...), body...),
				"subject added":            append(append(append([]byte{}, head...), "\r\nSubject: Urgent\r\n\r\n"...), body...),
				"body":                     bytes.Replace(signed, []byte("Open this link"), []byte("Open that link"), 1),
				"link":                     bytes.Replace(signed, []byte("login.example.com"), []byte("login.example.net"), 1),
			} {
				if err := mail.VerifyDKIM(changed, c.pub); !errors.Is(err, mail.ErrDKIM) {
					t.Errorf("%s: %v", name, err)
				}
			}
			// White space a relay may add at line ends of the body is taken.
			relayed := bytes.ReplaceAll(signed, []byte("Hello Zo=C3=AB,\r\n"), []byte("Hello Zo=C3=AB,  \r\n"))
			if bytes.Equal(relayed, signed) {
				t.Fatal("no change")
			}
			if err := mail.VerifyDKIM(relayed, c.pub); err != nil {
				t.Fatalf("relayed: %v", err)
			}
		})
	}
}

func TestDKIMRefusals(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	ed := rfcEd25519(t)
	small, err := rsa.GenerateKey(rand.Reader, 512)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := msg().Encode(t0, bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]mail.DKIM{
		"no domain":         {Selector: "s", Key: ed},
		"bad domain":        {Domain: "exa mple.com", Selector: "s", Key: ed},
		"hyphen label":      {Domain: "-example.com", Selector: "s", Key: ed},
		"empty label":       {Domain: "example..com", Selector: "s", Key: ed},
		"long label":        {Domain: strings.Repeat("a", 64) + ".com", Selector: "s", Key: ed},
		"no selector":       {Domain: "example.com", Key: ed},
		"selector with dot": {Domain: "example.com", Selector: "a.b", Key: ed},
		"no key":            {Domain: "example.com", Selector: "s"},
		"short rsa":         {Domain: "example.com", Selector: "s", Key: small},
		"ecdsa":             {Domain: "example.com", Selector: "s", Key: ec},
	} {
		if err := d.Check(); !errors.Is(err, mail.ErrDKIM) {
			t.Errorf("%s: check %v", name, err)
		}
		if _, err := d.Sign(raw, t0); !errors.Is(err, mail.ErrDKIM) {
			t.Errorf("%s: sign %v", name, err)
		}
	}
	for name, d := range map[string]mail.DKIM{"no key": {}, "short rsa": {Key: small}} {
		if _, err := d.Record(); !errors.Is(err, mail.ErrDKIM) {
			t.Errorf("%s: record %v", name, err)
		}
	}
	d := mail.DKIM{Domain: "example.com", Selector: "s", Key: ed}
	for name, bad := range map[string]string{
		"no header end":          "From: a@example.com",
		"empty line in header":   "From: a@example.com\r\n\r",
		"continuation first":     " folded\r\nFrom: a@example.com\r\n\r\nbody",
		"header without a colon": "From: a@example.com\r\nnonsense\r\n\r\nbody",
	} {
		if _, err := d.Sign([]byte(bad), t0); !errors.Is(err, mail.ErrInvalid) {
			t.Errorf("sign %s: %v", name, err)
		}
		if err := mail.VerifyDKIM([]byte(bad), ed.Public()); !errors.Is(err, mail.ErrInvalid) {
			t.Errorf("verify %s: %v", name, err)
		}
	}
	// A header alone, with no body, signs and verifies.
	signed, err := d.Sign([]byte("From: a@example.com\r\n"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := mail.VerifyDKIM(signed, ed.Public()); err != nil {
		t.Fatal(err)
	}
	for name, sig := range map[string]string{
		"none":          "",
		"simple":        "DKIM-Signature: v=1; a=ed25519-sha256; c=simple/simple; h=from; bh=x; b=x\r\n",
		"version":       "DKIM-Signature: v=2; a=ed25519-sha256; c=relaxed/relaxed; h=from; bh=x; b=x\r\n",
		"malformed tag": "DKIM-Signature: v=1; a; c=relaxed/relaxed\r\n",
		"tag twice":     "DKIM-Signature: v=1; v=1; c=relaxed/relaxed\r\n",
		"body hash":     "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; h=from; bh=x; b=x\r\n",
		"algorithm":     "DKIM-Signature: v=1; a=rsa-sha1; c=relaxed/relaxed; h=from; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AA==\r\n",
		"b not base64":  "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; h=from; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=!!\r\n",
	} {
		if err := mail.VerifyDKIM([]byte(sig+"From: a@example.com\r\n"), ed.Public()); !errors.Is(err, mail.ErrDKIM) {
			t.Errorf("verify %s: %v", name, err)
		}
	}
}

func TestParseDKIMKey(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 512)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := func(k any) []byte {
		b, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
	}
	for name, c := range map[string]struct {
		pem []byte
		ok  bool
	}{
		"pkcs1 rsa":     {pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}), true},
		"pkcs8 rsa":     {pkcs8(rsaKey), true},
		"pkcs8 ed25519": {pkcs8(rfcEd25519(t)), true},
		"short rsa":     {pkcs8(small), false},
		"ecdsa":         {pkcs8(ec), false},
		"not pem":       {[]byte("nothing here"), false},
		"certificate":   {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}), false},
		"garbage pkcs8": {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2}}), false},
	} {
		k, err := mail.ParseDKIMKey(c.pem)
		if c.ok != (err == nil) || (err != nil && !errors.Is(err, mail.ErrDKIM)) {
			t.Errorf("%s: %T %v", name, k, err)
		}
	}
}
