package mail_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	netmail "net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/mail"
)

var t0 = time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)

func msg() mail.Message {
	return mail.Message{From: "Example <no-reply@example.com>", To: "Zoë <zoe@example.org>",
		Subject: "Confirm your email address — Example", Text: "Hello Zoë,\n\nOpen this link:\nhttps://login.example.com/verify-email?token=" +
			strings.Repeat("A", 120) + "\n", Kind: mail.KindVerify, Tenant: "acme"}
}

func TestEncode(t *testing.T) {
	raw, err := msg().Encode(t0, bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	m, err := netmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	subj, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil || subj != "Confirm your email address — Example" {
		t.Fatalf("subject %q %v", subj, err)
	}
	to, err := m.Header.AddressList("To")
	if err != nil || len(to) != 1 || to[0].Address != "zoe@example.org" || to[0].Name != "Zoë" {
		t.Fatalf("to %v %v", to, err)
	}
	for k, want := range map[string]string{
		"Date":                      "Thu, 31 Dec 2026 09:00:00 +0000",
		"Message-ID":                "<00000000000000000000000000000000@example.com>",
		"Content-Type":              `text/plain; charset="utf-8"`,
		"Content-Transfer-Encoding": "quoted-printable",
		"MIME-Version":              "1.0",
		"Auto-Submitted":            "auto-generated",
	} {
		if got := m.Header.Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.ReplaceAll(msg().Text, "\n", "\r\n"); string(body) != want {
		t.Fatalf("body %q", body)
	}
	// Every line fits SMTP's limit, the long link included.
	for line := range strings.SplitSeq(string(raw), "\r\n") {
		if len(line) > 78 && !strings.HasPrefix(line, "Subject:") {
			t.Errorf("line of %d bytes: %q", len(line), line)
		}
	}
	if bytes.Contains(raw, []byte("\n")) && bytes.Count(raw, []byte("\n")) != bytes.Count(raw, []byte("\r\n")) {
		t.Fatal("bare line feed")
	}
}

func TestEncodeRefusals(t *testing.T) {
	for name, edit := range map[string]func(*mail.Message){
		"no from":             func(m *mail.Message) { m.From = "" },
		"bad to":              func(m *mail.Message) { m.To = "not an address" },
		"two recipients":      func(m *mail.Message) { m.To = "a@example.com, b@example.com" },
		"header in the to":    func(m *mail.Message) { m.To = "a@example.com\r\nBcc: b@example.com" },
		"header in a subject": func(m *mail.Message) { m.Subject = "Hi\r\nBcc: b@example.com" },
		"line feed subject":   func(m *mail.Message) { m.Subject = "Hi\nthere" },
		"long subject":        func(m *mail.Message) { m.Subject = strings.Repeat("x", mail.MaxSubjectLen+1) },
		"not UTF-8":           func(m *mail.Message) { m.Text = "\xff" },
		"long body":           func(m *mail.Message) { m.Text = strings.Repeat("x", mail.MaxBodyLen+1) },
	} {
		m := msg()
		edit(&m)
		if _, err := m.Encode(t0, bytes.NewReader(make([]byte, 16))); !errors.Is(err, mail.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := msg().Encode(t0, bytes.NewReader(nil)); err == nil {
		t.Fatal("no randomness")
	}
}

func TestPickup(t *testing.T) {
	dir := t.TempDir()
	p := &mail.Pickup{Dir: dir, Now: func() time.Time { return t0 }}
	for range 3 {
		if err := p.Send(context.Background(), msg()); err != nil {
			t.Fatal(err)
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 3 {
		t.Fatalf("%d files", len(ents))
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "20261231T090000.000000000Z-") || filepath.Ext(e.Name()) != ".eml" {
			t.Errorf("name %q", e.Name())
		}
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", e.Name(), info.Mode())
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := netmail.ReadMessage(bytes.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}
	// The default clock and randomness work too.
	if err := (&mail.Pickup{Dir: dir}).Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
}

func TestPickupFailures(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&mail.Pickup{Dir: t.TempDir()}).Send(ctx, msg()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	if err := (&mail.Pickup{Dir: filepath.Join(t.TempDir(), "missing")}).Send(context.Background(), msg()); err == nil {
		t.Fatal("missing directory")
	}
	bad := msg()
	bad.To = ""
	dir := t.TempDir()
	if err := (&mail.Pickup{Dir: dir}).Send(context.Background(), bad); !errors.Is(err, mail.ErrInvalid) {
		t.Fatalf("bad message: %v", err)
	}
	// Exactly the Message-ID's randomness, and none for the name.
	if err := (&mail.Pickup{Dir: dir, Random: bytes.NewReader(make([]byte, 16))}).Send(context.Background(), msg()); err == nil {
		t.Fatal("no randomness for the name")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left %d files", len(ents))
	}
}
