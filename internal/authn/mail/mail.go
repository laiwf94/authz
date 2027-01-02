// Package mail composes the messages the gateway sends to people, such
// as email verification links, and hands them to a Sender.
//
// A Message is plain text in UTF-8, written as an RFC 5322 message with
// a quoted-printable body and an RFC 2047 encoded subject, so any mail
// system takes it as it is. Headers are built from parsed addresses and
// a subject with no line breaks, so nothing a user typed can add a
// header or a recipient.
//
// There are three Senders. Pickup writes each message as a file in a
// directory that a mail transfer agent or a test's mail catcher picks up.
// Each file is written under a temporary name, synced and renamed into
// place, so a reader never sees half a message. SMTP delivers to a
// submission server with net/smtp, over STARTTLS or TLS. Queue keeps each
// message in the store, signed with DKIM (RFC 6376) when it has a key,
// until its worker delivers it through a Transport such as SMTP, with
// retries and backoff.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits on a message.
const (
	// MaxSubjectLen is the longest subject, in bytes.
	MaxSubjectLen = 998
	// MaxBodyLen is the longest body, in bytes.
	MaxBodyLen = 1 << 20
)

// Kinds of message, in logs and metrics.
const (
	KindVerify        = "verify_email"
	KindChange        = "change_email"
	KindChangedNotice = "email_changed"
	KindReset         = "password_reset"
	KindMagic         = "magic_link"
	KindResetNotice   = "password_changed"
)

// ErrInvalid is a message with a malformed address, subject or body.
var ErrInvalid = errors.New("mail: invalid message")

// Message is one message to one person.
type Message struct {
	// From and To are addresses as RFC 5322 writes them: "a@example.com"
	// or "Example <a@example.com>".
	From, To string
	Subject  string
	// Text is the body, plain text in UTF-8.
	Text string
	// Kind says what the message is, such as KindVerify, for logs.
	Kind string
	// Tenant is the tenant the message is sent for, for logs.
	Tenant string
}

// Sender delivers messages. Send returns once the message is handed on:
// written, queued or accepted by a server.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Encode returns m as an RFC 5322 message dated now, with a Message-ID
// made from random and the domain of m.From.
func (m Message) Encode(now time.Time, random io.Reader) ([]byte, error) {
	from, err := mail.ParseAddress(m.From)
	if err != nil {
		return nil, fmt.Errorf("%w: from %q: %v", ErrInvalid, m.From, err)
	}
	to, err := mail.ParseAddress(m.To)
	if err != nil {
		return nil, fmt.Errorf("%w: to %q: %v", ErrInvalid, m.To, err)
	}
	switch {
	case strings.ContainsAny(m.Subject, "\r\n"):
		return nil, fmt.Errorf("%w: a subject is one line", ErrInvalid)
	case len(m.Subject) > MaxSubjectLen:
		return nil, fmt.Errorf("%w: subject longer than %d bytes", ErrInvalid, MaxSubjectLen)
	case !utf8.ValidString(m.Subject) || !utf8.ValidString(m.Text):
		return nil, fmt.Errorf("%w: not UTF-8", ErrInvalid)
	case len(m.Text) > MaxBodyLen:
		return nil, fmt.Errorf("%w: body longer than %d bytes", ErrInvalid, MaxBodyLen)
	}
	var id [16]byte
	if _, err := io.ReadFull(random, id[:]); err != nil {
		return nil, fmt.Errorf("mail: random: %w", err)
	}
	domain := from.Address[strings.LastIndexByte(from.Address, '@')+1:]
	var b bytes.Buffer
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("Date", now.UTC().Format(time.RFC1123Z))
	header("From", from.String())
	header("To", to.String())
	header("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	header("Message-ID", "<"+hex.EncodeToString(id[:])+"@"+domain+">")
	header("MIME-Version", "1.0")
	header("Content-Type", `text/plain; charset="utf-8"`)
	header("Content-Transfer-Encoding", "quoted-printable")
	header("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	text := strings.ReplaceAll(strings.ReplaceAll(m.Text, "\r\n", "\n"), "\n", "\r\n")
	if _, err := qp.Write([]byte(text)); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Pickup is a Sender that writes each message to a file in Dir, named
// <time>-<random>.eml, for a mail transfer agent or a mail catcher to
// pick up.
type Pickup struct {
	Dir string
	// Now dates messages; nil is time.Now.
	Now func() time.Time
	// Random names files and makes Message-IDs; nil is crypto/rand.
	Random io.Reader
}

// Send writes m to a new file in p.Dir, readable only by its owner.
func (p *Pickup) Send(ctx context.Context, m Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now, random := time.Now, p.Random
	if p.Now != nil {
		now = p.Now
	}
	if random == nil {
		random = rand.Reader
	}
	t := now()
	raw, err := m.Encode(t, random)
	if err != nil {
		return err
	}
	var name [8]byte
	if _, err := io.ReadFull(random, name[:]); err != nil {
		return fmt.Errorf("mail: random: %w", err)
	}
	base := t.UTC().Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(name[:]) + ".eml"
	f, err := os.CreateTemp(p.Dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("mail: pickup: %w", err)
	}
	tmp := f.Name()
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(p.Dir, base))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("mail: pickup: %w", err)
	}
	return nil
}
