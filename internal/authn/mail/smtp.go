package mail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"
)

// Transport security of an SMTP connection.
const (
	// SecuritySTARTTLS connects in the clear and upgrades with STARTTLS
	// before anything is sent, refusing a server that does not offer it
	// (port 587). It is the default.
	SecuritySTARTTLS = "starttls"
	// SecurityTLS connects with TLS from the start (port 465).
	SecurityTLS = "tls"
	// SecurityNone sends in the clear. Only a relay on a loopback address
	// may be reached this way.
	SecurityNone = "none"
)

// DefaultSMTPTimeout is how long one delivery may take, connection and
// all.
const DefaultSMTPTimeout = 30 * time.Second

// ErrRejected is a message the server refused for good (a 5xx reply):
// sending it again will not help.
var ErrRejected = errors.New("mail: rejected by the server")

// ErrSMTPConfig is an SMTP sender that cannot be used as configured.
var ErrSMTPConfig = errors.New("mail: smtp")

// SMTP delivers messages to one submission server with net/smtp.
type SMTP struct {
	// Addr is the server, host:port.
	Addr string
	// Security is SecuritySTARTTLS (""), SecurityTLS or SecurityNone.
	Security string
	// Username and Password, when Username is set, sign in with AUTH
	// PLAIN, which is only ever sent over TLS.
	Username, Password string
	// TLS configures the TLS client; nil verifies the server's
	// certificate for the host of Addr against the system roots. Its
	// minimum version is raised to TLS 1.2.
	TLS *tls.Config
	// HelloName is the name given in EHLO; "" is the host's name.
	HelloName string
	// Timeout bounds one delivery; 0 is DefaultSMTPTimeout.
	Timeout time.Duration
	// Dial connects to Addr; nil is a net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Check reports whether s can be used: an address with a port, a known
// security, a loopback host for SecurityNone, and no password in the
// clear.
func (s *SMTP) Check() error {
	host, port, err := net.SplitHostPort(s.Addr)
	if err != nil || host == "" {
		return fmt.Errorf("%w: address %q is not host:port", ErrSMTPConfig, s.Addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%w: port %q", ErrSMTPConfig, port)
	}
	switch s.Security {
	case "", SecuritySTARTTLS, SecurityTLS:
	case SecurityNone:
		if !isLoopback(host) {
			return fmt.Errorf("%w: security none is only for a relay on a loopback address, not %q", ErrSMTPConfig, host)
		}
		if s.Username != "" {
			return fmt.Errorf("%w: a password is never sent without TLS", ErrSMTPConfig)
		}
	default:
		return fmt.Errorf("%w: security %q is not starttls, tls or none", ErrSMTPConfig, s.Security)
	}
	if s.Username == "" && s.Password != "" {
		return fmt.Errorf("%w: a password needs a username", ErrSMTPConfig)
	}
	if strings.ContainsAny(s.Username+s.Password, "\x00\r\n") {
		return fmt.Errorf("%w: the username or password holds a control character", ErrSMTPConfig)
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Deliver sends raw, a whole RFC 5322 message with CRLF line ends, from
// envelope sender from to the one recipient to. A 5xx reply wraps
// ErrRejected; anything else that fails may work on another try.
func (s *SMTP) Deliver(ctx context.Context, from, to string, raw []byte) (err error) {
	if err := s.Check(); err != nil {
		return err
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultSMTPTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	host, _, _ := net.SplitHostPort(s.Addr)
	dial := s.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("mail: smtp: connecting to %s: %w", s.Addr, err)
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	// A cancelled context ends the exchange at once.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	cfg := s.tlsConfig(host)
	if s.Security == SecurityTLS {
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("mail: smtp: TLS with %s: %w", s.Addr, err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return s.wrap("greeting", err)
	}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	hello := s.HelloName
	if hello == "" {
		if hello, _ = os.Hostname(); hello == "" {
			hello = "localhost"
		}
	}
	if err := c.Hello(hello); err != nil {
		return s.wrap("EHLO", err)
	}
	if s.Security == "" || s.Security == SecuritySTARTTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("mail: smtp: %s does not offer STARTTLS, and nothing is sent in the clear", s.Addr)
		}
		if err := c.StartTLS(cfg); err != nil {
			return s.wrap("STARTTLS", err)
		}
	}
	if s.Username != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return fmt.Errorf("mail: smtp: %s does not offer AUTH", s.Addr)
		}
		if err := c.Auth(smtp.PlainAuth("", s.Username, s.Password, host)); err != nil {
			return s.wrap("AUTH", err)
		}
	}
	if err := c.Mail(from); err != nil {
		return s.wrap("MAIL FROM", err)
	}
	if err := c.Rcpt(to); err != nil {
		return s.wrap("RCPT TO", err)
	}
	w, err := c.Data()
	if err != nil {
		return s.wrap("DATA", err)
	}
	if _, err := w.Write(raw); err != nil {
		return s.wrap("DATA", err)
	}
	if err := w.Close(); err != nil {
		return s.wrap("end of DATA", err)
	}
	// The message is accepted; a failed QUIT does not undo that.
	_ = c.Quit()
	return nil
}

func (s *SMTP) tlsConfig(host string) *tls.Config {
	cfg := &tls.Config{}
	if s.TLS != nil {
		cfg = s.TLS.Clone()
	}
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}

// wrap names the step an error came from, and marks a permanent reply.
func (s *SMTP) wrap(step string, err error) error {
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 && te.Code < 600 {
		return fmt.Errorf("%w: %s at %s: %v", ErrRejected, step, s.Addr, err)
	}
	return fmt.Errorf("mail: smtp: %s at %s: %w", step, s.Addr, err)
}

// Send encodes m and delivers it at once, with no queue.
func (s *SMTP) Send(ctx context.Context, m Message) error {
	env, err := Prepare(m, time.Now(), nil, nil)
	if err != nil {
		return err
	}
	return s.Deliver(ctx, env.From, env.To, env.Raw)
}

// Envelope is an encoded message with the addresses to deliver it
// between.
type Envelope struct {
	From, To string
	Raw      []byte
}

// Prepare encodes m dated now, with a Message-ID from random (nil is
// crypto/rand), and signs it with d when d is not nil.
func Prepare(m Message, now time.Time, random io.Reader, d *DKIM) (Envelope, error) {
	if random == nil {
		random = rand.Reader
	}
	raw, err := m.Encode(now, random)
	if err != nil {
		return Envelope{}, err
	}
	if d != nil {
		if raw, err = d.Sign(raw, now); err != nil {
			return Envelope{}, err
		}
	}
	// Encode parsed both addresses already.
	from, _ := mail.ParseAddress(m.From)
	to, _ := mail.ParseAddress(m.To)
	return Envelope{From: from.Address, To: to.Address, Raw: raw}, nil
}
