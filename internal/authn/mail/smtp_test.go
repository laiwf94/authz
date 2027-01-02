package mail_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/authn/mail"
)

// testCert is a certificate for 127.0.0.1 and localhost, and a pool that
// trusts it.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtp test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// fakeSMTP is a submission server with just enough of SMTP for the
// sender: EHLO, STARTTLS, AUTH PLAIN, MAIL, RCPT, DATA and QUIT.
type fakeSMTP struct {
	addr     string
	cert     tls.Certificate
	starttls bool   // offers STARTTLS
	implicit bool   // speaks TLS from the start
	auth     string // "user:pass" to offer and require AUTH PLAIN
	silent   bool   // never greets
	replies  map[string]string

	mu       sync.Mutex
	sessions []session
}

type session struct {
	commands []string
	tls      bool // TLS was on when MAIL was sent
	authed   string
	from, to string
	data     []byte
}

func startSMTP(t *testing.T, f *fakeSMTP) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

// got waits for the sessions the server has ended, at least n of them,
// for up to five seconds.
func (f *fakeSMTP) got(n int) []session {
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		f.mu.Lock()
		out := append([]session(nil), f.sessions...)
		f.mu.Unlock()
		if len(out) >= n || time.Now().After(deadline) {
			return out
		}
	}
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	if f.implicit {
		c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
	}
	if f.silent {
		_, _ = bufio.NewReader(c).ReadString('\n')
		return
	}
	var s session
	defer func() {
		f.mu.Lock()
		f.sessions = append(f.sessions, s)
		f.mu.Unlock()
	}()
	inTLS := f.implicit
	tp := textproto.NewConn(c)
	reply := func(cmd, def string) bool {
		r := def
		if v, ok := f.replies[cmd]; ok {
			r = v
		}
		_ = tp.PrintfLine("%s", r)
		return strings.HasPrefix(r, "2") || strings.HasPrefix(r, "3")
	}
	_ = tp.PrintfLine("220 fake ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		s.commands = append(s.commands, verb)
		switch verb {
		case "EHLO":
			ext := []string{"250-fake"}
			if f.starttls && !inTLS {
				ext = append(ext, "250-STARTTLS")
			}
			if f.auth != "" {
				ext = append(ext, "250-AUTH PLAIN")
			}
			ext = append(ext, "250 8BITMIME")
			for _, e := range ext {
				_ = tp.PrintfLine("%s", e)
			}
		case "STARTTLS":
			if !reply("STARTTLS", "220 go ahead") {
				continue
			}
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			c, inTLS = tc, true
			tp = textproto.NewConn(c)
		case "AUTH":
			fields := strings.Fields(arg)
			var resp string
			if len(fields) == 2 {
				resp = fields[1]
			}
			b, _ := base64.StdEncoding.DecodeString(resp)
			parts := strings.Split(string(b), "\x00")
			if len(parts) == 3 && parts[1]+":"+parts[2] == f.auth {
				s.authed = parts[1]
				_ = tp.PrintfLine("235 ok")
			} else {
				_ = tp.PrintfLine("535 bad credentials")
			}
		case "MAIL":
			if f.auth != "" && s.authed == "" {
				_ = tp.PrintfLine("530 authentication required")
				continue
			}
			s.tls = inTLS
			s.from, _, _ = strings.Cut(strings.TrimPrefix(arg, "FROM:<"), ">")
			reply("MAIL", "250 ok")
		case "RCPT":
			s.to = strings.TrimSuffix(strings.TrimPrefix(arg, "TO:<"), ">")
			reply("RCPT", "250 ok")
		case "DATA":
			if !reply("DATA", "354 go on") {
				continue
			}
			b, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			s.data = b
			reply("END", "250 queued")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 unknown")
		}
	}
}

func encoded(t *testing.T) mail.Envelope {
	t.Helper()
	env, err := mail.Prepare(msg(), t0, bytes.NewReader(make([]byte, 16)), nil)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestSMTPStartTLS(t *testing.T) {
	cert, pool := testCert(t)
	f := startSMTP(t, &fakeSMTP{cert: cert, starttls: true, auth: "relay:s3cret-pass"})
	s := &mail.SMTP{Addr: f.addr, Username: "relay", Password: "s3cret-pass", TLS: &tls.Config{RootCAs: pool}, HelloName: "gw.example.com"}
	env := encoded(t)
	if env.From != "no-reply@example.com" || env.To != "zoe@example.org" {
		t.Fatalf("envelope %q %q", env.From, env.To)
	}
	if err := s.Deliver(context.Background(), env.From, env.To, env.Raw); err != nil {
		t.Fatal(err)
	}
	got := f.got(1)
	if len(got) != 1 {
		t.Fatalf("%d sessions", len(got))
	}
	g := got[0]
	if !g.tls || g.authed != "relay" || g.from != "no-reply@example.com" || g.to != "zoe@example.org" {
		t.Fatalf("session %+v", g)
	}
	if want := strings.Join([]string{"EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL", "RCPT", "DATA", "QUIT"}, " "); strings.Join(g.commands, " ") != want {
		t.Fatalf("commands %v", g.commands)
	}
	// DATA arrives as it was encoded (textproto gives it with LF ends).
	if !bytes.Equal(g.data, bytes.ReplaceAll(env.Raw, []byte("\r\n"), []byte("\n"))) {
		t.Fatalf("data %q", g.data)
	}
	// Send encodes and delivers in one step.
	if err := s.Send(context.Background(), msg()); err != nil {
		t.Fatal(err)
	}
	if bad := msg(); true {
		bad.To = "nobody"
		if err := s.Send(context.Background(), bad); !errors.Is(err, mail.ErrInvalid) {
			t.Fatalf("bad message: %v", err)
		}
	}
	if n := len(f.got(2)); n != 2 {
		t.Fatalf("%d sessions", n)
	}
}

func TestSMTPImplicitTLSAndPlain(t *testing.T) {
	cert, pool := testCert(t)
	env := encoded(t)
	f := startSMTP(t, &fakeSMTP{cert: cert, implicit: true})
	s := &mail.SMTP{Addr: f.addr, Security: mail.SecurityTLS, TLS: &tls.Config{RootCAs: pool}}
	if err := s.Deliver(context.Background(), env.From, env.To, env.Raw); err != nil {
		t.Fatal(err)
	}
	if g := f.got(1); len(g) != 1 || !g[0].tls || g[0].commands[0] != "EHLO" || g[0].commands[1] != "MAIL" {
		t.Fatalf("implicit: %+v", g)
	}
	// A relay on loopback may be reached in the clear.
	p := startSMTP(t, &fakeSMTP{cert: cert})
	if err := (&mail.SMTP{Addr: p.addr, Security: mail.SecurityNone}).Deliver(context.Background(), env.From, env.To, env.Raw); err != nil {
		t.Fatal(err)
	}
	if g := p.got(1); len(g) != 1 || g[0].tls || g[0].data == nil {
		t.Fatalf("plain: %+v", g)
	}
}

func TestSMTPFailures(t *testing.T) {
	cert, pool := testCert(t)
	env := encoded(t)
	roots := &tls.Config{RootCAs: pool}
	deliver := func(s *mail.SMTP) error { return s.Deliver(context.Background(), env.From, env.To, env.Raw) }

	// A server that does not offer STARTTLS is sent nothing.
	clear := startSMTP(t, &fakeSMTP{cert: cert})
	if err := deliver(&mail.SMTP{Addr: clear.addr, TLS: roots}); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("no starttls: %v", err)
	}
	if g := clear.got(1); len(g) != 1 || strings.Join(g[0].commands, " ") != "EHLO" {
		t.Fatalf("no starttls sent %+v", g)
	}
	// A certificate the client does not trust stops it before MAIL.
	untrusted := startSMTP(t, &fakeSMTP{cert: cert, starttls: true})
	if err := deliver(&mail.SMTP{Addr: untrusted.addr}); err == nil || errors.Is(err, mail.ErrRejected) {
		t.Fatalf("untrusted: %v", err)
	}
	implicitUntrusted := startSMTP(t, &fakeSMTP{cert: cert, implicit: true})
	if err := deliver(&mail.SMTP{Addr: implicitUntrusted.addr, Security: mail.SecurityTLS}); err == nil {
		t.Fatal("implicit untrusted")
	}
	// Wrong credentials are a permanent refusal.
	authed := startSMTP(t, &fakeSMTP{cert: cert, starttls: true, auth: "relay:right"})
	if err := deliver(&mail.SMTP{Addr: authed.addr, Username: "relay", Password: "wrong", TLS: roots}); !errors.Is(err, mail.ErrRejected) {
		t.Fatalf("bad password: %v", err)
	} else if strings.Contains(err.Error(), "wrong") {
		t.Fatalf("the password is in the error: %v", err)
	}
	// A username for a server that offers no AUTH.
	if err := deliver(&mail.SMTP{Addr: untrusted.addr, Username: "relay", Password: "p", TLS: roots}); err == nil || !strings.Contains(err.Error(), "AUTH") {
		t.Fatalf("no auth: %v", err)
	}
	// 5xx replies are permanent, 4xx are not.
	for cmd, c := range map[string]struct {
		reply     string
		permanent bool
	}{
		"STARTTLS": {"454 TLS not available", false},
		"MAIL":     {"550 sender refused", true},
		"RCPT":     {"550 no such user", true},
		"DATA":     {"451 try later", false},
		"END":      {"552 too big", true},
	} {
		f := startSMTP(t, &fakeSMTP{cert: cert, starttls: true, replies: map[string]string{cmd: c.reply}})
		err := deliver(&mail.SMTP{Addr: f.addr, TLS: roots})
		if err == nil || errors.Is(err, mail.ErrRejected) != c.permanent {
			t.Errorf("%s %s: %v", cmd, c.reply, err)
		}
	}
	// Nothing listening.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	if err := deliver(&mail.SMTP{Addr: closed, TLS: roots}); err == nil || errors.Is(err, mail.ErrRejected) {
		t.Fatalf("closed: %v", err)
	}
	// A server that never greets is given up on at the timeout, and at
	// once when the context is cancelled.
	silent := startSMTP(t, &fakeSMTP{silent: true})
	start := time.Now()
	if err := deliver(&mail.SMTP{Addr: silent.addr, Timeout: 200 * time.Millisecond}); err == nil {
		t.Fatal("silent")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if err := (&mail.SMTP{Addr: silent.addr}).Deliver(ctx, env.From, env.To, env.Raw); err == nil {
		t.Fatal("cancelled")
	}
	// A custom dialer is used.
	dialed := false
	s := &mail.SMTP{Addr: "mail.invalid:587", Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("no route")
	}}
	if err := deliver(s); err == nil || !dialed {
		t.Fatalf("dial: %v %v", err, dialed)
	}
}

func TestSMTPCheck(t *testing.T) {
	for _, s := range []mail.SMTP{
		{Addr: "smtp.example.com:587"},
		{Addr: "smtp.example.com:465", Security: mail.SecurityTLS, Username: "u", Password: "p"},
		{Addr: "127.0.0.1:25", Security: mail.SecurityNone},
		{Addr: "localhost:25", Security: mail.SecurityNone},
		{Addr: "[::1]:25", Security: mail.SecurityNone},
	} {
		if err := s.Check(); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	for name, s := range map[string]mail.SMTP{
		"no port":          {Addr: "smtp.example.com"},
		"no host":          {Addr: ":587"},
		"bad port":         {Addr: "smtp.example.com:99999"},
		"named port":       {Addr: "smtp.example.com:smtp"},
		"unknown security": {Addr: "smtp.example.com:587", Security: "ssl"},
		"none remote":      {Addr: "smtp.example.com:25", Security: mail.SecurityNone},
		"none with auth":   {Addr: "127.0.0.1:25", Security: mail.SecurityNone, Username: "u", Password: "p"},
		"password alone":   {Addr: "smtp.example.com:587", Password: "p"},
		"control in user":  {Addr: "smtp.example.com:587", Username: "u\r\nRSET", Password: "p"},
	} {
		if err := s.Check(); !errors.Is(err, mail.ErrSMTPConfig) {
			t.Errorf("%s: %v", name, err)
		}
		if err := s.Deliver(context.Background(), "a@example.com", "b@example.com", nil); !errors.Is(err, mail.ErrSMTPConfig) {
			t.Errorf("%s: deliver %v", name, err)
		}
	}
}
