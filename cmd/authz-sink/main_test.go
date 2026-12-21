package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/audit"
)

const testSecret = "sink-test-secret-0123456789abcdefghijkl"

// syncBuffer is a bytes.Buffer safe for the server's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A rotated log shipped to authz-sink arrives whole, verifies as the
// original does, and survives a restart of the sink, after which shipping
// goes on from where it was.
func TestShipToSink(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	if err := os.Mkdir(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(dir, "secrets")
	if err := os.WriteFile(secrets, []byte("\n  "+testSecret+"\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	l, err := audit.OpenWith(path, audit.Options{Schemas: audit.Default(), Rotation: audit.Rotation{MaxBytes: audit.MinRotateBytes}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	appendCalls := func(from, n int) {
		for i := from; i < from+n; i++ {
			if err := l.Append("tool_call", map[string]any{"agent": "bot", "auth": "key", "decision": "allow", "stage": "policy", "tool": "t" + strconv.Itoa(i)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	appendCalls(0, 120)

	start := func() (string, func() (int, string)) {
		ctx, cancel := context.WithCancel(context.Background())
		addr := make(chan net.Addr, 1)
		var out syncBuffer
		code := make(chan int, 1)
		go func() {
			code <- run(ctx, []string{"-dir", logs, "-secrets", secrets, "-listen", "127.0.0.1:0"}, &out, func(a net.Addr) { addr <- a })
		}()
		select {
		case a := <-addr:
			return "http://" + a.String(), func() (int, string) { cancel(); return <-code, out.String() }
		case c := <-code:
			t.Fatalf("authz-sink exited %d: %s", c, out.String())
		case <-time.After(10 * time.Second):
			t.Fatal("authz-sink did not start")
		}
		return "", nil
	}
	ship := func(url string) int {
		hs, err := audit.NewHTTPSink(url, "node-1", [][]byte{[]byte(testSecret)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		s, err := audit.NewShipper(audit.ShipConfig{Path: path, Log: "node-1", Name: "sink", Sink: hs})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		total := 0
		for {
			n, err := s.ShipOnce(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				return total
			}
			total += n
		}
	}

	url, stop := start()
	first := ship(url)
	code, out := stop()
	if code != 0 || !strings.Contains(out, "stored records 1 to") || !strings.Contains(out, "authz-sink: stopped") {
		t.Fatalf("exit %d: %s", code, out)
	}
	appendCalls(120, 30)
	url, stop = start()
	second := ship(url)
	if code, out := stop(); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	n, head := l.Head()
	if uint64(first+second) != n || first == 0 || second == 0 {
		t.Fatalf("shipped %d then %d records of %d", first, second, n)
	}
	cr, err := audit.VerifyChain(filepath.Join(logs, "node-1", "audit.jsonl"), audit.Default())
	if err != nil || cr.Records != n || cr.Head != head || len(cr.Segments) < 3 {
		t.Fatalf("the sink's copy: %d records in %d segments, head %s, %v; want %d, %s", cr.Records, len(cr.Segments), cr.Head, err, n, head)
	}
}

func TestFlags(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	short := filepath.Join(dir, "short")
	empty := filepath.Join(dir, "empty")
	os.WriteFile(good, []byte(testSecret+"\n"), 0o600)
	os.WriteFile(short, []byte(testSecret+"\nshort\n"), 0o600)
	os.WriteFile(empty, []byte("\n\n"), 0o600)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	for name, c := range map[string]struct {
		args []string
		code int
		want string
	}{
		"help":         {[]string{"-h"}, 0, "usage: authz-sink"},
		"bad flag":     {[]string{"-x"}, 2, "flag provided but not defined"},
		"no dir":       {[]string{"-secrets", good}, 2, "usage"},
		"argument":     {[]string{"-dir", dir, "-secrets", good, "x"}, 2, "usage"},
		"cert alone":   {[]string{"-dir", dir, "-secrets", good, "-tls-cert", "c"}, 2, "usage"},
		"no secrets":   {[]string{"-dir", dir, "-secrets", filepath.Join(dir, "none")}, 2, "-secrets"},
		"short secret": {[]string{"-dir", dir, "-secrets", short}, 2, "line 2: a secret must be at least 32 bytes"},
		"empty":        {[]string{"-dir", dir, "-secrets", empty}, 2, "no secrets"},
		"missing dir":  {[]string{"-dir", filepath.Join(dir, "none"), "-secrets", good}, 2, "no such file"},
		"max bytes":    {[]string{"-dir", dir, "-secrets", good, "-max-bytes", "-1"}, 2, "batch limit"},
		"listen":       {[]string{"-dir", dir, "-secrets", good, "-listen", taken.Addr().String()}, 2, "address already in use"},
		"tls":          {[]string{"-dir", dir, "-secrets", good, "-listen", "127.0.0.1:0", "-tls-cert", filepath.Join(dir, "c"), "-tls-key", filepath.Join(dir, "k")}, 1, "no such file"},
	} {
		var out syncBuffer
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		code := run(ctx, c.args, &out, nil)
		cancel()
		if code != c.code || !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: exit %d, %q; want %d and %q", name, code, out.String(), c.code, c.want)
		}
	}
}
