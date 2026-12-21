// Command authz-sink is the reference sink for shipped audit logs: a small
// HTTP server that stores each log it is sent, append only, and refuses any
// batch that does not continue what it holds.
//
//	authz-sink -dir DIR -secrets FILE [-listen ADDR] [-tls-cert FILE -tls-key FILE] [-allow-start] [-max-bytes N]
//
// A shipper (audit.Shipper with an audit.HTTPSink) sends a log's records in
// batches of one segment each, with their sequence range, the hash of the
// record before them and the hash of their last record. authz-sink keeps
// each log as DIR/<log>.jsonl, the records exactly as they were in the
// shipping log, so "authz audit verify" checks a log shipped from record 1
// as it checks the original. A batch is stored only if its first record is
// the one after the last held and links to its hash, its records form a
// chain and its head is the hash of the last; otherwise it is refused with
// 409 and the position held, and nothing is written. A stored batch is
// fsynced before it is acknowledged.
//
// Every request is signed with a secret the shipper shares (HMAC-SHA256
// over the timestamp, the method, the path and the raw body; see
// audit.SignShip). FILE holds the secrets, one per line, each at least 32
// bytes; any of them is accepted, so a secret can be rotated by adding the
// new one, moving the shippers over and removing the old one.
//
// It prints one line per stored batch to standard error and stops on
// SIGINT or SIGTERM after the requests in flight are answered. Exit codes:
// 0 stopped, 1 failed while serving, 2 bad flags or files.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/laiwf94/authz/internal/platform/audit"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr, nil)
	stop()
	os.Exit(code)
}

const usage = `usage: authz-sink -dir DIR -secrets FILE [-listen ADDR] [-tls-cert FILE -tls-key FILE] [-allow-start] [-max-bytes N]

Stores shipped audit logs, append only, in DIR/<log>.jsonl, refusing gaps,
repeats and records that do not link to the ones held.

  -dir DIR          where the logs are kept; must exist
  -secrets FILE     the shared signing secrets, one per line, each at least
                    32 bytes
  -listen ADDR      address to listen on (default 127.0.0.1:8470)
  -tls-cert FILE    serve HTTPS with this certificate chain
  -tls-key FILE     and this key
  -allow-start      let an empty log begin with any record, for logs whose
                    oldest records were removed before shipping began
  -max-bytes N      the most bytes of records one batch may hold (default
                    4 MiB)
`

// run serves until ctx ends. ready, if set, is given the listening address.
func run(ctx context.Context, args []string, stderr io.Writer, ready func(net.Addr)) int {
	fs := flag.NewFlagSet("authz-sink", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	dir := fs.String("dir", "", "")
	secretsPath := fs.String("secrets", "", "")
	listen := fs.String("listen", "127.0.0.1:8470", "")
	cert := fs.String("tls-cert", "", "")
	key := fs.String("tls-key", "", "")
	allowStart := fs.Bool("allow-start", false, "")
	maxBytes := fs.Int("max-bytes", 4*audit.DefaultShipBytes, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *dir == "" || *secretsPath == "" || (*cert == "") != (*key == "") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	secrets, err := readSecrets(*secretsPath)
	if err != nil {
		fmt.Fprintln(stderr, "authz-sink: -secrets:", err)
		return 2
	}
	store, err := audit.OpenSinkStore(*dir, audit.SinkOptions{AllowStart: *allowStart, MaxBytes: *maxBytes})
	if err != nil {
		fmt.Fprintln(stderr, "authz-sink:", err)
		return 2
	}
	defer store.Close()
	h := &audit.SinkHandler{
		Store:   store,
		Secrets: secrets,
		OnBatch: func(b audit.BatchHeader) {
			fmt.Fprintf(stderr, "authz-sink: %s: stored records %d to %d of %s, head %s\n", b.Log, b.First, b.Last, b.Segment, b.Head)
		},
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "authz-sink:", err)
		return 2
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	scheme := "http"
	if *cert != "" {
		scheme = "https"
	}
	fmt.Fprintf(stderr, "authz-sink: serving %s://%s, logs in %s\n", scheme, ln.Addr(), *dir)
	if ready != nil {
		ready(ln.Addr())
	}
	done := make(chan error, 1)
	go func() {
		if *cert != "" {
			done <- srv.ServeTLS(ln, *cert, *key)
		} else {
			done <- srv.Serve(ln)
		}
	}()
	select {
	case err := <-done:
		fmt.Fprintln(stderr, "authz-sink:", err)
		return 1
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		fmt.Fprintln(stderr, "authz-sink: shutdown:", err)
		return 1
	}
	fmt.Fprintln(stderr, "authz-sink: stopped")
	return 0
}

// readSecrets reads one secret per line, ignoring blank lines.
func readSecrets(path string) ([][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for i, line := range bytes.Split(b, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(line) < audit.MinShipSecret {
			return nil, fmt.Errorf("line %d: a secret must be at least %d bytes", i+1, audit.MinShipSecret)
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, errors.New("no secrets")
	}
	return out, nil
}
