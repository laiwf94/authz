// Command approvalhook receives the approval events authz mcp sends to a
// webhook and shows how a receiver must check them. It uses the standard
// library only, so it doubles as a reference for writing a receiver in any
// language: nothing here depends on authz's own code.
//
// A delivery is accepted only when
//
//   - its webhook-timestamp is within five minutes of the receiver's clock,
//     so a captured delivery cannot be replayed later;
//   - one of the "v1,<base64>" signatures in webhook-signature is the
//     HMAC-SHA256, under the shared secret, of "<webhook-id>.<webhook-timestamp>.<raw body>",
//     compared in constant time over the bytes received, before the body
//     is parsed;
//   - its webhook-id was not accepted before: a retried delivery keeps its
//     id, so it is acknowledged again but handled once.
//
// Each accepted event is written to stdout as one JSON line; refusals are
// logged to stderr and answered 401, which the gateway does not retry.
//
//	APPROVALHOOK_ADDR             listen address (default "127.0.0.1:8443")
//	APPROVALHOOK_SECRET           the secret the webhook's secret_env holds (required, 32 bytes or more)
//	APPROVALHOOK_PREVIOUS_SECRET  the old secret while it is rotated (optional)
//	APPROVALHOOK_TLS_CERT, APPROVALHOOK_TLS_KEY
//	                              serve HTTPS with this certificate; without them,
//	                              plain HTTP for a TLS-terminating proxy in front
//
// With the gateway's config holding
//
//	"approvals": {"webhooks": [{"url": "https://hooks.example.com/approvals",
//	  "secret_env": "AUTHZ_WEBHOOK_SECRET"}]}
//
// run it as
//
//	APPROVALHOOK_SECRET="$AUTHZ_WEBHOOK_SECRET" APPROVALHOOK_TLS_CERT=cert.pem \
//	  APPROVALHOOK_TLS_KEY=key.pem go run ./examples/approvalhook
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Limits.
const (
	tolerance    = 5 * time.Minute
	maxBodyBytes = 1 << 20
	minSecret    = 32
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv, os.Stdout, nil); err != nil {
		log.Fatal("approvalhook: ", err)
	}
}

// run serves until ctx ends; ready, when set, is told the bound address.
func run(ctx context.Context, getenv func(string) string, out io.Writer, ready func(addr string)) error {
	h, err := newReceiver(getenv("APPROVALHOOK_SECRET"), getenv("APPROVALHOOK_PREVIOUS_SECRET"), out)
	if err != nil {
		return err
	}
	addr := getenv("APPROVALHOOK_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	cert, key := getenv("APPROVALHOOK_TLS_CERT"), getenv("APPROVALHOOK_TLS_KEY")
	if (cert == "") != (key == "") {
		return errors.New("APPROVALHOOK_TLS_CERT and APPROVALHOOK_TLS_KEY must be set together")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("approvalhook: listening on %s", ln.Addr())
	if ready != nil {
		ready(ln.Addr().String())
	}
	if cert != "" {
		err = srv.ServeTLS(ln, cert, key)
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return err
}

// receiver checks and records deliveries.
type receiver struct {
	secrets [][]byte
	now     func() time.Time

	mu    sync.Mutex
	out   io.Writer
	seen  map[string]time.Time // accepted webhook-ids and their timestamps
	swept time.Time            // when seen was last cleared of old ids
}

func newReceiver(secret, previous string, out io.Writer) (*receiver, error) {
	r := &receiver{now: time.Now, out: out, seen: map[string]time.Time{}}
	for i, s := range []string{secret, previous} {
		switch {
		case s == "" && i == 0:
			return nil, errors.New("APPROVALHOOK_SECRET is required")
		case s == "":
		case len(s) < minSecret:
			return nil, fmt.Errorf("a secret must be at least %d bytes", minSecret)
		default:
			r.secrets = append(r.secrets, []byte(s))
		}
	}
	return r, nil
}

// errRefused is a delivery that failed a check.
var errRefused = errors.New("refused")

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "body too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	id := req.Header.Get("webhook-id")
	ts, err := r.verify(id, req.Header.Get("webhook-timestamp"), req.Header.Get("webhook-signature"), body)
	if err != nil {
		log.Printf("approvalhook: refused delivery %q: %v", id, err)
		http.Error(w, "signature check failed", http.StatusUnauthorized)
		return
	}
	// Only now is the body trusted enough to parse.
	var ev struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Actor    string `json:"actor"`
		Approval struct {
			ID                string `json:"id"`
			Status            string `json:"status"`
			AgentID           string `json:"agent_id"`
			Tool              string `json:"tool"`
			ApprovalsRequired int    `json:"approvals_required"`
			Approvals         []struct {
				By string `json:"by"`
			} `json:"approvals"`
		} `json:"approval"`
	}
	if err := json.Unmarshal(body, &ev); err != nil || ev.Type == "" || ev.Approval.ID == "" {
		http.Error(w, "not an approval event", http.StatusBadRequest)
		return
	}
	if r.handled(id, ts) {
		w.WriteHeader(http.StatusNoContent) // a retry of a delivery already handled
		return
	}
	// One JSON line per event, with the fields as signed.
	r.mu.Lock()
	_, err = fmt.Fprintf(r.out, "%s\n", compact(body))
	r.mu.Unlock()
	if err != nil {
		http.Error(w, "could not record the event", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// verify checks the timestamp and the signatures over the raw body, and
// returns the delivery's time.
func (r *receiver) verify(id, tsText, sigs string, body []byte) (time.Time, error) {
	if id == "" || tsText == "" || sigs == "" {
		return time.Time{}, fmt.Errorf("%w: a webhook header is missing", errRefused)
	}
	sec, err := strconv.ParseInt(tsText, 10, 64)
	if err != nil || strconv.FormatInt(sec, 10) != tsText {
		return time.Time{}, fmt.Errorf("%w: webhook-timestamp is not a number of seconds", errRefused)
	}
	ts := time.Unix(sec, 0)
	if d := r.now().Sub(ts); d > tolerance || d < -tolerance {
		return time.Time{}, fmt.Errorf("%w: webhook-timestamp is %s from this clock", errRefused, d.Round(time.Second))
	}
	signed := make([]byte, 0, len(id)+len(tsText)+len(body)+2)
	signed = append(append(append(append(append(signed, id...), '.'), tsText...), '.'), body...)
	for _, s := range r.secrets {
		m := hmac.New(sha256.New, s)
		m.Write(signed)
		want := m.Sum(nil)
		for _, sig := range strings.Fields(sigs) {
			v, enc, ok := strings.Cut(sig, ",")
			if !ok || v != "v1" {
				continue
			}
			if got, err := base64.StdEncoding.DecodeString(enc); err == nil && hmac.Equal(got, want) {
				return ts, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("%w: no signature matches", errRefused)
}

// handled records id and reports whether it was accepted before. Ids
// older than the tolerance are forgotten: their deliveries fail the
// timestamp check anyway, so memory stays bounded by the delivery rate.
func (r *receiver) handled(id string, ts time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.now(); now.Sub(r.swept) > tolerance {
		cutoff := now.Add(-2 * tolerance)
		for k, t := range r.seen {
			if t.Before(cutoff) {
				delete(r.seen, k)
			}
		}
		r.swept = now
	}
	if _, ok := r.seen[id]; ok {
		return true
	}
	r.seen[id] = ts
	return false
}

// compact removes insignificant white space from a JSON body, so each
// event takes one line.
func compact(body []byte) []byte {
	var b bytes.Buffer
	if err := json.Compact(&b, body); err != nil {
		return body // parsed above, so not reached
	}
	return b.Bytes()
}
