package httpx

import (
	"bufio"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/metrics"
)

// A wrapped handler can flush and set deadlines through
// http.ResponseController, as an event stream needs.
func TestWrapFlushes(t *testing.T) {
	s := &Server{Name: "t", Prefix: "t", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: metrics.New()}
	release := make(chan struct{})
	ts := httptest.NewServer(s.Wrap("/s", func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
			t.Error(err)
		}
		io.WriteString(w, "first\n")
		if err := rc.Flush(); err != nil {
			t.Error(err)
		}
		<-release
	}))
	defer ts.Close()
	resp, err := http.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	close(release)
	if err != nil || line != "first\n" {
		t.Fatalf("%q, %v", line, err)
	}
	var sw http.ResponseWriter = &StatusWriter{ResponseWriter: httptest.NewRecorder()}
	if _, ok := sw.(interface{ Unwrap() http.ResponseWriter }); !ok {
		t.Fatal("no Unwrap")
	}
}
