package promotion

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/replication"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// replica makes a follower's copy in a new directory holding n
// revisions, and returns the directory.
func replica(t *testing.T, n int) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "copy")
	r, m, err := diskstore.OpenReplica(dir, diskstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		var b storage.Batch
		b.Put([]byte{byte(i)}, []byte("v"))
		if _, err := m.Commit(&b); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPromoteAndLead(t *testing.T) {
	dir := replica(t, 3)
	if ok, err := Is(dir); ok || err != nil {
		t.Fatalf("Is before: %v %v", ok, err)
	}
	if got := Epoch(dir); got != "unknown" {
		t.Fatalf("Epoch before: %q", got)
	}
	if err := CheckLayout(dir, true, "x promote"); err != nil {
		t.Fatalf("a follower on its copy: %v", err)
	}
	if err := CheckLayout(dir, false, "x promote"); err == nil || !strings.Contains(err.Error(), `promoted with "x promote"`) {
		t.Fatalf("a leader on a copy not promoted: %v", err)
	}
	res, err := Promote(dir)
	if err != nil || res.Epoch != 1 || res.Base != 3 || res.Already || res.DataDir != dir {
		t.Fatalf("Promote: %+v %v", res, err)
	}
	if ok, err := Is(dir); !ok || err != nil {
		t.Fatalf("Is after: %v %v", ok, err)
	}
	if got := Epoch(dir); got != "1" {
		t.Fatalf("Epoch after: %q", got)
	}
	if fi, err := os.Stat(filepath.Join(dir, File)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s: %v %v", File, fi, err)
	}
	// Promoted again: the same epoch, not a new one.
	res, err = Promote(dir)
	if err != nil || res.Epoch != 1 || !res.Already {
		t.Fatalf("Promote again: %+v %v", res, err)
	}
	if err := CheckLayout(dir, true, "x promote"); err == nil || !strings.Contains(err.Error(), "was promoted (epoch 1)") {
		t.Fatalf("a follower on a promoted copy: %v", err)
	}
	if err := CheckLayout(dir, false, "x promote"); err != nil {
		t.Fatalf("a leader on a promoted copy: %v", err)
	}

	// The leader opens the promoted copy in epoch 1, with its writes.
	l, err := OpenLeader(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Promoted || l.Fence.Epoch().Epoch != 1 || l.Disk.Head() < 3 {
		t.Fatalf("leader: promoted %v epoch %d head %d", l.Promoted, l.Fence.Epoch().Epoch, l.Disk.Head())
	}
	// It holds the directory: a promotion meanwhile is refused.
	if _, err := Promote(dir); err == nil || !strings.Contains(err.Error(), "stop the follower") {
		t.Fatalf("Promote while led: %v", err)
	}
	// Fenced by a newer epoch, it refuses writes, also when opened again.
	if fenced, err := l.Fence.Observe(2); !fenced || err != nil {
		t.Fatalf("Observe: %v %v", fenced, err)
	}
	var b storage.Batch
	b.Put([]byte("k"), []byte("v"))
	if _, err := l.Fence.Store().Commit(&b); !errors.Is(err, replication.ErrFenced) {
		t.Fatalf("a fenced write: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l, err = OpenLeader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if by, ok := l.Fence.Fenced(); !ok || by != 2 {
		t.Fatalf("reopened: fenced by %d %v", by, ok)
	}
}

func TestOpenLeaderOwnStore(t *testing.T) {
	dir := t.TempDir()
	l, err := OpenLeader(dir)
	if err != nil {
		t.Fatal(err)
	}
	if l.Promoted || l.Fence.Epoch().Epoch != 0 {
		t.Fatalf("a new leader: promoted %v epoch %d", l.Promoted, l.Fence.Epoch().Epoch)
	}
	var b storage.Batch
	b.Put([]byte("k"), []byte("v"))
	if _, err := l.Fence.Store().Commit(&b); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CheckLayout(dir, false, "x promote"); err != nil {
		t.Fatalf("a leader on its store: %v", err)
	}
	if err := CheckLayout(dir, true, "x promote"); err == nil || !strings.Contains(err.Error(), "holds a store of its own") {
		t.Fatalf("a follower on a leader's store: %v", err)
	}
	if _, err := Promote(dir); err == nil || !strings.Contains(err.Error(), "holds no follower's copy") {
		t.Fatalf("Promote of a leader's store: %v", err)
	}
	if err := CheckLayout(filepath.Join(dir, "missing"), true, "x promote"); err != nil {
		t.Fatalf("a directory not made yet: %v", err)
	}
}

func TestPromoteFailures(t *testing.T) {
	// A file where the directory should be.
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Promote(f); err == nil {
		t.Fatal("Promote of a file")
	}
	if err := CheckLayout(f, false, "x promote"); err == nil {
		t.Fatal("CheckLayout of a file")
	}
	if _, err := OpenLeader(filepath.Join(f, "sub")); err == nil {
		t.Fatal("OpenLeader below a file")
	}
	if _, _, err := OpenCopy(f); err == nil {
		t.Fatal("OpenCopy of a file")
	}
	// A marker without an epoch in the copy.
	dir := replica(t, 1)
	if err := os.WriteFile(filepath.Join(dir, File), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Promote(dir); err == nil || !strings.Contains(err.Error(), "holds no epoch") {
		t.Fatalf("a marked copy without an epoch: %v", err)
	}
	// A marker that cannot be written: a directory, not empty, where
	// its temporary file goes.
	dir = replica(t, 1)
	if err := os.MkdirAll(filepath.Join(dir, File+".tmp", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Promote(dir); err == nil || !strings.Contains(err.Error(), "marking the copy promoted") {
		t.Fatalf("an unwritable marker: %v", err)
	}
}

func TestFinish(t *testing.T) {
	var asked string
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.Method + " " + r.URL.RequestURI() + " " + r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(replication.FenceState{Epoch: 0, Fenced: 1})
	}))
	defer leader.Close()
	newer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(replication.FenceState{Epoch: 3, Fenced: 0})
	}))
	defer newer.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	res := Result{DataDir: "/d", Epoch: 1, Base: 7}
	for _, tc := range []struct {
		name, leader string
		code         int
		fenced       bool
		stderr       string
	}{
		{"fenced", leader.URL + "/", OK, true, ""},
		{"newer", newer.URL, Unfenced, false, "in epoch 3 and fenced by epoch 0, not by 1"},
		{"gone", gone.URL, Unfenced, false, "was not told"},
	} {
		var stdout, stderr bytes.Buffer
		code := Finish(context.Background(), "x promote", res, tc.leader, "/v1/replication", "key-0123456789abcdef", &stdout, &stderr)
		var out Result
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("%s: %q: %v", tc.name, stdout.String(), err)
		}
		if code != tc.code || out.Fenced != tc.fenced || out.Epoch != 1 || out.Base != 7 || out.Leader != strings.TrimRight(tc.leader, "/") ||
			!strings.Contains(stderr.String(), tc.stderr) || (tc.stderr == "") != (out.Error == "") {
			t.Errorf("%s: %d %+v %q", tc.name, code, out, stderr.String())
		}
	}
	if asked != "POST /v1/replication?fence=1 Bearer key-0123456789abcdef" {
		t.Errorf("fence request: %q", asked)
	}
	var stderr bytes.Buffer
	if code := Finish(context.Background(), "x promote", res, leader.URL, "/v1/replication", "k", failWriter{}, &stderr); code != Fail {
		t.Errorf("unwritable output: %d %s", code, stderr.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }
