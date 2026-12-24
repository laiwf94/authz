package replication

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/diskstore"
	"github.com/laiwf94/authz/internal/platform/storage"
	"github.com/laiwf94/authz/internal/platform/storage/memstore"
	"github.com/laiwf94/authz/internal/platform/storage/wal"
)

// memRestore restores into a memory store, keeping it in *dst.
func memRestore(dst *storage.MVCC) RestoreFunc {
	return func(rev storage.Revision, items iter.Seq2[storage.Item, error]) error {
		s, err := memstore.Restore(rev, items)
		if err == nil {
			*dst = s
		}
		return err
	}
}

// checkpointLeader is a memory store with 600 revisions of history,
// compacted to 450, so a follower from 0 is behind it.
func checkpointLeader(t *testing.T) *memstore.Store {
	t.Helper()
	leader := memstore.New()
	t.Cleanup(func() { leader.Close() })
	for i := 0; i < 600; i++ {
		var b storage.Batch
		b.Put(fmt.Appendf(nil, "item/%04d", i%250), bytes.Repeat(fmt.Appendf(nil, "%d|", i), 1+i%13))
		if i%9 == 0 {
			b.Delete(fmt.Appendf(nil, "item/%04d", (i+100)%250))
		}
		if _, err := leader.Commit(&b); err != nil {
			t.Fatal(err)
		}
	}
	if err := leader.Compact(450); err != nil {
		t.Fatal(err)
	}
	return leader
}

// TestCheckpointRestoresTheLeader downloads a checkpoint in small frames
// into a memory store and into a disk store: both hold the leader's state
// at its head, item for item, and stream on from it.
func TestCheckpointRestoresTheLeader(t *testing.T) {
	leader := checkpointLeader(t)
	_, hs := newLeader(t, leader, ServerOptions{CheckpointFrameSize: 512, Heartbeat: 10 * time.Millisecond})
	c := &Client{URL: hs.URL, Token: token, IdleTimeout: time.Second}

	if _, err := c.Stream(context.Background(), 0, func(Frame) error { return nil }); !errors.Is(err, ErrBehind) {
		t.Fatalf("stream from 0: %v", err)
	}
	var mem storage.MVCC
	rev, err := c.Checkpoint(context.Background(), memRestore(&mem))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	if rev != 600 || mem.Head() != 600 || mem.MinRevision() != 600 {
		t.Fatalf("checkpoint at %d, store at %d from %d", rev, mem.Head(), mem.MinRevision())
	}
	sameState(t, leader, mem, 600)

	dir := filepath.Join(t.TempDir(), "follower")
	var disk *diskstore.Store
	rev, err = c.Checkpoint(context.Background(), func(rev storage.Revision, items iter.Seq2[storage.Item, error]) error {
		s, err := diskstore.Restore(dir, diskstore.Options{TargetFileSize: 4 << 10, Sync: wal.SyncNever}, rev, items)
		disk = s
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	sameState(t, leader, disk, rev)

	// Both stream on from the checkpoint.
	commitN(t, leader, 40)
	for _, f := range []storage.MVCC{mem, disk} {
		ctx, cancel := context.WithCancel(context.Background())
		a := &applier{dst: f}
		done := make(chan error, 1)
		go func() {
			_, err := c.Follow(ctx, rev, a.frame)
			done <- err
		}()
		waitFor(t, func() bool { return f.Head() == 640 })
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		for r := storage.Revision(600); r <= 640; r += 5 {
			sameState(t, leader, f, r)
		}
	}
}

func TestCheckpointOfAnEmptyLeader(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	_, hs := newLeader(t, leader, ServerOptions{})
	var got storage.MVCC
	rev, err := c2(hs.URL).Checkpoint(context.Background(), memRestore(&got))
	if err != nil || rev != 0 || got.Head() != 0 {
		t.Fatalf("checkpoint %d, %v", rev, err)
	}
}

// flipping flips one byte of the response body, at offset at.
type flipping struct {
	h  http.Handler
	at int
}

type flipWriter struct {
	http.ResponseWriter
	off, at int
}

func (w *flipWriter) Write(p []byte) (int, error) {
	if w.at >= w.off && w.at < w.off+len(p) {
		p = bytes.Clone(p)
		p[w.at-w.off] ^= 0x10
	}
	w.off += len(p)
	return w.ResponseWriter.Write(p)
}

func (w *flipWriter) Flush() { w.ResponseWriter.(http.Flusher).Flush() }

func (f *flipping) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.h.ServeHTTP(&flipWriter{ResponseWriter: w, at: f.at}, r)
}

// TestCheckpointFlippedAtEveryByte flips each byte of a checkpoint's
// response in turn: every download fails, and none hands the restore a
// state it accepts.
func TestCheckpointFlippedAtEveryByte(t *testing.T) {
	leader := memstore.New()
	defer leader.Close()
	commitN(t, leader, 12)
	s, err := NewServer(ServerOptions{Source: leader, Tokens: []string{token}, CheckpointFrameSize: 64, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fl := &flipping{h: s}
	hs := httptest.NewServer(fl)
	defer hs.Close()
	c := c2(hs.URL)

	var whole bytes.Buffer
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/?checkpoint", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	s.ServeHTTP(rec, req)
	whole.Write(rec.Body.Bytes())
	if whole.Len() < 200 {
		t.Fatalf("checkpoint of %d bytes", whole.Len())
	}
	for at := 0; at < whole.Len(); at++ {
		fl.at = at
		var got storage.MVCC
		_, err := c.Checkpoint(context.Background(), memRestore(&got))
		if err == nil {
			t.Fatalf("flip at %d of %d: checkpoint accepted", at, whole.Len())
		}
		if got != nil {
			t.Fatalf("flip at %d: a store was restored", at)
		}
	}
}

// TestCheckpointCutAtRandomPoints cuts checkpoints after a random number
// of writes, some in the middle of a frame, while the leader commits: every
// cut download fails, and asking again until one finishes gives the
// leader's state at its revision.
func TestCheckpointCutAtRandomPoints(t *testing.T) {
	leader := checkpointLeader(t)
	// Frames of about 16 KiB make a checkpoint four writes long, so some
	// downloads are cut and some finish.
	s, err := NewServer(ServerOptions{Source: leader, Tokens: []string{token}, CheckpointFrameSize: 16 << 10, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ch := &cutting{h: s, rng: rand.New(rand.NewPCG(11, 12))}
	hs := httptest.NewServer(ch)
	defer hs.Close()
	c := c2(hs.URL)
	failed, finished := 0, 0
	for i := 0; i < 300; i++ {
		commitN(t, leader, 1)
		var got storage.MVCC
		rev, err := c.Checkpoint(context.Background(), memRestore(&got))
		if err != nil {
			if got != nil {
				t.Fatalf("cut checkpoint restored a store: %v", err)
			}
			if Terminal(err) {
				t.Fatalf("a cut is terminal: %v", err)
			}
			failed++
			continue
		}
		finished++
		sameState(t, leader, got, rev)
		got.Close()
	}
	if failed < 20 || finished < 20 {
		t.Fatalf("%d downloads cut and %d finished", failed, finished)
	}
}

func TestCheckpointRefusals(t *testing.T) {
	leader := checkpointLeader(t)
	s, hs := newLeader(t, leader, ServerOptions{MaxStreams: 1})
	ctx := context.Background()
	var got storage.MVCC

	bad := &Client{URL: hs.URL, Token: "wrong"}
	if _, err := bad.Checkpoint(ctx, memRestore(&got)); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("bad token: %v", err)
	}
	for _, q := range []string{"?checkpoint=1", "?checkpoint&after=3"} {
		req, _ := http.NewRequest(http.MethodGet, hs.URL+q, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", q, resp.StatusCode)
		}
	}

	// A stream holds the only slot.
	sctx, cancel := context.WithCancel(ctx)
	started := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var once sync.Once
		c2(hs.URL).Stream(sctx, 600, func(Frame) error { once.Do(func() { close(started) }); return nil })
	}()
	<-started
	var se *StatusError
	if _, err := c2(hs.URL).Checkpoint(ctx, memRestore(&got)); !errors.As(err, &se) || se.Status != http.StatusServiceUnavailable || Terminal(err) {
		t.Errorf("checkpoint at the stream limit: %v", err)
	}
	cancel()
	<-done
	waitFor(t, func() bool { return s.Streams() == 0 })
	s.Close()
	if _, err := c2(hs.URL).Checkpoint(ctx, memRestore(&got)); !errors.As(err, &se) || se.Status != http.StatusServiceUnavailable {
		t.Errorf("checkpoint from a closed server: %v", err)
	}
	if got != nil {
		t.Errorf("a refused checkpoint restored a store")
	}
}

// TestCheckpointRestoreErrors checks what Checkpoint makes of a restore
// that fails on its own, and of one that returns before the end.
func TestCheckpointRestoreErrors(t *testing.T) {
	leader := checkpointLeader(t)
	_, hs := newLeader(t, leader, ServerOptions{CheckpointFrameSize: 128})
	c := c2(hs.URL)
	disk := errors.New("disk full")
	_, err := c.Checkpoint(context.Background(), func(rev storage.Revision, items iter.Seq2[storage.Item, error]) error {
		for range items {
			return disk
		}
		return nil
	})
	var ae *ApplyError
	if !errors.As(err, &ae) || !errors.Is(err, disk) || !Terminal(err) {
		t.Errorf("restore error: %v", err)
	}
	_, err = c.Checkpoint(context.Background(), func(rev storage.Revision, items iter.Seq2[storage.Item, error]) error {
		n := 0
		for range items {
			if n++; n == 10 {
				break
			}
		}
		return nil
	})
	if !errors.Is(err, ErrCheckpointUnread) || !Terminal(err) {
		t.Errorf("restore that stopped early: %v", err)
	}
	// Reading the items again after the end yields nothing more.
	var n1, n2 int
	_, err = c.Checkpoint(context.Background(), func(rev storage.Revision, items iter.Seq2[storage.Item, error]) error {
		for range items {
			n1++
		}
		for range items {
			n2++
		}
		return nil
	})
	if err != nil || n1 == 0 || n2 != 0 {
		t.Errorf("items read twice: %d then %d, %v", n1, n2, err)
	}
}

// failingSource fails its snapshots' scans after n items.
type failingSource struct {
	storage.MVCC
	n int
}

type failingReader struct {
	storage.Reader
	n int
}

func (s failingSource) Snapshot(rev storage.Revision) (storage.Reader, error) {
	r, err := s.MVCC.Snapshot(rev)
	if err != nil {
		return nil, err
	}
	return failingReader{r, s.n}, nil
}

func (r failingReader) Scan(rg storage.Range, fn func(storage.Item) bool) error {
	i := 0
	err := r.Reader.Scan(rg, func(it storage.Item) bool {
		if i++; i > r.n {
			return false
		}
		return fn(it)
	})
	if err == nil && i > r.n {
		err = fmt.Errorf("%w: revision compacted under the checkpoint", storage.ErrCompacted)
	}
	return err
}

// TestCheckpointEndsWithAnErrorFrame fails the leader's scan part way and
// checks the follower gets the leader's reason, which it retries.
func TestCheckpointEndsWithAnErrorFrame(t *testing.T) {
	leader := checkpointLeader(t)
	_, hs := newLeader(t, failingSource{leader, 60}, ServerOptions{CheckpointFrameSize: 128})
	var got storage.MVCC
	_, err := c2(hs.URL).Checkpoint(context.Background(), memRestore(&got))
	var se *StreamError
	if !errors.As(err, &se) || se.Code != CodeUnavailable || Terminal(err) || got != nil {
		t.Fatalf("checkpoint from a failing leader: %v", err)
	}
	closed := memstore.New()
	closed.Close()
	_, hs = newLeader(t, closed, ServerOptions{})
	var sterr *StatusError
	if _, err := c2(hs.URL).Checkpoint(context.Background(), memRestore(&got)); !errors.As(err, &sterr) || sterr.Status != http.StatusServiceUnavailable {
		t.Fatalf("checkpoint from a closed store: %v", err)
	}
}

// fakeLeader answers every request with a replication response whose
// frames are body.
func fakeLeader(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ContentType)
		w.Write([]byte(Preamble))
		w.Write(body)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))
	t.Cleanup(hs.Close)
	return hs
}

// TestCheckpointRefusesABadLeader serves checkpoints that are well formed
// frame by frame but wrong as a whole: each fails as corrupt, or stalls.
func TestCheckpointRefusesABadLeader(t *testing.T) {
	it := func(k string, rev storage.Revision) storage.Item {
		return storage.Item{Key: []byte(k), Value: []byte("v"), ModRevision: rev}
	}
	items := func(its ...storage.Item) []byte {
		b, err := AppendItems(nil, its)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cp := AppendCheckpoint(nil, Checkpoint{Revision: 10, MinRevision: 5, Head: 10})
	end := func(n uint64) []byte { return AppendCheckpointEnd(nil, Checkpoint{Revision: 10, Items: n}) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	change, _ := AppendChange(nil, storage.Change{Revision: 11, Mutations: []storage.Mutation{{Key: []byte("a")}}})
	for name, body := range map[string][]byte{
		"starts with a heartbeat": AppendHeartbeat(nil, Heartbeat{Head: 10, Time: time.Now()}),
		"item after the revision": cat(cp, items(it("a", 11)), end(1)),
		"keys out of order":       cat(cp, items(it("b", 1)), items(it("a", 1)), end(2)),
		"key repeated":            cat(cp, items(it("a", 1)), items(it("a", 2)), end(2)),
		"too few items":           cat(cp, items(it("a", 1), it("b", 2)), end(3)),
		"too many items":          cat(cp, items(it("a", 1), it("b", 2)), end(1)),
		"another revision's end":  cat(cp, items(it("a", 1)), AppendCheckpointEnd(nil, Checkpoint{Revision: 9, Items: 1})),
		"a change in it":          cat(cp, items(it("a", 1)), change),
		"a second checkpoint":     cat(cp, cp),
	} {
		hs := fakeLeader(t, body)
		var got storage.MVCC
		_, err := (&Client{URL: hs.URL, Token: token, IdleTimeout: 300 * time.Millisecond}).Checkpoint(context.Background(), memRestore(&got))
		if !errors.Is(err, ErrCorrupt) || got != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, body := range map[string][]byte{
		"silent": nil,
		"no end": cat(cp, items(it("a", 1))),
	} {
		hs := fakeLeader(t, body)
		var got storage.MVCC
		_, err := (&Client{URL: hs.URL, Token: token, IdleTimeout: 200 * time.Millisecond}).Checkpoint(context.Background(), memRestore(&got))
		if !errors.Is(err, ErrStalled) || got != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A checkpoint's frames in a stream are refused.
	hs := fakeLeader(t, cp)
	if _, err := c2(hs.URL).Stream(context.Background(), 0, func(Frame) error { return nil }); !errors.Is(err, ErrCorrupt) {
		t.Errorf("checkpoint frame in a stream: %v", err)
	}
	// A leader that ends the response early.
	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ContentType)
		w.Write([]byte(Preamble))
		w.Write(cat(cp, items(it("a", 1))))
	}))
	defer short.Close()
	var got storage.MVCC
	if _, err := c2(short.URL).Checkpoint(context.Background(), memRestore(&got)); !errors.Is(err, io.ErrUnexpectedEOF) || got != nil {
		t.Errorf("short checkpoint: %v", err)
	}
}

// TestFollowerCatchesUpFromACheckpoint starts followers, on a memory
// store and on a disk store, behind the leader's retention window while
// four writers commit and the leader compacts to keep a short window:
// each restores a checkpoint, streams on to the leader's head, and does
// it again after it is stopped and the leader compacts past it.
func TestFollowerCatchesUpFromACheckpoint(t *testing.T) {
	for _, kind := range []string{"memory", "disk"} {
		t.Run(kind, func(t *testing.T) {
			leader := checkpointLeader(t)
			_, hs := newLeader(t, leader, ServerOptions{CheckpointFrameSize: 1 << 10, Heartbeat: 10 * time.Millisecond, BatchLimit: 8})
			base := t.TempDir()
			var dirs atomic.Int64
			restore := func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
				if kind == "memory" {
					return memstore.Restore(rev, items)
				}
				dir := filepath.Join(base, fmt.Sprint(dirs.Add(1)))
				s, err := diskstore.Restore(dir, diskstore.Options{MemtableSize: 8 << 10, Sync: wal.SyncNever, TargetFileSize: 4 << 10}, rev, items)
				if err != nil {
					return nil, err
				}
				return s, nil
			}
			first := memstore.New()
			t.Cleanup(func() { first.Close() })
			c := &Client{URL: hs.URL, Token: token, IdleTimeout: time.Second, MinBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
			f := NewFollower(c, first, restore)
			t.Cleanup(func() { f.Store().Close() })
			var checkpoints atomic.Int64
			var took []time.Duration
			var mu sync.Mutex
			f.OnCheckpoint = func(rev storage.Revision, d time.Duration) {
				checkpoints.Add(1)
				mu.Lock()
				took = append(took, d)
				mu.Unlock()
			}
			var beats atomic.Int64
			f.OnFrame = func(fr Frame) {
				if fr.Kind == FrameHeartbeat {
					beats.Add(1)
				}
			}
			run := func() (context.CancelFunc, chan error) {
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- f.Run(ctx) }()
				return cancel, done
			}
			write := func(n int) {
				var wg sync.WaitGroup
				for w := 0; w < 4; w++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for i := 0; i < n; i++ {
							var b storage.Batch
							b.Put(fmt.Appendf(nil, "item/%04d", rand.IntN(400)), fmt.Appendf(nil, "w%d-%d", w, i))
							if _, err := leader.Commit(&b); err != nil {
								t.Error(err)
								return
							}
							if i%25 == 0 {
								if err := leader.Compact(max(leader.MinRevision(), leader.Head()-150)); err != nil {
									t.Error(err)
									return
								}
								time.Sleep(time.Millisecond)
							}
						}
					}()
				}
				wg.Wait()
			}

			cancel, done := run()
			write(100)
			head := leader.Head()
			waitFor(t, func() bool { return f.Store().Head() == head })
			// A checkpoint the window passes before its stream starts is
			// followed by another; at least one is needed.
			before := checkpoints.Load()
			if before < 1 {
				t.Fatal("no checkpoint")
			}
			if _, err := first.Snapshot(0); !errors.Is(err, storage.ErrClosed) {
				t.Fatalf("the replaced store is open: %v", err)
			}
			cur := f.Store()
			for r := max(cur.MinRevision(), leader.MinRevision()); r <= head; r += 13 {
				sameState(t, leader, cur, r)
			}
			sameState(t, leader, cur, head)
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}

			// Stopped, the follower falls behind the window again.
			stopped := f.Store().Head()
			write(100)
			if err := leader.Compact(leader.Head()); err != nil {
				t.Fatal(err)
			}
			if leader.MinRevision() <= stopped {
				t.Fatalf("the leader's window starts at %d, the follower is at %d", leader.MinRevision(), stopped)
			}
			cancel, done = run()
			write(50)
			head = leader.Head()
			waitFor(t, func() bool { return f.Store().Head() == head })
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if checkpoints.Load() <= before || beats.Load() == 0 {
				t.Fatalf("%d checkpoints and %d heartbeats", checkpoints.Load(), beats.Load())
			}
			sameState(t, leader, f.Store(), head)
			mu.Lock()
			t.Logf("%s follower: checkpoints of %d items took %v", kind, len(scanAll(t, leader, head)), took)
			mu.Unlock()
		})
	}
}

func scanAll(t *testing.T, m storage.MVCC, rev storage.Revision) []storage.Item {
	t.Helper()
	r, err := m.Snapshot(rev)
	if err != nil {
		t.Fatal(err)
	}
	var out []storage.Item
	if err := r.Scan(storage.All, func(it storage.Item) bool { out = append(out, it); return true }); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFollowerStopsOnWhatRetryingCannotFix checks Run's terminal errors
// and that it retries a checkpoint the leader cannot serve for the moment.
func TestFollowerStopsOnWhatRetryingCannotFix(t *testing.T) {
	leader := checkpointLeader(t)
	_, hs := newLeader(t, leader, ServerOptions{})
	memRestoreTo := func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
		return memstore.Restore(rev, items)
	}
	ctx := context.Background()

	// Ahead of the leader.
	ahead := memstore.New()
	defer ahead.Close()
	commitN(t, ahead, 700)
	if err := NewFollower(c2(hs.URL), ahead, memRestoreTo).Run(ctx); !errors.Is(err, ErrAhead) {
		t.Errorf("ahead: %v", err)
	}
	// A refused token.
	if err := NewFollower(&Client{URL: hs.URL, Token: "no"}, memstore.New(), memRestoreTo).Run(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("token: %v", err)
	}
	// A restore that fails.
	disk := errors.New("disk full")
	err := NewFollower(c2(hs.URL), memstore.New(), func(storage.Revision, iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
		return nil, disk
	}).Run(ctx)
	if !errors.Is(err, disk) {
		t.Errorf("restore: %v", err)
	}
	// A restore that fails with a nil store of its own type, as
	// memstore.Restore does when a download is cut (#292): Run must
	// not close it.
	err = NewFollower(c2(hs.URL), memstore.New(), func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
		for range items {
		}
		var none *memstore.Store
		return none, disk
	}).Run(ctx)
	if !errors.Is(err, disk) {
		t.Errorf("restore with a typed nil store: %v", err)
	}
	// A restore that lies about its revision.
	err = NewFollower(c2(hs.URL), memstore.New(), func(rev storage.Revision, items iter.Seq2[storage.Item, error]) (storage.MVCC, error) {
		return memstore.Restore(rev-1, func(yield func(storage.Item, error) bool) {
			for it, err := range items {
				if it.ModRevision == rev {
					it.ModRevision--
				}
				if !yield(it, err) {
					return
				}
			}
		})
	}).Run(ctx)
	var ae *ApplyError
	if !errors.As(err, &ae) {
		t.Errorf("restore at another revision: %v", err)
	}

	// The first two checkpoints are refused for the moment.
	s, err := NewServer(ServerOptions{Source: leader, Tokens: []string{token}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var refused atomic.Int64
	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("checkpoint") && refused.Add(1) <= 2 {
			refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "busy")
			return
		}
		s.ServeHTTP(w, r)
	}))
	defer busy.Close()
	var retries atomic.Int64
	c := &Client{URL: busy.URL, Token: token, MinBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond,
		OnRetry: func(error, time.Duration) { retries.Add(1) }}
	f := NewFollower(c, memstore.New(), memRestoreTo)
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- f.Run(rctx) }()
	waitFor(t, func() bool { return f.Store().Head() == 600 })
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if retries.Load() != 2 {
		t.Errorf("%d retries, want 2", retries.Load())
	}
	sameState(t, leader, f.Store(), 600)
}
