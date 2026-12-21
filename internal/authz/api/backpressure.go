package api

import (
	"math"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

// DefaultMaxPendingWrites is Config.MaxPendingWrites when it is 0.
const DefaultMaxPendingWrites = 1024

// Retry-After bounds for a write refused because the queue is full, in
// seconds.
const (
	minWriteRetryAfter = 1
	maxWriteRetryAfter = 30
)

// writeQueue admits writes to the store up to a depth. A write is pending
// from the moment it is admitted until its answer is ready: while it waits
// for the store, for its group's fsync and for its audit record. Admission
// is one atomic add, so a full queue refuses at once and costs the store
// nothing.
//
// Every pending write shares the store's group commit, so the queue drains
// in about the time one write takes. The Retry-After a refused write gets
// is that time, a moving average of the last writes' durations, rounded up
// to whole seconds and kept between minWriteRetryAfter and
// maxWriteRetryAfter.
type writeQueue struct {
	limit   int64 // <= 0: no limit, only the depth is tracked
	pending atomic.Int64
	ewma    atomic.Int64 // nanoseconds; 0 until a write finishes
}

// ewmaShift weighs each finished write 1/8 in the average.
const ewmaShift = 3

func newWriteQueue(limit int) *writeQueue {
	return &writeQueue{limit: int64(limit)}
}

// admit takes a place in the queue, or reports false when it is full.
// Each true must be followed by one done.
func (q *writeQueue) admit() bool {
	n := q.pending.Add(1)
	if q.limit > 0 && n > q.limit {
		q.pending.Add(-1)
		return false
	}
	return true
}

// done gives up a place taken by admit, for a write that took d.
func (q *writeQueue) done(d time.Duration) {
	q.pending.Add(-1)
	ns := max(int64(d), 1)
	for {
		old := q.ewma.Load()
		next := ns
		if old != 0 {
			next = old + (ns-old)>>ewmaShift
		}
		if q.ewma.CompareAndSwap(old, next) {
			return
		}
	}
}

// depth is the number of writes pending now.
func (q *writeQueue) depth() int64 { return q.pending.Load() }

// retryAfter is the Retry-After, in seconds, for a write refused now.
func (q *writeQueue) retryAfter() int {
	s := math.Ceil(time.Duration(q.ewma.Load()).Seconds())
	return int(min(max(s, minWriteRetryAfter), maxWriteRetryAfter))
}

// errWriteQueueFull is the error a refused write fails with; fail answers
// it 429 resource_exhausted with the queue's Retry-After.
type errWriteQueueFull struct {
	limit      int64
	retryAfter int
}

func (e *errWriteQueueFull) Error() string {
	return "the server has " + strconv.FormatInt(e.limit, 10) + " writes pending; retry later"
}

// admitWrite admits a write that is about to reach the store. On success
// it returns the function that releases the place, which the handler
// defers so that the place is held until the answer, audit record
// included, is ready.
func (s *Server) admitWrite() (release func(), err error) {
	if !s.writes.admit() {
		s.m.Counter("grantd_write_rejected_total", "", "Writes refused because the write queue was full.").Inc()
		return nil, &errWriteQueueFull{limit: s.writes.limit, retryAfter: s.writes.retryAfter()}
	}
	start := time.Now()
	return func() { s.writes.done(time.Since(start)) }, nil
}

func writeQueueFull(w http.ResponseWriter, r *http.Request, e *errWriteQueueFull) {
	w.Header().Set("Retry-After", strconv.Itoa(e.retryAfter))
	writeError(w, r, http.StatusTooManyRequests, "resource_exhausted", e.Error())
}
