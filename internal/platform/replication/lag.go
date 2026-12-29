package replication

import (
	"fmt"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// maxPendingBeats bounds the heartbeats a Lag holds whose head the
// follower has not applied yet. A follower that falls further behind
// drops the oldest, so its lag in seconds reads a little high until it
// catches up, never low.
const maxPendingBeats = 64

// Lag is how far a follower is behind its leader, read from the stream:
// in revisions, the leader's head as of the latest heartbeat less the
// revision the follower has applied; in seconds, how long ago the leader
// was last known to be at a revision the follower has applied.
//
// The seconds are measured on the follower's clock, from when each
// heartbeat arrived, so a skew between the two clocks does not show as
// lag. A heartbeat says the leader's head when the leader sent it; once
// the follower has applied that head, its copy is at least as new as the
// leader was then. With the leader's heartbeat every second, a follower
// that keeps up reads under about a second, and one whose stream is cut
// reads the time since it last heard the leader, rising for as long as
// it goes on.
//
// Every Follower keeps one (Follower.Lag). Its methods are safe for
// concurrent use.
type Lag struct {
	now func() time.Time

	mu      sync.Mutex
	applied storage.Revision
	head    storage.Revision // the leader's newest known head
	beats   int              // heartbeats seen
	at      time.Time        // when the leader was last known at a revision ≤ applied
	pending []beat           // heartbeats ahead of applied, oldest first
}

type beat struct {
	head storage.Revision
	at   time.Time
}

// newLag starts a Lag at applied revision rev, counting its seconds from
// now: until the first heartbeat arrives, the follower knows nothing
// newer of its leader than what it started with.
func newLag(rev storage.Revision, now func() time.Time) *Lag {
	return &Lag{now: now, applied: rev, head: rev, at: now()}
}

// heartbeat takes in a heartbeat that arrived after the frames before it
// were applied.
func (l *Lag) heartbeat(head storage.Revision) {
	t := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.beats++
	l.head = max(l.head, head)
	if head <= l.applied {
		l.at = t
		l.pending = l.pending[:0]
		return
	}
	if len(l.pending) == maxPendingBeats {
		copy(l.pending, l.pending[1:])
		l.pending = l.pending[:len(l.pending)-1]
	}
	l.pending = append(l.pending, beat{head: head, at: t})
}

// apply records that the follower has applied rev, by a change or a
// checkpoint.
func (l *Lag) apply(rev storage.Revision) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.applied = rev
	l.head = max(l.head, rev)
	n := 0
	for n < len(l.pending) && l.pending[n].head <= rev {
		l.at = l.pending[n].at
		n++
	}
	if n > 0 {
		l.pending = l.pending[:copy(l.pending, l.pending[n:])]
	}
}

// rebase starts the lag again at rev, for a follower whose diverged copy
// a checkpoint replaced: the heads it heard of belonged to another
// leader's log.
func (l *Lag) rebase(rev storage.Revision) {
	t := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.applied, l.head, l.at = rev, rev, t
	l.pending = l.pending[:0]
}

// LagStatus is a Lag read at one moment.
type LagStatus struct {
	// Applied is the newest revision the follower has applied.
	Applied storage.Revision
	// LeaderHead is the leader's newest head the follower has heard of.
	LeaderHead storage.Revision
	// Revisions is LeaderHead less Applied.
	Revisions uint64
	// Behind is how long ago the leader was last known to be at a
	// revision no newer than Applied.
	Behind time.Duration
	// Heartbeats is how many heartbeats the follower has had.
	Heartbeats int
}

// Status reads the lag now.
func (l *Lag) Status() LagStatus {
	t := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	return LagStatus{Applied: l.applied, LeaderHead: l.head, Revisions: uint64(l.head - l.applied),
		Behind: max(t.Sub(l.at), 0), Heartbeats: l.beats}
}

// Revisions is how many revisions the follower is behind the leader's
// newest head it has heard of.
func (l *Lag) Revisions() uint64 { return l.Status().Revisions }

// Behind is how far behind the leader the follower is in time.
func (l *Lag) Behind() time.Duration { return l.Status().Behind }

// LagError is a follower further behind than a readiness check allows.
type LagError struct {
	Status LagStatus
	Max    time.Duration
}

func (e *LagError) Error() string {
	return fmt.Sprintf("replication: follower is %s behind its leader (%d revisions), more than %s",
		e.Status.Behind.Round(time.Millisecond), e.Status.Revisions, e.Max)
}

// Check is the readiness of a follower that may be at most max behind its
// leader: the status, and a *LagError when it is further behind. A max of
// zero or less allows any lag.
func (l *Lag) Check(max time.Duration) (LagStatus, error) {
	st := l.Status()
	if max > 0 && st.Behind > max {
		return st, &LagError{Status: st, Max: max}
	}
	return st, nil
}

// MinMaxLag is the shortest readiness limit on a follower's lag other
// than none: a follower that keeps up reads up to one heartbeat behind,
// so a shorter limit would fail its readiness between heartbeats.
const MinMaxLag = 2 * DefaultHeartbeat

// Help texts of the lag gauges, the same under every prefix.
const (
	helpLagRevisions = "Revisions of the replicated log the follower is behind its leader's newest head it has heard of."
	helpLagSeconds   = "How long ago the leader was last known to be at a revision the follower has applied."
	helpApplied      = "Newest revision of the replicated log the follower has applied."
	helpLeaderHead   = "The leader's newest head the follower has heard of."
)

// lagFamilies are the gauges Register adds, by the prefix of the part
// that follows a leader: grantd (authz serve), wicket (authz gateway)
// and toolgate (authz mcp). The names, and each element's type, are
// spelled out so the metric-name scan of the sources finds every one.
var lagFamilies = map[string][]metrics.GaugeFamily{
	"grantd": []metrics.GaugeFamily{
		{Name: "grantd_replication_lag_revisions", Help: helpLagRevisions},
		{Name: "grantd_replication_lag_seconds", Help: helpLagSeconds},
		{Name: "grantd_replication_applied_revision", Help: helpApplied},
		{Name: "grantd_replication_leader_head_revision", Help: helpLeaderHead},
	},
	"wicket": []metrics.GaugeFamily{
		{Name: "wicket_replication_lag_revisions", Help: helpLagRevisions},
		{Name: "wicket_replication_lag_seconds", Help: helpLagSeconds},
		{Name: "wicket_replication_applied_revision", Help: helpApplied},
		{Name: "wicket_replication_leader_head_revision", Help: helpLeaderHead},
	},
	"toolgate": []metrics.GaugeFamily{
		{Name: "toolgate_replication_lag_revisions", Help: helpLagRevisions},
		{Name: "toolgate_replication_lag_seconds", Help: helpLagSeconds},
		{Name: "toolgate_replication_applied_revision", Help: helpApplied},
		{Name: "toolgate_replication_leader_head_revision", Help: helpLeaderHead},
	},
}

// Register adds the lag's gauges to reg under prefix, which is "grantd",
// "wicket" or "toolgate": <prefix>_replication_lag_revisions,
// <prefix>_replication_lag_seconds, <prefix>_replication_applied_revision
// and <prefix>_replication_leader_head_revision, read once per scrape. It
// panics on a prefix it has no gauges for.
func (l *Lag) Register(reg *metrics.Registry, prefix string) {
	fams, ok := lagFamilies[prefix]
	if !ok {
		panic("replication: no lag gauges for " + prefix)
	}
	reg.Collect(fams, func(emit func(name, labels string, v float64)) {
		st := l.Status()
		emit(fams[0].Name, "", float64(st.Revisions))
		emit(fams[1].Name, "", st.Behind.Seconds())
		emit(fams[2].Name, "", float64(st.Applied))
		emit(fams[3].Name, "", float64(st.LeaderHead))
	})
}

// Readiness is a follower's lag as a readiness probe reports it, with
// max its limit (0 for none): the members lag_revisions, lag_seconds and,
// with a limit, max_lag_seconds; and a *LagError when the follower is
// further behind than max.
func (l *Lag) Readiness(max time.Duration) (map[string]any, error) {
	st, err := l.Check(max)
	body := map[string]any{"lag_revisions": st.Revisions, "lag_seconds": st.Behind.Seconds()}
	if max > 0 {
		body["max_lag_seconds"] = max.Seconds()
	}
	return body, err
}
