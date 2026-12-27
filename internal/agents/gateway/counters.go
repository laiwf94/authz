package gateway

import (
	"context"
	"time"

	"github.com/laiwf94/authz/internal/agents/ratelimit"
	platformlimit "github.com/laiwf94/authz/internal/platform/ratelimit"
)

// TakeKind says which table a Take counts in.
type TakeKind uint8

const (
	// TakeRate takes one token from a rate bucket (Take.Rate).
	TakeRate TakeKind = iota + 1
	// TakeQuota counts one call against an agent's daily quota per UTC
	// day (Take.Limit), the agents config's daily_quota.
	TakeQuota
	// TakeDaily counts one call against a tool rule's daily quota
	// (Take.Limit) in the day of Take.Zone.
	TakeDaily
)

// String names the kind on the wire.
func (k TakeKind) String() string {
	switch k {
	case TakeRate:
		return "rate"
	case TakeQuota:
		return "quota"
	case TakeDaily:
		return "daily"
	}
	return ""
}

// TakeKindNamed returns the kind String names, and false for any other
// name.
func TakeKindNamed(name string) (TakeKind, bool) {
	for _, k := range []TakeKind{TakeRate, TakeQuota, TakeDaily} {
		if k.String() == name {
			return k, true
		}
	}
	return 0, false
}

// Take is one admission counted by Counters.
type Take struct {
	Kind TakeKind
	Key  string
	// Rate is the bucket of a TakeRate.
	Rate platformlimit.Limit
	// Limit is the calls a day of a TakeQuota or a TakeDaily; zero or
	// less admits everything and counts nothing.
	Limit int
	// Zone is the day of a TakeDaily; nil means UTC.
	Zone *time.Location
}

// Limited reports whether t can be refused: an unlimited take admits
// without counting anything.
func (t Take) Limited() bool {
	switch t.Kind {
	case TakeRate:
		return !t.Rate.Unlimited()
	case TakeQuota, TakeDaily:
		return t.Limit > 0
	}
	return false
}

// Counters counts the gateway's rate buckets and daily quotas. The
// gateway's own counts in memory are the default; a follower of an mcp
// leader counts through the leader instead, so a limit holds across
// gateways (Options.Counters).
type Counters interface {
	// Take counts takes in order and stops at the first one refused. It
	// returns that take's index and how long until it would be admitted,
	// or -1 when every take was admitted. Daily takes admitted before
	// the refused one are given back; rate tokens are not, as a refused
	// call still spent the requests it made.
	Take(ctx context.Context, takes ...Take) (refused int, wait time.Duration)
	// Refund gives back daily takes counted today, for a call that was
	// counted and then not made. Rate takes are ignored.
	Refund(ctx context.Context, takes ...Take)
}

// LocalCounters counts in one process's memory: a rate limiter, the
// agents' UTC day counter and the tool rules' day counter.
type LocalCounters struct {
	limiter *ratelimit.Limiter
	quota   *ratelimit.Quota
	daily   *platformlimit.Daily
}

// NewLocalCounters returns empty counters on the clock now (nil means
// time.Now).
func NewLocalCounters(now func() time.Time) *LocalCounters {
	return &LocalCounters{
		limiter: ratelimit.NewLimiter(now),
		quota:   ratelimit.NewQuota(now),
		daily:   platformlimit.NewDaily(platformlimit.Options{Now: now}),
	}
}

// Take implements Counters.
func (c *LocalCounters) Take(_ context.Context, takes ...Take) (int, time.Duration) {
	for i, t := range takes {
		ok, wait := c.take(t)
		if ok {
			continue
		}
		c.refund(takes[:i])
		return i, wait
	}
	return -1, 0
}

func (c *LocalCounters) take(t Take) (bool, time.Duration) {
	switch t.Kind {
	case TakeRate:
		return c.limiter.Take(t.Key, t.Rate)
	case TakeQuota:
		return c.quota.Take(t.Key, t.Limit)
	case TakeDaily:
		return c.daily.Take(t.Key, t.Limit, t.Zone)
	}
	return true, 0
}

// Refund implements Counters.
func (c *LocalCounters) Refund(_ context.Context, takes ...Take) { c.refund(takes) }

func (c *LocalCounters) refund(takes []Take) {
	for _, t := range takes {
		if !t.Limited() {
			continue
		}
		switch t.Kind {
		case TakeQuota:
			c.quota.Refund(t.Key)
		case TakeDaily:
			c.daily.Refund(t.Key)
		}
	}
}
