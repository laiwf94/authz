package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/agents/gateway"
	"github.com/laiwf94/authz/internal/platform/metrics"
	platformlimit "github.com/laiwf94/authz/internal/platform/ratelimit"
)

// Shared limits. A follower counts its rate buckets and daily quotas (the
// agents' limits and the tool rules' own) through its leader, so a limit
// holds across every gateway following one leader instead of once per
// gateway: each batch of takes the gateway counts (gateway.Counters) is
// posted to LimitsTakePath and counted in the leader's own counts in
// memory, the ones its own calls use, and a call counted and then not
// made is given back at LimitsRefundPath.
//
// Takes that cannot refuse (a limit that is not set) are not sent, so a
// gateway without limits never asks the leader. A leader that does not
// answer within limitsTimeout, or answers what the follower cannot use,
// does not stop calls: the follower counts in its own memory until the
// leader answers again, so the limit holds per gateway meanwhile, and says
// so in its log and in toolgate_shared_limits_fallbacks_total. Counts
// live in the leader's memory as they did in each gateway's: a leader
// restart starts them again.

// Where a leader counts its followers' calls.
const (
	LimitsTakePath   = ReplicationPath + "/limits/take"
	LimitsRefundPath = ReplicationPath + "/limits/refund"
)

const (
	// limitsTimeout bounds the wait for the leader on a call's path.
	limitsTimeout = 500 * time.Millisecond
	// maxLimitTakes bounds the takes in one batch; the gateway sends at
	// most two.
	maxLimitTakes = 8
	// maxLimitKey bounds a key: dimensions such as an agent id and a
	// tool name, or a rule's limits and an agent id.
	maxLimitKey = 4096
	// maxLimitsBody bounds a batch's body.
	maxLimitsBody = 64 << 10
	// maxZones bounds the time zones a leader keeps loaded.
	maxZones = 256
)

// limitTake is one gateway.Take on the wire. The zone is an IANA name;
// empty means UTC.
type limitTake struct {
	Kind  string  `json:"kind"`
	Key   string  `json:"key"`
	Rate  float64 `json:"rate,omitempty"`
	Burst int     `json:"burst,omitempty"`
	Limit int     `json:"limit,omitempty"`
	Zone  string  `json:"zone,omitempty"`
}

type limitsRequest struct {
	Takes []limitTake `json:"takes"`
}

// takeResponse answers LimitsTakePath: the index of the take refused, or
// -1, and how long until it would be admitted.
type takeResponse struct {
	Refused *int  `json:"refused"` // required: an answer without it is not used
	WaitNs  int64 `json:"wait_ns"`
}

type refundResponse struct{}

// wireTake writes t for the leader.
func wireTake(t gateway.Take) limitTake {
	w := limitTake{Kind: t.Kind.String(), Key: t.Key}
	switch t.Kind {
	case gateway.TakeRate:
		w.Rate, w.Burst = t.Rate.Rate, t.Rate.Burst
	case gateway.TakeQuota:
		w.Limit = t.Limit
	case gateway.TakeDaily:
		w.Limit = t.Limit
		if t.Zone != nil && t.Zone != time.UTC {
			w.Zone = t.Zone.String()
		}
	}
	return w
}

// zones caches the time zones a leader has loaded for its followers'
// daily takes.
type zones struct {
	mu   sync.Mutex
	byID map[string]*time.Location
}

func (z *zones) load(name string) (*time.Location, error) {
	if name == "" || name == "UTC" {
		return time.UTC, nil
	}
	if name == "Local" || len(name) > 64 {
		return nil, fmt.Errorf("zone %q is not an IANA time zone", name)
	}
	z.mu.Lock()
	loc := z.byID[name]
	z.mu.Unlock()
	if loc != nil {
		return loc, nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q", name)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.byID == nil {
		z.byID = map[string]*time.Location{}
	}
	if len(z.byID) < maxZones {
		z.byID[name] = loc
	}
	return loc, nil
}

// readTake checks a take a follower sent and returns it as the gateway
// counts it.
func (z *zones) readTake(w limitTake) (gateway.Take, error) {
	kind, ok := gateway.TakeKindNamed(w.Kind)
	switch {
	case !ok:
		return gateway.Take{}, fmt.Errorf("kind %q is not rate, quota or daily", w.Kind)
	case w.Key == "" || len(w.Key) > maxLimitKey:
		return gateway.Take{}, fmt.Errorf("a key is 1 to %d bytes", maxLimitKey)
	}
	t := gateway.Take{Kind: kind, Key: w.Key}
	switch kind {
	case gateway.TakeRate:
		if w.Limit != 0 || w.Zone != "" || math.IsNaN(w.Rate) || w.Rate < 0 || w.Rate > 1e9 || w.Burst < 0 || w.Burst > 1e6 {
			return gateway.Take{}, fmt.Errorf("a rate take has a rate from 0 to 1e9 and a burst from 0 to 1000000, and nothing else")
		}
		t.Rate = platformlimit.Limit{Rate: w.Rate, Burst: w.Burst}
	case gateway.TakeQuota, gateway.TakeDaily:
		if w.Rate != 0 || w.Burst != 0 || w.Limit < 0 || w.Limit > 1e9 || kind == gateway.TakeQuota && w.Zone != "" {
			return gateway.Take{}, fmt.Errorf("a %s take has a limit from 0 to 1e9%s, and nothing else", w.Kind,
				map[bool]string{true: " and a zone", false: ""}[kind == gateway.TakeDaily])
		}
		t.Limit = w.Limit
		if kind == gateway.TakeDaily {
			loc, err := z.load(w.Zone)
			if err != nil {
				return gateway.Take{}, err
			}
			t.Zone = loc
		}
	}
	return t, nil
}

// leaderLimits counts one follower's batch in the leader's counts.
func leaderLimits(w http.ResponseWriter, r *http.Request, counters gateway.Counters, z *zones) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLimitsBody))
	dec.DisallowUnknownFields()
	var req limitsRequest
	if err := dec.Decode(&req); err != nil || dec.More() || len(req.Takes) == 0 || len(req.Takes) > maxLimitTakes {
		replError(w, http.StatusBadRequest, "invalid", fmt.Sprintf(`the body must be {"takes": [...]} with 1 to %d takes`, maxLimitTakes))
		return
	}
	takes := make([]gateway.Take, len(req.Takes))
	for i, wt := range req.Takes {
		t, err := z.readTake(wt)
		if err != nil {
			replError(w, http.StatusBadRequest, "invalid", fmt.Sprintf("take %d: %v", i, err))
			return
		}
		takes[i] = t
	}
	var out any
	switch r.URL.Path {
	case LimitsTakePath:
		refused, wait := counters.Take(r.Context(), takes...)
		out = takeResponse{Refused: &refused, WaitNs: int64(wait)}
	case LimitsRefundPath:
		// Given back even when the follower's request ends meanwhile.
		counters.Refund(context.WithoutCancel(r.Context()), takes...)
		out = refundResponse{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

// sharedCounters are a follower's gateway.Counters: counted through the
// leader, and in the gateway's own memory while the leader does not
// answer.
type sharedCounters struct {
	leader  *leaderClient
	local   gateway.Counters
	log     *slog.Logger
	m       *metrics.Registry
	timeout time.Duration
	down    atomic.Bool // the last request to the leader failed
}

const fallbacksHelp = "Batches of rate-limit and quota takes a follower counted in its own memory because its leader did not answer."

// limited returns the takes that can refuse, with their indexes in takes;
// with dailyOnly, only those a refund gives back.
func limited(takes []gateway.Take, dailyOnly bool) ([]limitTake, []int) {
	var out []limitTake
	var at []int
	for i, t := range takes {
		if !t.Limited() || dailyOnly && t.Kind == gateway.TakeRate {
			continue
		}
		out = append(out, wireTake(t))
		at = append(at, i)
	}
	return out, at
}

// Take implements gateway.Counters.
func (c *sharedCounters) Take(ctx context.Context, takes ...gateway.Take) (int, time.Duration) {
	sent, at := limited(takes, false)
	if len(sent) == 0 {
		return -1, 0
	}
	var resp takeResponse
	err := c.post(ctx, LimitsTakePath, sent, &resp)
	switch {
	case err != nil:
	case resp.Refused == nil:
		err = errors.New("the leader's answer does not say which take it refused")
	case *resp.Refused < -1 || *resp.Refused >= len(sent) || resp.WaitNs < 0:
		err = fmt.Errorf("the leader answered take %d refused for %dns, for %d takes", *resp.Refused, resp.WaitNs, len(sent))
	}
	if err != nil {
		c.fellBack("take", err)
		return c.local.Take(ctx, takes...)
	}
	c.answered()
	if *resp.Refused < 0 {
		return -1, 0
	}
	return at[*resp.Refused], time.Duration(resp.WaitNs)
}

// Refund implements gateway.Counters. A refund the leader does not take
// is given back in the gateway's own counts, which holds the count that
// was taken there while the leader was not answering, if any.
func (c *sharedCounters) Refund(ctx context.Context, takes ...gateway.Take) {
	sent, _ := limited(takes, true)
	if len(sent) == 0 {
		return
	}
	if err := c.post(ctx, LimitsRefundPath, sent, &refundResponse{}); err != nil {
		c.fellBack("refund", err)
		c.local.Refund(ctx, takes...)
		return
	}
	c.answered()
}

func (c *sharedCounters) post(ctx context.Context, path string, takes []limitTake, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.leader.post(ctx, path, limitsRequest{Takes: takes}, out)
}

// answered logs the leader answering after it last did not.
func (c *sharedCounters) answered() {
	if c.down.CompareAndSwap(true, false) {
		c.log.Info("counting rate limits and quotas through the leader again", "leader", c.leader.base)
	}
}

// fellBack records a batch counted in the gateway's memory, and logs the
// first one after the leader last answered.
func (c *sharedCounters) fellBack(op string, err error) {
	c.m.Counter("toolgate_shared_limits_fallbacks_total", metrics.Labels("op", op), fallbacksHelp).Inc()
	if c.down.CompareAndSwap(false, true) {
		c.log.Warn("the leader did not count a call's rate limits and quotas; counting them in this gateway until it answers, so limits hold per gateway meanwhile",
			"leader", c.leader.base, "error", err.Error())
	}
}

// counters returns the follower's gateway.Counters over the gateway's
// own, for gateway.Options.Counters.
func (fl *followed) counters(m *metrics.Registry, log *slog.Logger) func(local gateway.Counters) gateway.Counters {
	return func(local gateway.Counters) gateway.Counters {
		return &sharedCounters{leader: fl.client, local: local, log: log, m: m, timeout: limitsTimeout}
	}
}
