package gateway

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/agents/mcp"
	platformlimit "github.com/laiwf94/authz/internal/platform/ratelimit"
)

func TestTakeKinds(t *testing.T) {
	for _, k := range []TakeKind{TakeRate, TakeQuota, TakeDaily} {
		if got, ok := TakeKindNamed(k.String()); !ok || got != k {
			t.Fatalf("%v named %q reads back as %v %v", k, k.String(), got, ok)
		}
	}
	for _, name := range []string{"", "Rate", "bucket"} {
		if _, ok := TakeKindNamed(name); ok {
			t.Fatalf("%q read as a kind", name)
		}
	}
	if TakeKind(0).String() != "" || (Take{}).Limited() {
		t.Fatal("the zero kind has a name or limits")
	}
	for take, want := range map[Take]bool{
		{Kind: TakeRate}:                    false,
		{Kind: TakeRate, Rate: limit(1, 1)}: true,
		{Kind: TakeQuota}:                   false,
		{Kind: TakeQuota, Limit: 1}:         true,
		{Kind: TakeDaily, Limit: -1}:        false,
		{Kind: TakeDaily, Limit: 2}:         true,
	} {
		if take.Limited() != want {
			t.Fatalf("%+v limited = %v", take, !want)
		}
	}
}

func limit(rate float64, burst int) platformlimit.Limit {
	return platformlimit.Limit{Rate: rate, Burst: burst}
}

// LocalCounters counts in order, stops at the first refusal and gives
// back the daily takes admitted before it, but not the rate tokens.
func TestLocalCounters(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)}
	c := NewLocalCounters(clk.now)
	rate := Take{Kind: TakeRate, Key: "r", Rate: limit(1, 2)}
	quota := Take{Kind: TakeQuota, Key: "a", Limit: 3}
	daily := Take{Kind: TakeDaily, Key: "d", Limit: 1, Zone: berlin(t)}
	if i, _ := c.Take(ctx, rate, quota, daily); i != -1 {
		t.Fatalf("first takes refused at %d", i)
	}
	// The rule's day is used up: the agent's quota is given back, the
	// bucket's token is not.
	i, wait := c.Take(ctx, rate, quota, daily)
	if i != 2 || wait != 11*time.Hour {
		t.Fatalf("refused at %d after %v, want 2 after 11h", i, wait)
	}
	if n := c.quota.Used("a"); n != 1 {
		t.Fatalf("agent quota %d after the refusal, want 1", n)
	}
	if tokens, _ := c.limiter.Tokens("r", rate.Rate); tokens != 0 {
		t.Fatalf("bucket holds %v, want 0", tokens)
	}
	// An empty bucket refuses first and counts nothing after it.
	if i, wait := c.Take(ctx, rate, quota); i != 0 || wait != time.Second {
		t.Fatalf("refused at %d after %v, want 0 after 1s", i, wait)
	}
	if n := c.quota.Used("a"); n != 1 {
		t.Fatalf("agent quota %d, want 1", n)
	}
	// Refund gives back daily takes only, and nothing for an unlimited
	// take that counted nothing.
	c.Refund(ctx, rate, quota, daily, Take{Kind: TakeQuota, Key: "a"})
	if n := c.quota.Used("a"); n != 0 {
		t.Fatalf("agent quota %d after the refund, want 0", n)
	}
	if n, _ := c.daily.Used("d"); n != 0 {
		t.Fatalf("rule quota %d after the refund, want 0", n)
	}
	if tokens, _ := c.limiter.Tokens("r", rate.Rate); tokens != 0 {
		t.Fatalf("a refund refilled the bucket: %v", tokens)
	}
	// Unlimited takes and unknown kinds admit.
	if i, _ := c.Take(ctx, Take{Kind: TakeRate, Key: "r"}, Take{Kind: TakeQuota, Key: "a"}, Take{Key: "x"}); i != -1 {
		t.Fatalf("unlimited takes refused at %d", i)
	}
}

// recCounters records the takes and refunds a gateway makes and answers
// them with refuse, or else with the counters it wraps.
type recCounters struct {
	inner Counters
	mu    sync.Mutex
	takes [][]Take
	backs [][]Take
	// refuse, when set, answers a batch instead of inner.
	refuse func(takes []Take) int
}

func (c *recCounters) Take(ctx context.Context, takes ...Take) (int, time.Duration) {
	c.mu.Lock()
	c.takes = append(c.takes, takes)
	refuse := c.refuse
	c.mu.Unlock()
	if refuse != nil {
		if i := refuse(takes); i >= 0 {
			return i, 3 * time.Second
		}
	}
	return c.inner.Take(ctx, takes...)
}

func (c *recCounters) Refund(ctx context.Context, takes ...Take) {
	c.mu.Lock()
	c.backs = append(c.backs, takes)
	c.mu.Unlock()
	c.inner.Refund(ctx, takes...)
}

func (c *recCounters) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.takes, c.backs = nil, nil
}

// kinds writes the batches as kind:key lists, for comparing.
func kinds(batches [][]Take) string {
	var b strings.Builder
	for i, batch := range batches {
		if i > 0 {
			b.WriteString(" | ")
		}
		for j, t := range batch {
			if j > 0 {
				b.WriteString(" ")
			}
			b.WriteString(t.Kind.String() + ":" + t.Key)
		}
	}
	return b.String()
}

// Every limit the gateway applies is counted through its Counters: the
// agent's bucket, then the tool's and the rule's in one batch, then the
// agent's and the rule's daily quotas in another; refusals are answered
// for the take refused, and a call the rule's quota refuses leaves
// nothing counted against the agent's quota.
func TestCallsCountThroughCounters(t *testing.T) {
	e := newEnv(t)
	writePolicy(t, e, strings.Replace(ruleLimitPolicy, "%s", "", 1))
	rc := &recCounters{inner: e.gw.local}
	e.gw.counters = rc
	echo := func() reply { return e.call(aliceKey, "fake.echo", map[string]any{"text": "x"}) }

	if r := echo(); r.text() != "x" {
		t.Fatalf("call: %s", r.raw)
	}
	ruleKey := ""
	for _, r := range e.gw.opt.Policy.Current().Rules {
		if r.ID == "capped-echo" {
			ruleKey = r.Limits().Key("alice-bot")
		}
	}
	want := "rate:" + platformlimit.Key("agent", "alice-bot") +
		" | rate:" + platformlimit.Key("tool", "alice-bot", "fake.echo") + " rate:" + ruleKey +
		" | quota:alice-bot daily:" + ruleKey
	if got := kinds(rc.takes); got != want {
		t.Fatalf("takes\n got %s\nwant %s", got, want)
	}
	last := rc.takes[2]
	if last[0].Limit != 100 || last[1].Limit != 3 || last[1].Zone.String() != "Europe/Berlin" {
		t.Fatalf("quota takes %+v", last)
	}
	if tool := rc.takes[1][0].Rate; tool != limit(1, 3) {
		t.Fatalf("tool bucket %+v", tool)
	}

	// Refusals name the take refused.
	for _, c := range []struct {
		batch, index int
		code         int
		check        func(reply) bool
	}{
		{0, 0, mcp.CodeRateLimited, func(r reply) bool { return r.errData()["scope"] == "agent" }},
		{1, 0, mcp.CodeRateLimited, func(r reply) bool { return r.errData()["scope"] == "tool" }},
		{1, 1, mcp.CodeRateLimited, func(r reply) bool {
			return r.errData()["scope"] == "rule" && r.errData()["rule_id"] == "capped-echo"
		}},
		{2, 0, mcp.CodeQuotaExceeded, func(r reply) bool {
			return r.errData()["limit"] == float64(100) && r.errData()["rule_id"] == nil
		}},
		{2, 1, mcp.CodeQuotaExceeded, func(r reply) bool {
			return r.errData()["limit"] == float64(3) && r.errData()["rule_id"] == "capped-echo"
		}},
	} {
		rc.reset()
		e.clk.add(2 * time.Second) // the rule's bucket full again
		n := 0
		rc.refuse = func(takes []Take) int {
			defer func() { n++ }()
			if n == c.batch {
				return c.index
			}
			return -1
		}
		r := echo()
		if r.status != http.StatusTooManyRequests || r.errCode() != c.code || !c.check(r) || r.header.Get("Retry-After") != "3" {
			t.Fatalf("refusing take %d of batch %d: %d %s", c.index, c.batch, r.status, r.raw)
		}
		if len(rc.takes) != c.batch+1 || len(rc.backs) != 0 {
			t.Fatalf("refusing take %d of batch %d: takes %s, refunds %s", c.index, c.batch, kinds(rc.takes), kinds(rc.backs))
		}
	}
	rc.refuse = nil
	if n := e.gw.local.quota.Used("alice-bot"); n != 1 {
		t.Fatalf("agent quota %d, want 1", n)
	}

	// A call counted and then not made, here because the audit log
	// cannot record it, is given back.
	rc.reset()
	e.auditLog.Close()
	if r := echo(); r.errCode() != mcp.CodeAuditUnavailable {
		t.Fatalf("call without an audit log: %s", r.raw)
	}
	if got, want := kinds(rc.backs), "quota:alice-bot daily:"+ruleKey; got != want {
		t.Fatalf("refunds %s, want %s", got, want)
	}
	if n := e.gw.local.quota.Used("alice-bot"); n != 1 {
		t.Fatalf("agent quota %d after the refund, want 1", n)
	}
}
