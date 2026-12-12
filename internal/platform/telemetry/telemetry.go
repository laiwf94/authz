// Package telemetry exports the platform's spans and metrics over OTLP/HTTP
// with the JSON encoding (OpenTelemetry protocol 1.x), written with the
// standard library only, so a trace started by forward-auth or an MCP call
// and the metrics every part keeps reach any OpenTelemetry collector or
// backend without a third-party SDK in the binary.
//
// An Exporter is a trace.Exporter: ExportSpan queues a span that ended and
// returns at once. One goroutine sends the queue in batches (BatchSize
// spans, or whatever is queued every FlushInterval) to TracesURL, and every
// MetricInterval it reads Metrics (metrics.Registry.Snapshot) and sends it
// to MetricsURL as cumulative sums, gauges and histograms. Memory is
// bounded by QueueSize: a span that finds the queue full is dropped, never
// waited for, and counted.
//
// A request the collector answers with 429, 502, 503 or 504, or that fails
// on the network, is sent again after a backoff (or the Retry-After the
// collector gave) up to MaxAttempts times; any other answer drops the batch.
// Redirects are not followed. What the exporter sent, dropped and retried
// is counted in its own families on Metrics:
//
//	authz_telemetry_spans_exported_total
//	authz_telemetry_spans_dropped_total{reason}          queue_full, export_failed, rejected, shutdown
//	authz_telemetry_metric_points_exported_total
//	authz_telemetry_metric_points_dropped_total{reason}  export_failed, rejected
//	authz_telemetry_exports_total{signal,result}         traces or metrics; ok or failed
//	authz_telemetry_export_retries_total{signal}
//	authz_telemetry_spans_queued
//
// "rejected" counts what a collector refused in a partial success answer.
package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// Defaults, those of the OpenTelemetry SDK's batch span processor and
// periodic metric reader where they have one.
const (
	DefaultQueueSize      = 2048
	DefaultBatchSize      = 512
	DefaultFlushInterval  = 5 * time.Second
	DefaultMetricInterval = 60 * time.Second
	DefaultTimeout        = 10 * time.Second
	DefaultMaxAttempts    = 5
	// DefaultMetricPoints is the most data points one metrics request
	// carries; a larger snapshot is sent in several requests.
	DefaultMetricPoints = 2000
)

// The backoff between attempts: doubling from retryInitial, at most
// retryMax, with up to half of it random, and a Retry-After a collector
// gives honoured up to retryAfterMax.
const (
	retryInitial  = 500 * time.Millisecond
	retryMax      = 8 * time.Second
	retryAfterMax = 30 * time.Second
	maxAnswer     = 64 << 10 // bytes of a collector's answer read
)

// Options configure an Exporter.
type Options struct {
	// TracesURL is where spans are sent, such as
	// http://collector:4318/v1/traces. Empty: ExportSpan keeps nothing.
	TracesURL string
	// MetricsURL is where metrics are sent, such as
	// http://collector:4318/v1/metrics. Empty: metrics are not sent.
	MetricsURL string
	// Headers are added to every request, such as an API key.
	Headers map[string]string
	// Gzip compresses request bodies.
	Gzip bool
	// Resource describes this process: service.name and the like.
	// service.name defaults to "authz".
	Resource []trace.Attr
	// Metrics is the registry sent to MetricsURL and the one the
	// exporter's own counters go to; nil keeps the counters in a registry
	// of the exporter's own and sends no metrics.
	Metrics *metrics.Registry
	// QueueSize, BatchSize, FlushInterval, MetricInterval, Timeout (of one
	// request), MaxAttempts (per batch) and MetricPoints (per request);
	// zero is the default.
	QueueSize      int
	BatchSize      int
	FlushInterval  time.Duration
	MetricInterval time.Duration
	Timeout        time.Duration
	MaxAttempts    int
	MetricPoints   int
	// Client sends the requests; nil is a client of the exporter's own.
	// Its redirect policy is replaced: redirects are never followed.
	Client *http.Client
	// Log receives a line when exports start failing and when they
	// recover; nil discards them.
	Log *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Exporter sends spans and metrics to an OTLP/HTTP endpoint. It is safe
// for concurrent use; create it with New and stop it with Shutdown.
type Exporter struct {
	o       Options
	client  *http.Client
	scope   []byte // the encoded resource and scope, shared by every request
	started time.Time

	queue  chan trace.SpanData
	flush  chan chan struct{}
	stop   chan struct{}
	done   chan struct{}
	closed atomic.Bool
	once   sync.Once
	ctx    context.Context // ends when Shutdown gives up waiting
	cancel context.CancelFunc

	// sleep waits d or until ctx ends; tests replace it.
	sleep func(ctx context.Context, d time.Duration) error

	spansExported, pointsExported *metrics.Counter
	dropQueueFull, dropFailed     *metrics.Counter
	dropRejected, dropShutdown    *metrics.Counter
	pointsFailed, pointsRejected  *metrics.Counter
	tracesOK, tracesFailed        *metrics.Counter
	metricsOK, metricsFailed      *metrics.Counter
	tracesRetries, metricsRetries *metrics.Counter
	failing                       map[string]bool // by signal; the worker's
}

// New returns an Exporter for o and starts its worker. It fails on a URL
// that is not http or https.
func New(o Options) (*Exporter, error) {
	for _, u := range []string{o.TracesURL, o.MetricsURL} {
		if u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return nil, fmt.Errorf("telemetry: endpoint %q is not an http or https URL", u)
		}
	}
	if o.QueueSize <= 0 {
		o.QueueSize = DefaultQueueSize
	}
	if o.BatchSize <= 0 {
		o.BatchSize = DefaultBatchSize
	}
	o.BatchSize = min(o.BatchSize, o.QueueSize)
	if o.FlushInterval <= 0 {
		o.FlushInterval = DefaultFlushInterval
	}
	if o.MetricInterval <= 0 {
		o.MetricInterval = DefaultMetricInterval
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = DefaultMaxAttempts
	}
	if o.MetricPoints <= 0 {
		o.MetricPoints = DefaultMetricPoints
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	reg := o.Metrics
	if reg == nil {
		reg = metrics.New()
		o.MetricsURL = "" // nothing of the process's to send
	}
	c := &http.Client{}
	if o.Client != nil {
		*c = *o.Client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	e := &Exporter{o: o, client: c, started: o.Now(),
		queue: make(chan trace.SpanData, o.QueueSize), flush: make(chan chan struct{}),
		stop: make(chan struct{}), done: make(chan struct{}), sleep: sleepCtx, failing: map[string]bool{}}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	e.scope = encodeScope(o.Resource)

	const sp, mp = "authz_telemetry_spans_", "authz_telemetry_metric_points_"
	e.spansExported = reg.Counter(sp+"exported_total", "", "Spans an OTLP collector accepted.")
	dropped := func(prefix, reason, help string) *metrics.Counter {
		return reg.Counter(prefix+"dropped_total", metrics.Labels("reason", reason), help)
	}
	const spanHelp = "Spans not exported, by reason: queue_full, export_failed, rejected (by the collector) or shutdown."
	e.dropQueueFull = dropped(sp, "queue_full", spanHelp)
	e.dropFailed = dropped(sp, "export_failed", spanHelp)
	e.dropRejected = dropped(sp, "rejected", spanHelp)
	e.dropShutdown = dropped(sp, "shutdown", spanHelp)
	e.pointsExported = reg.Counter(mp+"exported_total", "", "Metric data points an OTLP collector accepted.")
	const pointHelp = "Metric data points not exported, by reason: export_failed or rejected (by the collector)."
	e.pointsFailed = dropped(mp, "export_failed", pointHelp)
	e.pointsRejected = dropped(mp, "rejected", pointHelp)
	exports := func(signal, result string) *metrics.Counter {
		return reg.Counter("authz_telemetry_exports_total", metrics.Labels("signal", signal, "result", result),
			"OTLP export requests by signal (traces or metrics) and result (ok or failed, after retries).")
	}
	e.tracesOK, e.tracesFailed = exports("traces", "ok"), exports("traces", "failed")
	e.metricsOK, e.metricsFailed = exports("metrics", "ok"), exports("metrics", "failed")
	retries := func(signal string) *metrics.Counter {
		return reg.Counter("authz_telemetry_export_retries_total", metrics.Labels("signal", signal),
			"OTLP export requests sent again after a retryable failure, by signal.")
	}
	e.tracesRetries, e.metricsRetries = retries("traces"), retries("metrics")
	reg.Gauge("authz_telemetry_spans_queued", "Spans waiting to be exported.", func() float64 { return float64(len(e.queue)) })

	go e.run()
	return e, nil
}

// ExportSpan queues d for export without blocking; when the queue is full
// or the exporter is shut down, d is dropped and counted. Without a
// TracesURL spans are not kept.
func (e *Exporter) ExportSpan(d trace.SpanData) {
	if e.o.TracesURL == "" {
		return
	}
	if e.closed.Load() {
		e.dropShutdown.Inc()
		return
	}
	select {
	case e.queue <- d:
	default:
		e.dropQueueFull.Inc()
	}
}

// Flush sends every span queued so far and the metrics now, and returns
// once they are sent or dropped, or when ctx ends.
func (e *Exporter) Flush(ctx context.Context) error {
	ack := make(chan struct{})
	select {
	case e.flush <- ack:
	case <-e.done:
		return errors.New("telemetry: exporter is shut down")
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-ack:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown stops taking spans, sends what is queued and the metrics one
// last time, and returns when that is done. When ctx ends first, the
// request in flight is abandoned, what is left is dropped and counted, and
// ctx's error is returned. Later calls return at once.
func (e *Exporter) Shutdown(ctx context.Context) error {
	e.once.Do(func() {
		e.closed.Store(true)
		close(e.stop)
	})
	select {
	case <-e.done:
		return nil
	case <-ctx.Done():
		e.cancel()
		<-e.done
		return ctx.Err()
	}
}

// Stats are the exporter's counts, for tests and diagnostics.
type Stats struct {
	SpansExported, PointsExported                uint64
	DroppedQueueFull, DroppedFailed              uint64
	DroppedRejected, DroppedShutdown             uint64
	PointsFailed, PointsRejected                 uint64
	TraceExports, TraceFailures, TraceRetries    uint64
	MetricExports, MetricFailures, MetricRetries uint64
}

// Stats returns the counts so far.
func (e *Exporter) Stats() Stats {
	return Stats{
		SpansExported: e.spansExported.Value(), PointsExported: e.pointsExported.Value(),
		DroppedQueueFull: e.dropQueueFull.Value(), DroppedFailed: e.dropFailed.Value(),
		DroppedRejected: e.dropRejected.Value(), DroppedShutdown: e.dropShutdown.Value(),
		PointsFailed: e.pointsFailed.Value(), PointsRejected: e.pointsRejected.Value(),
		TraceExports: e.tracesOK.Value(), TraceFailures: e.tracesFailed.Value(), TraceRetries: e.tracesRetries.Value(),
		MetricExports: e.metricsOK.Value(), MetricFailures: e.metricsFailed.Value(), MetricRetries: e.metricsRetries.Value(),
	}
}

// run is the worker: it batches spans, sends them when a batch is full or
// the flush interval passes, and sends metrics every metric interval.
func (e *Exporter) run() {
	defer close(e.done)
	batch := make([]trace.SpanData, 0, e.o.BatchSize)
	flushT := time.NewTicker(e.o.FlushInterval)
	defer flushT.Stop()
	var metricC <-chan time.Time
	if e.o.MetricsURL != "" {
		t := time.NewTicker(e.o.MetricInterval)
		defer t.Stop()
		metricC = t.C
	}
	send := func() {
		if len(batch) > 0 {
			e.sendSpans(batch)
			batch = batch[:0]
		}
	}
	// drain moves everything queued now into batches and sends them.
	drain := func() {
		for {
			select {
			case d := <-e.queue:
				if batch = append(batch, d); len(batch) == e.o.BatchSize {
					send()
				}
			default:
				send()
				return
			}
		}
	}
	for {
		select {
		case d := <-e.queue:
			if batch = append(batch, d); len(batch) == e.o.BatchSize {
				send()
			}
		case <-flushT.C:
			send()
		case <-metricC:
			e.sendMetrics()
		case ack := <-e.flush:
			drain()
			e.sendMetrics()
			close(ack)
		case <-e.stop:
			drain()
			e.sendMetrics()
			// A span queued after the last drain, by an ExportSpan that
			// passed the closed check just before Shutdown, is counted.
			for {
				select {
				case <-e.queue:
					e.dropShutdown.Inc()
				default:
					return
				}
			}
		}
	}
}

// sendSpans exports one batch and counts the outcome.
func (e *Exporter) sendSpans(batch []trace.SpanData) {
	body := encodeSpans(e.scope, batch)
	rejected, err := e.post("traces", e.o.TracesURL, body, e.tracesRetries)
	n := uint64(len(batch))
	if err != nil {
		e.tracesFailed.Inc()
		e.dropFailed.Add(n)
		return
	}
	e.tracesOK.Inc()
	rejected = min(rejected, n)
	e.dropRejected.Add(rejected)
	e.spansExported.Add(n - rejected)
}

// sendMetrics exports a snapshot of the registry, in requests of at most
// MetricPoints data points.
func (e *Exporter) sendMetrics() {
	if e.o.MetricsURL == "" {
		return
	}
	snap := e.o.Metrics.Snapshot()
	now := e.o.Now()
	for _, part := range splitPoints(snap, e.o.MetricPoints) {
		n := uint64(countPoints(part))
		body := encodeMetrics(e.scope, part, e.started, now)
		rejected, err := e.post("metrics", e.o.MetricsURL, body, e.metricsRetries)
		if err != nil {
			e.metricsFailed.Inc()
			e.pointsFailed.Add(n)
			continue
		}
		e.metricsOK.Inc()
		rejected = min(rejected, n)
		e.pointsRejected.Add(rejected)
		e.pointsExported.Add(n - rejected)
	}
}

// errPermanent marks an answer that is not retried.
type errPermanent struct{ error }

// post sends body to url, retrying what OTLP says may be retried, and
// returns how many items the collector rejected in a partial success.
func (e *Exporter) post(signal, url string, body []byte, retries *metrics.Counter) (uint64, error) {
	if e.o.Gzip {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write(body) // writes to a bytes.Buffer do not fail
		zw.Close()
		body = b.Bytes()
	}
	backoff := retryInitial
	var err error
	for attempt := 1; ; attempt++ {
		var rejected uint64
		var after time.Duration
		rejected, after, err = e.attempt(url, body)
		if err == nil {
			e.recovered(signal)
			return rejected, nil
		}
		var perm errPermanent
		if errors.As(err, &perm) || attempt >= e.o.MaxAttempts || e.ctx.Err() != nil {
			break
		}
		wait := backoff/2 + rand.N(backoff/2+1)
		backoff = min(2*backoff, retryMax)
		if after > 0 {
			wait = min(after, retryAfterMax)
		}
		if e.sleep(e.ctx, wait) != nil {
			break
		}
		retries.Inc()
	}
	e.failed(signal, url, err)
	return 0, err
}

// attempt sends one request. It returns the partial success count, and on
// a retryable failure the wait the collector asked for, if any.
func (e *Exporter) attempt(url string, body []byte) (rejected uint64, retryAfter time.Duration, err error) {
	ctx, cancel := context.WithTimeout(e.ctx, e.o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, 0, errPermanent{err}
	}
	req.Header.Set("Content-Type", "application/json")
	if e.o.Gzip {
		req.Header.Set("Content-Encoding", "gzip")
	}
	for k, v := range e.o.Headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return partialRejected(answer), 0, nil
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusBadGateway,
		resp.StatusCode == http.StatusServiceUnavailable, resp.StatusCode == http.StatusGatewayTimeout:
		return 0, parseRetryAfter(resp.Header.Get("Retry-After"), e.o.Now()), fmt.Errorf("collector answered %s", resp.Status)
	}
	return 0, 0, errPermanent{fmt.Errorf("collector answered %s: %s", resp.Status, statusMessage(answer))}
}

// parseRetryAfter reads a Retry-After of seconds or an HTTP date.
func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

func (e *Exporter) failed(signal, url string, err error) {
	if !e.failing[signal] {
		e.failing[signal] = true
		e.o.Log.Warn("otlp export failing", "signal", signal, "url", url, "error", err.Error())
	}
}

func (e *Exporter) recovered(signal string) {
	if e.failing[signal] {
		delete(e.failing, signal)
		e.o.Log.Info("otlp export recovered", "signal", signal)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
