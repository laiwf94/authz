package telemetry

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/platform/trace"
)

// FromEnv reads the OpenTelemetry SDK's environment variables into Options
// and a sample ratio for trace.Options. Telemetry is on when an endpoint is
// set (Options.TracesURL or MetricsURL is not empty):
//
//	OTEL_SDK_DISABLED                       true turns everything off
//	OTEL_EXPORTER_OTLP_ENDPOINT             base URL; /v1/traces and /v1/metrics are added
//	OTEL_EXPORTER_OTLP_TRACES_ENDPOINT      the traces URL, used as given
//	OTEL_EXPORTER_OTLP_METRICS_ENDPOINT     the metrics URL, used as given
//	OTEL_EXPORTER_OTLP_HEADERS              k=v,k2=v2, values percent-encoded
//	OTEL_EXPORTER_OTLP_TIMEOUT              milliseconds per request
//	OTEL_EXPORTER_OTLP_COMPRESSION          gzip or none
//	OTEL_EXPORTER_OTLP_PROTOCOL             http/json, the only one spoken
//	OTEL_TRACES_EXPORTER, OTEL_METRICS_EXPORTER  otlp, or none to send no spans or metrics
//	OTEL_SERVICE_NAME, OTEL_RESOURCE_ATTRIBUTES  the resource
//	OTEL_TRACES_SAMPLER                     parentbased_always_on (default),
//	                                        parentbased_always_off or parentbased_traceidratio
//	OTEL_TRACES_SAMPLER_ARG                 the ratio, 0 to 1 (default 1)
//	OTEL_METRIC_EXPORT_INTERVAL             milliseconds
//	OTEL_BSP_SCHEDULE_DELAY, OTEL_BSP_EXPORT_TIMEOUT  milliseconds
//	OTEL_BSP_MAX_QUEUE_SIZE, OTEL_BSP_MAX_EXPORT_BATCH_SIZE
//
// A trace a caller started is always recorded when the caller sampled it
// (see trace.Options.SampleRatio), so only the parent-based samplers are
// accepted. Unknown values are errors, not defaults, so a typo does not
// quietly turn tracing off.
func FromEnv(getenv func(string) string) (Options, float64, error) {
	var o Options
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	if strings.EqualFold(env("OTEL_SDK_DISABLED"), "true") {
		return Options{}, 0, nil
	}
	if p := env("OTEL_EXPORTER_OTLP_PROTOCOL"); p != "" && p != "http/json" {
		return o, 0, fmt.Errorf("OTEL_EXPORTER_OTLP_PROTOCOL %q: only http/json is supported", p)
	}
	base := strings.TrimRight(env("OTEL_EXPORTER_OTLP_ENDPOINT"), "/")
	signal := func(name, specific, path string) (string, error) {
		switch x := env("OTEL_" + name + "_EXPORTER"); x {
		case "none":
			return "", nil
		case "", "otlp":
		default:
			return "", fmt.Errorf("OTEL_%s_EXPORTER %q: want otlp or none", name, x)
		}
		u := env(specific)
		if u == "" && base != "" {
			u = base + path
		}
		if u != "" {
			p, err := url.Parse(u)
			if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
				return "", fmt.Errorf("%s %q: want an http or https URL", specific, u)
			}
		}
		return u, nil
	}
	var err error
	if o.TracesURL, err = signal("TRACES", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "/v1/traces"); err != nil {
		return o, 0, err
	}
	if o.MetricsURL, err = signal("METRICS", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "/v1/metrics"); err != nil {
		return o, 0, err
	}
	if o.Headers, err = keyValues("OTEL_EXPORTER_OTLP_HEADERS", env("OTEL_EXPORTER_OTLP_HEADERS")); err != nil {
		return o, 0, err
	}
	switch c := env("OTEL_EXPORTER_OTLP_COMPRESSION"); c {
	case "gzip":
		o.Gzip = true
	case "", "none":
	default:
		return o, 0, fmt.Errorf("OTEL_EXPORTER_OTLP_COMPRESSION %q: want gzip or none", c)
	}
	res, err := keyValues("OTEL_RESOURCE_ATTRIBUTES", env("OTEL_RESOURCE_ATTRIBUTES"))
	if err != nil {
		return o, 0, err
	}
	if n := env("OTEL_SERVICE_NAME"); n != "" {
		res["service.name"] = n
	}
	keys := make([]string, 0, len(res))
	for k := range res {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		o.Resource = append(o.Resource, trace.String(k, res[k]))
	}
	for _, d := range []struct {
		name string
		dst  *time.Duration
	}{
		{"OTEL_EXPORTER_OTLP_TIMEOUT", &o.Timeout},
		{"OTEL_METRIC_EXPORT_INTERVAL", &o.MetricInterval},
		{"OTEL_BSP_SCHEDULE_DELAY", &o.FlushInterval},
	} {
		n, err := positive(d.name, env(d.name))
		if err != nil {
			return o, 0, err
		}
		*d.dst = time.Duration(n) * time.Millisecond
	}
	// OTEL_BSP_EXPORT_TIMEOUT bounds one export of spans; requests here
	// have one timeout, so the smaller of the two applies.
	if n, err := positive("OTEL_BSP_EXPORT_TIMEOUT", env("OTEL_BSP_EXPORT_TIMEOUT")); err != nil {
		return o, 0, err
	} else if t := time.Duration(n) * time.Millisecond; n > 0 && (o.Timeout == 0 || t < o.Timeout) {
		o.Timeout = t
	}
	if o.QueueSize, err = positive("OTEL_BSP_MAX_QUEUE_SIZE", env("OTEL_BSP_MAX_QUEUE_SIZE")); err != nil {
		return o, 0, err
	}
	if o.BatchSize, err = positive("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", env("OTEL_BSP_MAX_EXPORT_BATCH_SIZE")); err != nil {
		return o, 0, err
	}
	ratio := 1.0
	switch s := env("OTEL_TRACES_SAMPLER"); s {
	case "", "parentbased_always_on":
	case "parentbased_always_off":
		ratio = 0
	case "parentbased_traceidratio":
		if a := env("OTEL_TRACES_SAMPLER_ARG"); a != "" {
			r, err := strconv.ParseFloat(a, 64)
			if err != nil || r < 0 || r > 1 {
				return o, 0, fmt.Errorf("OTEL_TRACES_SAMPLER_ARG %q: want a ratio from 0 to 1", a)
			}
			ratio = r
		}
	default:
		return o, 0, fmt.Errorf("OTEL_TRACES_SAMPLER %q: want parentbased_always_on, parentbased_always_off or parentbased_traceidratio (a caller's sampled flag is always honoured)", s)
	}
	return o, ratio, nil
}

// Enabled reports whether o sends anything.
func (o Options) Enabled() bool { return o.TracesURL != "" || o.MetricsURL != "" }

// keyValues parses k=v,k2=v2 with percent-encoded values (W3C Baggage
// form, as the OpenTelemetry variables use it).
func keyValues(name, s string) (map[string]string, error) {
	out := map[string]string{}
	if s == "" {
		return out, nil
	}
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(kv, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, fmt.Errorf("%s: %q is not key=value", name, strings.TrimSpace(kv))
		}
		dv, err := url.PathUnescape(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("%s: the value of %s is not percent-encoded correctly", name, k)
		}
		out[k] = dv
	}
	return out, nil
}

func positive(name, s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s %q: want a positive integer", name, s)
	}
	return n, nil
}
