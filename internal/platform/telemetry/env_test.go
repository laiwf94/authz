package telemetry

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func envOf(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func TestFromEnv(t *testing.T) {
	o, ratio, err := FromEnv(envOf(map[string]string{
		"OTEL_EXPORTER_OTLP_ENDPOINT":    "http://collector:4318/",
		"OTEL_EXPORTER_OTLP_HEADERS":     "api-key=s%3Dcret, x-team = agents",
		"OTEL_EXPORTER_OTLP_TIMEOUT":     "2500",
		"OTEL_EXPORTER_OTLP_COMPRESSION": "gzip",
		"OTEL_EXPORTER_OTLP_PROTOCOL":    "http/json",
		"OTEL_SERVICE_NAME":              "authz-edge",
		"OTEL_RESOURCE_ATTRIBUTES":       "service.name=ignored,deployment.environment=prod,service.instance.id=r%201",
		"OTEL_TRACES_SAMPLER":            "parentbased_traceidratio",
		"OTEL_TRACES_SAMPLER_ARG":        "0.25",
		"OTEL_METRIC_EXPORT_INTERVAL":    "15000",
		"OTEL_BSP_SCHEDULE_DELAY":        "1000",
		"OTEL_BSP_EXPORT_TIMEOUT":        "1000",
		"OTEL_BSP_MAX_QUEUE_SIZE":        "4096",
		"OTEL_BSP_MAX_EXPORT_BATCH_SIZE": "256",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if o.TracesURL != "http://collector:4318/v1/traces" || o.MetricsURL != "http://collector:4318/v1/metrics" {
		t.Errorf("URLs = %q, %q", o.TracesURL, o.MetricsURL)
	}
	if fmt.Sprint(o.Headers) != "map[api-key:s=cret x-team:agents]" || !o.Gzip {
		t.Errorf("headers %v, gzip %v", o.Headers, o.Gzip)
	}
	var res []string
	for _, a := range o.Resource {
		res = append(res, a.Key+"="+a.Str)
	}
	if got := strings.Join(res, ","); got != "deployment.environment=prod,service.instance.id=r 1,service.name=authz-edge" {
		t.Errorf("resource = %s", got)
	}
	if ratio != 0.25 || o.Timeout != time.Second || o.MetricInterval != 15*time.Second || o.FlushInterval != time.Second ||
		o.QueueSize != 4096 || o.BatchSize != 256 || !o.Enabled() {
		t.Errorf("options = %+v, ratio %v", o, ratio)
	}
}

func TestFromEnvSignals(t *testing.T) {
	for _, c := range []struct {
		env             map[string]string
		traces, metrics string
		ratio           float64
	}{
		{env: map[string]string{}, ratio: 1},
		{env: map[string]string{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "https://t.example/custom"}, traces: "https://t.example/custom", ratio: 1},
		{env: map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "http://m:9/x"},
			traces: "http://c:4318/v1/traces", metrics: "http://m:9/x", ratio: 1},
		{env: map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", "OTEL_METRICS_EXPORTER": "none", "OTEL_TRACES_SAMPLER": "parentbased_always_off"},
			traces: "http://c:4318/v1/traces", ratio: 0},
		{env: map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", "OTEL_TRACES_EXPORTER": "none", "OTEL_METRICS_EXPORTER": "otlp"},
			metrics: "http://c:4318/v1/metrics", ratio: 1},
		{env: map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", "OTEL_SDK_DISABLED": "TRUE"}},
		{env: map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", "OTEL_TRACES_SAMPLER": "parentbased_traceidratio"},
			traces: "http://c:4318/v1/traces", metrics: "http://c:4318/v1/metrics", ratio: 1},
	} {
		o, ratio, err := FromEnv(envOf(c.env))
		if err != nil {
			t.Errorf("%v: %v", c.env, err)
			continue
		}
		if o.TracesURL != c.traces || o.MetricsURL != c.metrics || ratio != c.ratio || o.Enabled() != (c.traces != "" || c.metrics != "") {
			t.Errorf("%v: traces %q metrics %q ratio %v", c.env, o.TracesURL, o.MetricsURL, ratio)
		}
	}
}

func TestFromEnvErrors(t *testing.T) {
	for _, c := range []struct{ k, v, want string }{
		{"OTEL_EXPORTER_OTLP_PROTOCOL", "grpc", "only http/json"},
		{"OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf", "only http/json"},
		{"OTEL_EXPORTER_OTLP_ENDPOINT", "collector:4318", "http or https URL"},
		{"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "ftp://x", "http or https URL"},
		{"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://", "http or https URL"},
		{"OTEL_TRACES_EXPORTER", "jaeger", "want otlp or none"},
		{"OTEL_METRICS_EXPORTER", "prometheus", "want otlp or none"},
		{"OTEL_EXPORTER_OTLP_HEADERS", "novalue", "not key=value"},
		{"OTEL_EXPORTER_OTLP_HEADERS", "=v", "not key=value"},
		{"OTEL_EXPORTER_OTLP_HEADERS", "k=%zz", "percent-encoded"},
		{"OTEL_RESOURCE_ATTRIBUTES", "a=1,b", "not key=value"},
		{"OTEL_EXPORTER_OTLP_COMPRESSION", "zstd", "gzip or none"},
		{"OTEL_EXPORTER_OTLP_TIMEOUT", "0", "positive integer"},
		{"OTEL_METRIC_EXPORT_INTERVAL", "1m", "positive integer"},
		{"OTEL_BSP_SCHEDULE_DELAY", "-5", "positive integer"},
		{"OTEL_BSP_EXPORT_TIMEOUT", "x", "positive integer"},
		{"OTEL_BSP_MAX_QUEUE_SIZE", "0", "positive integer"},
		{"OTEL_BSP_MAX_EXPORT_BATCH_SIZE", "many", "positive integer"},
		{"OTEL_TRACES_SAMPLER", "always_on", "parentbased_always_on"},
		{"OTEL_TRACES_SAMPLER", "traceidratio", "parentbased_always_on"},
	} {
		env := map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", c.k: c.v}
		if _, _, err := FromEnv(envOf(env)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s=%q: err %v, want %q", c.k, c.v, err, c.want)
		}
	}
	for _, arg := range []string{"1.5", "-0.1", "half"} {
		env := map[string]string{"OTEL_TRACES_SAMPLER": "parentbased_traceidratio", "OTEL_TRACES_SAMPLER_ARG": arg}
		if _, _, err := FromEnv(envOf(env)); err == nil || !strings.Contains(err.Error(), "ratio from 0 to 1") {
			t.Errorf("sampler arg %q: %v", arg, err)
		}
	}
}

func TestFromEnvExportTimeout(t *testing.T) {
	// The smaller of the request and span export timeouts applies.
	o, _, _ := FromEnv(envOf(map[string]string{"OTEL_EXPORTER_OTLP_TIMEOUT": "500", "OTEL_BSP_EXPORT_TIMEOUT": "3000"}))
	if o.Timeout != 500*time.Millisecond {
		t.Errorf("timeout = %v", o.Timeout)
	}
	o, _, _ = FromEnv(envOf(map[string]string{"OTEL_BSP_EXPORT_TIMEOUT": "3000"}))
	if o.Timeout != 3*time.Second {
		t.Errorf("timeout = %v", o.Timeout)
	}
}
