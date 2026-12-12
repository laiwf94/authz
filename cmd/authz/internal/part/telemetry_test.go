package part

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/metrics"
)

func TestTelemetryOff(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	tel, err := StartTelemetry(func(string) string { return "" }, metrics.New(), log)
	if err != nil || tel != nil {
		t.Fatalf("StartTelemetry with no endpoint = %v, %v", tel, err)
	}
	if tel.Tracer() != nil {
		t.Error("a nil Telemetry has a tracer")
	}
	tel.Stop() // a nil Telemetry stops
	tr, stop, err := Host{}.Telemetry(func(string) string { return "" }, metrics.New(), log)
	if err != nil || tr != nil {
		t.Fatalf("Host.Telemetry = %v, %v", tr, err)
	}
	stop()
}

func TestTelemetryHost(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = append(got, r.URL.Path) }))
	defer srv.Close()
	env := map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": srv.URL, "OTEL_TRACES_EXPORTER": "none"}
	getenv := func(k string) string { return env[k] }
	log := slog.New(slog.DiscardHandler)

	// Metrics only: an exporter and no tracer.
	tel, err := StartTelemetry(getenv, metrics.New(), log)
	if err != nil || tel == nil || tel.Tracer() != nil {
		t.Fatalf("metrics only: %v, %v", tel, err)
	}
	tel.Stop()
	if strings.Join(got, ",") != "/v1/metrics" {
		t.Errorf("stop sent %v, want one metrics export", got)
	}

	// Under authz run a part takes the process's telemetry and starts none.
	delete(env, "OTEL_TRACES_EXPORTER")
	proc, err := StartTelemetry(getenv, metrics.New(), log)
	if err != nil || proc.Tracer() == nil {
		t.Fatalf("traces: %v, %v", proc, err)
	}
	defer proc.Stop()
	env["OTEL_EXPORTER_OTLP_PROTOCOL"] = "grpc" // would fail if read
	tr, stop, err := Host{ProcessTelemetry: proc}.Telemetry(getenv, metrics.New(), log)
	if err != nil || tr != proc.Tracer() {
		t.Fatalf("shared: %v, %v", tr, err)
	}
	stop()

	// Alone, a bad variable is an error naming it.
	if _, _, err := (Host{}).Telemetry(getenv, metrics.New(), log); err == nil || !strings.Contains(err.Error(), "telemetry: OTEL_EXPORTER_OTLP_PROTOCOL") {
		t.Errorf("err = %v", err)
	}
	env["OTEL_EXPORTER_OTLP_PROTOCOL"] = ""
	env["OTEL_EXPORTER_OTLP_ENDPOINT"] = "http://"
	if _, err := StartTelemetry(getenv, metrics.New(), log); err == nil {
		t.Error("a URL with no host was accepted")
	}
}
