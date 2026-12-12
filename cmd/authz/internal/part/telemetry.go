package part

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/laiwf94/authz/internal/platform/metrics"
	"github.com/laiwf94/authz/internal/platform/telemetry"
	"github.com/laiwf94/authz/internal/platform/trace"
)

// TelemetryStopTimeout bounds the last export when a process stops.
const TelemetryStopTimeout = 5 * time.Second

// Telemetry is a process's OTLP exporter and the tracer that feeds it,
// started from the OpenTelemetry environment variables (see
// telemetry.FromEnv). A nil *Telemetry is telemetry turned off: its
// Tracer is nil, which still reads and propagates trace context.
type Telemetry struct {
	tracer *trace.Tracer
	exp    *telemetry.Exporter
}

// StartTelemetry starts the exporter the environment asks for, sending
// reg's metrics, or returns nil when no OTLP endpoint is set.
func StartTelemetry(getenv func(string) string, reg *metrics.Registry, log *slog.Logger) (*Telemetry, error) {
	o, ratio, err := telemetry.FromEnv(getenv)
	if err != nil {
		return nil, err
	}
	if !o.Enabled() {
		return nil, nil
	}
	o.Metrics, o.Log = reg, log
	exp, err := telemetry.New(o)
	if err != nil {
		return nil, err
	}
	t := &Telemetry{exp: exp}
	if o.TracesURL != "" {
		t.tracer = trace.New(trace.Options{Exporter: exp, SampleRatio: ratio})
	}
	log.Info("otlp export on", "traces", o.TracesURL, "metrics", o.MetricsURL, "sample_ratio", ratio)
	return t, nil
}

// Tracer returns the tracer, or nil.
func (t *Telemetry) Tracer() *trace.Tracer {
	if t == nil {
		return nil
	}
	return t.tracer
}

// Stop sends what is queued, waiting at most TelemetryStopTimeout.
func (t *Telemetry) Stop() {
	if t == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), TelemetryStopTimeout)
	defer cancel()
	t.exp.Shutdown(ctx)
}

// Telemetry returns the tracer the subcommand's listeners use and a stop
// function to call once they are closed: under "authz run", the process's
// (h.ProcessTelemetry), which the process stops; alone, one the subcommand starts
// from the environment, exporting reg.
func (h Host) Telemetry(getenv func(string) string, reg *metrics.Registry, log *slog.Logger) (*trace.Tracer, func(), error) {
	if h.ProcessTelemetry != nil {
		return h.ProcessTelemetry.Tracer(), func() {}, nil
	}
	t, err := StartTelemetry(getenv, reg, log)
	if err != nil {
		return nil, nil, fmt.Errorf("telemetry: %w", err)
	}
	return t.Tracer(), t.Stop, nil
}
