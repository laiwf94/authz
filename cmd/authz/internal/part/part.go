// Package part is what a serving subcommand (authz serve, authz gateway,
// authz mcp) takes from the process it runs in. Alone, a subcommand binds
// a listener group and keeps a metrics registry of its own; under
// "authz run" every subcommand joins one httpserver.Shared group and writes
// to one registry, so the process has one readiness flip, one drain and one
// metrics exposition, and the serve part hands its engine to the others
// for in-process checks.
package part

import (
	"github.com/laiwf94/authz/internal/platform/httpserver"
	"github.com/laiwf94/authz/internal/platform/keys"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// Host is a subcommand's share of the process. The zero Host is a
// subcommand running alone.
type Host struct {
	// Name, when set, is added to every log line as "subcommand", so the
	// lines of the parts sharing one output can be told apart. Alone, the
	// lines stay as they were.
	Name string
	// Bind binds the subcommand's listeners; nil is httpserver.Bind.
	Bind httpserver.Binder
	// Metrics is the registry the subcommand's metrics go to; nil is a
	// new registry of its own.
	Metrics *metrics.Registry
	// Keys is the process's ring files: subcommands of one process naming
	// the same keys_file share its rings, rotated once. Nil opens a file of
	// the subcommand's own.
	Keys *keys.Files
	// Engines carries the serve part's grantd engine to the other parts
	// of the process (see Engines). Nil means there is none: the
	// subcommand runs alone, or the process has no serve part.
	Engines *Engines
	// ProcessTelemetry is the process's telemetry under "authz run", started once
	// for every part; nil lets a subcommand running alone start its own
	// (see Host.Telemetry).
	ProcessTelemetry *Telemetry
	// Shippers is the process's audit shippers under "authz run", so a
	// file several parts write is shipped once (see Host.ShipAudit). Nil
	// starts a shipper of the subcommand's own.
	Shippers *Shippers
}

// Binder returns Bind, or httpserver.Bind when it is not set.
func (h Host) Binder() httpserver.Binder {
	if h.Bind == nil {
		return httpserver.Bind
	}
	return h.Bind
}

// Registry returns Metrics, or a new registry when it is not set.
func (h Host) Registry() *metrics.Registry {
	if h.Metrics == nil {
		return metrics.New()
	}
	return h.Metrics
}

// KeyFile returns the ring file at path: the process's, shared with the
// other subcommands that name it, or one of the subcommand's own.
func (h Host) KeyFile(path string) (*keys.File, error) {
	if h.Keys == nil {
		return new(keys.Files).Open(path)
	}
	return h.Keys.Open(path)
}
