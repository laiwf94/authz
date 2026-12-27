//go:build race

package jsonrpc

// raceEnabled is set when the tests run under the race detector, which makes
// sync.Pool drop a share of what it is given on purpose, so a pooled scanner
// is sometimes allocated again.
const raceEnabled = true
