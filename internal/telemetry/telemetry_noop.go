//go:build no_apm

package telemetry

import (
	"context"
	"net/http"
)

// DefaultServiceName is preserved in no_apm builds for interface parity.
const DefaultServiceName = "xworkmate-cloud"

// StabilitySnapshot holds a point-in-time copy of bridge stability counters.
type StabilitySnapshot struct {
	GatewaySocketClosed        int64
	TaskGetUnconfirmedFallback int64
	RunDeadlineInterrupt       int64
}

// Setup is a no-op when built with -tags no_apm. No OpenTelemetry SDK or
// exporter modules are linked into the resulting binary.
func Setup(context.Context) (func(context.Context) error, error) {
	return func(context.Context) error { return nil }, nil
}

// WrapHTTPHandler returns handler unchanged when built with -tags no_apm.
func WrapHTTPHandler(handler http.Handler, _ string, _ func(*http.Request) string) http.Handler {
	return handler
}

// WrapHTTPTransport returns base (or http.DefaultTransport when nil) unchanged
// when built with -tags no_apm.
func WrapHTTPTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		return http.DefaultTransport
	}
	return base
}

// RecordHTTPRoute is a no-op when built with -tags no_apm.
func RecordHTTPRoute(context.Context, string) {}

// RecordRPCMethod is a no-op when built with -tags no_apm.
func RecordRPCMethod(context.Context, string) {}

// RegisterStabilityMetrics is a no-op when built with -tags no_apm.
func RegisterStabilityMetrics(func() StabilitySnapshot) (func() error, error) {
	return func() error { return nil }, nil
}
