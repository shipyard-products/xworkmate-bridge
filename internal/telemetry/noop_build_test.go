//go:build no_apm

package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNoAPMBuildContracts(t *testing.T) {
	shutdown, err := Setup(context.Background())
	if err != nil {
		t.Fatalf("Setup returned unexpected error: %v", err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown returned unexpected error: %v", err)
	}

	called := false
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		RecordHTTPRoute(r.Context(), "/api/ping")
		RecordRPCMethod(r.Context(), "health")
		w.WriteHeader(http.StatusOK)
	})
	wrapped := WrapHTTPHandler(base, "xworkmate-bridge", func(r *http.Request) string { return r.URL.Path })
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/ping", nil))
	if !called || rec.Code != http.StatusOK {
		t.Fatalf("expected wrapped handler call with 200, called=%v code=%d", called, rec.Code)
	}

	if got := WrapHTTPTransport(nil); got != http.DefaultTransport {
		t.Fatalf("expected http.DefaultTransport, got %T", got)
	}

	unreg, err := RegisterStabilityMetrics(func() StabilitySnapshot { return StabilitySnapshot{} })
	if err != nil {
		t.Fatalf("RegisterStabilityMetrics returned unexpected error: %v", err)
	}
	if err := unreg(); err != nil {
		t.Fatalf("unregister returned unexpected error: %v", err)
	}
}
