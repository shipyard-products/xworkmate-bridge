package shared

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestApplyCORSAllowsTracePropagationHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodOptions, "/acp/rpc", nil)
	req.Header.Set("Origin", "https://xworkmate.svc.plus")
	rec := httptest.NewRecorder()

	ApplyCORS(rec, req, []string{"https://xworkmate.svc.plus"})

	allowed := strings.ToLower(rec.Header().Get("Access-Control-Allow-Headers"))
	for _, want := range []string{"authorization", "content-type", "accept", "traceparent", "tracestate", "baggage"} {
		if !strings.Contains(allowed, want) {
			t.Fatalf("expected Access-Control-Allow-Headers %q to contain %q", allowed, want)
		}
	}
}
