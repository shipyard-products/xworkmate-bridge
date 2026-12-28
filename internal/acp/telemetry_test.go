//go:build !no_apm

package acp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"xworkmate-bridge/internal/service"
)

func setupTestTelemetry(t *testing.T) (*tracetest.InMemoryExporter, *sdkmetric.ManualReader) {
	t.Helper()
	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	prevProp := otel.GetTextMapPropagator()

	spanExporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(spanExporter),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
		otel.SetTextMapPropagator(prevProp)
	})
	return spanExporter, reader
}

func newTelemetryTestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{
		sessions:       make(map[string]*session),
		allowedOrigins: []string{"https://xworkmate.svc.plus", "http://127.0.0.1:*"},
		authService:    service.NewStaticTokenAuthService("secret-test-token"),
	}
}

func spanAttrString(span tracetest.SpanStub, key string) (string, bool) {
	for _, attr := range span.Attributes {
		if attr.Key == attribute.Key(key) {
			return attr.Value.AsString(), true
		}
	}
	return "", false
}

func TestHandlerPropagatesTraceContextAndLowCardinalityRoutes(t *testing.T) {
	exporter, reader := setupTestTelemetry(t)
	srv := newTelemetryTestServer(t)
	handler := srv.Handler()

	const (
		traceID     = "0af7651916cd43dd8448eb211c80319c"
		parentSpan  = "b7ad6b7169203331"
		traceparent = "00-" + traceID + "-" + parentSpan + "-01"
	)

	cases := []struct {
		name      string
		method    string
		path      string
		body      string
		wantName  string
		wantRoute string
		wantRPC   string
	}{
		{
			name:      "ping",
			method:    http.MethodGet,
			path:      "/api/ping",
			wantName:  "GET /api/ping",
			wantRoute: "/api/ping",
		},
		{
			name:      "acp rpc health",
			method:    http.MethodPost,
			path:      "/acp/rpc",
			body:      `{"jsonrpc":"2.0","id":"1","method":"health","params":{}}`,
			wantName:  "POST /acp/rpc",
			wantRoute: "/acp/rpc",
			wantRPC:   "health",
		},
		{
			name:      "acp ws missing upgrade still traced",
			method:    http.MethodGet,
			path:      "/acp",
			wantName:  "GET /acp",
			wantRoute: "/acp",
		},
		{
			name:      "api v1 sessions template",
			method:    http.MethodGet,
			path:      "/api/v1/sessions/raw-secret-session-id-999",
			wantName:  "GET /api/v1/sessions/{sessionId}",
			wantRoute: "/api/v1/sessions/{sessionId}",
		},
		{
			name:      "api v1 namespaces template",
			method:    http.MethodGet,
			path:      "/api/v1/namespaces/tenant-abc/sessions",
			wantName:  "GET /api/v1/namespaces/{namespace}/sessions",
			wantRoute: "/api/v1/namespaces/{namespace}/sessions",
		},
		{
			name:      "api v1 agent briefing template",
			method:    http.MethodGet,
			path:      "/api/v1/agent/threads/11111111-1111-1111-1111-111111111111/briefing",
			wantName:  "GET /api/v1/agent/threads/{threadId}/briefing",
			wantRoute: "/api/v1/agent/threads/{threadId}/briefing",
		},
		{
			name:      "internal task run dispatch",
			method:    http.MethodPost,
			path:      "/api/internal/task-runs/dispatch",
			body:      `{}`,
			wantName:  "POST /api/internal/task-runs/dispatch",
			wantRoute: "/api/internal/task-runs/dispatch",
		},
		{
			name:      "gateway openclaw",
			method:    http.MethodPost,
			path:      "/gateway/openclaw",
			body:      `{"jsonrpc":"2.0","id":"2","method":"bad.method","params":{}}`,
			wantName:  "POST /gateway/openclaw",
			wantRoute: "/gateway/openclaw",
			wantRPC:   "unknown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exporter.Reset()

			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, tc.path, bodyReader)
			req.Header.Set("Authorization", "Bearer secret-test-token")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Traceparent", traceparent)
			req.Header.Set("Tracestate", "congo=t61rcWkgMzE")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			spans := exporter.GetSpans()
			if len(spans) == 0 {
				t.Fatalf("expected server span for %s %s", tc.method, tc.path)
			}
			sp := spans[len(spans)-1]
			if sp.SpanContext.TraceID().String() != traceID {
				t.Fatalf("traceID = %s, want %s", sp.SpanContext.TraceID().String(), traceID)
			}
			if sp.Name != tc.wantName {
				t.Fatalf("span name = %q, want %q", sp.Name, tc.wantName)
			}
			if route, ok := spanAttrString(sp, "http.route"); !ok || route != tc.wantRoute {
				t.Fatalf("http.route = %q (ok=%v), want %q", route, ok, tc.wantRoute)
			}
			if strings.Contains(sp.Name, "raw-secret-session-id-999") || strings.Contains(sp.Name, "tenant-abc") || strings.Contains(sp.Name, "11111111-1111-1111-1111-111111111111") {
				t.Fatalf("span name leaked raw ID: %q", sp.Name)
			}
			if tc.wantRPC != "" {
				if rpcMethod, ok := spanAttrString(sp, "rpc.method"); !ok || rpcMethod != tc.wantRPC {
					t.Fatalf("rpc.method = %q (ok=%v), want %q", rpcMethod, ok, tc.wantRPC)
				}
			}
			for _, attr := range sp.Attributes {
				if strings.Contains(attr.Value.AsString(), "secret-test-token") {
					t.Fatalf("span attribute %s leaked bearer token", attr.Key)
				}
			}
		})
	}

	// Verify otelhttp server request duration metric is recorded.
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	foundDuration := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "http.server.request.duration" {
				foundDuration = true
			}
		}
	}
	if !foundDuration {
		t.Fatal("expected http.server.request.duration metric from otelhttp")
	}
}

func TestHandlerOutboundProxyPropagatesTraceparent(t *testing.T) {
	exporter, _ := setupTestTelemetry(t)

	var upstreamTraceparent string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamTraceparent = r.Header.Get("Traceparent")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	srv := newTelemetryTestServer(t)
	srv.accountsSessionAPIURL = upstream.URL
	srv.accountsSessionClient = newAccountsSessionProxyClient()

	const (
		traceID     = "4bf92f3577b34da6a3ce929d0e0e4736"
		parentSpan  = "00f067aa0ba902b7"
		traceparent = "00-" + traceID + "-" + parentSpan + "-01"
	)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/sess-1", nil)
	req.Header.Set("Authorization", "Bearer secret-test-token")
	req.Header.Set("Traceparent", traceparent)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(upstreamTraceparent, "00-"+traceID+"-") {
		t.Fatalf("expected outbound traceparent with traceID %s, got %q", traceID, upstreamTraceparent)
	}
	if upstreamTraceparent == traceparent {
		t.Fatalf("expected outbound traceparent to advance span ID, got unchanged %q", upstreamTraceparent)
	}
	if len(exporter.GetSpans()) < 2 {
		t.Fatalf("expected server + client spans, got %d", len(exporter.GetSpans()))
	}
}

func TestCredentialAuthServicePropagatesTraceparent(t *testing.T) {
	setupTestTelemetry(t)

	var gotTraceparent string
	introspection := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTraceparent = r.Header.Get("Traceparent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":true,"tenantId":"t1"}`))
	}))
	defer introspection.Close()

	srv := newTelemetryTestServer(t)
	srv.authService = service.NewCredentialTokenAuthService(introspection.URL, "svc-tok")

	const (
		traceID     = "11112222333344445555666677778888"
		parentSpan  = "1234567890abcdef"
		traceparent = "00-" + traceID + "-" + parentSpan + "-01"
	)

	req := httptest.NewRequest(http.MethodPost, "/acp/rpc", strings.NewReader(`{"jsonrpc":"2.0","id":"1","method":"health","params":{}}`))
	req.Header.Set("Authorization", "Bearer user-tok")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Traceparent", traceparent)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(gotTraceparent, "00-"+traceID+"-") {
		t.Fatalf("expected introspection traceparent with traceID %s, got %q", traceID, gotTraceparent)
	}
}

func TestRegisterStabilityMetricsExportsSnapshotFields(t *testing.T) {
	_, reader := setupTestTelemetry(t)

	unreg, err := RegisterStabilityMetrics()
	if err != nil {
		t.Fatalf("RegisterStabilityMetrics failed: %v", err)
	}
	defer func() { _ = unreg() }()

	before := bridgeStabilityMetricsSnapshot()
	metricGatewaySocketClosedInc()
	metricTaskGetUnconfirmedFallbackInc()
	metricTaskGetUnconfirmedFallbackInc()
	metricRunDeadlineInterruptInc()
	metricRunDeadlineInterruptInc()
	metricRunDeadlineInterruptInc()

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}

	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || len(sum.DataPoints) == 0 {
				continue
			}
			got[m.Name] = sum.DataPoints[0].Value
		}
	}

	want := map[string]int64{
		"xworkmate.bridge.gateway_socket_closed":        before["gatewaySocketClosed"].(int64) + 1,
		"xworkmate.bridge.task_get_unconfirmed_fallback": before["taskGetUnconfirmedFallback"].(int64) + 2,
		"xworkmate.bridge.run_deadline_interrupt":       before["runDeadlineInterrupt"].(int64) + 3,
	}
	for name, wantVal := range want {
		if got[name] != wantVal {
			t.Fatalf("metric %s = %d, want %d (all=%v)", name, got[name], wantVal, got)
		}
	}
}

func TestWebSocketUpgradePreservesHijackerWithTelemetry(t *testing.T) {
	exporter, _ := setupTestTelemetry(t)
	srv := newTelemetryTestServer(t)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	const (
		traceID     = "abcdef0123456789abcdef0123456789"
		parentSpan  = "0123456789abcdef"
		traceparent = "00-" + traceID + "-" + parentSpan + "-01"
	)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/acp"
	headers := http.Header{
		"Authorization": []string{"Bearer secret-test-token"},
		"Origin":        []string{"https://xworkmate.svc.plus"},
		"Traceparent":   []string{traceparent},
	}
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, headers)
	if err != nil {
		t.Fatalf("websocket dial failed: %v (resp=%v)", err, resp)
	}
	if err := conn.WriteJSON(map[string]any{"jsonrpc": "2.0", "id": "ws-1", "method": "health", "params": map[string]any{}}); err != nil {
		_ = conn.Close()
		t.Fatalf("ws write failed: %v", err)
	}
	var msg map[string]any
	if err := conn.ReadJSON(&msg); err != nil {
		_ = conn.Close()
		t.Fatalf("ws read failed: %v", err)
	}
	_ = conn.Close()

	res, _ := msg["result"].(map[string]any)
	if res["status"] != "ok" {
		t.Fatalf("expected health status ok over WS, got %v", msg)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, sp := range exporter.GetSpans() {
			if sp.Name == "GET /acp" && sp.SpanContext.TraceID().String() == traceID {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected GET /acp span with traceID %s, got %+v", traceID, exporter.GetSpans())
}

func TestSSEFlushingPreservedWithTelemetry(t *testing.T) {
	exporter, _ := setupTestTelemetry(t)
	srv := newTelemetryTestServer(t)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "sse-1",
		"method":  "health",
		"params":  map[string]any{},
	})
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/acp/rpc", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer secret-test-token")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Traceparent", "00-22223333444455556666777788889999-aaaabbbbccccdddd-01")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream content-type, got %q", ct)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read SSE body: %v", err)
	}
	if !strings.Contains(string(data), "data: [DONE]") || !strings.Contains(string(data), `"status":"ok"`) {
		t.Fatalf("unexpected SSE body: %q", string(data))
	}

	// Explicitly assert that otelhttp preserves http.Flusher on wrapped ResponseWriters.
	var hasFlusher bool
	probe := otelhttp.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasFlusher = w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
	}), "probe")
	probe.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/acp/rpc", nil))
	if !hasFlusher {
		t.Fatal("expected otelhttp to preserve http.Flusher")
	}

	found := false
	for _, sp := range exporter.GetSpans() {
		if sp.Name == "POST /acp/rpc" && sp.SpanContext.TraceID().String() == "22223333444455556666777788889999" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected POST /acp/rpc span, got %+v", exporter.GetSpans())
	}
}
