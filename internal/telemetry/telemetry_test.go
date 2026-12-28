//go:build !no_apm

package telemetry

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func clearOTelEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"OTEL_SDK_DISABLED",
		"OTEL_SERVICE_NAME",
		"OTEL_RESOURCE_ATTRIBUTES",
		"OTEL_EXPORTER_OTLP_PROTOCOL",
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_HEADERS",
		"OTEL_EXPORTER_OTLP_INSECURE",
		"OTEL_TRACES_SAMPLER",
		"OTEL_TRACES_SAMPLER_ARG",
		"OTEL_METRIC_EXPORT_INTERVAL",
		"OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE",
	} {
		t.Setenv(key, "")
	}
}

func resetGlobalOTel(t *testing.T) {
	t.Helper()
	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	prevProp := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
		otel.SetTextMapPropagator(prevProp)
	})
}

func TestSetupDefaultOffNoopAndPropagatorAlwaysActive(t *testing.T) {
	clearOTelEnv(t)
	resetGlobalOTel(t)

	shutdown, err := Setup(context.Background())
	if err != nil {
		t.Fatalf("Setup returned unexpected error: %v", err)
	}
	defer func() { _ = shutdown(context.Background()) }()

	// No-op providers installed.
	if _, ok := otel.GetTracerProvider().(tracenoop.TracerProvider); !ok {
		t.Fatalf("expected noop TracerProvider, got %T", otel.GetTracerProvider())
	}
	if _, ok := otel.GetMeterProvider().(metricnoop.MeterProvider); !ok {
		t.Fatalf("expected noop MeterProvider, got %T", otel.GetMeterProvider())
	}

	// Propagator still extracts and injects W3C TraceContext + Baggage.
	const (
		traceID     = "4bf92f3577b34da6a3ce929d0e0e4736"
		spanID      = "00f067aa0ba902b7"
		traceparent = "00-" + traceID + "-" + spanID + "-01"
		tracestate  = "vendor=value"
	)
	in := propagation.MapCarrier{
		"traceparent": traceparent,
		"tracestate":  tracestate,
		"baggage":     "env=test",
	}
	ctx := otel.GetTextMapPropagator().Extract(context.Background(), in)
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() || sc.TraceID().String() != traceID {
		t.Fatalf("expected extracted traceID %s, got %s (valid=%v)", traceID, sc.TraceID().String(), sc.IsValid())
	}
	if got := sc.TraceState().Get("vendor"); got != "value" {
		t.Fatalf("expected tracestate vendor=value, got %q", got)
	}
	if got := baggage.FromContext(ctx).Member("env").Value(); got != "test" {
		t.Fatalf("expected baggage env=test, got %q", got)
	}

	out := propagation.MapCarrier{}
	otel.GetTextMapPropagator().Inject(ctx, out)
	if out.Get("traceparent") != traceparent {
		t.Fatalf("expected injected traceparent %q, got %q", traceparent, out.Get("traceparent"))
	}
	if out.Get("tracestate") != tracestate {
		t.Fatalf("expected injected tracestate %q, got %q", tracestate, out.Get("tracestate"))
	}
	if out.Get("baggage") != "env=test" {
		t.Fatalf("expected injected baggage env=test, got %q", out.Get("baggage"))
	}
}

func TestSetupSDKDisabledInstallsNoop(t *testing.T) {
	clearOTelEnv(t)
	resetGlobalOTel(t)

	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("OTEL_SDK_DISABLED", "true")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", srv.URL)

	shutdown, err := Setup(context.Background())
	if err != nil {
		t.Fatalf("Setup returned unexpected error: %v", err)
	}
	_, span := otel.Tracer("test").Start(context.Background(), "ignored")
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	if hit {
		t.Fatal("expected no network requests when OTEL_SDK_DISABLED=true")
	}
	if _, ok := otel.GetTracerProvider().(tracenoop.TracerProvider); !ok {
		t.Fatalf("expected noop TracerProvider, got %T", otel.GetTracerProvider())
	}
}

func TestSetupValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "unsupported protocol",
			env: map[string]string{
				"OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
			},
		},
		{
			name: "unsupported sampler",
			env: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318",
				"OTEL_TRACES_SAMPLER":         "bogus_sampler",
			},
		},
		{
			name: "invalid sampler ratio",
			env: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318",
				"OTEL_TRACES_SAMPLER":         "traceidratio",
				"OTEL_TRACES_SAMPLER_ARG":     "1.5",
			},
		},
		{
			name: "unsupported temporality preference",
			env: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT":                       "http://127.0.0.1:4318",
				"OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE": "lowmemory",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearOTelEnv(t)
			resetGlobalOTel(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := Setup(context.Background())
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestSetupHTTPProtobufExportsTracesAndMetrics(t *testing.T) {
	clearOTelEnv(t)
	resetGlobalOTel(t)

	var (
		mu             sync.Mutex
		traceReqs      []*coltracepb.ExportTraceServiceRequest
		metricReqs     []*colmetricspb.ExportMetricsServiceRequest
		traceAuthSeen  string
		metricAuthSeen string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/traces":
			var req coltracepb.ExportTraceServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			traceAuthSeen = r.Header.Get("X-Test-Header")
			traceReqs = append(traceReqs, &req)
			resp, _ := proto.Marshal(&coltracepb.ExportTraceServiceResponse{})
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(resp)
		case "/v1/metrics":
			var req colmetricspb.ExportMetricsServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			metricAuthSeen = r.Header.Get("X-Test-Header")
			metricReqs = append(metricReqs, &req)
			resp, _ := proto.Marshal(&colmetricspb.ExportMetricsServiceResponse{})
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", srv.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-test-header=ok-val")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=test")

	shutdown, err := Setup(context.Background())
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	_, span := otel.Tracer("telemetry-test").Start(context.Background(), "http-export-span")
	span.End()

	counter, err := otel.Meter("telemetry-test").Int64Counter("test.http.counter")
	if err != nil {
		t.Fatalf("create counter failed: %v", err)
	}
	counter.Add(context.Background(), 3)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(shutdownCtx); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if traceAuthSeen != "ok-val" || metricAuthSeen != "ok-val" {
		t.Fatalf("expected OTLP header forwarded, trace=%q metric=%q", traceAuthSeen, metricAuthSeen)
	}
	if !hasSpan(traceReqs, "http-export-span", DefaultServiceName, "test") {
		t.Fatalf("expected exported span %q with service.name=%s deployment.environment=test", "http-export-span", DefaultServiceName)
	}
	if !hasMetric(metricReqs, "test.http.counter", DefaultServiceName) {
		t.Fatalf("expected exported metric %q with service.name=%s", "test.http.counter", DefaultServiceName)
	}
}

type mockTraceServer struct {
	coltracepb.UnimplementedTraceServiceServer
	mu      sync.Mutex
	reqs    []*coltracepb.ExportTraceServiceRequest
	headers []string
}

func (m *mockTraceServer) Export(ctx context.Context, req *coltracepb.ExportTraceServiceRequest) (*coltracepb.ExportTraceServiceResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reqs = append(m.reqs, req)
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		m.headers = append(m.headers, md.Get("x-grpc-test")...)
	}
	return &coltracepb.ExportTraceServiceResponse{}, nil
}

type mockMetricsServer struct {
	colmetricspb.UnimplementedMetricsServiceServer
	mu      sync.Mutex
	reqs    []*colmetricspb.ExportMetricsServiceRequest
	headers []string
}

func (m *mockMetricsServer) Export(ctx context.Context, req *colmetricspb.ExportMetricsServiceRequest) (*colmetricspb.ExportMetricsServiceResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reqs = append(m.reqs, req)
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		m.headers = append(m.headers, md.Get("x-grpc-test")...)
	}
	return &colmetricspb.ExportMetricsServiceResponse{}, nil
}

func TestSetupGRPCExportsTracesAndMetrics(t *testing.T) {
	clearOTelEnv(t)
	resetGlobalOTel(t)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcServer := grpc.NewServer()
	traceSrv := &mockTraceServer{}
	metricSrv := &mockMetricsServer{}
	coltracepb.RegisterTraceServiceServer(grpcServer, traceSrv)
	colmetricspb.RegisterMetricsServiceServer(grpcServer, metricSrv)
	go func() {
		_ = grpcServer.Serve(lis)
	}()
	defer grpcServer.Stop()

	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+lis.Addr().String())
	t.Setenv("OTEL_SERVICE_NAME", "custom-bridge-svc")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "x-grpc-test=grpc-ok")

	shutdown, err := Setup(context.Background())
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	_, span := otel.Tracer("telemetry-test").Start(context.Background(), "grpc-export-span")
	span.End()

	counter, err := otel.Meter("telemetry-test").Int64Counter("test.grpc.counter")
	if err != nil {
		t.Fatalf("create counter failed: %v", err)
	}
	counter.Add(context.Background(), 5)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(shutdownCtx); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}

	traceSrv.mu.Lock()
	defer traceSrv.mu.Unlock()
	metricSrv.mu.Lock()
	defer metricSrv.mu.Unlock()

	if len(traceSrv.headers) == 0 || traceSrv.headers[0] != "grpc-ok" {
		t.Fatalf("expected gRPC trace metadata grpc-ok, got %v", traceSrv.headers)
	}
	if len(metricSrv.headers) == 0 || metricSrv.headers[0] != "grpc-ok" {
		t.Fatalf("expected gRPC metric metadata grpc-ok, got %v", metricSrv.headers)
	}
	if !hasSpan(traceSrv.reqs, "grpc-export-span", "custom-bridge-svc", "") {
		t.Fatalf("expected exported gRPC span %q with service.name=custom-bridge-svc", "grpc-export-span")
	}
	if !hasMetric(metricSrv.reqs, "test.grpc.counter", "custom-bridge-svc") {
		t.Fatalf("expected exported gRPC metric %q with service.name=custom-bridge-svc", "test.grpc.counter")
	}
}

func TestSetupPerSignalEndpointOnlyEnablesThatSignal(t *testing.T) {
	clearOTelEnv(t)
	resetGlobalOTel(t)

	var (
		mu        sync.Mutex
		traceHits int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		traceHits++
		mu.Unlock()
		resp, _ := proto.Marshal(&coltracepb.ExportTraceServiceResponse{})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", srv.URL+"/v1/traces")

	shutdown, err := Setup(context.Background())
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	if _, ok := otel.GetMeterProvider().(metricnoop.MeterProvider); !ok {
		t.Fatalf("expected noop MeterProvider when only traces endpoint set, got %T", otel.GetMeterProvider())
	}
	_, span := otel.Tracer("test").Start(context.Background(), "traces-only")
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if traceHits == 0 {
		t.Fatal("expected trace export hit")
	}
}

func hasSpan(reqs []*coltracepb.ExportTraceServiceRequest, wantName, wantService, wantEnv string) bool {
	for _, req := range reqs {
		for _, rs := range req.GetResourceSpans() {
			svc := resourceAttr(rs.GetResource().GetAttributes(), "service.name")
			env := resourceAttr(rs.GetResource().GetAttributes(), "deployment.environment")
			if wantService != "" && svc != wantService {
				continue
			}
			if wantEnv != "" && env != wantEnv {
				continue
			}
			for _, ss := range rs.GetScopeSpans() {
				for _, sp := range ss.GetSpans() {
					if sp.GetName() == wantName {
						return true
					}
				}
			}
		}
	}
	return false
}

func hasMetric(reqs []*colmetricspb.ExportMetricsServiceRequest, wantName, wantService string) bool {
	for _, req := range reqs {
		for _, rm := range req.GetResourceMetrics() {
			svc := resourceAttr(rm.GetResource().GetAttributes(), "service.name")
			if wantService != "" && svc != wantService {
				continue
			}
			for _, sm := range rm.GetScopeMetrics() {
				for _, m := range sm.GetMetrics() {
					if m.GetName() == wantName {
						return true
					}
				}
			}
		}
	}
	return false
}

func TestSetupSamplerAlwaysOffDropsSpans(t *testing.T) {
	clearOTelEnv(t)
	resetGlobalOTel(t)

	var (
		mu        sync.Mutex
		traceHits int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		traceHits++
		mu.Unlock()
		resp, _ := proto.Marshal(&coltracepb.ExportTraceServiceResponse{})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", srv.URL+"/v1/traces")
	t.Setenv("OTEL_TRACES_SAMPLER", "always_off")

	shutdown, err := Setup(context.Background())
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	_, span := otel.Tracer("test").Start(context.Background(), "dropped-span")
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if traceHits != 0 {
		t.Fatalf("expected 0 trace export hits with always_off sampler, got %d", traceHits)
	}
}

func TestSetupHTTPProtobufDeltaTemporalityPreference(t *testing.T) {
	clearOTelEnv(t)
	resetGlobalOTel(t)

	var (
		mu         sync.Mutex
		metricReqs []*colmetricspb.ExportMetricsServiceRequest
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/v1/metrics" {
			var req colmetricspb.ExportMetricsServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			metricReqs = append(metricReqs, &req)
			mu.Unlock()
			resp, _ := proto.Marshal(&colmetricspb.ExportMetricsServiceResponse{})
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(resp)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", srv.URL+"/v1/metrics")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "delta")

	shutdown, err := Setup(context.Background())
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	counter, err := otel.Meter("telemetry-test").Int64Counter("test.delta.counter")
	if err != nil {
		t.Fatalf("create counter failed: %v", err)
	}
	counter.Add(context.Background(), 2)

	hist, err := otel.Meter("telemetry-test").Float64Histogram("test.delta.hist")
	if err != nil {
		t.Fatalf("create histogram failed: %v", err)
	}
	hist.Record(context.Background(), 12.5)

	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	foundCounterDelta := false
	foundHistDelta := false
	for _, req := range metricReqs {
		for _, rm := range req.GetResourceMetrics() {
			for _, sm := range rm.GetScopeMetrics() {
				for _, m := range sm.GetMetrics() {
					if m.GetName() == "test.delta.counter" && m.GetSum().GetAggregationTemporality() == metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_DELTA {
						foundCounterDelta = true
					}
					if m.GetName() == "test.delta.hist" && m.GetHistogram().GetAggregationTemporality() == metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_DELTA {
						foundHistDelta = true
					}
				}
			}
		}
	}
	if !foundCounterDelta || !foundHistDelta {
		t.Fatalf("expected DELTA temporality for counter=%v and histogram=%v", foundCounterDelta, foundHistDelta)
	}
}

func resourceAttr(attrs []*commonpb.KeyValue, key string) string {
	for _, kv := range attrs {
		if kv.GetKey() == key {
			return kv.GetValue().GetStringValue()
		}
	}
	return ""
}
