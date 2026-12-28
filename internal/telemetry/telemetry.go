//go:build !no_apm

package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

const (
	// DefaultServiceName is used when neither OTEL_SERVICE_NAME nor service.name
	// in OTEL_RESOURCE_ATTRIBUTES is configured.
	DefaultServiceName = "xworkmate-cloud"

	protocolGRPC         = "grpc"
	protocolHTTPProtobuf = "http/protobuf"
)

// StabilitySnapshot holds a point-in-time copy of bridge stability counters.
type StabilitySnapshot struct {
	GatewaySocketClosed        int64
	TaskGetUnconfirmedFallback int64
	RunDeadlineInterrupt       int64
}

type config struct {
	sdkDisabled           bool
	protocol              string
	tracesEnabled         bool
	metricsEnabled        bool
	samplerName           string
	samplerArg            string
	temporalityPreference string
}

// GlobalPropagator delegates to the current global OpenTelemetry
// TextMapPropagator on every call so otelhttp handlers and transports do not
// freeze the default no-op propagator if constructed before Setup runs.
type GlobalPropagator struct{}

// Inject injects cross-cutting concerns from ctx into carrier.
func (GlobalPropagator) Inject(ctx context.Context, carrier propagation.TextMapCarrier) {
	otel.GetTextMapPropagator().Inject(ctx, carrier)
}

// Extract reads cross-cutting concerns from carrier into ctx.
func (GlobalPropagator) Extract(ctx context.Context, carrier propagation.TextMapCarrier) context.Context {
	return otel.GetTextMapPropagator().Extract(ctx, carrier)
}

// Fields returns the keys whose values are set by Inject.
func (GlobalPropagator) Fields() []string {
	return otel.GetTextMapPropagator().Fields()
}

// WrapHTTPHandler wraps an http.Handler with otelhttp using low-cardinality
// span names produced by routeFn while preserving http.Hijacker and http.Flusher.
func WrapHTTPHandler(handler http.Handler, operation string, routeFn func(*http.Request) string) http.Handler {
	opts := []otelhttp.Option{
		otelhttp.WithPropagators(GlobalPropagator{}),
	}
	if routeFn != nil {
		opts = append(opts, otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			return normalizedHTTPMethod(r.Method) + " " + routeFn(r)
		}))
	}
	return otelhttp.NewHandler(handler, operation, opts...)
}

// WrapHTTPTransport wraps an http.RoundTripper with otelhttp to propagate W3C
// trace context on outbound requests.
func WrapHTTPTransport(base http.RoundTripper) http.RoundTripper {
	return otelhttp.NewTransport(base, otelhttp.WithPropagators(GlobalPropagator{}))
}

// RecordHTTPRoute attaches a low-cardinality http.route attribute to the active
// server span and otelhttp metric labeler.
func RecordHTTPRoute(ctx context.Context, route string) {
	if span := trace.SpanFromContext(ctx); span.SpanContext().IsValid() {
		span.SetAttributes(semconv.HTTPRoute(route))
	}
	if labeler, ok := otelhttp.LabelerFromContext(ctx); ok {
		labeler.Add(semconv.HTTPRoute(route))
	}
}

// RecordRPCMethod attaches a safe allowlisted rpc.method attribute to the active span.
func RecordRPCMethod(ctx context.Context, method string) {
	if span := trace.SpanFromContext(ctx); span.SpanContext().IsValid() {
		span.SetAttributes(attribute.String("rpc.method", method))
	}
}

// RegisterStabilityMetrics exports the fields of StabilitySnapshot as
// OpenTelemetry observable counters on the global meter provider.
func RegisterStabilityMetrics(snapshotFn func() StabilitySnapshot) (func() error, error) {
	return RegisterStabilityMetricsOnMeter(otel.Meter("xworkmate-bridge/acp"), snapshotFn)
}

// RegisterStabilityMetricsOnMeter registers stability observable counters on meter.
func RegisterStabilityMetricsOnMeter(meter metric.Meter, snapshotFn func() StabilitySnapshot) (func() error, error) {
	if meter == nil {
		return nil, fmt.Errorf("telemetry meter is required")
	}
	if snapshotFn == nil {
		return nil, fmt.Errorf("stability snapshot function is required")
	}
	gatewaySocketClosed, err := meter.Int64ObservableCounter(
		"xworkmate.bridge.gateway_socket_closed",
		metric.WithDescription("Cumulative count of OPENCLAW_GATEWAY_SOCKET_CLOSED errors."),
		metric.WithUnit("{event}"),
	)
	if err != nil {
		return nil, fmt.Errorf("register gateway_socket_closed metric: %w", err)
	}
	taskGetUnconfirmedFallback, err := meter.Int64ObservableCounter(
		"xworkmate.bridge.task_get_unconfirmed_fallback",
		metric.WithDescription("Cumulative count of tasks.get fallbacks to the persistent run store."),
		metric.WithUnit("{event}"),
	)
	if err != nil {
		return nil, fmt.Errorf("register task_get_unconfirmed_fallback metric: %w", err)
	}
	runDeadlineInterrupt, err := meter.Int64ObservableCounter(
		"xworkmate.bridge.run_deadline_interrupt",
		metric.WithDescription("Cumulative count of runs marked interrupted after exceeding DeadlineAt unconfirmed."),
		metric.WithUnit("{event}"),
	)
	if err != nil {
		return nil, fmt.Errorf("register run_deadline_interrupt metric: %w", err)
	}
	reg, err := meter.RegisterCallback(
		func(_ context.Context, observer metric.Observer) error {
			snapshot := snapshotFn()
			observer.ObserveInt64(gatewaySocketClosed, snapshot.GatewaySocketClosed)
			observer.ObserveInt64(taskGetUnconfirmedFallback, snapshot.TaskGetUnconfirmedFallback)
			observer.ObserveInt64(runDeadlineInterrupt, snapshot.RunDeadlineInterrupt)
			return nil
		},
		gatewaySocketClosed,
		taskGetUnconfirmedFallback,
		runDeadlineInterrupt,
	)
	if err != nil {
		return nil, fmt.Errorf("register stability metrics callback: %w", err)
	}
	return reg.Unregister, nil
}

func normalizedHTTPMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodConnect,
		http.MethodOptions, http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}

// Setup configures global OpenTelemetry propagation, tracing, and metrics from
// standard OTEL_* environment variables.
//
// It is default-OFF: when no OTLP endpoint variable is set (or when
// OTEL_SDK_DISABLED=true), no exporter is constructed and no network dialing
// occurs; global no-op TracerProvider and MeterProvider are installed.
// W3C TraceContext + Baggage propagation is always registered so traceparent,
// tracestate, and baggage continue to flow even when export is disabled.
func Setup(ctx context.Context) (func(context.Context) error, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	// Always register W3C TraceContext + Baggage propagation even when export is off.
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	cfg, err := readConfigFromEnv()
	if err != nil {
		return noopShutdown, err
	}

	if cfg.sdkDisabled || (!cfg.tracesEnabled && !cfg.metricsEnabled) {
		otel.SetTracerProvider(tracenoop.NewTracerProvider())
		otel.SetMeterProvider(metricnoop.NewMeterProvider())
		return noopShutdown, nil
	}

	sampler, err := buildSampler(cfg.samplerName, cfg.samplerArg)
	if err != nil {
		return noopShutdown, err
	}

	res, err := buildResource(ctx)
	if err != nil {
		return noopShutdown, err
	}

	var shutdowns []func(context.Context) error
	cleanup := func(c context.Context) error {
		var errs []error
		for i := len(shutdowns) - 1; i >= 0; i-- {
			if sErr := shutdowns[i](c); sErr != nil {
				errs = append(errs, sErr)
			}
		}
		return errors.Join(errs...)
	}

	if cfg.tracesEnabled {
		exp, err := newTraceExporter(ctx, cfg.protocol)
		if err != nil {
			return noopShutdown, fmt.Errorf("create OTLP trace exporter (%s): %w", cfg.protocol, err)
		}
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithBatcher(exp),
			sdktrace.WithResource(res),
			sdktrace.WithSampler(sampler),
		)
		otel.SetTracerProvider(tp)
		shutdowns = append(shutdowns, tp.Shutdown)
	} else {
		otel.SetTracerProvider(tracenoop.NewTracerProvider())
	}

	if cfg.metricsEnabled {
		exp, err := newMetricExporter(ctx, cfg.protocol, cfg.temporalityPreference)
		if err != nil {
			_ = cleanup(ctx)
			otel.SetTracerProvider(tracenoop.NewTracerProvider())
			return noopShutdown, fmt.Errorf("create OTLP metric exporter (%s): %w", cfg.protocol, err)
		}
		mp := sdkmetric.NewMeterProvider(
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp)),
			sdkmetric.WithResource(res),
		)
		otel.SetMeterProvider(mp)
		shutdowns = append(shutdowns, mp.Shutdown)
	} else {
		otel.SetMeterProvider(metricnoop.NewMeterProvider())
	}

	return cleanup, nil
}

func noopShutdown(context.Context) error {
	return nil
}

func readConfigFromEnv() (config, error) {
	disabled := strings.EqualFold(strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED")), "true")
	genericEndpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	tracesEndpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
	metricsEndpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"))

	protocol := strings.ToLower(strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_PROTOCOL")))
	if protocol == "" {
		protocol = protocolHTTPProtobuf
	}
	switch protocol {
	case protocolGRPC, protocolHTTPProtobuf:
	default:
		return config{}, fmt.Errorf("unsupported OTEL_EXPORTER_OTLP_PROTOCOL %q: expected %q or %q", protocol, protocolHTTPProtobuf, protocolGRPC)
	}

	samplerName := strings.ToLower(strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER")))
	if samplerName == "" {
		samplerName = "parentbased_always_on"
	}

	temporality := strings.ToLower(strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE")))
	if temporality == "" {
		temporality = "cumulative"
	}
	switch temporality {
	case "cumulative", "delta":
	default:
		return config{}, fmt.Errorf("unsupported OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE %q: expected %q or %q", temporality, "cumulative", "delta")
	}

	return config{
		sdkDisabled:           disabled,
		protocol:              protocol,
		tracesEnabled:         genericEndpoint != "" || tracesEndpoint != "",
		metricsEnabled:        genericEndpoint != "" || metricsEndpoint != "",
		samplerName:           samplerName,
		samplerArg:            strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER_ARG")),
		temporalityPreference: temporality,
	}, nil
}

func buildResource(ctx context.Context) (*resource.Resource, error) {
	base := resource.NewSchemaless(semconv.ServiceName(DefaultServiceName))
	envRes, err := resource.New(
		ctx,
		resource.WithFromEnv(),
		resource.WithProcessRuntimeName(),
		resource.WithProcessRuntimeVersion(),
	)
	if err != nil {
		return nil, fmt.Errorf("build OpenTelemetry resource: %w", err)
	}
	merged, err := resource.Merge(base, envRes)
	if err != nil {
		return nil, fmt.Errorf("merge OpenTelemetry resource: %w", err)
	}
	return merged, nil
}

func buildSampler(name, arg string) (sdktrace.Sampler, error) {
	switch name {
	case "always_on":
		return sdktrace.AlwaysSample(), nil
	case "always_off":
		return sdktrace.NeverSample(), nil
	case "parentbased_always_on":
		return sdktrace.ParentBased(sdktrace.AlwaysSample()), nil
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample()), nil
	case "traceidratio":
		ratio, err := parseSamplerRatio(arg)
		if err != nil {
			return nil, err
		}
		return sdktrace.TraceIDRatioBased(ratio), nil
	case "parentbased_traceidratio":
		ratio, err := parseSamplerRatio(arg)
		if err != nil {
			return nil, err
		}
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio)), nil
	default:
		return nil, fmt.Errorf("unsupported OTEL_TRACES_SAMPLER %q", name)
	}
}

func parseSamplerRatio(raw string) (float64, error) {
	if raw == "" {
		return 1.0, nil
	}
	ratio, err := strconv.ParseFloat(raw, 64)
	if err != nil || ratio < 0 || ratio > 1 {
		return 0, fmt.Errorf("invalid OTEL_TRACES_SAMPLER_ARG %q: expected number in [0.0, 1.0]", raw)
	}
	return ratio, nil
}

func newTraceExporter(ctx context.Context, protocol string) (*otlptrace.Exporter, error) {
	switch protocol {
	case protocolGRPC:
		return otlptracegrpc.New(ctx)
	case protocolHTTPProtobuf:
		return otlptracehttp.New(ctx)
	default:
		return nil, fmt.Errorf("unsupported protocol %q", protocol)
	}
}

func deltaTemporalitySelector(kind sdkmetric.InstrumentKind) metricdata.Temporality {
	switch kind {
	case sdkmetric.InstrumentKindCounter,
		sdkmetric.InstrumentKindObservableCounter,
		sdkmetric.InstrumentKindHistogram:
		return metricdata.DeltaTemporality
	default:
		return metricdata.CumulativeTemporality
	}
}

func newMetricExporter(ctx context.Context, protocol, temporalityPreference string) (sdkmetric.Exporter, error) {
	switch protocol {
	case protocolGRPC:
		var opts []otlpmetricgrpc.Option
		if temporalityPreference == "delta" {
			opts = append(opts, otlpmetricgrpc.WithTemporalitySelector(deltaTemporalitySelector))
		}
		return otlpmetricgrpc.New(ctx, opts...)
	case protocolHTTPProtobuf:
		var opts []otlpmetrichttp.Option
		if temporalityPreference == "delta" {
			opts = append(opts, otlpmetrichttp.WithTemporalitySelector(deltaTemporalitySelector))
		}
		return otlpmetrichttp.New(ctx, opts...)
	default:
		return nil, fmt.Errorf("unsupported protocol %q", protocol)
	}
}
