//go:build !no_apm

package shared

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

func TestNewHTTPClientInjectsTraceContextAndBaggage(t *testing.T) {
	prevProp := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	t.Cleanup(func() { otel.SetTextMapPropagator(prevProp) })

	var gotTraceparent, gotTracestate, gotBaggage string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTraceparent = r.Header.Get("Traceparent")
		gotTracestate = r.Header.Get("Tracestate")
		gotBaggage = r.Header.Get("Baggage")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	const (
		traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
		spanID  = "00f067aa0ba902b7"
	)
	tid, _ := trace.TraceIDFromHex(traceID)
	sid, _ := trace.SpanIDFromHex(spanID)
	ts, _ := trace.ParseTraceState("foo=bar")
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: trace.FlagsSampled,
		TraceState: ts,
	})
	member, _ := baggage.NewMember("tier", "test")
	bag, _ := baggage.New(member)
	ctx := trace.ContextWithSpanContext(baggage.ContextWithBaggage(context.Background(), bag), sc)

	client := NewHTTPClient(5 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	_ = resp.Body.Close()

	if !strings.HasPrefix(gotTraceparent, "00-"+traceID+"-") {
		t.Fatalf("expected outbound traceparent with traceID %s, got %q", traceID, gotTraceparent)
	}
	if gotTracestate != "foo=bar" {
		t.Fatalf("expected outbound tracestate foo=bar, got %q", gotTracestate)
	}
	if gotBaggage != "tier=test" {
		t.Fatalf("expected outbound baggage tier=test, got %q", gotBaggage)
	}
}
