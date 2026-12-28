package acp

import (
	"sync/atomic"

	"xworkmate-bridge/internal/telemetry"
)

// 关键稳定性指标（T12，docs/cases/06 §5）。
//
// 仅记录计数，不记录任何令牌、正文或 PII。
var bridgeStabilityMetrics struct {
	gatewaySocketClosed        atomic.Int64
	taskGetUnconfirmedFallback atomic.Int64
	runDeadlineInterrupt       atomic.Int64
}

func metricGatewaySocketClosedInc() {
	bridgeStabilityMetrics.gatewaySocketClosed.Add(1)
}

func metricTaskGetUnconfirmedFallbackInc() {
	bridgeStabilityMetrics.taskGetUnconfirmedFallback.Add(1)
}

func metricRunDeadlineInterruptInc() {
	bridgeStabilityMetrics.runDeadlineInterrupt.Add(1)
}

func bridgeStabilityMetricsSnapshot() map[string]any {
	return map[string]any{
		"gatewaySocketClosed":        bridgeStabilityMetrics.gatewaySocketClosed.Load(),
		"taskGetUnconfirmedFallback": bridgeStabilityMetrics.taskGetUnconfirmedFallback.Load(),
		"runDeadlineInterrupt":       bridgeStabilityMetrics.runDeadlineInterrupt.Load(),
	}
}

func stabilitySnapshotStruct() telemetry.StabilitySnapshot {
	return telemetry.StabilitySnapshot{
		GatewaySocketClosed:        bridgeStabilityMetrics.gatewaySocketClosed.Load(),
		TaskGetUnconfirmedFallback: bridgeStabilityMetrics.taskGetUnconfirmedFallback.Load(),
		RunDeadlineInterrupt:       bridgeStabilityMetrics.runDeadlineInterrupt.Load(),
	}
}

// RegisterStabilityMetrics exports the fields of bridgeStabilityMetricsSnapshot
// as OpenTelemetry observable counters (no-op when built with -tags no_apm).
func RegisterStabilityMetrics() (func() error, error) {
	return telemetry.RegisterStabilityMetrics(stabilitySnapshotStruct)
}
