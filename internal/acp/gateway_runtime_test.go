package acp

import (
	"testing"

	"xworkmate-bridge/internal/gatewayruntime"
)

func TestConfigureProductionOpenClawGatewayRuntimeUsesLongHandshakeWindows(
	t *testing.T,
) {
	t.Parallel()

	manager := gatewayruntime.NewManager()

	configureProductionOpenClawGatewayRuntime(manager)

	if got := manager.ConnectTimeout; got != productionOpenClawGatewayConnectTimeout {
		t.Fatalf("ConnectTimeout = %s, want %s", got, productionOpenClawGatewayConnectTimeout)
	}
	if got := manager.ChallengeTimeout; got != productionOpenClawGatewayChallengeTimeout {
		t.Fatalf("ChallengeTimeout = %s, want %s", got, productionOpenClawGatewayChallengeTimeout)
	}
}

func TestResolveGatewayReportedRemoteAddressReturnsEmptyWithoutConfiguredURL(t *testing.T) {
	t.Setenv("GATEWAY_RPC_URL", "")

	server := NewServer()

	got := resolveGatewayReportedRemoteAddress(server, gatewayruntime.ConnectRequest{
		Mode: "openclaw",
		Endpoint: gatewayruntime.Endpoint{
			Host: "xworkmate-bridge.svc.plus",
			Port: 443,
			TLS:  true,
		},
	})

	if got != "" {
		t.Fatalf("resolveGatewayReportedRemoteAddress() = %q, want empty when GATEWAY_RPC_URL unset", got)
	}
}

func TestResolveGatewayReportedRemoteAddressUsesConfiguredGatewayURL(t *testing.T) {
	t.Setenv("GATEWAY_RPC_URL", "wss://gateway.example.internal/ws")

	server := NewServer()

	got := resolveGatewayReportedRemoteAddress(server, gatewayruntime.ConnectRequest{
		Mode: "openclaw",
	})

	const want = "gateway.example.internal:443"
	if got != want {
		t.Fatalf("resolveGatewayReportedRemoteAddress() = %q, want %q", got, want)
	}
}
