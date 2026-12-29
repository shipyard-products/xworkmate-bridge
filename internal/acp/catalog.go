package acp

import (
	"sync"
)

type CapabilityCatalog struct {
	mu sync.RWMutex

	ProviderCatalog           []any `json:"providerCatalog"`
	GatewayProviders          []any `json:"gatewayProviders"`
	AvailableExecutionTargets []any `json:"availableExecutionTargets"`
	ProviderProbeSummary      []any `json:"providerProbeSummary"`
}

func (c *CapabilityCatalog) Get() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()

	syncCap := map[string]any{
		"enabled": true,
		"methods": append([]string(nil), syncRPCMethods...),
	}
	envSyncCap := map[string]any{
		"enabled": true,
		"methods": append([]string(nil), envRPCMethods...),
	}
	vaultCap := map[string]any{
		"enabled": isVaultUserKVEnabled(),
		"methods": append([]string(nil), vaultRPCMethods...),
	}
	result := map[string]any{
		"singleAgent":               true,
		"multiAgent":                false,
		"sync":                      syncCap,
		"envSync":                   envSyncCap,
		"vaultUserKV":               vaultCap,
		"providerCatalog":           append([]any(nil), c.ProviderCatalog...),
		"gatewayProviders":          append([]any(nil), c.GatewayProviders...),
		"availableExecutionTargets": append([]any(nil), c.AvailableExecutionTargets...),
		"providerProbeSummary":      append([]any(nil), c.ProviderProbeSummary...),
	}
	result["capabilities"] = map[string]any{
		"single_agent":              true,
		"multi_agent":               false,
		"sync":                      syncCap,
		"envSync":                   envSyncCap,
		"vaultUserKV":               vaultCap,
		"providerCatalog":           append([]any(nil), c.ProviderCatalog...),
		"gatewayProviders":          append([]any(nil), c.GatewayProviders...),
		"availableExecutionTargets": append([]any(nil), c.AvailableExecutionTargets...),
	}
	return result
}
