package acp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"xworkmate-bridge/internal/shared"
)

var vaultRPCMethods = []string{
	"xworkmate.vault.token.exchange",
	"xworkmate.vault.secret.list",
	"xworkmate.vault.secret.put",
	"xworkmate.vault.secret.get",
	"xworkmate.vault.secret.delete",
}

func (s *Server) getVaultBroker() (VaultBroker, *shared.RPCError) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vaultBroker != nil {
		return s.vaultBroker, nil
	}
	broker, err := NewHTTPVaultBrokerFromEnv()
	if err != nil {
		return nil, mapVaultRPCError(err)
	}
	s.vaultBroker = broker
	return s.vaultBroker, nil
}

func mapVaultRPCError(err error, secrets ...string) *shared.RPCError {
	if err == nil {
		return nil
	}
	safeMsg := redactSecretString(err.Error(), secrets...)
	switch {
	case errors.Is(err, errVaultFeatureDisabled):
		return &shared.RPCError{
			Code:    -32003,
			Message: safeMsg,
			Data:    map[string]any{"errorCode": "feature_disabled", "httpStatus": 403},
		}
	case errors.Is(err, errVaultInvalidEnv):
		return &shared.RPCError{
			Code:    -32003,
			Message: safeMsg,
			Data:    map[string]any{"errorCode": "invalid_vault_env", "httpStatus": 403},
		}
	case errors.Is(err, errVaultScopeDenied):
		return &shared.RPCError{
			Code:    -32003,
			Message: safeMsg,
			Data:    map[string]any{"errorCode": "vault_scope_forbidden", "httpStatus": 403},
		}
	case errors.Is(err, errVaultSecretNotFound):
		return &shared.RPCError{
			Code:    -32004,
			Message: "vault secret not found",
			Data:    map[string]any{"errorCode": "not_found", "httpStatus": 404},
		}
	case errors.Is(err, errVaultInvalidInput):
		return &shared.RPCError{
			Code:    -32602,
			Message: safeMsg,
			Data:    map[string]any{"errorCode": "invalid_vault_input"},
		}
	case errors.Is(err, errVaultUnavailable):
		return &shared.RPCError{
			Code:    -32000,
			Message: safeMsg,
			Data:    map[string]any{"errorCode": "vault_unavailable"},
		}
	default:
		return &shared.RPCError{
			Code:    -32000,
			Message: "vault operation failed",
			Data:    map[string]any{"errorCode": "vault_error"},
		}
	}
}

func resolveVaultScope(ctx context.Context, params map[string]any, requireCategory bool) (VaultUserKVScope, string, *shared.RPCError) {
	if !isVaultUserKVEnabled() {
		return VaultUserKVScope{}, "", mapVaultRPCError(errVaultFeatureDisabled)
	}
	identity, rpcErr := resolveAuthenticatedEnvIdentity(ctx, params)
	if rpcErr != nil {
		return VaultUserKVScope{}, "", rpcErr
	}
	vaultEnv, err := resolveConfiguredVaultEnv()
	if err != nil {
		return VaultUserKVScope{}, "", mapVaultRPCError(err)
	}
	if requestedEnv := strings.ToLower(strings.TrimSpace(shared.StringArg(params, "env", ""))); requestedEnv != "" && requestedEnv != vaultEnv {
		return VaultUserKVScope{}, "", mapVaultRPCError(fmt.Errorf("%w: cross-env override forbidden", errVaultScopeDenied))
	}

	rawCategory := strings.TrimSpace(shared.StringArg(params, "category", ""))
	if rawCategory != "" {
		rawCategory, err = validateVaultUserCategory(rawCategory)
		if err != nil {
			return VaultUserKVScope{}, "", mapVaultRPCError(err)
		}
	}

	rawPath := strings.TrimSpace(shared.StringArg(params, "vaultPath", ""))
	if rawPath == "" {
		rawPath = strings.TrimSpace(shared.StringArg(params, "path", ""))
	}
	var keyFromURI string
	if rawPath != "" {
		rawCategory, keyFromURI, err = validateVaultUserPathURI(rawPath, vaultEnv, identity.TenantID, identity.AccountID, rawCategory)
		if err != nil {
			return VaultUserKVScope{}, "", mapVaultRPCError(err)
		}
	}

	if requireCategory && rawCategory == "" {
		return VaultUserKVScope{}, "", mapVaultRPCError(fmt.Errorf("%w: category is required (cli, mcp, backup, pqc-kek)", errVaultScopeDenied))
	}

	return VaultUserKVScope{
		Env:       vaultEnv,
		TenantID:  identity.TenantID,
		AccountID: identity.AccountID,
		Category:  rawCategory,
	}, keyFromURI, nil
}

func resolveVaultSecretKey(params map[string]any, keyFromURI string) (string, *shared.RPCError) {
	key := strings.TrimSpace(shared.StringArg(params, "key", ""))
	if key == "" {
		key = keyFromURI
	} else if keyFromURI != "" && key != keyFromURI {
		return "", mapVaultRPCError(fmt.Errorf("%w: params.key does not match vaultPath fragment", errVaultInvalidInput))
	}
	if !validVaultSecretKeyRe.MatchString(key) {
		return "", mapVaultRPCError(fmt.Errorf("%w: invalid secret key name", errVaultInvalidInput))
	}
	return key, nil
}

func (s *Server) handleVaultRPC(ctx context.Context, method string, params map[string]any) (map[string]any, *shared.RPCError) {
	if params == nil {
		params = map[string]any{}
	}
	rawBearer := rawBearerTokenFromContext(ctx)

	switch method {
	case "xworkmate.vault.token.exchange":
		scope, _, rpcErr := resolveVaultScope(ctx, params, false)
		if rpcErr != nil {
			return nil, rpcErr
		}
		broker, bErr := s.getVaultBroker()
		if bErr != nil {
			return nil, bErr
		}
		requestedTTL := 0
		if ptr := optionalInt64Param(params, "ttlSeconds"); ptr != nil {
			requestedTTL = int(*ptr)
		}
		tok, err := broker.ExchangeScopedToken(ctx, VaultTokenExchangeRequest{
			Scope:          scope,
			RawBearerToken: rawBearer,
			RequestedTTL:   requestedTTL,
		})
		if err != nil {
			return nil, mapVaultRPCError(err, rawBearer)
		}
		tok.TTLSeconds = clampVaultTTLSeconds(tok.TTLSeconds)
		return map[string]any{
			"ok":            true,
			"env":           scope.Env,
			"allowedPrefix": scope.AllowedPrefix(),
			"ttlSeconds":    tok.TTLSeconds,
			"expiresAt":     tok.ExpiresAt,
			"token":         tok.Token,
		}, nil

	case "xworkmate.vault.secret.list":
		scope, _, rpcErr := resolveVaultScope(ctx, params, true)
		if rpcErr != nil {
			return nil, rpcErr
		}
		broker, bErr := s.getVaultBroker()
		if bErr != nil {
			return nil, bErr
		}
		tok, err := broker.ExchangeScopedToken(ctx, VaultTokenExchangeRequest{
			Scope:          scope,
			RawBearerToken: rawBearer,
			RequestedTTL:   VaultUserKVMaxTTLSeconds,
		})
		if err != nil {
			return nil, mapVaultRPCError(err, rawBearer)
		}
		keys, err := broker.ListSecretKeys(ctx, scope, tok.Token)
		if err != nil {
			return nil, mapVaultRPCError(err, rawBearer, tok.Token)
		}
		if keys == nil {
			keys = []string{}
		}
		items := make([]map[string]any, 0, len(keys))
		for _, k := range keys {
			items = append(items, map[string]any{
				"key":        k,
				"vaultPath":  scope.VaultURI(k),
				"configured": true,
			})
		}
		return map[string]any{
			"ok":        true,
			"env":       scope.Env,
			"category":  scope.Category,
			"vaultPath": scope.VaultURI(""),
			"keys":      keys,
			"items":     items,
		}, nil

	case "xworkmate.vault.secret.put":
		scope, keyFromURI, rpcErr := resolveVaultScope(ctx, params, true)
		if rpcErr != nil {
			return nil, rpcErr
		}
		key, kErr := resolveVaultSecretKey(params, keyFromURI)
		if kErr != nil {
			return nil, kErr
		}
		rawVal, exists := params["value"]
		valStr, isStr := rawVal.(string)
		if !exists || !isStr || strings.TrimSpace(valStr) == "" {
			return nil, mapVaultRPCError(fmt.Errorf("%w: non-empty string value is required", errVaultInvalidInput))
		}
		if len(valStr) > VaultUserKVMaxSecretValueBytes {
			return nil, mapVaultRPCError(fmt.Errorf("%w: secret value exceeds %d bytes", errVaultInvalidInput, VaultUserKVMaxSecretValueBytes))
		}
		broker, bErr := s.getVaultBroker()
		if bErr != nil {
			return nil, bErr
		}
		tok, err := broker.ExchangeScopedToken(ctx, VaultTokenExchangeRequest{
			Scope:          scope,
			RawBearerToken: rawBearer,
			RequestedTTL:   VaultUserKVMaxTTLSeconds,
		})
		if err != nil {
			return nil, mapVaultRPCError(err, rawBearer, valStr)
		}
		res, err := broker.PutSecret(ctx, scope, tok.Token, key, valStr)
		if err != nil {
			return nil, mapVaultRPCError(err, rawBearer, tok.Token, valStr)
		}
		// Never echo secret value back.
		return map[string]any{
			"ok":         true,
			"env":        scope.Env,
			"category":   scope.Category,
			"vaultPath":  scope.VaultURI(key),
			"key":        key,
			"version":    res.Version,
			"configured": true,
		}, nil

	case "xworkmate.vault.secret.get":
		scope, keyFromURI, rpcErr := resolveVaultScope(ctx, params, true)
		if rpcErr != nil {
			return nil, rpcErr
		}
		key, kErr := resolveVaultSecretKey(params, keyFromURI)
		if kErr != nil {
			return nil, kErr
		}
		broker, bErr := s.getVaultBroker()
		if bErr != nil {
			return nil, bErr
		}
		tok, err := broker.ExchangeScopedToken(ctx, VaultTokenExchangeRequest{
			Scope:          scope,
			RawBearerToken: rawBearer,
			RequestedTTL:   VaultUserKVMaxTTLSeconds,
		})
		if err != nil {
			return nil, mapVaultRPCError(err, rawBearer)
		}
		res, err := broker.GetSecret(ctx, scope, tok.Token, key)
		if err != nil {
			return nil, mapVaultRPCError(err, rawBearer, tok.Token)
		}
		return map[string]any{
			"ok":        true,
			"env":       scope.Env,
			"category":  scope.Category,
			"vaultPath": scope.VaultURI(key),
			"key":       key,
			"version":   res.Version,
			"value":     res.Value,
		}, nil

	case "xworkmate.vault.secret.delete":
		scope, keyFromURI, rpcErr := resolveVaultScope(ctx, params, true)
		if rpcErr != nil {
			return nil, rpcErr
		}
		key, kErr := resolveVaultSecretKey(params, keyFromURI)
		if kErr != nil {
			return nil, kErr
		}
		broker, bErr := s.getVaultBroker()
		if bErr != nil {
			return nil, bErr
		}
		tok, err := broker.ExchangeScopedToken(ctx, VaultTokenExchangeRequest{
			Scope:          scope,
			RawBearerToken: rawBearer,
			RequestedTTL:   VaultUserKVMaxTTLSeconds,
		})
		if err != nil {
			return nil, mapVaultRPCError(err, rawBearer)
		}
		if err := broker.DeleteSecret(ctx, scope, tok.Token, key); err != nil {
			return nil, mapVaultRPCError(err, rawBearer, tok.Token)
		}
		return map[string]any{
			"ok":        true,
			"env":       scope.Env,
			"category":  scope.Category,
			"vaultPath": scope.VaultURI(key),
			"key":       key,
			"deleted":   true,
		}, nil

	default:
		return nil, &shared.RPCError{
			Code:    -32601,
			Message: fmt.Sprintf("unknown vault method: %s", method),
		}
	}
}
