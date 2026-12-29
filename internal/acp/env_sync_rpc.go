package acp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"

	"xworkmate-bridge/internal/shared"
)

var envRPCMethods = []string{
	"xworkmate.env.snapshot.push",
	"xworkmate.env.snapshot.list",
	"xworkmate.env.diff.get",
}

func (s *Server) getEnvSyncStore() (EnvSyncStore, *shared.RPCError) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.envSyncStore != nil {
		return s.envSyncStore, nil
	}
	if dsn := strings.TrimSpace(os.Getenv("XWORKMATE_META_DATABASE_URL")); dsn != "" {
		pgStore, err := OpenPostgresEnvSyncStore(context.Background(), dsn)
		if err != nil {
			log.Printf("level=error component=env_sync event=postgres_store_open_failed error=%q", err)
			return nil, &shared.RPCError{
				Code:    -32000,
				Message: "ENV_STORE_UNAVAILABLE: xworkmate_meta database connection failed",
			}
		}
		s.envSyncStore = pgStore
		return s.envSyncStore, nil
	}
	s.envSyncStore = NewFileEnvSyncStore("")
	return s.envSyncStore, nil
}

// resolveAuthenticatedEnvIdentity enforces strict per-(tenantId, accountId)
// isolation derived solely from the verified Principal. Cross-tenant or
// cross-account overrides via params are rejected with -32003 (403).
func resolveAuthenticatedEnvIdentity(ctx context.Context, params map[string]any) (EnvAccountIdentity, *shared.RPCError) {
	resolvedTenant, rpcErr := resolveAuthenticatedTenant(ctx, params)
	if rpcErr != nil {
		if rpcErr.Code == -32003 {
			rpcErr.Data = map[string]any{
				"errorCode":  "cross_account_forbidden",
				"httpStatus": 403,
			}
		}
		return EnvAccountIdentity{}, rpcErr
	}

	principal, _ := principalFromContext(ctx)
	var accountID string
	if resolvedTenant.shared {
		accountID = resolvedTenant.accountID
	} else if rawAcct := strings.TrimSpace(principal.AccountID); rawAcct != "" {
		sanitized, err := sanitizeSegment(rawAcct)
		if err != nil {
			return EnvAccountIdentity{}, &shared.RPCError{
				Code:    -32001,
				Message: "ENV_AUTH_INVALID_ACCOUNT: principal account identifier is invalid",
			}
		}
		accountID = sanitized
	} else {
		accountID = resolvedTenant.publicTenantID
	}

	if requestedAcct := strings.TrimSpace(shared.StringArg(params, "accountId", "")); requestedAcct != "" && requestedAcct != accountID {
		return EnvAccountIdentity{}, &shared.RPCError{
			Code:    -32003,
			Message: "ENV_CROSS_ACCOUNT_DENIED: params.accountId does not match authenticated principal",
			Data: map[string]any{
				"errorCode":  "cross_account_forbidden",
				"httpStatus": 403,
			},
		}
	}

	return EnvAccountIdentity{
		TenantID:     resolvedTenant.publicTenantID,
		AccountID:    accountID,
		StorageScope: resolvedTenant.publicTenantID + "/" + accountID,
		Shared:       resolvedTenant.shared,
	}, nil
}

func mapEnvSyncError(err error) *shared.RPCError {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, errForbiddenEnvField):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "forbidden_secret_field"}}
	case errors.Is(err, errUnnormalizedPath):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "unnormalized_path"}}
	case errors.Is(err, errCredentialedRemote):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "credentialed_git_remote"}}
	case errors.Is(err, errInvalidEnvInventory):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "invalid_inventory"}}
	default:
		return mapSyncStoreError(err)
	}
}

func (s *Server) handleEnvRPC(ctx context.Context, method string, params map[string]any) (map[string]any, *shared.RPCError) {
	if params == nil {
		params = map[string]any{}
	}
	identity, rpcErr := resolveAuthenticatedEnvIdentity(ctx, params)
	if rpcErr != nil {
		return nil, rpcErr
	}
	store, storeErr := s.getEnvSyncStore()
	if storeErr != nil {
		return nil, storeErr
	}
	rawBearer := rawBearerTokenFromContext(ctx)

	switch method {
	case "xworkmate.env.snapshot.push":
		rawInventory := shared.AsMap(params["inventory"])
		if rawInventory == nil {
			return nil, &shared.RPCError{
				Code:    -32602,
				Message: "invalid EnvInventoryV1 payload: params.inventory object is required",
				Data:    map[string]any{"errorCode": "invalid_inventory"},
			}
		}
		inv, canonical, err := ValidateAndNormalizeEnvInventory(rawInventory, rawBearer)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		snapshotID := shared.StringArg(params, "snapshotId", "")
		rec, err := store.PushEnvSnapshot(ctx, identity, snapshotID, inv, canonical)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		miseDir, _ := EnvMiseDir(identity)
		return map[string]any{
			"ok":             true,
			"tenantId":       identity.TenantID,
			"accountId":      identity.AccountID,
			"snapshotId":     rec.SnapshotID,
			"schemaVersion":  rec.SchemaVersion,
			"deviceId":       rec.DeviceID,
			"edition":        rec.Edition,
			"reportedAt":     rec.ReportedAt,
			"sizeBytes":      rec.SizeBytes,
			"checksumSha256": rec.ChecksumSHA256,
			"createdAt":      rec.CreatedAt,
			"miseDir":        miseDir,
		}, nil

	case "xworkmate.env.snapshot.list":
		edition := strings.TrimSpace(shared.StringArg(params, "edition", ""))
		limit := 0
		if ptr := optionalInt64Param(params, "limit"); ptr != nil && *ptr > 0 {
			limit = int(*ptr)
		}
		items, err := store.ListEnvSnapshots(ctx, identity, edition, limit)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  identity.TenantID,
			"accountId": identity.AccountID,
			"snapshots": items,
		}, nil

	case "xworkmate.env.diff.get":
		desktop, hasDesktop, err := store.GetLatestEnvSnapshotByEdition(ctx, identity, EnvEditionDesktop)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		cloudWeb, hasCloudWeb, err := store.GetLatestEnvSnapshotByEdition(ctx, identity, EnvEditionCloudWeb)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		var dPtr, cPtr *StoredEnvSnapshot
		if hasDesktop {
			dPtr = &desktop
		}
		if hasCloudWeb {
			cPtr = &cloudWeb
		}
		diff := ComputeEnvDiff(dPtr, cPtr)
		miseDir, _ := EnvMiseDir(identity)
		return map[string]any{
			"ok":        true,
			"tenantId":  identity.TenantID,
			"accountId": identity.AccountID,
			"miseDir":   miseDir,
			"diff":      diff,
		}, nil

	default:
		return nil, &shared.RPCError{
			Code:    -32601,
			Message: fmt.Sprintf("unknown env sync method: %s", method),
		}
	}
}
