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
	"xworkmate.env.desired.get",
	"xworkmate.env.desired.upsert",
	"xworkmate.env.reconcile.plan",
	"xworkmate.env.quota.get",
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
	case errors.Is(err, errInvalidDesiredProfile):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "invalid_desired_profile"}}
	case errors.Is(err, errInvalidReconcilePlan):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "invalid_reconcile_plan"}}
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

	case "xworkmate.env.desired.get":
		stored, exists, err := store.GetDesiredEnvProfile(ctx, identity)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		if !exists {
			empty := emptyDesiredProfile()
			return map[string]any{
				"ok":            true,
				"exists":        false,
				"tenantId":      identity.TenantID,
				"accountId":     identity.AccountID,
				"schemaVersion": empty.SchemaVersion,
				"revision":      int64(0),
				"updatedAt":     "",
				"tools":         empty.Tools,
				"skills":        empty.Skills,
				"plugins":       empty.Plugins,
				"secretRefs":    empty.SecretRefs,
			}, nil
		}
		decoded, err := decodeDesiredProfileYAML(stored.DesiredYAML)
		if err != nil {
			return nil, mapEnvSyncError(fmt.Errorf("%w: corrupt stored profile: %v", errInvalidDesiredProfile, err))
		}
		return map[string]any{
			"ok":                true,
			"exists":            true,
			"tenantId":          identity.TenantID,
			"accountId":         identity.AccountID,
			"schemaVersion":     decoded.SchemaVersion,
			"revision":          stored.Revision,
			"checksumSha256":    stored.ChecksumSHA256,
			"updatedByDeviceId": stored.UpdatedByDeviceID,
			"createdAt":         stored.CreatedAt,
			"updatedAt":         stored.UpdatedAt,
			"desiredYaml":       stored.DesiredYAML,
			"tools":             decoded.Tools,
			"skills":            decoded.Skills,
			"plugins":           decoded.Plugins,
			"secretRefs":        decoded.SecretRefs,
		}, nil

	case "xworkmate.env.desired.upsert":
		rawDesired := shared.AsMap(params["desired"])
		if rawDesired == nil {
			return nil, &shared.RPCError{
				Code:    -32602,
				Message: "invalid desired-env profile: params.desired object is required",
				Data:    map[string]any{"errorCode": "invalid_desired_profile"},
			}
		}
		decoded, yamlStr, err := ValidateAndNormalizeEnvDesiredProfile(rawDesired, rawBearer)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		expectedRev := optionalInt64Param(params, "expectedRevision")
		deviceID := strings.TrimSpace(shared.StringArg(params, "deviceId", ""))
		if deviceID != "" {
			if sanitized, err := sanitizeSegment(deviceID); err != nil {
				return nil, &shared.RPCError{
					Code:    -32602,
					Message: "invalid desired-env profile: invalid deviceId",
					Data:    map[string]any{"errorCode": "invalid_desired_profile"},
				}
			} else {
				deviceID = sanitized
			}
		}
		stored, err := store.PutDesiredEnvProfile(ctx, identity, yamlStr, expectedRev, deviceID)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		return map[string]any{
			"ok":                true,
			"tenantId":          identity.TenantID,
			"accountId":         identity.AccountID,
			"schemaVersion":     decoded.SchemaVersion,
			"revision":          stored.Revision,
			"sizeBytes":         stored.SizeBytes,
			"checksumSha256":    stored.ChecksumSHA256,
			"updatedByDeviceId": stored.UpdatedByDeviceID,
			"createdAt":         stored.CreatedAt,
			"updatedAt":         stored.UpdatedAt,
			"desiredYaml":       stored.DesiredYAML,
			"tools":             decoded.Tools,
			"skills":            decoded.Skills,
			"plugins":           decoded.Plugins,
			"secretRefs":        decoded.SecretRefs,
		}, nil

	case "xworkmate.env.reconcile.plan":
		targetEdition := strings.TrimSpace(shared.StringArg(params, "targetEdition", ""))
		if targetEdition == "" {
			targetEdition = EnvEditionCloudWeb
		}
		if targetEdition != EnvEditionDesktop && targetEdition != EnvEditionCloudWeb {
			return nil, &shared.RPCError{
				Code:    -32602,
				Message: "invalid reconcile plan request: targetEdition must be desktop or cloud-web",
				Data:    map[string]any{"errorCode": "invalid_reconcile_plan"},
			}
		}
		targetSnap, hasTarget, err := store.GetLatestEnvSnapshotByEdition(ctx, identity, targetEdition)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		var targetPtr *StoredEnvSnapshot
		if hasTarget {
			targetPtr = &targetSnap
		}

		platform := strings.ToLower(strings.TrimSpace(shared.StringArg(params, "platform", "")))
		if platform == "" {
			if hasTarget && targetSnap.Platform != "" {
				platform = strings.ToLower(strings.TrimSpace(targetSnap.Platform))
			} else if targetEdition == EnvEditionCloudWeb {
				platform = EnvPlatformLinux
			} else {
				platform = EnvPlatformDarwin
			}
		}

		storedDesired, hasDesired, err := store.GetDesiredEnvProfile(ctx, identity)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		var desiredPtr *EnvDesiredProfileV1
		var desiredRev int64
		if hasDesired && storedDesired.Revision > 0 {
			decoded, err := decodeDesiredProfileYAML(storedDesired.DesiredYAML)
			if err != nil {
				return nil, mapEnvSyncError(fmt.Errorf("%w: corrupt stored profile: %v", errInvalidDesiredProfile, err))
			}
			desiredPtr = &decoded
			desiredRev = storedDesired.Revision
		}

		var peerPtr *StoredEnvSnapshot
		if desiredPtr == nil {
			peerEdition := EnvEditionDesktop
			if targetEdition == EnvEditionDesktop {
				peerEdition = EnvEditionCloudWeb
			}
			peerSnap, hasPeer, err := store.GetLatestEnvSnapshotByEdition(ctx, identity, peerEdition)
			if err != nil {
				return nil, mapEnvSyncError(err)
			}
			if hasPeer {
				peerPtr = &peerSnap
			}
		}

		plan, err := ComputeEnvReconcilePlan(identity, targetEdition, platform, desiredPtr, desiredRev, targetPtr, peerPtr)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  identity.TenantID,
			"accountId": identity.AccountID,
			"plan":      plan,
		}, nil

	case "xworkmate.env.quota.get":
		resolvedTenant, tErr := resolveAuthenticatedTenant(ctx, params)
		if tErr != nil {
			return nil, tErr
		}
		report, err := s.computeAccountQuotaReport(ctx, resolvedTenant.storageScope, identity)
		if err != nil {
			return nil, mapEnvSyncError(err)
		}
		return map[string]any{
			"ok":            true,
			"tenantId":      report.TenantID,
			"accountId":     report.AccountID,
			"tier":          report.Tier,
			"enforce":       report.Enforce,
			"retentionDays": report.RetentionDays,
			"hot":           report.Hot,
			"archive":       report.Archive,
			"prunableItems": report.PrunableItems,
		}, nil

	default:
		return nil, &shared.RPCError{
			Code:    -32601,
			Message: fmt.Sprintf("unknown env sync method: %s", method),
		}
	}
}
