package acp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"xworkmate-bridge/internal/shared"
)

var syncRPCMethods = []string{
	"xworkmate.sync.session.push",
	"xworkmate.sync.session.pull",
	"xworkmate.sync.session.list",
	"xworkmate.sync.workspace.manifest.push",
	"xworkmate.sync.workspace.manifest.pull",
	"xworkmate.sync.workspace.file.put",
	"xworkmate.sync.workspace.file.get",
	"xworkmate.sync.backup.push",
	"xworkmate.sync.backup.list",
	"xworkmate.sync.backup.pull",
	"xworkmate.sync.memory.push",
	"xworkmate.sync.memory.pull",
	"xworkmate.sync.profile.push",
	"xworkmate.sync.profile.pull",
	"xworkmate.sync.profile.list",
}

func (s *Server) getSyncStore() *SyncStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.syncStore == nil {
		s.syncStore = NewSyncStore("", nil)
	}
	return s.syncStore
}

var defaultSharedSyncTenants = map[string]struct{}{
	"svc-plus-xworkmate": {},
	"shared-xworkmate":   {},
}

func isSharedSyncTenant(tenantID string) bool {
	norm := strings.ToLower(strings.TrimSpace(tenantID))
	if norm == "" {
		return false
	}
	if _, ok := defaultSharedSyncTenants[norm]; ok {
		return true
	}
	if extra := strings.TrimSpace(os.Getenv("XWORKMATE_SHARED_TENANT_IDS")); extra != "" {
		for _, item := range strings.Split(extra, ",") {
			if strings.ToLower(strings.TrimSpace(item)) == norm {
				return true
			}
		}
	}
	return false
}

type resolvedSyncTenant struct {
	storageScope   string
	publicTenantID string
	accountID      string
	shared         bool
}

func (r resolvedSyncTenant) allowsMemoryNamespace(namespace string) bool {
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		return false
	}
	if r.shared {
		userExact := fmt.Sprintf("tenant:%s:user:%s", r.publicTenantID, r.accountID)
		acctPrefix := fmt.Sprintf("tenant:%s:%s:", r.publicTenantID, r.accountID)
		return ns == userExact || strings.HasPrefix(ns, userExact+":") || (strings.HasPrefix(ns, acctPrefix) && len(ns) > len(acctPrefix))
	}
	expectedPrefix := fmt.Sprintf("tenant:%s:", r.publicTenantID)
	return strings.HasPrefix(ns, expectedPrefix) && len(ns) > len(expectedPrefix)
}

func (r resolvedSyncTenant) deniedMemoryNamespaceMessage() string {
	if r.shared {
		return fmt.Sprintf("SYNC_MEMORY_NAMESPACE_DENIED: shared tenant namespace must be scoped to %q", fmt.Sprintf("tenant:%s:user:%s", r.publicTenantID, r.accountID))
	}
	return fmt.Sprintf("SYNC_MEMORY_NAMESPACE_DENIED: namespace must start with %q", fmt.Sprintf("tenant:%s:", r.publicTenantID))
}

// resolveAuthenticatedTenant derives the authoritative tenant ID strictly from
// the verified Principal attached by HTTP/WS auth middleware. Unauthenticated
// callers receive -32001; cross-tenant params.tenantId overrides receive -32003.
// In shared public tenant mode (e.g. svc-plus-xworkmate, shared-xworkmate),
// storage is isolated per account at `<tenantId>/<accountId>`.
func resolveAuthenticatedTenant(ctx context.Context, params map[string]any) (resolvedSyncTenant, *shared.RPCError) {
	principal, ok := principalFromContext(ctx)
	if !ok || !principal.Active || (strings.TrimSpace(principal.TenantID) == "" && strings.TrimSpace(principal.AccountID) == "") {
		return resolvedSyncTenant{}, &shared.RPCError{
			Code:    -32001,
			Message: "SYNC_AUTH_REQUIRED: authenticated principal required",
		}
	}
	rawTenant := strings.TrimSpace(principal.TenantID)
	if rawTenant == "" {
		rawTenant = strings.TrimSpace(principal.AccountID)
	}
	publicTenantID, err := sanitizeSegment(rawTenant)
	if err != nil {
		return resolvedSyncTenant{}, &shared.RPCError{
			Code:    -32001,
			Message: "SYNC_AUTH_INVALID_TENANT: principal tenant identifier is invalid",
		}
	}

	resolved := resolvedSyncTenant{
		storageScope:   publicTenantID,
		publicTenantID: publicTenantID,
	}

	if isSharedSyncTenant(publicTenantID) {
		accountID, err := sanitizeSegment(principal.AccountID)
		if err != nil {
			return resolvedSyncTenant{}, &shared.RPCError{
				Code:    -32001,
				Message: "SYNC_AUTH_ACCOUNT_REQUIRED: shared tenant requires a valid account identifier",
			}
		}
		resolved.shared = true
		resolved.accountID = accountID
		resolved.storageScope = publicTenantID + "/" + accountID
	}

	if requested := strings.TrimSpace(shared.StringArg(params, "tenantId", "")); requested != "" && requested != resolved.publicTenantID && requested != resolved.storageScope {
		return resolvedSyncTenant{}, &shared.RPCError{
			Code:    -32003,
			Message: "SYNC_CROSS_TENANT_DENIED: params.tenantId does not match authenticated principal",
		}
	}
	return resolved, nil
}

func mapSyncStoreError(err error) *shared.RPCError {
	if err == nil {
		return nil
	}
	var acctQuota *ErrAccountQuotaExceeded
	if errors.As(err, &acctQuota) {
		return &shared.RPCError{
			Code:    RPCErrCodeQuotaExceeded,
			Message: acctQuota.Error(),
			Data: map[string]any{
				"errorCode":      "quota_exceeded",
				"httpStatus":     413,
				"bucket":         acctQuota.Bucket,
				"tier":           acctQuota.Tier,
				"usedBytes":      acctQuota.UsedBytes,
				"limitBytes":     acctQuota.LimitBytes,
				"requestedBytes": acctQuota.RequestedBytes,
				"prunableItems":  acctQuota.PrunableItems,
			},
		}
	}
	var conflict *ErrSyncConflict
	if errors.As(err, &conflict) {
		return &shared.RPCError{
			Code:    -32009,
			Message: conflict.Error(),
			Data: map[string]any{
				"errorCode":      "sync_conflict",
				"serverRevision": conflict.ServerRevision,
				"updatedAt":      conflict.UpdatedAt,
			},
		}
	}
	switch {
	case errors.Is(err, errNotFound):
		return &shared.RPCError{Code: -32004, Message: err.Error(), Data: map[string]any{"errorCode": "not_found"}}
	case errors.Is(err, errForbiddenFile):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "forbidden_secret_filename"}}
	case errors.Is(err, errForbiddenContent):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "forbidden_secret_content"}}
	case errors.Is(err, errQuotaExceeded):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "quota_exceeded"}}
	case errors.Is(err, errChecksumMismatch):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "checksum_mismatch"}}
	case errors.Is(err, errInvalidPath):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "invalid_path"}}
	case errors.Is(err, errInvalidEvent):
		return &shared.RPCError{Code: -32602, Message: err.Error(), Data: map[string]any{"errorCode": "invalid_event"}}
	default:
		return &shared.RPCError{Code: -32000, Message: fmt.Sprintf("sync store error: %v", err)}
	}
}

func optionalInt64Param(params map[string]any, key string) *int64 {
	raw, exists := params[key]
	if !exists || raw == nil {
		return nil
	}
	switch typed := raw.(type) {
	case float64:
		v := int64(typed)
		return &v
	case int64:
		v := typed
		return &v
	case int:
		v := int64(typed)
		return &v
	case json.Number:
		if v, err := typed.Int64(); err == nil {
			return &v
		}
	}
	return nil
}

func decodeSyncEvents(raw any) []StoredSyncEvent {
	if raw == nil {
		return []StoredSyncEvent{}
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return []StoredSyncEvent{}
	}
	var events []StoredSyncEvent
	if err := json.Unmarshal(encoded, &events); err != nil {
		return []StoredSyncEvent{}
	}
	return events
}

func decodeMapSlice(raw any) []map[string]any {
	if raw == nil {
		return []map[string]any{}
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return []map[string]any{}
	}
	var items []map[string]any
	if err := json.Unmarshal(encoded, &items); err != nil {
		return []map[string]any{}
	}
	return items
}

func (s *Server) handleSyncRPC(ctx context.Context, method string, params map[string]any) (map[string]any, *shared.RPCError) {
	if params == nil {
		params = map[string]any{}
	}
	resolvedTenant, rpcErr := resolveAuthenticatedTenant(ctx, params)
	if rpcErr != nil {
		return nil, rpcErr
	}
	storageScope := resolvedTenant.storageScope
	tenantID := resolvedTenant.publicTenantID
	rawBearer := rawBearerTokenFromContext(ctx)
	store := s.getSyncStore()

	switch method {
	case "xworkmate.sync.session.push":
		sessObj := shared.AsMap(params["session"])
		sessionID := shared.StringArg(params, "sessionId", "")
		if sessionID == "" && sessObj != nil {
			sessionID = shared.StringArg(sessObj, "sessionId", "")
		}
		title := shared.StringArg(params, "title", "")
		if title == "" && sessObj != nil {
			title = shared.StringArg(sessObj, "title", "")
		}
		metadata := shared.AsMap(params["metadata"])
		if metadata == nil && sessObj != nil {
			metadata = shared.AsMap(sessObj["metadata"])
		}
		rawEvents := params["events"]
		if rawEvents == nil && sessObj != nil {
			rawEvents = sessObj["events"]
		}
		if rawEvents == nil {
			rawEvents = params["messages"]
		}
		expectedRev := optionalInt64Param(params, "expectedRevision")
		rec, err := store.PushSession(storageScope, sessionID, title, metadata, decodeSyncEvents(rawEvents), expectedRev, rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  tenantID,
			"sessionId": rec.SessionID,
			"revision":  rec.Revision,
			"lastSeq":   rec.LastSeq,
			"updatedAt": rec.UpdatedAt,
		}, nil

	case "xworkmate.sync.session.pull":
		sessionID := shared.StringArg(params, "sessionId", "")
		var afterSeq int64
		if ptr := optionalInt64Param(params, "afterSeq"); ptr != nil && *ptr > 0 {
			afterSeq = *ptr
		}
		rec, events, truncated, err := store.PullSession(storageScope, sessionID, afterSeq)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		rec.TenantID = tenantID
		return map[string]any{
			"ok":        true,
			"tenantId":  tenantID,
			"sessionId": rec.SessionID,
			"title":     rec.Title,
			"revision":  rec.Revision,
			"lastSeq":   rec.LastSeq,
			"updatedAt": rec.UpdatedAt,
			"truncated": truncated,
			"metadata":  rec.Metadata,
			"events":    events,
			"session":   rec,
		}, nil

	case "xworkmate.sync.session.list":
		limit := 0
		if ptr := optionalInt64Param(params, "limit"); ptr != nil && *ptr > 0 {
			limit = int(*ptr)
		}
		items, err := store.ListSessions(storageScope, limit)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		for i := range items {
			if _, hasTenant := items[i]["tenantId"]; hasTenant {
				items[i]["tenantId"] = tenantID
			}
		}
		return map[string]any{
			"ok":       true,
			"tenantId": tenantID,
			"sessions": items,
		}, nil

	case "xworkmate.sync.workspace.manifest.push":
		workspaceID := shared.StringArg(params, "workspaceId", "")
		rawFiles := params["files"]
		if rawFiles == nil {
			rawFiles = params["entries"]
		}
		expectedRev := optionalInt64Param(params, "expectedRevision")
		rec, err := store.PushWorkspaceManifest(storageScope, workspaceID, decodeMapSlice(rawFiles), shared.AsMap(params["metadata"]), expectedRev, rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":          true,
			"tenantId":    tenantID,
			"workspaceId": rec.WorkspaceID,
			"revision":    rec.Revision,
			"updatedAt":   rec.UpdatedAt,
			"files":       rec.Files,
		}, nil

	case "xworkmate.sync.workspace.manifest.pull":
		workspaceID := shared.StringArg(params, "workspaceId", "")
		rec, exists, err := store.PullWorkspaceManifest(storageScope, workspaceID)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":          true,
			"exists":      exists,
			"tenantId":    tenantID,
			"workspaceId": rec.WorkspaceID,
			"revision":    rec.Revision,
			"updatedAt":   rec.UpdatedAt,
			"metadata":    rec.Metadata,
			"files":       rec.Files,
		}, nil

	case "xworkmate.sync.workspace.file.put":
		workspaceID := shared.StringArg(params, "workspaceId", "")
		relPath := shared.StringArg(params, "path", "")
		if relPath == "" {
			relPath = shared.StringArg(params, "relPath", "")
		}
		var content []byte
		var err error
		if b64 := shared.StringArg(params, "contentBase64", ""); b64 != "" || params["contentBase64"] != nil {
			content, err = decodeBase64Payload(b64)
			if err != nil {
				return nil, &shared.RPCError{Code: -32602, Message: err.Error()}
			}
		} else if plain, ok := params["content"].(string); ok {
			content = []byte(plain)
		}
		replacing := existingWorkspaceFileSize(store.root, storageScope, workspaceID, relPath)
		if err := s.enforceStorageQuotaBeforeWrite(ctx, resolvedTenant, "hot", int64(len(content)), replacing); err != nil {
			return nil, mapSyncStoreError(err)
		}
		shaHex, updatedAt, err := store.PutWorkspaceFile(storageScope, workspaceID, relPath, content, shared.StringArg(params, "sha256", ""), rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":          true,
			"tenantId":    tenantID,
			"workspaceId": workspaceID,
			"path":        relPath,
			"sizeBytes":   len(content),
			"sha256":      shaHex,
			"updatedAt":   updatedAt,
		}, nil

	case "xworkmate.sync.workspace.file.get":
		workspaceID := shared.StringArg(params, "workspaceId", "")
		relPath := shared.StringArg(params, "path", "")
		if relPath == "" {
			relPath = shared.StringArg(params, "relPath", "")
		}
		raw, shaHex, err := store.GetWorkspaceFile(storageScope, workspaceID, relPath)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":            true,
			"tenantId":      tenantID,
			"workspaceId":   workspaceID,
			"path":          relPath,
			"contentBase64": base64.StdEncoding.EncodeToString(raw),
			"sizeBytes":     len(raw),
			"sha256":        shaHex,
		}, nil

	case "xworkmate.sync.backup.push":
		dateStr := shared.StringArg(params, "date", "")
		filename := shared.StringArg(params, "filename", "")
		content, err := decodeBase64Payload(shared.StringArg(params, "contentBase64", ""))
		if err != nil {
			return nil, &shared.RPCError{Code: -32602, Message: err.Error()}
		}
		replacing := existingBackupFileSize(store.root, storageScope, dateStr, filename)
		if err := s.enforceStorageQuotaBeforeWrite(ctx, resolvedTenant, "archive", int64(len(content)), replacing); err != nil {
			return nil, mapSyncStoreError(err)
		}
		shaHex, updatedAt, err := store.PushBackup(storageScope, dateStr, filename, content, shared.StringArg(params, "sha256", ""), rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  tenantID,
			"date":      dateStr,
			"filename":  filename,
			"sizeBytes": len(content),
			"sha256":    shaHex,
			"updatedAt": updatedAt,
		}, nil

	case "xworkmate.sync.backup.list":
		items, err := store.ListBackups(storageScope, shared.StringArg(params, "date", ""))
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":       true,
			"tenantId": tenantID,
			"backups":  items,
		}, nil

	case "xworkmate.sync.backup.pull":
		dateStr := shared.StringArg(params, "date", "")
		filename := shared.StringArg(params, "filename", "")
		raw, shaHex, err := store.PullBackup(storageScope, dateStr, filename)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":            true,
			"tenantId":      tenantID,
			"date":          dateStr,
			"filename":      filename,
			"contentBase64": base64.StdEncoding.EncodeToString(raw),
			"sizeBytes":     len(raw),
			"sha256":        shaHex,
		}, nil

	case "xworkmate.sync.memory.push":
		namespace := strings.TrimSpace(shared.StringArg(params, "namespace", ""))
		if !resolvedTenant.allowsMemoryNamespace(namespace) {
			return nil, &shared.RPCError{
				Code:    -32003,
				Message: resolvedTenant.deniedMemoryNamespaceMessage(),
			}
		}
		expectedRev := optionalInt64Param(params, "expectedRevision")
		rec, err := store.PushMemory(storageScope, namespace, decodeMapSlice(params["entries"]), expectedRev, rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  tenantID,
			"namespace": rec.Namespace,
			"revision":  rec.Revision,
			"updatedAt": rec.UpdatedAt,
			"entries":   rec.Entries,
		}, nil

	case "xworkmate.sync.memory.pull":
		namespace := strings.TrimSpace(shared.StringArg(params, "namespace", ""))
		if !resolvedTenant.allowsMemoryNamespace(namespace) {
			return nil, &shared.RPCError{
				Code:    -32003,
				Message: resolvedTenant.deniedMemoryNamespaceMessage(),
			}
		}
		rec, exists, err := store.PullMemory(storageScope, namespace)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"exists":    exists,
			"tenantId":  tenantID,
			"namespace": rec.Namespace,
			"revision":  rec.Revision,
			"updatedAt": rec.UpdatedAt,
			"entries":   rec.Entries,
		}, nil

	case "xworkmate.sync.profile.push":
		snapshot := shared.AsMap(params["snapshot"])
		snapshotID := shared.StringArg(params, "snapshotId", "")
		expectedRev := optionalInt64Param(params, "expectedRevision")
		rec, err := store.PushProfile(storageScope, snapshotID, snapshot, expectedRev, rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":             true,
			"tenantId":       tenantID,
			"snapshotId":     rec.SnapshotID,
			"revision":       rec.Revision,
			"checksumSha256": rec.ChecksumSha256,
			"createdAt":      rec.CreatedAt,
			"updatedAt":      rec.UpdatedAt,
		}, nil

	case "xworkmate.sync.profile.pull":
		snapshotID := shared.StringArg(params, "snapshotId", "")
		latest := parseBool(params["latest"]) || strings.TrimSpace(snapshotID) == ""
		rec, err := store.PullProfile(storageScope, snapshotID, latest)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":             true,
			"tenantId":       tenantID,
			"snapshotId":     rec.SnapshotID,
			"revision":       rec.Revision,
			"checksumSha256": rec.ChecksumSha256,
			"createdAt":      rec.CreatedAt,
			"updatedAt":      rec.UpdatedAt,
			"snapshot":       rec.Snapshot,
		}, nil

	case "xworkmate.sync.profile.list":
		items, err := store.ListProfiles(storageScope)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  tenantID,
			"snapshots": items,
		}, nil

	default:
		return nil, &shared.RPCError{
			Code:    -32601,
			Message: fmt.Sprintf("unknown sync method: %s", method),
		}
	}
}
