package acp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

// resolveAuthenticatedTenant derives the authoritative tenant ID strictly from
// the verified Principal attached by HTTP/WS auth middleware. Unauthenticated
// callers receive -32001; cross-tenant params.tenantId overrides receive -32003.
func resolveAuthenticatedTenant(ctx context.Context, params map[string]any) (string, *shared.RPCError) {
	principal, ok := principalFromContext(ctx)
	if !ok || !principal.Active || (strings.TrimSpace(principal.TenantID) == "" && strings.TrimSpace(principal.AccountID) == "") {
		return "", &shared.RPCError{
			Code:    -32001,
			Message: "SYNC_AUTH_REQUIRED: authenticated principal required",
		}
	}
	rawTenant := strings.TrimSpace(principal.TenantID)
	if rawTenant == "" {
		rawTenant = strings.TrimSpace(principal.AccountID)
	}
	tenantID, err := sanitizeSegment(rawTenant)
	if err != nil {
		return "", &shared.RPCError{
			Code:    -32001,
			Message: "SYNC_AUTH_INVALID_TENANT: principal tenant identifier is invalid",
		}
	}
	if requested := strings.TrimSpace(shared.StringArg(params, "tenantId", "")); requested != "" && requested != tenantID {
		return "", &shared.RPCError{
			Code:    -32003,
			Message: "SYNC_CROSS_TENANT_DENIED: params.tenantId does not match authenticated principal",
		}
	}
	return tenantID, nil
}

func mapSyncStoreError(err error) *shared.RPCError {
	if err == nil {
		return nil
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
	tenantID, rpcErr := resolveAuthenticatedTenant(ctx, params)
	if rpcErr != nil {
		return nil, rpcErr
	}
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
		rec, err := store.PushSession(tenantID, sessionID, title, metadata, decodeSyncEvents(rawEvents), expectedRev, rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  rec.TenantID,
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
		rec, events, truncated, err := store.PullSession(tenantID, sessionID, afterSeq)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  rec.TenantID,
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
		items, err := store.ListSessions(tenantID, limit)
		if err != nil {
			return nil, mapSyncStoreError(err)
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
		rec, err := store.PushWorkspaceManifest(tenantID, workspaceID, decodeMapSlice(rawFiles), shared.AsMap(params["metadata"]), expectedRev, rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":          true,
			"tenantId":    rec.TenantID,
			"workspaceId": rec.WorkspaceID,
			"revision":    rec.Revision,
			"updatedAt":   rec.UpdatedAt,
			"files":       rec.Files,
		}, nil

	case "xworkmate.sync.workspace.manifest.pull":
		workspaceID := shared.StringArg(params, "workspaceId", "")
		rec, exists, err := store.PullWorkspaceManifest(tenantID, workspaceID)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":          true,
			"exists":      exists,
			"tenantId":    rec.TenantID,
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
		shaHex, updatedAt, err := store.PutWorkspaceFile(tenantID, workspaceID, relPath, content, shared.StringArg(params, "sha256", ""), rawBearer)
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
		raw, shaHex, err := store.GetWorkspaceFile(tenantID, workspaceID, relPath)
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
		shaHex, updatedAt, err := store.PushBackup(tenantID, dateStr, filename, content, shared.StringArg(params, "sha256", ""), rawBearer)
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
		items, err := store.ListBackups(tenantID, shared.StringArg(params, "date", ""))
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
		raw, shaHex, err := store.PullBackup(tenantID, dateStr, filename)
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
		expectedPrefix := fmt.Sprintf("tenant:%s:", tenantID)
		if !strings.HasPrefix(namespace, expectedPrefix) || len(namespace) <= len(expectedPrefix) {
			return nil, &shared.RPCError{
				Code:    -32003,
				Message: fmt.Sprintf("SYNC_MEMORY_NAMESPACE_DENIED: namespace must start with %q", expectedPrefix),
			}
		}
		expectedRev := optionalInt64Param(params, "expectedRevision")
		rec, err := store.PushMemory(tenantID, namespace, decodeMapSlice(params["entries"]), expectedRev, rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"tenantId":  rec.TenantID,
			"namespace": rec.Namespace,
			"revision":  rec.Revision,
			"updatedAt": rec.UpdatedAt,
			"entries":   rec.Entries,
		}, nil

	case "xworkmate.sync.memory.pull":
		namespace := strings.TrimSpace(shared.StringArg(params, "namespace", ""))
		expectedPrefix := fmt.Sprintf("tenant:%s:", tenantID)
		if !strings.HasPrefix(namespace, expectedPrefix) || len(namespace) <= len(expectedPrefix) {
			return nil, &shared.RPCError{
				Code:    -32003,
				Message: fmt.Sprintf("SYNC_MEMORY_NAMESPACE_DENIED: namespace must start with %q", expectedPrefix),
			}
		}
		rec, exists, err := store.PullMemory(tenantID, namespace)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":        true,
			"exists":    exists,
			"tenantId":  rec.TenantID,
			"namespace": rec.Namespace,
			"revision":  rec.Revision,
			"updatedAt": rec.UpdatedAt,
			"entries":   rec.Entries,
		}, nil

	case "xworkmate.sync.profile.push":
		snapshot := shared.AsMap(params["snapshot"])
		snapshotID := shared.StringArg(params, "snapshotId", "")
		expectedRev := optionalInt64Param(params, "expectedRevision")
		rec, err := store.PushProfile(tenantID, snapshotID, snapshot, expectedRev, rawBearer)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":             true,
			"tenantId":       rec.TenantID,
			"snapshotId":     rec.SnapshotID,
			"revision":       rec.Revision,
			"checksumSha256": rec.ChecksumSha256,
			"createdAt":      rec.CreatedAt,
			"updatedAt":      rec.UpdatedAt,
		}, nil

	case "xworkmate.sync.profile.pull":
		snapshotID := shared.StringArg(params, "snapshotId", "")
		latest := parseBool(params["latest"]) || strings.TrimSpace(snapshotID) == ""
		rec, err := store.PullProfile(tenantID, snapshotID, latest)
		if err != nil {
			return nil, mapSyncStoreError(err)
		}
		return map[string]any{
			"ok":             true,
			"tenantId":       rec.TenantID,
			"snapshotId":     rec.SnapshotID,
			"revision":       rec.Revision,
			"checksumSha256": rec.ChecksumSha256,
			"createdAt":      rec.CreatedAt,
			"updatedAt":      rec.UpdatedAt,
			"snapshot":       rec.Snapshot,
		}, nil

	case "xworkmate.sync.profile.list":
		items, err := store.ListProfiles(tenantID)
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
