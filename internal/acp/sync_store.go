package acp

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// SyncQuotas defines maximum payload sizes enforced by SyncStore.
type SyncQuotas struct {
	MaxSessionBytes        int64
	MaxProfileBytes        int64
	MaxWorkspaceFileBytes  int64
	MaxWorkspaceTotalBytes int64
	MaxBackupBytes         int64
	MaxMemoryBytes         int64
}

// DefaultSyncQuotas returns the default production quota limits.
func DefaultSyncQuotas() SyncQuotas {
	return SyncQuotas{
		MaxSessionBytes:        2 * 1024 * 1024,  // 2 MiB
		MaxProfileBytes:        5 * 1024 * 1024,  // 5 MiB
		MaxWorkspaceFileBytes:  4 * 1024 * 1024,  // 4 MiB
		MaxWorkspaceTotalBytes: 50 * 1024 * 1024, // 50 MiB
		MaxBackupBytes:         50 * 1024 * 1024, // 50 MiB
		MaxMemoryBytes:         4 * 1024 * 1024,  // 4 MiB
	}
}

// ErrSyncConflict is returned when expectedRevision does not match the current stored revision.
type ErrSyncConflict struct {
	ServerRevision int64
	UpdatedAt      string
}

func (e *ErrSyncConflict) Error() string {
	return fmt.Sprintf("sync_conflict: server revision is %d", e.ServerRevision)
}

var (
	errInvalidPath      = errors.New("invalid path or identifier")
	errForbiddenFile    = errors.New("forbidden secret filename")
	errForbiddenContent = errors.New("payload contains forbidden secret material")
	errQuotaExceeded    = errors.New("payload exceeds sync size quota")
	errChecksumMismatch = errors.New("sha256 checksum mismatch")
	errNotFound         = errors.New("sync resource not found")

	validSegmentRe     = regexp.MustCompile(`^[A-Za-z0-9._:@-]+$`)
	validDateRe        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	rawPostgresDSNRe   = regexp.MustCompile(`(?i)\bpostgres(?:ql)?://[^/\s:@]+:[^/\s@]+@`)
	privateKeyMarkerRe = regexp.MustCompile(`(?i)BEGIN\s+[A-Z0-9\s-]*PRIVATE KEY`)
)

// SyncStore manages tenant-isolated, zero-secret file storage under XWORKMATE_SYNC_ROOT.
type SyncStore struct {
	mu     sync.Mutex
	root   string
	quotas SyncQuotas
}

// NewSyncStore initializes a SyncStore rooted at root (or resolves default root when empty).
func NewSyncStore(root string, quotas *SyncQuotas) *SyncStore {
	resolvedRoot := strings.TrimSpace(root)
	if resolvedRoot == "" {
		resolvedRoot = resolveDefaultSyncRoot()
	}
	q := DefaultSyncQuotas()
	if quotas != nil {
		if quotas.MaxSessionBytes > 0 {
			q.MaxSessionBytes = quotas.MaxSessionBytes
		}
		if quotas.MaxProfileBytes > 0 {
			q.MaxProfileBytes = quotas.MaxProfileBytes
		}
		if quotas.MaxWorkspaceFileBytes > 0 {
			q.MaxWorkspaceFileBytes = quotas.MaxWorkspaceFileBytes
		}
		if quotas.MaxWorkspaceTotalBytes > 0 {
			q.MaxWorkspaceTotalBytes = quotas.MaxWorkspaceTotalBytes
		}
		if quotas.MaxBackupBytes > 0 {
			q.MaxBackupBytes = quotas.MaxBackupBytes
		}
		if quotas.MaxMemoryBytes > 0 {
			q.MaxMemoryBytes = quotas.MaxMemoryBytes
		}
	}
	return &SyncStore{
		root:   filepath.Clean(resolvedRoot),
		quotas: q,
	}
}

func resolveDefaultSyncRoot() string {
	if env := strings.TrimSpace(os.Getenv("XWORKMATE_SYNC_ROOT")); env != "" {
		return env
	}
	const cloudMount = "/mnt/xworkmate"
	if info, err := os.Stat(cloudMount); err == nil && info.IsDir() {
		probe, err := os.CreateTemp(cloudMount, ".sync-probe-*")
		if err == nil {
			probeName := probe.Name()
			_ = probe.Close()
			_ = os.Remove(probeName)
			return cloudMount
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, "sync-root")
	}
	return filepath.Join(os.TempDir(), "xworkmate-sync-root")
}

// sanitizeSegment validates a single path identifier segment (no slashes, "..", or control chars).
func sanitizeSegment(seg string) (string, error) {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" || len(trimmed) > 128 || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("%w: %q", errInvalidPath, seg)
	}
	if strings.ContainsAny(trimmed, "/\\\x00") {
		return "", fmt.Errorf("%w: %q", errInvalidPath, seg)
	}
	if !validSegmentRe.MatchString(trimmed) {
		return "", fmt.Errorf("%w: %q", errInvalidPath, seg)
	}
	return trimmed, nil
}

// sanitizeRelativePath validates a multi-segment relative path within a workspace.
func sanitizeRelativePath(rel string) ([]string, error) {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") || strings.ContainsRune(trimmed, '\x00') {
		return nil, fmt.Errorf("%w: absolute or empty relative path", errInvalidPath)
	}
	if strings.ContainsRune(trimmed, '\\') {
		return nil, fmt.Errorf("%w: backslash not allowed", errInvalidPath)
	}
	parts := strings.Split(trimmed, "/")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("%w: traversal segment %q", errInvalidPath, p)
		}
		cleaned = append(cleaned, p)
	}
	joined := strings.Join(cleaned, "/")
	if isForbiddenSecretFilename(joined) {
		return nil, fmt.Errorf("%w: %s", errForbiddenFile, joined)
	}
	return cleaned, nil
}

// isForbiddenSecretFilename rejects secret/credential filenames anywhere in a path.
func isForbiddenSecretFilename(relPath string) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/")
	lowerFull := strings.ToLower(normalized)
	if lowerFull == ".git/config" || strings.HasSuffix(lowerFull, "/.git/config") {
		return true
	}
	for _, seg := range strings.Split(lowerFull, "/") {
		if seg == "" {
			continue
		}
		if seg == ".env" || strings.HasPrefix(seg, ".env.") {
			return true
		}
		if strings.HasSuffix(seg, ".pem") || strings.HasSuffix(seg, ".key") {
			return true
		}
		switch seg {
		case "id_rsa", "id_ed25519", ".vault-token", ".google-aistudio", ".guance-gfeature-token":
			return true
		}
	}
	return false
}

// containsForbiddenSecret inspects raw bytes for private keys, cloud secrets,
// raw Postgres credentials, or the caller's own bearer token.
func containsForbiddenSecret(data []byte, rawBearerToken string) string {
	if len(data) == 0 {
		return ""
	}
	if privateKeyMarkerRe.Match(data) {
		return "private_key_material"
	}
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return "private_key_marker"
	}
	if bytes.Contains(data, []byte("AWS_SECRET_ACCESS_KEY")) {
		return "aws_secret_access_key"
	}
	if rawPostgresDSNRe.Match(data) {
		return "postgres_dsn_with_credentials"
	}
	trimmedToken := strings.TrimSpace(rawBearerToken)
	if len(trimmedToken) >= 8 && bytes.Contains(data, []byte(trimmedToken)) {
		return "caller_bearer_token"
	}
	return ""
}

// safeJoin joins relParts under base and guarantees the resulting path cannot escape base
// via "..", absolute paths, or existing symlinks.
func safeJoin(base string, relParts ...string) (string, error) {
	cleanBase := filepath.Clean(base)
	for _, part := range relParts {
		if part == "" || part == "." || part == ".." || filepath.IsAbs(part) || strings.ContainsAny(part, "\\\x00") {
			return "", fmt.Errorf("%w: invalid path segment", errInvalidPath)
		}
		for _, sub := range strings.Split(part, "/") {
			if sub == "" || sub == "." || sub == ".." {
				return "", fmt.Errorf("%w: invalid nested segment", errInvalidPath)
			}
		}
	}
	joined := filepath.Clean(filepath.Join(append([]string{cleanBase}, relParts...)...))
	if joined != cleanBase && !strings.HasPrefix(joined, cleanBase+string(os.PathSeparator)) {
		return "", fmt.Errorf("%w: path escapes root", errInvalidPath)
	}

	// Ensure root exists (or check symlink resolution on deepest existing ancestor).
	evalBase := cleanBase
	if resolved, err := filepath.EvalSymlinks(cleanBase); err == nil {
		evalBase = resolved
	}

	// Walk up from joined until we find an existing ancestor and verify EvalSymlinks stays inside evalBase.
	cur := joined
	var suffix []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", fmt.Errorf("%w: symlink resolution failed", errInvalidPath)
			}
			if resolved != evalBase && !strings.HasPrefix(resolved, evalBase+string(os.PathSeparator)) {
				return "", fmt.Errorf("%w: symlink escapes tenant root", errInvalidPath)
			}
			// Reconstruct final path with resolved ancestor to prevent TOCTOU on intermediate symlinks.
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return resolved, nil
		}
		if cur == cleanBase {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
	return joined, nil
}

// splitTenantScope validates either a single dedicated tenant segment
// (`<tenantId>`) or a two-segment shared-tenant account scope
// (`<sharedTenantId>/<accountId>`). Any traversal, empty segment, or 3+ depth
// is rejected.
func splitTenantScope(tenantScope string) ([]string, error) {
	trimmed := strings.TrimSpace(tenantScope)
	if trimmed == "" || strings.ContainsRune(trimmed, '\\') || strings.ContainsRune(trimmed, '\x00') {
		return nil, fmt.Errorf("%w: invalid tenant scope %q", errInvalidPath, tenantScope)
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) < 1 || len(parts) > 2 {
		return nil, fmt.Errorf("%w: invalid tenant scope depth %q", errInvalidPath, tenantScope)
	}
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		safe, err := sanitizeSegment(p)
		if err != nil {
			return nil, err
		}
		cleaned = append(cleaned, safe)
	}
	return cleaned, nil
}

func (s *SyncStore) tenantRoot(tenantID string) (string, error) {
	parts, err := splitTenantScope(tenantID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return "", err
	}
	joinParts := make([]string, 0, 1+len(parts))
	joinParts = append(joinParts, "tenants")
	joinParts = append(joinParts, parts...)
	dir, err := safeJoin(s.root, joinParts...)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func decodeBase64Payload(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []byte{}, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 payload: %w", err)
	}
	return decoded, nil
}

// canonicalJSONNoEscape matches JS JSON.stringify(canonicalizeValue(obj))
// (lexicographically sorted keys, compact, without HTML escaping <, >, &).
func canonicalJSONNoEscape(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}

// verifyProfileSnapshotChecksum verifies checksumSha256 against the canonical
// SHA-256 of the snapshot excluding checksumSha256 (matching TypeScript's
// computeSnapshotChecksum in dsh-profile-backup-rollback-and-cloud-sync).
func verifyProfileSnapshotChecksum(snapshot map[string]any) (string, error) {
	rawChecksum, hasChecksum := snapshot["checksumSha256"]
	checksumStr, _ := rawChecksum.(string)
	checksumStr = strings.TrimSpace(checksumStr)
	if !hasChecksum || checksumStr == "" {
		return "", nil
	}
	cloned := make(map[string]any, len(snapshot))
	for k, v := range snapshot {
		if k == "checksumSha256" {
			continue
		}
		cloned[k] = v
	}
	canonical, err := canonicalJSONNoEscape(cloned)
	if err != nil {
		return "", err
	}
	expected := sha256Hex(canonical)
	if !strings.EqualFold(expected, checksumStr) {
		return "", fmt.Errorf("%w: snapshot checksumSha256 invalid", errChecksumMismatch)
	}
	return expected, nil
}

// --- Stored record structs ---

type StoredSyncEvent struct {
	Seq       int64          `json:"seq"`
	Type      string         `json:"type,omitempty"`
	Role      string         `json:"role,omitempty"`
	Content   any            `json:"content,omitempty"`
	Payload   map[string]any `json:"payload,omitempty"`
	CreatedAt string         `json:"createdAt,omitempty"`
}

type StoredSyncSession struct {
	SessionID string            `json:"sessionId"`
	TenantID  string            `json:"tenantId"`
	Title     string            `json:"title,omitempty"`
	Revision  int64             `json:"revision"`
	LastSeq   int64             `json:"lastSeq"`
	FirstSeq  int64             `json:"firstSeq"`
	UpdatedAt string            `json:"updatedAt"`
	Metadata  map[string]any    `json:"metadata,omitempty"`
	Events    []StoredSyncEvent `json:"events"`
}

type StoredWorkspaceManifest struct {
	WorkspaceID string           `json:"workspaceId"`
	TenantID    string           `json:"tenantId"`
	Revision    int64            `json:"revision"`
	UpdatedAt   string           `json:"updatedAt"`
	Metadata    map[string]any   `json:"metadata,omitempty"`
	Files       []map[string]any `json:"files"`
}

type StoredMemoryNamespace struct {
	Namespace string           `json:"namespace"`
	TenantID  string           `json:"tenantId"`
	Revision  int64            `json:"revision"`
	UpdatedAt string           `json:"updatedAt"`
	Entries   []map[string]any `json:"entries"`
}

type StoredProfileSnapshot struct {
	SnapshotID     string         `json:"snapshotId"`
	TenantID       string         `json:"tenantId"`
	Revision       int64          `json:"revision"`
	ChecksumSha256 string         `json:"checksumSha256,omitempty"`
	CreatedAt      string         `json:"createdAt"`
	UpdatedAt      string         `json:"updatedAt"`
	Snapshot       map[string]any `json:"snapshot"`
}

// --- Session operations ---

func (s *SyncStore) PushSession(tenantID, sessionID, title string, metadata map[string]any, events []StoredSyncEvent, expectedRevision *int64, rawBearer string) (StoredSyncSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeID, err := sanitizeSegment(sessionID)
	if err != nil {
		return StoredSyncSession{}, err
	}
	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return StoredSyncSession{}, err
	}
	path, err := safeJoin(tRoot, "sync", "sessions", safeID+".json")
	if err != nil {
		return StoredSyncSession{}, err
	}

	var existing StoredSyncSession
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &existing)
	}
	if expectedRevision != nil && existing.Revision != *expectedRevision {
		return StoredSyncSession{}, &ErrSyncConflict{ServerRevision: existing.Revision, UpdatedAt: existing.UpdatedAt}
	}
	if err := ValidateCanonicalSyncEvents(events); err != nil {
		return StoredSyncSession{}, err
	}

	// Normalize event sequence numbers monotonically.
	var firstSeq, lastSeq int64
	normalized := make([]StoredSyncEvent, 0, len(events))
	var nextSeq int64 = 1
	for _, ev := range events {
		if ev.Seq <= 0 {
			ev.Seq = nextSeq
		}
		if ev.Seq >= nextSeq {
			nextSeq = ev.Seq + 1
		}
		if firstSeq == 0 || ev.Seq < firstSeq {
			firstSeq = ev.Seq
		}
		if ev.Seq > lastSeq {
			lastSeq = ev.Seq
		}
		normalized = append(normalized, ev)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	next := StoredSyncSession{
		SessionID: safeID,
		TenantID:  tenantID,
		Title:     title,
		Revision:  existing.Revision + 1,
		FirstSeq:  firstSeq,
		LastSeq:   lastSeq,
		UpdatedAt: now,
		Metadata:  metadata,
		Events:    normalized,
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return StoredSyncSession{}, err
	}
	if int64(len(encoded)) > s.quotas.MaxSessionBytes {
		return StoredSyncSession{}, fmt.Errorf("%w: session exceeds %d bytes", errQuotaExceeded, s.quotas.MaxSessionBytes)
	}
	if reason := containsForbiddenSecret(encoded, rawBearer); reason != "" {
		return StoredSyncSession{}, fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}
	if err := writeFileAtomic(path, encoded); err != nil {
		return StoredSyncSession{}, err
	}
	return next, nil
}

func (s *SyncStore) PullSession(tenantID, sessionID string, afterSeq int64) (StoredSyncSession, []StoredSyncEvent, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeID, err := sanitizeSegment(sessionID)
	if err != nil {
		return StoredSyncSession{}, nil, false, err
	}
	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return StoredSyncSession{}, nil, false, err
	}
	path, err := safeJoin(tRoot, "sync", "sessions", safeID+".json")
	if err != nil {
		return StoredSyncSession{}, nil, false, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return StoredSyncSession{}, nil, false, errNotFound
		}
		return StoredSyncSession{}, nil, false, err
	}
	var sess StoredSyncSession
	if err := json.Unmarshal(raw, &sess); err != nil {
		return StoredSyncSession{}, nil, false, err
	}

	truncated := false
	if afterSeq > 0 && sess.FirstSeq > 0 && afterSeq+1 < sess.FirstSeq {
		truncated = true
	}
	replayed := make([]StoredSyncEvent, 0, len(sess.Events))
	for _, ev := range sess.Events {
		if ev.Seq > afterSeq {
			replayed = append(replayed, ev)
		}
	}
	return sess, replayed, truncated, nil
}

func (s *SyncStore) ListSessions(tenantID string, limit int) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return nil, err
	}
	dir, err := safeJoin(tRoot, "sync", "sessions")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []map[string]any{}, nil
		}
		return nil, err
	}
	sessions := make([]StoredSyncSession, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var sess StoredSyncSession
		if err := json.Unmarshal(raw, &sess); err == nil {
			sessions = append(sessions, sess)
		}
	}
	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].UpdatedAt > sessions[j].UpdatedAt
	})
	if limit > 0 && len(sessions) > limit {
		sessions = sessions[:limit]
	}
	out := make([]map[string]any, 0, len(sessions))
	for _, sess := range sessions {
		out = append(out, map[string]any{
			"sessionId": sess.SessionID,
			"title":     sess.Title,
			"revision":  sess.Revision,
			"lastSeq":   sess.LastSeq,
			"updatedAt": sess.UpdatedAt,
		})
	}
	return out, nil
}

// --- Workspace operations ---

func (s *SyncStore) PushWorkspaceManifest(tenantID, workspaceID string, files []map[string]any, metadata map[string]any, expectedRevision *int64, rawBearer string) (StoredWorkspaceManifest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeWS, err := sanitizeSegment(workspaceID)
	if err != nil {
		return StoredWorkspaceManifest{}, err
	}
	for _, f := range files {
		p, _ := f["path"].(string)
		if p == "" {
			p, _ = f["relPath"].(string)
		}
		if _, err := sanitizeRelativePath(p); err != nil {
			return StoredWorkspaceManifest{}, err
		}
	}

	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return StoredWorkspaceManifest{}, err
	}
	path, err := safeJoin(tRoot, "sync", "workspaces", safeWS, "manifest.json")
	if err != nil {
		return StoredWorkspaceManifest{}, err
	}
	var existing StoredWorkspaceManifest
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &existing)
	}
	if expectedRevision != nil && existing.Revision != *expectedRevision {
		return StoredWorkspaceManifest{}, &ErrSyncConflict{ServerRevision: existing.Revision, UpdatedAt: existing.UpdatedAt}
	}

	next := StoredWorkspaceManifest{
		WorkspaceID: safeWS,
		TenantID:    tenantID,
		Revision:    existing.Revision + 1,
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		Metadata:    metadata,
		Files:       files,
	}
	if next.Files == nil {
		next.Files = []map[string]any{}
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return StoredWorkspaceManifest{}, err
	}
	if int64(len(encoded)) > s.quotas.MaxWorkspaceFileBytes {
		return StoredWorkspaceManifest{}, fmt.Errorf("%w: workspace manifest exceeds %d bytes", errQuotaExceeded, s.quotas.MaxWorkspaceFileBytes)
	}
	if reason := containsForbiddenSecret(encoded, rawBearer); reason != "" {
		return StoredWorkspaceManifest{}, fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}
	if err := writeFileAtomic(path, encoded); err != nil {
		return StoredWorkspaceManifest{}, err
	}
	return next, nil
}

func (s *SyncStore) PullWorkspaceManifest(tenantID, workspaceID string) (StoredWorkspaceManifest, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeWS, err := sanitizeSegment(workspaceID)
	if err != nil {
		return StoredWorkspaceManifest{}, false, err
	}
	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return StoredWorkspaceManifest{}, false, err
	}
	path, err := safeJoin(tRoot, "sync", "workspaces", safeWS, "manifest.json")
	if err != nil {
		return StoredWorkspaceManifest{}, false, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return StoredWorkspaceManifest{WorkspaceID: safeWS, TenantID: tenantID, Revision: 0, Files: []map[string]any{}}, false, nil
		}
		return StoredWorkspaceManifest{}, false, err
	}
	var manifest StoredWorkspaceManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return StoredWorkspaceManifest{}, false, err
	}
	return manifest, true, nil
}

func (s *SyncStore) PutWorkspaceFile(tenantID, workspaceID, relPath string, content []byte, expectedSHA256, rawBearer string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeWS, err := sanitizeSegment(workspaceID)
	if err != nil {
		return "", "", err
	}
	relParts, err := sanitizeRelativePath(relPath)
	if err != nil {
		return "", "", err
	}
	if int64(len(content)) > s.quotas.MaxWorkspaceFileBytes {
		return "", "", fmt.Errorf("%w: workspace file exceeds %d bytes", errQuotaExceeded, s.quotas.MaxWorkspaceFileBytes)
	}
	actualSHA := sha256Hex(content)
	if strings.TrimSpace(expectedSHA256) != "" && !strings.EqualFold(actualSHA, strings.TrimSpace(expectedSHA256)) {
		return "", "", fmt.Errorf("%w: expected %s got %s", errChecksumMismatch, expectedSHA256, actualSHA)
	}
	if reason := containsForbiddenSecret(content, rawBearer); reason != "" {
		return "", "", fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}

	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return "", "", err
	}
	filesRoot, err := safeJoin(tRoot, "sync", "workspaces", safeWS, "files")
	if err != nil {
		return "", "", err
	}
	target, err := safeJoin(filesRoot, relParts...)
	if err != nil {
		return "", "", err
	}

	// Enforce total workspace size quota (accounting for replacing an existing file).
	var existingSize int64
	if info, err := os.Stat(target); err == nil {
		existingSize = info.Size()
	}
	totalSize, err := dirSizeBytes(filesRoot)
	if err != nil {
		return "", "", err
	}
	if totalSize-existingSize+int64(len(content)) > s.quotas.MaxWorkspaceTotalBytes {
		return "", "", fmt.Errorf("%w: workspace total exceeds %d bytes", errQuotaExceeded, s.quotas.MaxWorkspaceTotalBytes)
	}

	if err := writeFileAtomic(target, content); err != nil {
		return "", "", err
	}
	return actualSHA, time.Now().UTC().Format(time.RFC3339Nano), nil
}

func (s *SyncStore) GetWorkspaceFile(tenantID, workspaceID, relPath string) ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeWS, err := sanitizeSegment(workspaceID)
	if err != nil {
		return nil, "", err
	}
	relParts, err := sanitizeRelativePath(relPath)
	if err != nil {
		return nil, "", err
	}
	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return nil, "", err
	}
	filesRoot, err := safeJoin(tRoot, "sync", "workspaces", safeWS, "files")
	if err != nil {
		return nil, "", err
	}
	target, err := safeJoin(filesRoot, relParts...)
	if err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", errNotFound
		}
		return nil, "", err
	}
	return raw, sha256Hex(raw), nil
}

// --- Backup operations ---

func (s *SyncStore) PushBackup(tenantID, dateStr, filename string, content []byte, expectedSHA256, rawBearer string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dateTrim := strings.TrimSpace(dateStr)
	if !validDateRe.MatchString(dateTrim) {
		return "", "", fmt.Errorf("%w: date must be YYYY-MM-DD", errInvalidPath)
	}
	if _, err := time.Parse("2006-01-02", dateTrim); err != nil {
		return "", "", fmt.Errorf("%w: invalid date %q", errInvalidPath, dateTrim)
	}
	safeFile, err := sanitizeSegment(filename)
	if err != nil {
		return "", "", err
	}
	if isForbiddenSecretFilename(safeFile) {
		return "", "", fmt.Errorf("%w: %s", errForbiddenFile, safeFile)
	}
	if int64(len(content)) > s.quotas.MaxBackupBytes {
		return "", "", fmt.Errorf("%w: backup exceeds %d bytes", errQuotaExceeded, s.quotas.MaxBackupBytes)
	}
	actualSHA := sha256Hex(content)
	if strings.TrimSpace(expectedSHA256) != "" && !strings.EqualFold(actualSHA, strings.TrimSpace(expectedSHA256)) {
		return "", "", fmt.Errorf("%w: expected %s got %s", errChecksumMismatch, expectedSHA256, actualSHA)
	}
	if reason := containsForbiddenSecret(content, rawBearer); reason != "" {
		return "", "", fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}

	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return "", "", err
	}
	target, err := safeJoin(tRoot, "backups", dateTrim, safeFile)
	if err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(target, content); err != nil {
		return "", "", err
	}
	return actualSHA, time.Now().UTC().Format(time.RFC3339Nano), nil
}

func (s *SyncStore) ListBackups(tenantID, dateFilter string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return nil, err
	}
	backupsRoot, err := safeJoin(tRoot, "backups")
	if err != nil {
		return nil, err
	}
	var dates []string
	if trimmed := strings.TrimSpace(dateFilter); trimmed != "" {
		if !validDateRe.MatchString(trimmed) {
			return nil, fmt.Errorf("%w: date must be YYYY-MM-DD", errInvalidPath)
		}
		dates = []string{trimmed}
	} else {
		dirEntries, err := os.ReadDir(backupsRoot)
		if err != nil {
			if os.IsNotExist(err) {
				return []map[string]any{}, nil
			}
			return nil, err
		}
		for _, de := range dirEntries {
			if de.IsDir() && validDateRe.MatchString(de.Name()) {
				dates = append(dates, de.Name())
			}
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dates)))

	out := make([]map[string]any, 0)
	for _, d := range dates {
		dayDir, err := safeJoin(backupsRoot, d)
		if err != nil {
			continue
		}
		files, err := os.ReadDir(dayDir)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || strings.HasPrefix(f.Name(), ".tmp-") {
				continue
			}
			fullPath := filepath.Join(dayDir, f.Name())
			raw, err := os.ReadFile(fullPath)
			if err != nil {
				continue
			}
			info, _ := f.Info()
			modTime := ""
			if info != nil {
				modTime = info.ModTime().UTC().Format(time.RFC3339Nano)
			}
			out = append(out, map[string]any{
				"date":      d,
				"filename":  f.Name(),
				"sizeBytes": len(raw),
				"sha256":    sha256Hex(raw),
				"updatedAt": modTime,
			})
		}
	}
	return out, nil
}

func (s *SyncStore) PullBackup(tenantID, dateStr, filename string) ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dateTrim := strings.TrimSpace(dateStr)
	if !validDateRe.MatchString(dateTrim) {
		return nil, "", fmt.Errorf("%w: date must be YYYY-MM-DD", errInvalidPath)
	}
	safeFile, err := sanitizeSegment(filename)
	if err != nil {
		return nil, "", err
	}
	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return nil, "", err
	}
	target, err := safeJoin(tRoot, "backups", dateTrim, safeFile)
	if err != nil {
		return nil, "", err
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", errNotFound
		}
		return nil, "", err
	}
	return raw, sha256Hex(raw), nil
}

// --- Memory operations ---

func (s *SyncStore) PushMemory(tenantID, namespace string, entries []map[string]any, expectedRevision *int64, rawBearer string) (StoredMemoryNamespace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeNS, err := sanitizeSegment(namespace)
	if err != nil {
		return StoredMemoryNamespace{}, err
	}
	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return StoredMemoryNamespace{}, err
	}
	path, err := safeJoin(tRoot, "sync", "memory", safeNS+".json")
	if err != nil {
		return StoredMemoryNamespace{}, err
	}
	var existing StoredMemoryNamespace
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &existing)
	}
	if expectedRevision != nil && existing.Revision != *expectedRevision {
		return StoredMemoryNamespace{}, &ErrSyncConflict{ServerRevision: existing.Revision, UpdatedAt: existing.UpdatedAt}
	}
	if entries == nil {
		entries = []map[string]any{}
	}
	next := StoredMemoryNamespace{
		Namespace: safeNS,
		TenantID:  tenantID,
		Revision:  existing.Revision + 1,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Entries:   entries,
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return StoredMemoryNamespace{}, err
	}
	if int64(len(encoded)) > s.quotas.MaxMemoryBytes {
		return StoredMemoryNamespace{}, fmt.Errorf("%w: memory namespace exceeds %d bytes", errQuotaExceeded, s.quotas.MaxMemoryBytes)
	}
	if reason := containsForbiddenSecret(encoded, rawBearer); reason != "" {
		return StoredMemoryNamespace{}, fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}
	if err := writeFileAtomic(path, encoded); err != nil {
		return StoredMemoryNamespace{}, err
	}
	return next, nil
}

func (s *SyncStore) PullMemory(tenantID, namespace string) (StoredMemoryNamespace, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	safeNS, err := sanitizeSegment(namespace)
	if err != nil {
		return StoredMemoryNamespace{}, false, err
	}
	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return StoredMemoryNamespace{}, false, err
	}
	path, err := safeJoin(tRoot, "sync", "memory", safeNS+".json")
	if err != nil {
		return StoredMemoryNamespace{}, false, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return StoredMemoryNamespace{Namespace: safeNS, TenantID: tenantID, Revision: 0, Entries: []map[string]any{}}, false, nil
		}
		return StoredMemoryNamespace{}, false, err
	}
	var rec StoredMemoryNamespace
	if err := json.Unmarshal(raw, &rec); err != nil {
		return StoredMemoryNamespace{}, false, err
	}
	return rec, true, nil
}

// --- Profile snapshot operations ---

func (s *SyncStore) PushProfile(tenantID, snapshotID string, snapshot map[string]any, expectedRevision *int64, rawBearer string) (StoredProfileSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if snapshot == nil {
		return StoredProfileSnapshot{}, fmt.Errorf("%w: snapshot is required", errInvalidPath)
	}
	if strings.TrimSpace(snapshotID) == "" {
		if id, ok := snapshot["snapshotId"].(string); ok && strings.TrimSpace(id) != "" {
			snapshotID = id
		} else if id, ok := snapshot["id"].(string); ok && strings.TrimSpace(id) != "" {
			snapshotID = id
		} else {
			snapshotID = fmt.Sprintf("snap-%d", time.Now().UTC().UnixNano())
		}
	}
	safeID, err := sanitizeSegment(snapshotID)
	if err != nil {
		return StoredProfileSnapshot{}, err
	}
	verifiedChecksum, err := verifyProfileSnapshotChecksum(snapshot)
	if err != nil {
		return StoredProfileSnapshot{}, err
	}

	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return StoredProfileSnapshot{}, err
	}
	path, err := safeJoin(tRoot, "sync", "profiles", safeID+".json")
	if err != nil {
		return StoredProfileSnapshot{}, err
	}
	var existing StoredProfileSnapshot
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &existing)
	}
	if expectedRevision != nil && existing.Revision != *expectedRevision {
		return StoredProfileSnapshot{}, &ErrSyncConflict{ServerRevision: existing.Revision, UpdatedAt: existing.UpdatedAt}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	createdAt, _ := snapshot["createdAt"].(string)
	if strings.TrimSpace(createdAt) == "" {
		createdAt = now
	}
	next := StoredProfileSnapshot{
		SnapshotID:     safeID,
		TenantID:       tenantID,
		Revision:       existing.Revision + 1,
		ChecksumSha256: verifiedChecksum,
		CreatedAt:      createdAt,
		UpdatedAt:      now,
		Snapshot:       snapshot,
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return StoredProfileSnapshot{}, err
	}
	if int64(len(encoded)) > s.quotas.MaxProfileBytes {
		return StoredProfileSnapshot{}, fmt.Errorf("%w: profile snapshot exceeds %d bytes", errQuotaExceeded, s.quotas.MaxProfileBytes)
	}
	if reason := containsForbiddenSecret(encoded, rawBearer); reason != "" {
		return StoredProfileSnapshot{}, fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}
	if err := writeFileAtomic(path, encoded); err != nil {
		return StoredProfileSnapshot{}, err
	}
	return next, nil
}

func (s *SyncStore) PullProfile(tenantID, snapshotID string, latest bool) (StoredProfileSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return StoredProfileSnapshot{}, err
	}
	dir, err := safeJoin(tRoot, "sync", "profiles")
	if err != nil {
		return StoredProfileSnapshot{}, err
	}
	if !latest && strings.TrimSpace(snapshotID) != "" {
		safeID, err := sanitizeSegment(snapshotID)
		if err != nil {
			return StoredProfileSnapshot{}, err
		}
		path, err := safeJoin(dir, safeID+".json")
		if err != nil {
			return StoredProfileSnapshot{}, err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				return StoredProfileSnapshot{}, errNotFound
			}
			return StoredProfileSnapshot{}, err
		}
		var rec StoredProfileSnapshot
		if err := json.Unmarshal(raw, &rec); err != nil {
			return StoredProfileSnapshot{}, err
		}
		return rec, nil
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return StoredProfileSnapshot{}, errNotFound
		}
		return StoredProfileSnapshot{}, err
	}
	var best *StoredProfileSnapshot
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var rec StoredProfileSnapshot
		if err := json.Unmarshal(raw, &rec); err != nil {
			continue
		}
		if best == nil || rec.UpdatedAt > best.UpdatedAt {
			copied := rec
			best = &copied
		}
	}
	if best == nil {
		return StoredProfileSnapshot{}, errNotFound
	}
	return *best, nil
}

func (s *SyncStore) ListProfiles(tenantID string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tRoot, err := s.tenantRoot(tenantID)
	if err != nil {
		return nil, err
	}
	dir, err := safeJoin(tRoot, "sync", "profiles")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []map[string]any{}, nil
		}
		return nil, err
	}
	items := make([]StoredProfileSnapshot, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var rec StoredProfileSnapshot
		if err := json.Unmarshal(raw, &rec); err == nil {
			items = append(items, rec)
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].UpdatedAt > items[j].UpdatedAt
	})
	out := make([]map[string]any, 0, len(items))
	for _, rec := range items {
		out = append(out, map[string]any{
			"snapshotId":     rec.SnapshotID,
			"revision":       rec.Revision,
			"checksumSha256": rec.ChecksumSha256,
			"createdAt":      rec.CreatedAt,
			"updatedAt":      rec.UpdatedAt,
		})
	}
	return out, nil
}

func dirSizeBytes(root string) (int64, error) {
	var total int64
	if _, err := os.Stat(root); err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	err := filepath.Walk(root, func(_ string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total, err
}
