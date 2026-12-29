package acp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// EnvSyncStore defines the persistence boundary for xworkmate.env.* RPCs and
// xworkmate_meta metadata records. Implementations exist for PostgreSQL
// (xworkmate_meta schema) and the file-backed XWORKMATE_SYNC_ROOT store.
type EnvSyncStore interface {
	PushEnvSnapshot(ctx context.Context, identity EnvAccountIdentity, snapshotID string, inv EnvInventoryV1, canonicalJSON []byte) (StoredEnvSnapshot, error)
	ListEnvSnapshots(ctx context.Context, identity EnvAccountIdentity, edition string, limit int) ([]StoredEnvSnapshotSummary, error)
	GetLatestEnvSnapshotByEdition(ctx context.Context, identity EnvAccountIdentity, edition string) (StoredEnvSnapshot, bool, error)
	GetDesiredEnvProfile(ctx context.Context, identity EnvAccountIdentity) (StoredEnvDesiredProfile, bool, error)
	PutDesiredEnvProfile(ctx context.Context, identity EnvAccountIdentity, desiredYAML string, expectedRevision *int64, updatedByDeviceID string) (StoredEnvDesiredProfile, error)
	GetAccountStorageQuota(ctx context.Context, identity EnvAccountIdentity) (AccountStorageQuota, bool, error)
	GetAccountStorageUsage(ctx context.Context, identity EnvAccountIdentity) (AccountStorageUsage, bool, error)
}

// FileEnvSyncStore implements EnvSyncStore on disk under XWORKMATE_SYNC_ROOT:
//
//	<root>/tenants/<tenantId>/<accountId>/env/
//	  snapshots/<edition>/<snapshotId>.json
//	  desired-env.json
//	  quota.json
//	  usage.json
type FileEnvSyncStore struct {
	mu                    sync.Mutex
	root                  string
	maxSnapshotBytes      int64
	maxSnapshotsPerEd     int
	maxDesiredProfileSize int64
}

// NewFileEnvSyncStore creates a file-backed EnvSyncStore rooted at root (or default XWORKMATE_SYNC_ROOT).
func NewFileEnvSyncStore(root string) *FileEnvSyncStore {
	resolved := strings.TrimSpace(root)
	if resolved == "" {
		resolved = resolveDefaultSyncRoot()
	}
	return &FileEnvSyncStore{
		root:                  filepath.Clean(resolved),
		maxSnapshotBytes:      DefaultEnvSnapshotMaxBytes,
		maxSnapshotsPerEd:     DefaultEnvSnapshotsPerEdition,
		maxDesiredProfileSize: DefaultSyncQuotas().MaxProfileBytes,
	}
}

func (s *FileEnvSyncStore) accountEnvRoot(identity EnvAccountIdentity) (string, string, string, error) {
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return "", "", "", err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return "", "", "", err
	}
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return "", "", "", err
	}
	dir, err := safeJoin(s.root, "tenants", tenantID, accountID, "env")
	if err != nil {
		return "", "", "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", "", err
	}
	return dir, tenantID, accountID, nil
}

func (s *FileEnvSyncStore) readQuotaLocked(envRoot, tenantID, accountID string) (AccountStorageQuota, bool) {
	qPath, err := safeJoin(envRoot, "quota.json")
	if err != nil {
		return s.defaultQuota(tenantID, accountID), false
	}
	raw, err := os.ReadFile(qPath)
	if err != nil {
		return s.defaultQuota(tenantID, accountID), false
	}
	var q AccountStorageQuota
	if err := json.Unmarshal(raw, &q); err != nil {
		return s.defaultQuota(tenantID, accountID), false
	}
	if q.MaxEnvSnapshotBytes <= 0 {
		q.MaxEnvSnapshotBytes = s.maxSnapshotBytes
	}
	if q.MaxEnvSnapshotsPerEdition <= 0 {
		q.MaxEnvSnapshotsPerEdition = s.maxSnapshotsPerEd
	}
	return q, true
}

func (s *FileEnvSyncStore) defaultQuota(tenantID, accountID string) AccountStorageQuota {
	d := DefaultSyncQuotas()
	return AccountStorageQuota{
		TenantID:                  tenantID,
		AccountID:                 accountID,
		MaxSessionBytes:           d.MaxSessionBytes,
		MaxProfileBytes:           d.MaxProfileBytes,
		MaxWorkspaceFileBytes:     d.MaxWorkspaceFileBytes,
		MaxWorkspaceTotalBytes:    d.MaxWorkspaceTotalBytes,
		MaxBackupBytes:            d.MaxBackupBytes,
		MaxMemoryBytes:            d.MaxMemoryBytes,
		MaxEnvSnapshotBytes:       s.maxSnapshotBytes,
		MaxEnvSnapshotsPerEdition: s.maxSnapshotsPerEd,
	}
}

func (s *FileEnvSyncStore) PushEnvSnapshot(_ context.Context, identity EnvAccountIdentity, snapshotID string, inv EnvInventoryV1, canonicalJSON []byte) (StoredEnvSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if inv.Edition != EnvEditionDesktop && inv.Edition != EnvEditionCloudWeb {
		return StoredEnvSnapshot{}, fmt.Errorf("%w: invalid edition %q", errInvalidEnvInventory, inv.Edition)
	}
	envRoot, tenantID, accountID, err := s.accountEnvRoot(identity)
	if err != nil {
		return StoredEnvSnapshot{}, err
	}
	quota, _ := s.readQuotaLocked(envRoot, tenantID, accountID)
	if int64(len(canonicalJSON)) > quota.MaxEnvSnapshotBytes {
		return StoredEnvSnapshot{}, fmt.Errorf("%w: env snapshot exceeds %d bytes", errQuotaExceeded, quota.MaxEnvSnapshotBytes)
	}

	safeID := strings.TrimSpace(snapshotID)
	if safeID == "" {
		safeID = fmt.Sprintf("env-%s-%s", inv.Edition, uuid.NewString())
	} else {
		safeID, err = sanitizeSegment(safeID)
		if err != nil {
			return StoredEnvSnapshot{}, err
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	rec := StoredEnvSnapshot{
		TenantID:       tenantID,
		AccountID:      accountID,
		SnapshotID:     safeID,
		SchemaVersion:  inv.SchemaVersion,
		DeviceID:       inv.DeviceID,
		Edition:        inv.Edition,
		Platform:       inv.Platform,
		Arch:           inv.Arch,
		OSVersion:      inv.OSVersion,
		ReportedAt:     inv.ReportedAt,
		Inventory:      inv,
		SizeBytes:      int64(len(canonicalJSON)),
		ChecksumSHA256: sha256Hex(canonicalJSON),
		CreatedAt:      now,
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return StoredEnvSnapshot{}, err
	}

	edDir, err := safeJoin(envRoot, "snapshots", inv.Edition)
	if err != nil {
		return StoredEnvSnapshot{}, err
	}
	target, err := safeJoin(edDir, safeID+".json")
	if err != nil {
		return StoredEnvSnapshot{}, err
	}
	if err := writeFileAtomic(target, encoded); err != nil {
		return StoredEnvSnapshot{}, err
	}

	if err := s.pruneEditionSnapshotsLocked(edDir, quota.MaxEnvSnapshotsPerEdition); err != nil {
		return StoredEnvSnapshot{}, err
	}
	if _, err := s.recomputeUsageLocked(envRoot, tenantID, accountID); err != nil {
		return StoredEnvSnapshot{}, err
	}
	return rec, nil
}

func (s *FileEnvSyncStore) pruneEditionSnapshotsLocked(edDir string, maxKeep int) error {
	if maxKeep <= 0 {
		return nil
	}
	snaps, err := readSnapshotsFromDir(edDir)
	if err != nil || len(snaps) <= maxKeep {
		return err
	}
	sortEnvSnapshotsDesc(snaps)
	for _, old := range snaps[maxKeep:] {
		p, err := safeJoin(edDir, old.SnapshotID+".json")
		if err != nil {
			continue
		}
		_ = os.Remove(p)
	}
	return nil
}

func (s *FileEnvSyncStore) recomputeUsageLocked(envRoot, tenantID, accountID string) (AccountStorageUsage, error) {
	var totalBytes int64
	var count int
	for _, ed := range []string{EnvEditionDesktop, EnvEditionCloudWeb} {
		edDir, err := safeJoin(envRoot, "snapshots", ed)
		if err != nil {
			continue
		}
		snaps, err := readSnapshotsFromDir(edDir)
		if err != nil {
			continue
		}
		for _, snap := range snaps {
			totalBytes += snap.SizeBytes
			count++
		}
	}
	var profileBytes int64
	if profPath, err := safeJoin(envRoot, "desired-env.json"); err == nil {
		if raw, err := os.ReadFile(profPath); err == nil {
			var p StoredEnvDesiredProfile
			if json.Unmarshal(raw, &p) == nil {
				profileBytes = p.SizeBytes
			}
		}
	}
	usage := AccountStorageUsage{
		TenantID:         tenantID,
		AccountID:        accountID,
		ProfileBytes:     profileBytes,
		EnvSnapshotBytes: totalBytes,
		EnvSnapshotCount: count,
		MeasuredAt:       time.Now().UTC().Format(time.RFC3339Nano),
	}
	encoded, err := json.Marshal(usage)
	if err != nil {
		return usage, err
	}
	usagePath, err := safeJoin(envRoot, "usage.json")
	if err != nil {
		return usage, err
	}
	if err := writeFileAtomic(usagePath, encoded); err != nil {
		return usage, err
	}
	return usage, nil
}

func readSnapshotsFromDir(dir string) ([]StoredEnvSnapshot, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []StoredEnvSnapshot{}, nil
		}
		return nil, err
	}
	out := make([]StoredEnvSnapshot, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var rec StoredEnvSnapshot
		if err := json.Unmarshal(raw, &rec); err == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

func sortEnvSnapshotsDesc(snaps []StoredEnvSnapshot) {
	sort.Slice(snaps, func(i, j int) bool {
		ti, errI := parseRFC3339Timestamp(snaps[i].ReportedAt)
		tj, errJ := parseRFC3339Timestamp(snaps[j].ReportedAt)
		if errI == nil && errJ == nil && !ti.Equal(tj) {
			return ti.After(tj)
		}
		ci, errCI := parseRFC3339Timestamp(snaps[i].CreatedAt)
		cj, errCJ := parseRFC3339Timestamp(snaps[j].CreatedAt)
		if errCI == nil && errCJ == nil && !ci.Equal(cj) {
			return ci.After(cj)
		}
		return snaps[i].SnapshotID > snaps[j].SnapshotID
	})
}

func toEnvSnapshotSummary(rec StoredEnvSnapshot) StoredEnvSnapshotSummary {
	return StoredEnvSnapshotSummary{
		SnapshotID:     rec.SnapshotID,
		SchemaVersion:  rec.SchemaVersion,
		DeviceID:       rec.DeviceID,
		Edition:        rec.Edition,
		Platform:       rec.Platform,
		Arch:           rec.Arch,
		OSVersion:      rec.OSVersion,
		ReportedAt:     rec.ReportedAt,
		ToolCount:      len(rec.Inventory.Tools),
		SkillCount:     len(rec.Inventory.Skills),
		WorkspaceCount: len(rec.Inventory.Workspaces),
		SecretRefCount: len(rec.Inventory.SecretRefs),
		SizeBytes:      rec.SizeBytes,
		ChecksumSHA256: rec.ChecksumSHA256,
		CreatedAt:      rec.CreatedAt,
	}
}

func (s *FileEnvSyncStore) ListEnvSnapshots(_ context.Context, identity EnvAccountIdentity, edition string, limit int) ([]StoredEnvSnapshotSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	envRoot, _, _, err := s.accountEnvRoot(identity)
	if err != nil {
		return nil, err
	}
	editions := []string{EnvEditionDesktop, EnvEditionCloudWeb}
	trimmedEd := strings.TrimSpace(edition)
	if trimmedEd != "" {
		if trimmedEd != EnvEditionDesktop && trimmedEd != EnvEditionCloudWeb {
			return nil, fmt.Errorf("%w: invalid edition %q", errInvalidEnvInventory, edition)
		}
		editions = []string{trimmedEd}
	}

	var all []StoredEnvSnapshot
	for _, ed := range editions {
		edDir, err := safeJoin(envRoot, "snapshots", ed)
		if err != nil {
			return nil, err
		}
		snaps, err := readSnapshotsFromDir(edDir)
		if err != nil {
			return nil, err
		}
		all = append(all, snaps...)
	}
	sortEnvSnapshotsDesc(all)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	out := make([]StoredEnvSnapshotSummary, 0, len(all))
	for _, snap := range all {
		out = append(out, toEnvSnapshotSummary(snap))
	}
	return out, nil
}

func (s *FileEnvSyncStore) GetLatestEnvSnapshotByEdition(_ context.Context, identity EnvAccountIdentity, edition string) (StoredEnvSnapshot, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if edition != EnvEditionDesktop && edition != EnvEditionCloudWeb {
		return StoredEnvSnapshot{}, false, fmt.Errorf("%w: invalid edition %q", errInvalidEnvInventory, edition)
	}
	envRoot, _, _, err := s.accountEnvRoot(identity)
	if err != nil {
		return StoredEnvSnapshot{}, false, err
	}
	edDir, err := safeJoin(envRoot, "snapshots", edition)
	if err != nil {
		return StoredEnvSnapshot{}, false, err
	}
	snaps, err := readSnapshotsFromDir(edDir)
	if err != nil {
		return StoredEnvSnapshot{}, false, err
	}
	if len(snaps) == 0 {
		return StoredEnvSnapshot{}, false, nil
	}
	sortEnvSnapshotsDesc(snaps)
	return snaps[0], true, nil
}

func (s *FileEnvSyncStore) GetDesiredEnvProfile(_ context.Context, identity EnvAccountIdentity) (StoredEnvDesiredProfile, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	envRoot, _, _, err := s.accountEnvRoot(identity)
	if err != nil {
		return StoredEnvDesiredProfile{}, false, err
	}
	path, err := safeJoin(envRoot, "desired-env.json")
	if err != nil {
		return StoredEnvDesiredProfile{}, false, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return StoredEnvDesiredProfile{}, false, nil
		}
		return StoredEnvDesiredProfile{}, false, err
	}
	var prof StoredEnvDesiredProfile
	if err := json.Unmarshal(raw, &prof); err != nil {
		return StoredEnvDesiredProfile{}, false, err
	}
	return prof, true, nil
}

func (s *FileEnvSyncStore) PutDesiredEnvProfile(_ context.Context, identity EnvAccountIdentity, desiredYAML string, expectedRevision *int64, updatedByDeviceID string) (StoredEnvDesiredProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	envRoot, tenantID, accountID, err := s.accountEnvRoot(identity)
	if err != nil {
		return StoredEnvDesiredProfile{}, err
	}
	data := []byte(desiredYAML)
	if int64(len(data)) > s.maxDesiredProfileSize {
		return StoredEnvDesiredProfile{}, fmt.Errorf("%w: desired-env.yaml exceeds %d bytes", errQuotaExceeded, s.maxDesiredProfileSize)
	}
	if reason := containsForbiddenSecret(data, ""); reason != "" {
		return StoredEnvDesiredProfile{}, fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}

	path, err := safeJoin(envRoot, "desired-env.json")
	if err != nil {
		return StoredEnvDesiredProfile{}, err
	}
	var existing StoredEnvDesiredProfile
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &existing)
	}
	if expectedRevision != nil && existing.Revision != *expectedRevision {
		return StoredEnvDesiredProfile{}, &ErrSyncConflict{
			ServerRevision: existing.Revision,
			UpdatedAt:      existing.UpdatedAt,
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	createdAt := existing.CreatedAt
	if createdAt == "" {
		createdAt = now
	}
	prof := StoredEnvDesiredProfile{
		TenantID:          tenantID,
		AccountID:         accountID,
		SchemaVersion:     EnvInventorySchemaVersion,
		Revision:          existing.Revision + 1,
		DesiredYAML:       desiredYAML,
		SizeBytes:         int64(len(data)),
		ChecksumSHA256:    sha256Hex(data),
		UpdatedByDeviceID: strings.TrimSpace(updatedByDeviceID),
		CreatedAt:         createdAt,
		UpdatedAt:         now,
	}
	encoded, err := json.Marshal(prof)
	if err != nil {
		return StoredEnvDesiredProfile{}, err
	}
	if err := writeFileAtomic(path, encoded); err != nil {
		return StoredEnvDesiredProfile{}, err
	}
	if _, err := s.recomputeUsageLocked(envRoot, tenantID, accountID); err != nil {
		return StoredEnvDesiredProfile{}, err
	}
	return prof, nil
}

func (s *FileEnvSyncStore) GetAccountStorageQuota(_ context.Context, identity EnvAccountIdentity) (AccountStorageQuota, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	envRoot, tenantID, accountID, err := s.accountEnvRoot(identity)
	if err != nil {
		return AccountStorageQuota{}, false, err
	}
	q, exists := s.readQuotaLocked(envRoot, tenantID, accountID)
	return q, exists, nil
}

func (s *FileEnvSyncStore) GetAccountStorageUsage(_ context.Context, identity EnvAccountIdentity) (AccountStorageUsage, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	envRoot, tenantID, accountID, err := s.accountEnvRoot(identity)
	if err != nil {
		return AccountStorageUsage{}, false, err
	}
	path, err := safeJoin(envRoot, "usage.json")
	if err != nil {
		return AccountStorageUsage{}, false, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return AccountStorageUsage{TenantID: tenantID, AccountID: accountID}, false, nil
		}
		return AccountStorageUsage{}, false, err
	}
	var usage AccountStorageUsage
	if err := json.Unmarshal(raw, &usage); err != nil {
		return AccountStorageUsage{}, false, err
	}
	return usage, true, nil
}
