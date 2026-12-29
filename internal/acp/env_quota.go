package acp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// QuotaTierFree defaults: 1 GiB hot / 5 GiB archive / 7 days retention.
	QuotaTierFree         = "free"
	FreeHotQuotaBytes     = int64(1) << 30 // 1 GiB
	FreeArchiveQuotaBytes = int64(5) << 30 // 5 GiB
	FreeRetentionDays     = 7

	// QuotaTierPro defaults: 10 GiB hot / 100 GiB archive / 90 days retention.
	QuotaTierPro         = "pro"
	ProHotQuotaBytes     = int64(10) << 30  // 10 GiB
	ProArchiveQuotaBytes = int64(100) << 30 // 100 GiB
	ProRetentionDays     = 90

	// QuotaTierTeam defaults: configurable / BYOS.
	QuotaTierTeam         = "team"
	TeamHotQuotaBytes     = int64(100) << 30 // 100 GiB
	TeamArchiveQuotaBytes = int64(1) << 40   // 1 TiB
	TeamRetentionDays     = 365

	// RPCErrCodeQuotaExceeded is returned when XWORKMATE_STORAGE_QUOTA_ENFORCE=true
	// and a write would exceed the account's hot or archive storage limit.
	RPCErrCodeQuotaExceeded = -32010
)

// QuotaBucketUsage represents used/limit bytes for hot or archive storage.
type QuotaBucketUsage struct {
	UsedBytes  int64 `json:"usedBytes"`
	LimitBytes int64 `json:"limitBytes"`
	FileCount  int   `json:"fileCount"`
}

// QuotaPrunableItem describes an older stored item eligible for pruning.
type QuotaPrunableItem struct {
	Kind      string `json:"kind"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"sizeBytes"`
	UpdatedAt string `json:"updatedAt"`
}

// AccountQuotaReport is returned by xworkmate.env.quota.get.
type AccountQuotaReport struct {
	TenantID      string              `json:"tenantId"`
	AccountID     string              `json:"accountId"`
	Tier          string              `json:"tier"`
	Enforce       bool                `json:"enforce"`
	RetentionDays int                 `json:"retentionDays"`
	Hot           QuotaBucketUsage    `json:"hot"`
	Archive       QuotaBucketUsage    `json:"archive"`
	PrunableItems []QuotaPrunableItem `json:"prunableItems"`
}

// StorageTierDefaults holds resolved hot/archive byte limits and retention days.
type StorageTierDefaults struct {
	Tier          string
	HotBytes      int64
	ArchiveBytes  int64
	RetentionDays int
}

func isStorageQuotaEnforced() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("XWORKMATE_STORAGE_QUOTA_ENFORCE")), "true")
}

// resolveStorageTierDefaults resolves tier limits from env override or named tier.
func resolveStorageTierDefaults(tier string) StorageTierDefaults {
	norm := strings.ToLower(strings.TrimSpace(tier))
	if norm == "" {
		norm = strings.ToLower(strings.TrimSpace(os.Getenv("XWORKMATE_STORAGE_DEFAULT_TIER")))
	}
	var out StorageTierDefaults
	switch norm {
	case QuotaTierPro:
		out = StorageTierDefaults{
			Tier:          QuotaTierPro,
			HotBytes:      ProHotQuotaBytes,
			ArchiveBytes:  ProArchiveQuotaBytes,
			RetentionDays: ProRetentionDays,
		}
	case QuotaTierTeam:
		out = StorageTierDefaults{
			Tier:          QuotaTierTeam,
			HotBytes:      TeamHotQuotaBytes,
			ArchiveBytes:  TeamArchiveQuotaBytes,
			RetentionDays: TeamRetentionDays,
		}
	default:
		out = StorageTierDefaults{
			Tier:          QuotaTierFree,
			HotBytes:      FreeHotQuotaBytes,
			ArchiveBytes:  FreeArchiveQuotaBytes,
			RetentionDays: FreeRetentionDays,
		}
	}
	if v := parsePositiveInt64Env("XWORKMATE_STORAGE_HOT_LIMIT_BYTES"); v > 0 {
		out.HotBytes = v
	}
	if v := parsePositiveInt64Env("XWORKMATE_STORAGE_ARCHIVE_LIMIT_BYTES"); v > 0 {
		out.ArchiveBytes = v
	}
	if v := parsePositiveInt64Env("XWORKMATE_STORAGE_RETENTION_DAYS"); v > 0 {
		out.RetentionDays = int(v)
	}
	return out
}

func parsePositiveInt64Env(name string) int64 {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func (s *Server) computeAccountQuotaReport(ctx context.Context, storageScope string, identity EnvAccountIdentity) (AccountQuotaReport, error) {
	defaults := resolveStorageTierDefaults("")
	if envStore, ok := s.getExistingOrFileEnvSyncStore(); ok {
		if q, exists, err := envStore.GetAccountStorageQuota(ctx, identity); err == nil && exists {
			if q.MaxWorkspaceTotalBytes > 0 {
				defaults.HotBytes = q.MaxWorkspaceTotalBytes
			}
			if q.MaxBackupBytes > 0 {
				defaults.ArchiveBytes = q.MaxBackupBytes
			}
		}
	}

	syncStore := s.getSyncStore()
	hotUsage, hotItems := scanStorageBucket(syncStore.root, storageScope, "sync")
	archiveUsage, archiveItems := scanStorageBucket(syncStore.root, storageScope, "backups")

	// Merge and order prunable items oldest-first (backups first, then hot files).
	prunable := make([]QuotaPrunableItem, 0, len(archiveItems)+len(hotItems))
	prunable = append(prunable, archiveItems...)
	prunable = append(prunable, hotItems...)
	sort.Slice(prunable, func(i, j int) bool {
		if prunable[i].UpdatedAt != prunable[j].UpdatedAt {
			return prunable[i].UpdatedAt < prunable[j].UpdatedAt
		}
		return prunable[i].Path < prunable[j].Path
	})
	if len(prunable) > 20 {
		prunable = prunable[:20]
	}

	return AccountQuotaReport{
		TenantID:      identity.TenantID,
		AccountID:     identity.AccountID,
		Tier:          defaults.Tier,
		Enforce:       isStorageQuotaEnforced(),
		RetentionDays: defaults.RetentionDays,
		Hot: QuotaBucketUsage{
			UsedBytes:  hotUsage.UsedBytes,
			LimitBytes: defaults.HotBytes,
			FileCount:  hotUsage.FileCount,
		},
		Archive: QuotaBucketUsage{
			UsedBytes:  archiveUsage.UsedBytes,
			LimitBytes: defaults.ArchiveBytes,
			FileCount:  archiveUsage.FileCount,
		},
		PrunableItems: prunable,
	}, nil
}

func (s *Server) getExistingOrFileEnvSyncStore() (EnvSyncStore, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.envSyncStore != nil {
		return s.envSyncStore, true
	}
	return nil, false
}

func scanStorageBucket(syncRoot, storageScope, bucket string) (QuotaBucketUsage, []QuotaPrunableItem) {
	parts, err := splitTenantScope(storageScope)
	if err != nil {
		return QuotaBucketUsage{}, nil
	}
	joinParts := make([]string, 0, 2+len(parts))
	joinParts = append(joinParts, "tenants")
	joinParts = append(joinParts, parts...)
	joinParts = append(joinParts, bucket)
	dir, err := safeJoin(syncRoot, joinParts...)
	if err != nil {
		return QuotaBucketUsage{}, nil
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return QuotaBucketUsage{}, nil
	}
	var usage QuotaBucketUsage
	var items []QuotaPrunableItem
	kind := "hot"
	if bucket == "backups" {
		kind = "archive"
	}
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, walkErr error) error {
		if walkErr != nil || fi == nil || fi.IsDir() {
			return nil
		}
		usage.UsedBytes += fi.Size()
		usage.FileCount++
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			rel = fi.Name()
		}
		items = append(items, QuotaPrunableItem{
			Kind:      kind,
			Path:      filepath.ToSlash(rel),
			SizeBytes: fi.Size(),
			UpdatedAt: fi.ModTime().UTC().Format(time.RFC3339),
		})
		return nil
	})
	return usage, items
}

// existingFileSize returns the current on-disk size for a target overwrite, or 0 if absent.
func existingWorkspaceFileSize(syncRoot, storageScope, workspaceID, relPath string) int64 {
	safeWS, err := sanitizeSegment(workspaceID)
	if err != nil {
		return 0
	}
	relParts, err := sanitizeRelativePath(relPath)
	if err != nil {
		return 0
	}
	parts, err := splitTenantScope(storageScope)
	if err != nil {
		return 0
	}
	joinParts := append([]string{"tenants"}, parts...)
	joinParts = append(joinParts, "sync", "workspaces", safeWS, "files")
	joinParts = append(joinParts, relParts...)
	target, err := safeJoin(syncRoot, joinParts...)
	if err != nil {
		return 0
	}
	if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
		return fi.Size()
	}
	return 0
}

func existingBackupFileSize(syncRoot, storageScope, dateStr, filename string) int64 {
	if !validDateRe.MatchString(strings.TrimSpace(dateStr)) {
		return 0
	}
	safeFile, err := sanitizeSegment(filename)
	if err != nil || isForbiddenSecretFilename(safeFile) {
		return 0
	}
	parts, err := splitTenantScope(storageScope)
	if err != nil {
		return 0
	}
	joinParts := append([]string{"tenants"}, parts...)
	joinParts = append(joinParts, "backups", strings.TrimSpace(dateStr), safeFile)
	target, err := safeJoin(syncRoot, joinParts...)
	if err != nil {
		return 0
	}
	if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
		return fi.Size()
	}
	return 0
}

// enforceStorageQuotaBeforeWrite checks hot or archive limits prior to writing.
// No-op when XWORKMATE_STORAGE_QUOTA_ENFORCE is not "true".
func (s *Server) enforceStorageQuotaBeforeWrite(
	ctx context.Context,
	resolved resolvedSyncTenant,
	bucket string,
	requestedBytes int64,
	replacingBytes int64,
) error {
	if !isStorageQuotaEnforced() {
		return nil
	}
	accountID := resolved.accountID
	if accountID == "" {
		accountID = resolved.publicTenantID
	}
	identity := EnvAccountIdentity{
		TenantID:     resolved.publicTenantID,
		AccountID:    accountID,
		StorageScope: resolved.storageScope,
		Shared:       resolved.shared,
	}
	report, err := s.computeAccountQuotaReport(ctx, resolved.storageScope, identity)
	if err != nil {
		return err
	}
	var usedBytes, limitBytes int64
	if bucket == "archive" {
		usedBytes = report.Archive.UsedBytes
		limitBytes = report.Archive.LimitBytes
	} else {
		usedBytes = report.Hot.UsedBytes
		limitBytes = report.Hot.LimitBytes
	}
	projected := usedBytes - replacingBytes + requestedBytes
	if projected < 0 {
		projected = 0
	}
	if limitBytes > 0 && projected > limitBytes {
		return &ErrAccountQuotaExceeded{
			Bucket:         bucket,
			Tier:           report.Tier,
			UsedBytes:      usedBytes,
			LimitBytes:     limitBytes,
			RequestedBytes: requestedBytes,
			PrunableItems:  report.PrunableItems,
		}
	}
	return nil
}

// ErrAccountQuotaExceeded maps to JSON-RPC -32010 (httpStatus 413).
type ErrAccountQuotaExceeded struct {
	Bucket         string
	Tier           string
	UsedBytes      int64
	LimitBytes     int64
	RequestedBytes int64
	PrunableItems  []QuotaPrunableItem
}

func (e *ErrAccountQuotaExceeded) Error() string {
	return fmt.Sprintf("quota_exceeded: %s storage limit %d bytes exceeded (used %d + requested %d, tier %s)",
		e.Bucket, e.LimitBytes, e.UsedBytes, e.RequestedBytes, e.Tier)
}
