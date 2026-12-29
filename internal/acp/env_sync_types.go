package acp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// EnvInventorySchemaVersion is the current wire schema version for EnvInventoryV1.
	EnvInventorySchemaVersion = 1

	// CloudWebSharedMountRoot is the shared user-scoped mount root on Cloud-Web hosts (ADR-03).
	CloudWebSharedMountRoot = "/mnt/xworkmate"

	// EnvEditionDesktop identifies a local desktop XWorkmate installation.
	EnvEditionDesktop = "desktop"
	// EnvEditionCloudWeb identifies a hosted Cloud-Web XWorkmate instance.
	EnvEditionCloudWeb = "cloud-web"

	// DefaultEnvSnapshotMaxBytes bounds a single serialized EnvInventoryV1 payload.
	DefaultEnvSnapshotMaxBytes int64 = 1 * 1024 * 1024 // 1 MiB
	// DefaultEnvSnapshotsPerEdition caps retained snapshots per edition per account.
	DefaultEnvSnapshotsPerEdition = 50
)

var (
	errInvalidEnvInventory = errors.New("invalid EnvInventoryV1 payload")
	errUnnormalizedPath    = errors.New("unnormalized absolute user path rejected")
	errCredentialedRemote  = errors.New("credentialed git remote rejected")
	errForbiddenEnvField   = errors.New("forbidden secret or env field rejected")

	validEnvSecretKeyRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)
	validSHA256HexRe       = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	windowsAbsUserPathRe   = regexp.MustCompile(`(?i)[a-z]:[\\/]+users[\\/]+`)
	windowsDrivePathRe     = regexp.MustCompile(`(?i)^[a-z]:[\\/]`)
	credentialedSchemeRe   = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
	dotenvSecretAssignRe   = regexp.MustCompile(`(?im)(?:^|[\s;])(?:[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*|DATABASE_URL|PGPASSWORD)\s*=\s*\S+`)
	commonSecretTokenRe    = regexp.MustCompile(`(?i)(?:\bghp_[A-Za-z0-9]{20,}|\bgho_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk-[A-Za-z0-9_-]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{20,}|\bAKIA[0-9A-Z]{16}|\bBearer\s+[A-Za-z0-9._-]{16,})`)
	forbiddenEnvFieldNames = map[string]struct{}{
		"value":         {},
		"secret":        {},
		"secretvalue":   {},
		"token":         {},
		"accesstoken":   {},
		"refreshtoken":  {},
		"apikey":        {},
		"password":      {},
		"passwd":        {},
		"privatekey":    {},
		"envcontent":    {},
		"envfile":       {},
		"envvalues":     {},
		"envvars":       {},
		"dotenv":        {},
		"rawenv":        {},
		".env":          {},
		"shellhistory":  {},
		"fullpath":      {},
		"rawpath":       {},
		"credential":    {},
		"credentials":   {},
		"authorization": {},
	}
	sensitiveQueryParamNames = map[string]struct{}{
		"token":    {},
		"key":      {},
		"apikey":   {},
		"secret":   {},
		"password": {},
		"sig":      {},
		"auth":     {},
	}
)

// EnvAccountIdentity represents the server-authoritative (tenant_id, account_id) scope.
type EnvAccountIdentity struct {
	TenantID     string
	AccountID    string
	StorageScope string
	Shared       bool
}

// EnvMiseDir returns the strictly user-scoped mise directory for Cloud-Web tool
// reconciliation (ADR-03: /mnt/xworkmate/tenants/<tenantId>/<accountId>/env/mise, zero sudo).
func EnvMiseDir(identity EnvAccountIdentity) (string, error) {
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return "", err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return "", err
	}
	return filepath.Join(CloudWebSharedMountRoot, "tenants", tenantID, accountID, "env", "mise"), nil
}

// EnvInventoryV1 is the zero-secret environment inventory pushed by Desktop or Cloud-Web.
type EnvInventoryV1 struct {
	SchemaVersion int              `json:"schemaVersion"`
	DeviceID      string           `json:"deviceId"`
	Edition       string           `json:"edition"`
	Platform      string           `json:"platform"`
	Arch          string           `json:"arch"`
	OSVersion     string           `json:"osVersion"`
	ReportedAt    string           `json:"reportedAt"`
	Tools         []EnvToolV1      `json:"tools"`
	Skills        []EnvSkillV1     `json:"skills"`
	Workspaces    []EnvWorkspaceV1 `json:"workspaces"`
	SecretRefs    []EnvSecretRefV1 `json:"secretRefs"`
}

// EnvToolV1 records non-secret CLI tool metadata only.
// detectedAt is optional RFC3339 timestamp metadata for scanner compatibility.
type EnvToolV1 struct {
	ID         string `json:"id"`
	Version    string `json:"version"`
	Manager    string `json:"manager"`
	DetectedAt string `json:"detectedAt,omitempty"`
}

// EnvSkillV1 records installed skill metadata (no prompt/file content).
type EnvSkillV1 struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Version     string `json:"version,omitempty"`
	Source      string `json:"source,omitempty"`
	LogicalPath string `json:"logicalPath,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
}

// EnvWorkspaceV1 records user-registered workspace metadata with normalized logical paths
// and credential-free Git remotes.
type EnvWorkspaceV1 struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	LogicalPath string `json:"logicalPath"`
	GitRemote   string `json:"gitRemote,omitempty"`
	Branch      string `json:"branch,omitempty"`
}

// EnvSecretRefV1 records secret key presence ONLY (never raw secret values).
type EnvSecretRefV1 struct {
	Key        string `json:"key"`
	VaultPath  string `json:"vaultPath,omitempty"`
	Configured bool   `json:"configured"`
}

// StoredEnvSnapshot is a persisted, validated EnvInventoryV1 snapshot record.
type StoredEnvSnapshot struct {
	TenantID       string         `json:"tenantId"`
	AccountID      string         `json:"accountId"`
	SnapshotID     string         `json:"snapshotId"`
	SchemaVersion  int            `json:"schemaVersion"`
	DeviceID       string         `json:"deviceId"`
	Edition        string         `json:"edition"`
	Platform       string         `json:"platform"`
	Arch           string         `json:"arch"`
	OSVersion      string         `json:"osVersion"`
	ReportedAt     string         `json:"reportedAt"`
	Inventory      EnvInventoryV1 `json:"inventory"`
	SizeBytes      int64          `json:"sizeBytes"`
	ChecksumSHA256 string         `json:"checksumSha256"`
	CreatedAt      string         `json:"createdAt"`
}

// StoredEnvSnapshotSummary is the compact list projection for xworkmate.env.snapshot.list.
type StoredEnvSnapshotSummary struct {
	SnapshotID     string `json:"snapshotId"`
	SchemaVersion  int    `json:"schemaVersion"`
	DeviceID       string `json:"deviceId"`
	Edition        string `json:"edition"`
	Platform       string `json:"platform"`
	Arch           string `json:"arch"`
	OSVersion      string `json:"osVersion"`
	ReportedAt     string `json:"reportedAt"`
	ToolCount      int    `json:"toolCount"`
	SkillCount     int    `json:"skillCount"`
	WorkspaceCount int    `json:"workspaceCount"`
	SecretRefCount int    `json:"secretRefCount"`
	SizeBytes      int64  `json:"sizeBytes"`
	ChecksumSHA256 string `json:"checksumSha256"`
	CreatedAt      string `json:"createdAt"`
}

// StoredEnvDesiredProfile persists personal desired-env.yaml (ADR-02).
type StoredEnvDesiredProfile struct {
	TenantID          string `json:"tenantId"`
	AccountID         string `json:"accountId"`
	SchemaVersion     int    `json:"schemaVersion"`
	Revision          int64  `json:"revision"`
	DesiredYAML       string `json:"desiredYaml"`
	SizeBytes         int64  `json:"sizeBytes"`
	ChecksumSHA256    string `json:"checksumSha256"`
	UpdatedByDeviceID string `json:"updatedByDeviceId,omitempty"`
	CreatedAt         string `json:"createdAt"`
	UpdatedAt         string `json:"updatedAt"`
}

// AccountStorageQuota mirrors xworkmate_meta.account_storage_quotas.
type AccountStorageQuota struct {
	TenantID                  string `json:"tenantId"`
	AccountID                 string `json:"accountId"`
	MaxSessionBytes           int64  `json:"maxSessionBytes"`
	MaxProfileBytes           int64  `json:"maxProfileBytes"`
	MaxWorkspaceFileBytes     int64  `json:"maxWorkspaceFileBytes"`
	MaxWorkspaceTotalBytes    int64  `json:"maxWorkspaceTotalBytes"`
	MaxBackupBytes            int64  `json:"maxBackupBytes"`
	MaxMemoryBytes            int64  `json:"maxMemoryBytes"`
	MaxEnvSnapshotBytes       int64  `json:"maxEnvSnapshotBytes"`
	MaxEnvSnapshotsPerEdition int    `json:"maxEnvSnapshotsPerEdition"`
	UpdatedAt                 string `json:"updatedAt"`
}

// AccountStorageUsage mirrors xworkmate_meta.account_storage_usage.
type AccountStorageUsage struct {
	TenantID         string `json:"tenantId"`
	AccountID        string `json:"accountId"`
	SessionBytes     int64  `json:"sessionBytes"`
	ProfileBytes     int64  `json:"profileBytes"`
	WorkspaceBytes   int64  `json:"workspaceBytes"`
	BackupBytes      int64  `json:"backupBytes"`
	MemoryBytes      int64  `json:"memoryBytes"`
	EnvSnapshotBytes int64  `json:"envSnapshotBytes"`
	EnvSnapshotCount int    `json:"envSnapshotCount"`
	MeasuredAt       string `json:"measuredAt"`
}

// EnvSnapshotHeader identifies a snapshot side in EnvDiffResult.
type EnvSnapshotHeader struct {
	SnapshotID     string `json:"snapshotId"`
	DeviceID       string `json:"deviceId"`
	Edition        string `json:"edition"`
	Platform       string `json:"platform"`
	Arch           string `json:"arch"`
	OSVersion      string `json:"osVersion"`
	ReportedAt     string `json:"reportedAt"`
	ChecksumSHA256 string `json:"checksumSha256"`
}

// EnvDiffResult is returned by xworkmate.env.diff.get.
type EnvDiffResult struct {
	SchemaVersion int                `json:"schemaVersion"`
	HasDesktop    bool               `json:"hasDesktop"`
	HasCloudWeb   bool               `json:"hasCloudWeb"`
	InSync        bool               `json:"inSync"`
	Desktop       *EnvSnapshotHeader `json:"desktop,omitempty"`
	CloudWeb      *EnvSnapshotHeader `json:"cloudWeb,omitempty"`
	OS            EnvOSDiff          `json:"os"`
	Tools         EnvToolDiff        `json:"tools"`
	Skills        EnvSkillDiff       `json:"skills"`
	Workspaces    EnvWorkspaceDiff   `json:"workspaces"`
	SecretRefs    EnvSecretRefDiff   `json:"secretRefs"`
}

type EnvOSDiff struct {
	PlatformDiff  bool   `json:"platformDiff"`
	ArchDiff      bool   `json:"archDiff"`
	OSVersionDiff bool   `json:"osVersionDiff"`
	Desktop       string `json:"desktop,omitempty"`
	CloudWeb      string `json:"cloudWeb,omitempty"`
}

type EnvToolChange struct {
	ID       string    `json:"id"`
	Desktop  EnvToolV1 `json:"desktop"`
	CloudWeb EnvToolV1 `json:"cloudWeb"`
}

type EnvToolDiff struct {
	OnlyDesktop  []EnvToolV1     `json:"onlyDesktop"`
	OnlyCloudWeb []EnvToolV1     `json:"onlyCloudWeb"`
	Changed      []EnvToolChange `json:"changed"`
	Matching     []EnvToolV1     `json:"matching"`
}

type EnvSkillChange struct {
	ID       string     `json:"id"`
	Desktop  EnvSkillV1 `json:"desktop"`
	CloudWeb EnvSkillV1 `json:"cloudWeb"`
}

type EnvSkillDiff struct {
	OnlyDesktop  []EnvSkillV1     `json:"onlyDesktop"`
	OnlyCloudWeb []EnvSkillV1     `json:"onlyCloudWeb"`
	Changed      []EnvSkillChange `json:"changed"`
	Matching     []EnvSkillV1     `json:"matching"`
}

type EnvWorkspaceChange struct {
	ID       string         `json:"id"`
	Desktop  EnvWorkspaceV1 `json:"desktop"`
	CloudWeb EnvWorkspaceV1 `json:"cloudWeb"`
}

type EnvWorkspaceDiff struct {
	OnlyDesktop  []EnvWorkspaceV1     `json:"onlyDesktop"`
	OnlyCloudWeb []EnvWorkspaceV1     `json:"onlyCloudWeb"`
	Changed      []EnvWorkspaceChange `json:"changed"`
	Matching     []EnvWorkspaceV1     `json:"matching"`
}

type EnvSecretRefChange struct {
	Key      string         `json:"key"`
	Desktop  EnvSecretRefV1 `json:"desktop"`
	CloudWeb EnvSecretRefV1 `json:"cloudWeb"`
}

type EnvSecretRefDiff struct {
	OnlyDesktop      []EnvSecretRefV1     `json:"onlyDesktop"`
	OnlyCloudWeb     []EnvSecretRefV1     `json:"onlyCloudWeb"`
	MissingOnCloud   []EnvSecretRefV1     `json:"missingOnCloud"`
	MissingOnDesktop []EnvSecretRefV1     `json:"missingOnDesktop"`
	Changed          []EnvSecretRefChange `json:"changed"`
	Matching         []EnvSecretRefV1     `json:"matching"`
}

// ValidateAndNormalizeEnvInventory strictly validates an incoming EnvInventoryV1
// object against unknown/secret fields, raw secrets, .env contents, credentialed
// Git remotes, and unnormalized absolute user paths.
func ValidateAndNormalizeEnvInventory(raw map[string]any, rawBearer string) (EnvInventoryV1, []byte, error) {
	if raw == nil {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: inventory object is required", errInvalidEnvInventory)
	}
	encodedRaw, err := json.Marshal(raw)
	if err != nil {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: marshal inventory: %v", errInvalidEnvInventory, err)
	}
	if int64(len(encodedRaw)) > DefaultEnvSnapshotMaxBytes {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: env snapshot exceeds %d bytes", errQuotaExceeded, DefaultEnvSnapshotMaxBytes)
	}
	var generic any
	if err := json.Unmarshal(encodedRaw, &generic); err != nil {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: %v", errInvalidEnvInventory, err)
	}
	if err := rejectForbiddenEnvFieldsRecursive(generic, "inventory"); err != nil {
		return EnvInventoryV1{}, nil, err
	}

	var inv EnvInventoryV1
	dec := json.NewDecoder(bytes.NewReader(encodedRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&inv); err != nil {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: %v", errInvalidEnvInventory, err)
	}

	if inv.SchemaVersion != EnvInventorySchemaVersion {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: schemaVersion must be %d", errInvalidEnvInventory, EnvInventorySchemaVersion)
	}
	deviceID, err := sanitizeSegment(inv.DeviceID)
	if err != nil {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: invalid deviceId", errInvalidEnvInventory)
	}
	inv.DeviceID = deviceID

	inv.Edition = strings.TrimSpace(inv.Edition)
	if inv.Edition != EnvEditionDesktop && inv.Edition != EnvEditionCloudWeb {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: edition must be %q or %q", errInvalidEnvInventory, EnvEditionDesktop, EnvEditionCloudWeb)
	}

	inv.Platform = strings.TrimSpace(inv.Platform)
	if inv.Platform == "" || len(inv.Platform) > 64 {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: platform is required (max 64 chars)", errInvalidEnvInventory)
	}
	inv.Arch = strings.TrimSpace(inv.Arch)
	if inv.Arch == "" || len(inv.Arch) > 64 {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: arch is required (max 64 chars)", errInvalidEnvInventory)
	}
	inv.OSVersion = strings.TrimSpace(inv.OSVersion)
	if len(inv.OSVersion) > 128 {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: osVersion exceeds 128 chars", errInvalidEnvInventory)
	}
	inv.ReportedAt = strings.TrimSpace(inv.ReportedAt)
	if _, err := parseRFC3339Timestamp(inv.ReportedAt); err != nil {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: reportedAt must be RFC3339 timestamp", errInvalidEnvInventory)
	}

	// Validate core string fields against secrets and unnormalized paths.
	for _, pair := range []struct {
		field string
		val   string
	}{
		{"deviceId", inv.DeviceID},
		{"platform", inv.Platform},
		{"arch", inv.Arch},
		{"osVersion", inv.OSVersion},
	} {
		if err := validateSafeEnvString(pair.field, pair.val, rawBearer); err != nil {
			return EnvInventoryV1{}, nil, err
		}
	}

	// Normalize nil slices to empty arrays for deterministic serialization.
	if inv.Tools == nil {
		inv.Tools = []EnvToolV1{}
	}
	if inv.Skills == nil {
		inv.Skills = []EnvSkillV1{}
	}
	if inv.Workspaces == nil {
		inv.Workspaces = []EnvWorkspaceV1{}
	}
	if inv.SecretRefs == nil {
		inv.SecretRefs = []EnvSecretRefV1{}
	}

	toolSeen := make(map[string]struct{}, len(inv.Tools))
	for i := range inv.Tools {
		t := &inv.Tools[i]
		t.ID = strings.TrimSpace(t.ID)
		t.Version = strings.TrimSpace(t.Version)
		t.Manager = strings.TrimSpace(t.Manager)
		t.DetectedAt = strings.TrimSpace(t.DetectedAt)
		if t.ID == "" || len(t.ID) > 128 {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: tools[%d].id is required", errInvalidEnvInventory, i)
		}
		if _, dup := toolSeen[t.ID]; dup {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: duplicate tool id %q", errInvalidEnvInventory, t.ID)
		}
		toolSeen[t.ID] = struct{}{}
		if len(t.Version) > 128 || len(t.Manager) > 64 {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: tools[%d] field exceeds max length", errInvalidEnvInventory, i)
		}
		if t.DetectedAt != "" {
			if _, err := parseRFC3339Timestamp(t.DetectedAt); err != nil {
				return EnvInventoryV1{}, nil, fmt.Errorf("%w: tools[%d].detectedAt must be RFC3339 timestamp", errInvalidEnvInventory, i)
			}
		}
		for _, pair := range []struct {
			field string
			val   string
		}{
			{fmt.Sprintf("tools[%d].id", i), t.ID},
			{fmt.Sprintf("tools[%d].version", i), t.Version},
			{fmt.Sprintf("tools[%d].manager", i), t.Manager},
		} {
			if err := validateSafeEnvString(pair.field, pair.val, rawBearer); err != nil {
				return EnvInventoryV1{}, nil, err
			}
		}
	}
	sort.Slice(inv.Tools, func(i, j int) bool { return inv.Tools[i].ID < inv.Tools[j].ID })

	skillSeen := make(map[string]struct{}, len(inv.Skills))
	for i := range inv.Skills {
		sk := &inv.Skills[i]
		sk.ID = strings.TrimSpace(sk.ID)
		sk.Name = strings.TrimSpace(sk.Name)
		sk.Version = strings.TrimSpace(sk.Version)
		sk.Source = strings.TrimSpace(sk.Source)
		sk.LogicalPath = strings.TrimSpace(sk.LogicalPath)
		sk.SHA256 = strings.ToLower(strings.TrimSpace(sk.SHA256))
		if sk.ID == "" || len(sk.ID) > 128 {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: skills[%d].id is required", errInvalidEnvInventory, i)
		}
		if _, dup := skillSeen[sk.ID]; dup {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: duplicate skill id %q", errInvalidEnvInventory, sk.ID)
		}
		skillSeen[sk.ID] = struct{}{}
		if sk.SHA256 != "" && !validSHA256HexRe.MatchString(sk.SHA256) {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: skills[%d].sha256 must be 64-char hex", errInvalidEnvInventory, i)
		}
		if sk.LogicalPath != "" {
			if err := validateLogicalWorkspacePath(fmt.Sprintf("skills[%d].logicalPath", i), sk.LogicalPath); err != nil {
				return EnvInventoryV1{}, nil, err
			}
		}
		for _, pair := range []struct {
			field string
			val   string
		}{
			{fmt.Sprintf("skills[%d].id", i), sk.ID},
			{fmt.Sprintf("skills[%d].name", i), sk.Name},
			{fmt.Sprintf("skills[%d].version", i), sk.Version},
			{fmt.Sprintf("skills[%d].source", i), sk.Source},
			{fmt.Sprintf("skills[%d].logicalPath", i), sk.LogicalPath},
		} {
			if err := validateSafeEnvString(pair.field, pair.val, rawBearer); err != nil {
				return EnvInventoryV1{}, nil, err
			}
		}
	}
	sort.Slice(inv.Skills, func(i, j int) bool { return inv.Skills[i].ID < inv.Skills[j].ID })

	wsSeen := make(map[string]struct{}, len(inv.Workspaces))
	for i := range inv.Workspaces {
		ws := &inv.Workspaces[i]
		ws.ID = strings.TrimSpace(ws.ID)
		ws.Name = strings.TrimSpace(ws.Name)
		ws.LogicalPath = strings.TrimSpace(ws.LogicalPath)
		ws.GitRemote = strings.TrimSpace(ws.GitRemote)
		ws.Branch = strings.TrimSpace(ws.Branch)
		if ws.ID == "" || len(ws.ID) > 128 {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: workspaces[%d].id is required", errInvalidEnvInventory, i)
		}
		if _, dup := wsSeen[ws.ID]; dup {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: duplicate workspace id %q", errInvalidEnvInventory, ws.ID)
		}
		wsSeen[ws.ID] = struct{}{}
		if err := validateLogicalWorkspacePath(fmt.Sprintf("workspaces[%d].logicalPath", i), ws.LogicalPath); err != nil {
			return EnvInventoryV1{}, nil, err
		}
		if ws.GitRemote != "" {
			if err := validateSanitizedGitRemote(fmt.Sprintf("workspaces[%d].gitRemote", i), ws.GitRemote); err != nil {
				return EnvInventoryV1{}, nil, err
			}
		}
		for _, pair := range []struct {
			field string
			val   string
		}{
			{fmt.Sprintf("workspaces[%d].id", i), ws.ID},
			{fmt.Sprintf("workspaces[%d].name", i), ws.Name},
			{fmt.Sprintf("workspaces[%d].logicalPath", i), ws.LogicalPath},
			{fmt.Sprintf("workspaces[%d].gitRemote", i), ws.GitRemote},
			{fmt.Sprintf("workspaces[%d].branch", i), ws.Branch},
		} {
			if err := validateSafeEnvString(pair.field, pair.val, rawBearer); err != nil {
				return EnvInventoryV1{}, nil, err
			}
		}
	}
	sort.Slice(inv.Workspaces, func(i, j int) bool { return inv.Workspaces[i].ID < inv.Workspaces[j].ID })

	refSeen := make(map[string]struct{}, len(inv.SecretRefs))
	for i := range inv.SecretRefs {
		sr := &inv.SecretRefs[i]
		sr.Key = strings.TrimSpace(sr.Key)
		sr.VaultPath = strings.TrimSpace(sr.VaultPath)
		if !validEnvSecretKeyRe.MatchString(sr.Key) {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: secretRefs[%d].key is invalid", errInvalidEnvInventory, i)
		}
		if _, dup := refSeen[sr.Key]; dup {
			return EnvInventoryV1{}, nil, fmt.Errorf("%w: duplicate secretRef key %q", errInvalidEnvInventory, sr.Key)
		}
		refSeen[sr.Key] = struct{}{}
		if sr.VaultPath != "" {
			if err := validateVaultPath(fmt.Sprintf("secretRefs[%d].vaultPath", i), sr.VaultPath, rawBearer); err != nil {
				return EnvInventoryV1{}, nil, err
			}
		}
		if err := validateSafeEnvString(fmt.Sprintf("secretRefs[%d].key", i), sr.Key, rawBearer); err != nil {
			return EnvInventoryV1{}, nil, err
		}
	}
	sort.Slice(inv.SecretRefs, func(i, j int) bool { return inv.SecretRefs[i].Key < inv.SecretRefs[j].Key })

	canonical, err := canonicalJSONNoEscape(inv)
	if err != nil {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: canonical encode failed: %v", errInvalidEnvInventory, err)
	}
	if int64(len(canonical)) > DefaultEnvSnapshotMaxBytes {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: env snapshot exceeds %d bytes", errQuotaExceeded, DefaultEnvSnapshotMaxBytes)
	}
	if reason := containsForbiddenSecret(canonical, rawBearer); reason != "" {
		return EnvInventoryV1{}, nil, fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}
	return inv, canonical, nil
}

func rejectForbiddenEnvFieldsRecursive(v any, path string) error {
	switch typed := v.(type) {
	case map[string]any:
		for k, child := range typed {
			lower := strings.ToLower(strings.TrimSpace(k))
			if _, forbidden := forbiddenEnvFieldNames[lower]; forbidden {
				return fmt.Errorf("%w: %s.%s", errForbiddenEnvField, path, k)
			}
			if strings.HasPrefix(lower, ".env.") {
				return fmt.Errorf("%w: %s.%s", errForbiddenEnvField, path, k)
			}
			if err := rejectForbiddenEnvFieldsRecursive(child, path+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range typed {
			if err := rejectForbiddenEnvFieldsRecursive(child, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseRFC3339Timestamp(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if ts, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return ts, nil
	}
	return time.Parse(time.RFC3339, value)
}

func containsUnnormalizedAbsolutePath(value string) bool {
	if value == "" {
		return false
	}
	lower := strings.ToLower(value)
	if strings.Contains(lower, "/users/") || strings.HasPrefix(lower, "/users") {
		return true
	}
	if strings.Contains(lower, "/home/") || strings.HasPrefix(lower, "/home") {
		return true
	}
	if windowsAbsUserPathRe.MatchString(value) {
		return true
	}
	return false
}

func validateSafeEnvString(field, value, rawBearer string) error {
	if value == "" {
		return nil
	}
	if containsUnnormalizedAbsolutePath(value) {
		return fmt.Errorf("%w: %s", errUnnormalizedPath, field)
	}
	if credentialedSchemeRe.MatchString(value) {
		return fmt.Errorf("%w: %s", errCredentialedRemote, field)
	}
	if reason := containsForbiddenSecret([]byte(value), rawBearer); reason != "" {
		return fmt.Errorf("%w: %s in %s", errForbiddenContent, reason, field)
	}
	if commonSecretTokenRe.MatchString(value) {
		return fmt.Errorf("%w: token pattern detected in %s", errForbiddenContent, field)
	}
	if dotenvSecretAssignRe.MatchString(value) {
		return fmt.Errorf("%w: dotenv assignment detected in %s", errForbiddenContent, field)
	}
	return nil
}

func validateVaultPath(field, value, rawBearer string) error {
	if !strings.HasPrefix(value, "vault://") {
		return fmt.Errorf("%w: %s must start with vault://", errInvalidEnvInventory, field)
	}
	if len(value) > 256 {
		return fmt.Errorf("%w: %s exceeds 256 chars", errInvalidEnvInventory, field)
	}
	if strings.Contains(value, "..") || strings.ContainsRune(value, '\\') || strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("%w: %s contains forbidden traversal", errInvalidEnvInventory, field)
	}
	// Reject OS absolute user paths embedded inside a vault URI while allowing
	// the canonical `vault://kv/<env>/users/<tenant>/<account>/...` namespace.
	if strings.Contains(value, "/Users/") || strings.Contains(strings.ToLower(value), "/home/") || windowsAbsUserPathRe.MatchString(value) || strings.Contains(strings.ToLower(value), "file://") {
		return fmt.Errorf("%w: %s", errUnnormalizedPath, field)
	}
	if credentialedSchemeRe.MatchString(value) {
		return fmt.Errorf("%w: %s", errCredentialedRemote, field)
	}
	if reason := containsForbiddenSecret([]byte(value), rawBearer); reason != "" {
		return fmt.Errorf("%w: %s in %s", errForbiddenContent, reason, field)
	}
	if commonSecretTokenRe.MatchString(value) {
		return fmt.Errorf("%w: token pattern detected in %s", errForbiddenContent, field)
	}
	if dotenvSecretAssignRe.MatchString(value) {
		return fmt.Errorf("%w: dotenv assignment detected in %s", errForbiddenContent, field)
	}
	return nil
}

func validateLogicalWorkspacePath(field, value string) error {
	if value == "" || len(value) > 256 {
		return fmt.Errorf("%w: %s is required (max 256 chars)", errInvalidEnvInventory, field)
	}
	if containsUnnormalizedAbsolutePath(value) {
		return fmt.Errorf("%w: %s", errUnnormalizedPath, field)
	}
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "\\") || windowsDrivePathRe.MatchString(value) {
		return fmt.Errorf("%w: %s must be a normalized logical path (e.g. ~/workspaces/<repo>)", errUnnormalizedPath, field)
	}
	if strings.ContainsRune(value, '\\') || strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("%w: %s contains disallowed characters", errInvalidEnvInventory, field)
	}
	for _, seg := range strings.Split(value, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: %s must not contain traversal segments", errInvalidPath, field)
		}
	}
	if isForbiddenSecretFilename(value) {
		return fmt.Errorf("%w: %s", errForbiddenFile, field)
	}
	return nil
}

func validateSanitizedGitRemote(field, remote string) error {
	if len(remote) > 256 {
		return fmt.Errorf("%w: %s exceeds 256 chars", errInvalidEnvInventory, field)
	}
	if credentialedSchemeRe.MatchString(remote) {
		return fmt.Errorf("%w: %s contains embedded credentials", errCredentialedRemote, field)
	}
	if strings.Contains(remote, "://") {
		parsed, err := url.Parse(remote)
		if err != nil {
			return fmt.Errorf("%w: %s invalid URL", errInvalidEnvInventory, field)
		}
		scheme := strings.ToLower(parsed.Scheme)
		if parsed.User != nil {
			if scheme == "http" || scheme == "https" || scheme == "git" {
				return fmt.Errorf("%w: %s must not contain userinfo", errCredentialedRemote, field)
			}
			if _, hasPassword := parsed.User.Password(); hasPassword {
				return fmt.Errorf("%w: %s must not contain password", errCredentialedRemote, field)
			}
			user := parsed.User.Username()
			if len(user) > 24 || commonSecretTokenRe.MatchString(user) {
				return fmt.Errorf("%w: %s userinfo resembles a token", errCredentialedRemote, field)
			}
		}
		q := parsed.Query()
		for k := range q {
			if _, sensitive := sensitiveQueryParamNames[strings.ToLower(k)]; sensitive {
				return fmt.Errorf("%w: %s query parameter %q forbidden", errCredentialedRemote, field, k)
			}
		}
	}
	return nil
}

func envSnapshotHeader(snap *StoredEnvSnapshot) *EnvSnapshotHeader {
	if snap == nil {
		return nil
	}
	return &EnvSnapshotHeader{
		SnapshotID:     snap.SnapshotID,
		DeviceID:       snap.DeviceID,
		Edition:        snap.Edition,
		Platform:       snap.Platform,
		Arch:           snap.Arch,
		OSVersion:      snap.OSVersion,
		ReportedAt:     snap.ReportedAt,
		ChecksumSHA256: snap.ChecksumSHA256,
	}
}

// ComputeEnvDiff produces a deterministic comparison of the latest Desktop vs Cloud-Web snapshots.
func ComputeEnvDiff(desktop, cloudWeb *StoredEnvSnapshot) EnvDiffResult {
	res := EnvDiffResult{
		SchemaVersion: EnvInventorySchemaVersion,
		HasDesktop:    desktop != nil,
		HasCloudWeb:   cloudWeb != nil,
		Desktop:       envSnapshotHeader(desktop),
		CloudWeb:      envSnapshotHeader(cloudWeb),
		Tools: EnvToolDiff{
			OnlyDesktop:  []EnvToolV1{},
			OnlyCloudWeb: []EnvToolV1{},
			Changed:      []EnvToolChange{},
			Matching:     []EnvToolV1{},
		},
		Skills: EnvSkillDiff{
			OnlyDesktop:  []EnvSkillV1{},
			OnlyCloudWeb: []EnvSkillV1{},
			Changed:      []EnvSkillChange{},
			Matching:     []EnvSkillV1{},
		},
		Workspaces: EnvWorkspaceDiff{
			OnlyDesktop:  []EnvWorkspaceV1{},
			OnlyCloudWeb: []EnvWorkspaceV1{},
			Changed:      []EnvWorkspaceChange{},
			Matching:     []EnvWorkspaceV1{},
		},
		SecretRefs: EnvSecretRefDiff{
			OnlyDesktop:      []EnvSecretRefV1{},
			OnlyCloudWeb:     []EnvSecretRefV1{},
			MissingOnCloud:   []EnvSecretRefV1{},
			MissingOnDesktop: []EnvSecretRefV1{},
			Changed:          []EnvSecretRefChange{},
			Matching:         []EnvSecretRefV1{},
		},
	}

	var dInv, cInv EnvInventoryV1
	if desktop != nil {
		dInv = desktop.Inventory
		res.OS.Desktop = strings.TrimSpace(fmt.Sprintf("%s/%s %s", desktop.Platform, desktop.Arch, desktop.OSVersion))
	}
	if cloudWeb != nil {
		cInv = cloudWeb.Inventory
		res.OS.CloudWeb = strings.TrimSpace(fmt.Sprintf("%s/%s %s", cloudWeb.Platform, cloudWeb.Arch, cloudWeb.OSVersion))
	}
	if desktop != nil && cloudWeb != nil {
		res.OS.PlatformDiff = desktop.Platform != cloudWeb.Platform
		res.OS.ArchDiff = desktop.Arch != cloudWeb.Arch
		res.OS.OSVersionDiff = desktop.OSVersion != cloudWeb.OSVersion
	}

	// Tools diff.
	dTools := make(map[string]EnvToolV1, len(dInv.Tools))
	for _, t := range dInv.Tools {
		dTools[t.ID] = t
	}
	cTools := make(map[string]EnvToolV1, len(cInv.Tools))
	for _, t := range cInv.Tools {
		cTools[t.ID] = t
	}
	for _, id := range sortedUnionKeys(dTools, cTools) {
		dt, inD := dTools[id]
		ct, inC := cTools[id]
		switch {
		case inD && !inC:
			res.Tools.OnlyDesktop = append(res.Tools.OnlyDesktop, dt)
		case !inD && inC:
			res.Tools.OnlyCloudWeb = append(res.Tools.OnlyCloudWeb, ct)
		case dt.Version != ct.Version || dt.Manager != ct.Manager:
			res.Tools.Changed = append(res.Tools.Changed, EnvToolChange{ID: id, Desktop: dt, CloudWeb: ct})
		default:
			res.Tools.Matching = append(res.Tools.Matching, dt)
		}
	}

	// Skills diff.
	dSkills := make(map[string]EnvSkillV1, len(dInv.Skills))
	for _, sk := range dInv.Skills {
		dSkills[sk.ID] = sk
	}
	cSkills := make(map[string]EnvSkillV1, len(cInv.Skills))
	for _, sk := range cInv.Skills {
		cSkills[sk.ID] = sk
	}
	for _, id := range sortedUnionKeys(dSkills, cSkills) {
		ds, inD := dSkills[id]
		cs, inC := cSkills[id]
		switch {
		case inD && !inC:
			res.Skills.OnlyDesktop = append(res.Skills.OnlyDesktop, ds)
		case !inD && inC:
			res.Skills.OnlyCloudWeb = append(res.Skills.OnlyCloudWeb, cs)
		case ds.Version != cs.Version || ds.SHA256 != cs.SHA256 || ds.Source != cs.Source || ds.LogicalPath != cs.LogicalPath:
			res.Skills.Changed = append(res.Skills.Changed, EnvSkillChange{ID: id, Desktop: ds, CloudWeb: cs})
		default:
			res.Skills.Matching = append(res.Skills.Matching, ds)
		}
	}

	// Workspaces diff.
	dWS := make(map[string]EnvWorkspaceV1, len(dInv.Workspaces))
	for _, ws := range dInv.Workspaces {
		dWS[ws.ID] = ws
	}
	cWS := make(map[string]EnvWorkspaceV1, len(cInv.Workspaces))
	for _, ws := range cInv.Workspaces {
		cWS[ws.ID] = ws
	}
	for _, id := range sortedUnionKeys(dWS, cWS) {
		dw, inD := dWS[id]
		cw, inC := cWS[id]
		switch {
		case inD && !inC:
			res.Workspaces.OnlyDesktop = append(res.Workspaces.OnlyDesktop, dw)
		case !inD && inC:
			res.Workspaces.OnlyCloudWeb = append(res.Workspaces.OnlyCloudWeb, cw)
		case dw.LogicalPath != cw.LogicalPath || dw.GitRemote != cw.GitRemote || dw.Branch != cw.Branch:
			res.Workspaces.Changed = append(res.Workspaces.Changed, EnvWorkspaceChange{ID: id, Desktop: dw, CloudWeb: cw})
		default:
			res.Workspaces.Matching = append(res.Workspaces.Matching, dw)
		}
	}

	// SecretRefs diff (presence & configured boolean only).
	dRefs := make(map[string]EnvSecretRefV1, len(dInv.SecretRefs))
	for _, sr := range dInv.SecretRefs {
		dRefs[sr.Key] = sr
	}
	cRefs := make(map[string]EnvSecretRefV1, len(cInv.SecretRefs))
	for _, sr := range cInv.SecretRefs {
		cRefs[sr.Key] = sr
	}
	for _, key := range sortedUnionKeys(dRefs, cRefs) {
		dr, inD := dRefs[key]
		cr, inC := cRefs[key]
		switch {
		case inD && !inC:
			res.SecretRefs.OnlyDesktop = append(res.SecretRefs.OnlyDesktop, dr)
			if dr.Configured {
				res.SecretRefs.MissingOnCloud = append(res.SecretRefs.MissingOnCloud, dr)
			}
		case !inD && inC:
			res.SecretRefs.OnlyCloudWeb = append(res.SecretRefs.OnlyCloudWeb, cr)
			if cr.Configured {
				res.SecretRefs.MissingOnDesktop = append(res.SecretRefs.MissingOnDesktop, cr)
			}
		case dr.Configured != cr.Configured || dr.VaultPath != cr.VaultPath:
			res.SecretRefs.Changed = append(res.SecretRefs.Changed, EnvSecretRefChange{Key: key, Desktop: dr, CloudWeb: cr})
			if dr.Configured && !cr.Configured {
				res.SecretRefs.MissingOnCloud = append(res.SecretRefs.MissingOnCloud, dr)
			}
			if cr.Configured && !dr.Configured {
				res.SecretRefs.MissingOnDesktop = append(res.SecretRefs.MissingOnDesktop, cr)
			}
		default:
			res.SecretRefs.Matching = append(res.SecretRefs.Matching, dr)
		}
	}

	res.InSync = res.HasDesktop && res.HasCloudWeb &&
		len(res.Tools.OnlyDesktop) == 0 && len(res.Tools.OnlyCloudWeb) == 0 && len(res.Tools.Changed) == 0 &&
		len(res.Skills.OnlyDesktop) == 0 && len(res.Skills.OnlyCloudWeb) == 0 && len(res.Skills.Changed) == 0 &&
		len(res.Workspaces.OnlyDesktop) == 0 && len(res.Workspaces.OnlyCloudWeb) == 0 && len(res.Workspaces.Changed) == 0 &&
		len(res.SecretRefs.OnlyDesktop) == 0 && len(res.SecretRefs.OnlyCloudWeb) == 0 && len(res.SecretRefs.Changed) == 0

	return res
}

func sortedUnionKeys[V any](a, b map[string]V) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}
	for k := range b {
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}
