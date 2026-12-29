package acp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// PostgresEnvSyncStore implements EnvSyncStore against the dedicated
// `xworkmate_meta` PostgreSQL schema (ADR-01).
//
// Runtime connections MUST use the least-privilege business RW role
// (`xworkmate_meta_app`); this store performs zero DDL. Apply
// `migrations/0001_xworkmate_meta_env_sync.sql` with the migrator role.
type PostgresEnvSyncStore struct {
	db                *sql.DB
	maxSnapshotBytes  int64
	maxSnapshotsPerEd int
}

// OpenPostgresEnvSyncStore opens a pooled connection to PostgreSQL using pgx/stdlib.
// The DSN is read strictly from caller/env configuration and never logged.
func OpenPostgresEnvSyncStore(ctx context.Context, dsn string) (*PostgresEnvSyncStore, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return nil, errors.New("xworkmate_meta database DSN is required")
	}
	db, err := sql.Open("pgx", trimmed)
	if err != nil {
		return nil, fmt.Errorf("open xworkmate_meta database: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(15 * time.Minute)
	if ctx == nil {
		ctx = context.Background()
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping xworkmate_meta database: %w", err)
	}
	return &PostgresEnvSyncStore{
		db:                db,
		maxSnapshotBytes:  DefaultEnvSnapshotMaxBytes,
		maxSnapshotsPerEd: DefaultEnvSnapshotsPerEdition,
	}, nil
}

// Close closes the underlying connection pool.
func (s *PostgresEnvSyncStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *PostgresEnvSyncStore) PushEnvSnapshot(ctx context.Context, identity EnvAccountIdentity, snapshotID string, inv EnvInventoryV1, canonicalJSON []byte) (StoredEnvSnapshot, error) {
	if inv.Edition != EnvEditionDesktop && inv.Edition != EnvEditionCloudWeb {
		return StoredEnvSnapshot{}, fmt.Errorf("%w: invalid edition %q", errInvalidEnvInventory, inv.Edition)
	}
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return StoredEnvSnapshot{}, err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return StoredEnvSnapshot{}, err
	}
	reportedAt, err := parseRFC3339Timestamp(inv.ReportedAt)
	if err != nil {
		return StoredEnvSnapshot{}, fmt.Errorf("%w: invalid reportedAt", errInvalidEnvInventory)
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return StoredEnvSnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	maxBytes := s.maxSnapshotBytes
	maxKeep := s.maxSnapshotsPerEd
	var qBytes int64
	var qKeep int
	qErr := tx.QueryRowContext(ctx, `
		SELECT max_env_snapshot_bytes, max_env_snapshots_per_edition
		FROM xworkmate_meta.account_storage_quotas
		WHERE tenant_id = $1 AND account_id = $2
	`, tenantID, accountID).Scan(&qBytes, &qKeep)
	if qErr == nil {
		if qBytes > 0 {
			maxBytes = qBytes
		}
		if qKeep > 0 {
			maxKeep = qKeep
		}
	} else if !errors.Is(qErr, sql.ErrNoRows) {
		return StoredEnvSnapshot{}, qErr
	}

	sizeBytes := int64(len(canonicalJSON))
	if sizeBytes > maxBytes {
		return StoredEnvSnapshot{}, fmt.Errorf("%w: env snapshot exceeds %d bytes", errQuotaExceeded, maxBytes)
	}
	checksum := sha256Hex(canonicalJSON)

	var createdAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO xworkmate_meta.env_snapshots (
			tenant_id, account_id, snapshot_id, schema_version,
			device_id, edition, platform, arch, os_version,
			reported_at, inventory, size_bytes, checksum_sha256
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (tenant_id, account_id, snapshot_id) DO UPDATE SET
			schema_version  = EXCLUDED.schema_version,
			device_id       = EXCLUDED.device_id,
			edition         = EXCLUDED.edition,
			platform        = EXCLUDED.platform,
			arch            = EXCLUDED.arch,
			os_version      = EXCLUDED.os_version,
			reported_at     = EXCLUDED.reported_at,
			inventory       = EXCLUDED.inventory,
			size_bytes      = EXCLUDED.size_bytes,
			checksum_sha256 = EXCLUDED.checksum_sha256,
			created_at      = now()
		RETURNING created_at
	`, tenantID, accountID, safeID, inv.SchemaVersion,
		inv.DeviceID, inv.Edition, inv.Platform, inv.Arch, inv.OSVersion,
		reportedAt.UTC(), canonicalJSON, sizeBytes, checksum,
	).Scan(&createdAt)
	if err != nil {
		return StoredEnvSnapshot{}, err
	}

	// Retain only the newest maxKeep snapshots per edition for this (tenant_id, account_id).
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM xworkmate_meta.env_snapshots
		WHERE tenant_id = $1 AND account_id = $2 AND edition = $3
		  AND snapshot_id NOT IN (
			SELECT snapshot_id
			FROM xworkmate_meta.env_snapshots
			WHERE tenant_id = $1 AND account_id = $2 AND edition = $3
			ORDER BY reported_at DESC, created_at DESC, snapshot_id DESC
			LIMIT $4
		  )
	`, tenantID, accountID, inv.Edition, maxKeep); err != nil {
		return StoredEnvSnapshot{}, err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO xworkmate_meta.account_storage_usage (
			tenant_id, account_id, env_snapshot_bytes, env_snapshot_count, measured_at
		)
		SELECT $1, $2, COALESCE(SUM(size_bytes), 0), COUNT(*)::integer, now()
		FROM xworkmate_meta.env_snapshots
		WHERE tenant_id = $1 AND account_id = $2
		ON CONFLICT (tenant_id, account_id) DO UPDATE SET
			env_snapshot_bytes = EXCLUDED.env_snapshot_bytes,
			env_snapshot_count = EXCLUDED.env_snapshot_count,
			measured_at        = EXCLUDED.measured_at
	`, tenantID, accountID); err != nil {
		return StoredEnvSnapshot{}, err
	}

	if err := tx.Commit(); err != nil {
		return StoredEnvSnapshot{}, err
	}

	return StoredEnvSnapshot{
		TenantID:       tenantID,
		AccountID:      accountID,
		SnapshotID:     safeID,
		SchemaVersion:  inv.SchemaVersion,
		DeviceID:       inv.DeviceID,
		Edition:        inv.Edition,
		Platform:       inv.Platform,
		Arch:           inv.Arch,
		OSVersion:      inv.OSVersion,
		ReportedAt:     reportedAt.UTC().Format(time.RFC3339Nano),
		Inventory:      inv,
		SizeBytes:      sizeBytes,
		ChecksumSHA256: checksum,
		CreatedAt:      createdAt.UTC().Format(time.RFC3339Nano),
	}, nil
}

func (s *PostgresEnvSyncStore) ListEnvSnapshots(ctx context.Context, identity EnvAccountIdentity, edition string, limit int) ([]StoredEnvSnapshotSummary, error) {
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return nil, err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	var rows *sql.Rows
	trimmedEd := strings.TrimSpace(edition)
	if trimmedEd != "" {
		if trimmedEd != EnvEditionDesktop && trimmedEd != EnvEditionCloudWeb {
			return nil, fmt.Errorf("%w: invalid edition %q", errInvalidEnvInventory, edition)
		}
		rows, err = s.db.QueryContext(ctx, `
			SELECT snapshot_id, schema_version, device_id, edition, platform, arch,
			       os_version, reported_at, inventory, size_bytes, checksum_sha256, created_at
			FROM xworkmate_meta.env_snapshots
			WHERE tenant_id = $1 AND account_id = $2 AND edition = $3
			ORDER BY reported_at DESC, created_at DESC, snapshot_id DESC
			LIMIT $4
		`, tenantID, accountID, trimmedEd, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT snapshot_id, schema_version, device_id, edition, platform, arch,
			       os_version, reported_at, inventory, size_bytes, checksum_sha256, created_at
			FROM xworkmate_meta.env_snapshots
			WHERE tenant_id = $1 AND account_id = $2
			ORDER BY reported_at DESC, created_at DESC, snapshot_id DESC
			LIMIT $3
		`, tenantID, accountID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := []StoredEnvSnapshotSummary{}
	for rows.Next() {
		var (
			snap       StoredEnvSnapshot
			reportedAt time.Time
			createdAt  time.Time
			invRaw     []byte
		)
		if err := rows.Scan(
			&snap.SnapshotID, &snap.SchemaVersion, &snap.DeviceID, &snap.Edition,
			&snap.Platform, &snap.Arch, &snap.OSVersion, &reportedAt,
			&invRaw, &snap.SizeBytes, &snap.ChecksumSHA256, &createdAt,
		); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(invRaw, &snap.Inventory); err != nil {
			return nil, err
		}
		snap.ReportedAt = reportedAt.UTC().Format(time.RFC3339Nano)
		snap.CreatedAt = createdAt.UTC().Format(time.RFC3339Nano)
		out = append(out, toEnvSnapshotSummary(snap))
	}
	return out, rows.Err()
}

func (s *PostgresEnvSyncStore) GetLatestEnvSnapshotByEdition(ctx context.Context, identity EnvAccountIdentity, edition string) (StoredEnvSnapshot, bool, error) {
	if edition != EnvEditionDesktop && edition != EnvEditionCloudWeb {
		return StoredEnvSnapshot{}, false, fmt.Errorf("%w: invalid edition %q", errInvalidEnvInventory, edition)
	}
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return StoredEnvSnapshot{}, false, err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return StoredEnvSnapshot{}, false, err
	}

	var (
		snap       StoredEnvSnapshot
		reportedAt time.Time
		createdAt  time.Time
		invRaw     []byte
	)
	err = s.db.QueryRowContext(ctx, `
		SELECT snapshot_id, schema_version, device_id, edition, platform, arch,
		       os_version, reported_at, inventory, size_bytes, checksum_sha256, created_at
		FROM xworkmate_meta.env_snapshots
		WHERE tenant_id = $1 AND account_id = $2 AND edition = $3
		ORDER BY reported_at DESC, created_at DESC, snapshot_id DESC
		LIMIT 1
	`, tenantID, accountID, edition).Scan(
		&snap.SnapshotID, &snap.SchemaVersion, &snap.DeviceID, &snap.Edition,
		&snap.Platform, &snap.Arch, &snap.OSVersion, &reportedAt,
		&invRaw, &snap.SizeBytes, &snap.ChecksumSHA256, &createdAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StoredEnvSnapshot{}, false, nil
		}
		return StoredEnvSnapshot{}, false, err
	}
	if err := json.Unmarshal(invRaw, &snap.Inventory); err != nil {
		return StoredEnvSnapshot{}, false, err
	}
	snap.TenantID = tenantID
	snap.AccountID = accountID
	snap.ReportedAt = reportedAt.UTC().Format(time.RFC3339Nano)
	snap.CreatedAt = createdAt.UTC().Format(time.RFC3339Nano)
	return snap, true, nil
}

func (s *PostgresEnvSyncStore) GetDesiredEnvProfile(ctx context.Context, identity EnvAccountIdentity) (StoredEnvDesiredProfile, bool, error) {
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return StoredEnvDesiredProfile{}, false, err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return StoredEnvDesiredProfile{}, false, err
	}
	var (
		prof      StoredEnvDesiredProfile
		createdAt time.Time
		updatedAt time.Time
	)
	err = s.db.QueryRowContext(ctx, `
		SELECT schema_version, revision, desired_yaml, size_bytes,
		       checksum_sha256, updated_by_device_id, created_at, updated_at
		FROM xworkmate_meta.env_desired_profiles
		WHERE tenant_id = $1 AND account_id = $2
	`, tenantID, accountID).Scan(
		&prof.SchemaVersion, &prof.Revision, &prof.DesiredYAML, &prof.SizeBytes,
		&prof.ChecksumSHA256, &prof.UpdatedByDeviceID, &createdAt, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StoredEnvDesiredProfile{}, false, nil
		}
		return StoredEnvDesiredProfile{}, false, err
	}
	prof.TenantID = tenantID
	prof.AccountID = accountID
	prof.CreatedAt = createdAt.UTC().Format(time.RFC3339Nano)
	prof.UpdatedAt = updatedAt.UTC().Format(time.RFC3339Nano)
	return prof, true, nil
}

func (s *PostgresEnvSyncStore) PutDesiredEnvProfile(ctx context.Context, identity EnvAccountIdentity, desiredYAML string, expectedRevision *int64, updatedByDeviceID string) (StoredEnvDesiredProfile, error) {
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return StoredEnvDesiredProfile{}, err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return StoredEnvDesiredProfile{}, err
	}
	data := []byte(desiredYAML)
	if int64(len(data)) > DefaultSyncQuotas().MaxProfileBytes {
		return StoredEnvDesiredProfile{}, fmt.Errorf("%w: desired-env.yaml exceeds max profile size", errQuotaExceeded)
	}
	if reason := containsForbiddenSecret(data, ""); reason != "" {
		return StoredEnvDesiredProfile{}, fmt.Errorf("%w: %s", errForbiddenContent, reason)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return StoredEnvDesiredProfile{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var currentRev int64
	var currentUpdated time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT revision, updated_at
		FROM xworkmate_meta.env_desired_profiles
		WHERE tenant_id = $1 AND account_id = $2
		FOR UPDATE
	`, tenantID, accountID).Scan(&currentRev, &currentUpdated)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return StoredEnvDesiredProfile{}, err
	}
	if expectedRevision != nil && currentRev != *expectedRevision {
		updatedStr := ""
		if !currentUpdated.IsZero() {
			updatedStr = currentUpdated.UTC().Format(time.RFC3339Nano)
		}
		return StoredEnvDesiredProfile{}, &ErrSyncConflict{
			ServerRevision: currentRev,
			UpdatedAt:      updatedStr,
		}
	}

	checksum := sha256Hex(data)
	sizeBytes := int64(len(data))
	var (
		prof      StoredEnvDesiredProfile
		createdAt time.Time
		updatedAt time.Time
	)
	err = tx.QueryRowContext(ctx, `
		INSERT INTO xworkmate_meta.env_desired_profiles (
			tenant_id, account_id, schema_version, revision,
			desired_yaml, size_bytes, checksum_sha256, updated_by_device_id
		) VALUES ($1,$2,$3,1,$4,$5,$6,$7)
		ON CONFLICT (tenant_id, account_id) DO UPDATE SET
			schema_version       = EXCLUDED.schema_version,
			revision             = xworkmate_meta.env_desired_profiles.revision + 1,
			desired_yaml         = EXCLUDED.desired_yaml,
			size_bytes           = EXCLUDED.size_bytes,
			checksum_sha256      = EXCLUDED.checksum_sha256,
			updated_by_device_id = EXCLUDED.updated_by_device_id,
			updated_at           = now()
		RETURNING schema_version, revision, created_at, updated_at
	`, tenantID, accountID, EnvInventorySchemaVersion, desiredYAML, sizeBytes, checksum, strings.TrimSpace(updatedByDeviceID)).Scan(
		&prof.SchemaVersion, &prof.Revision, &createdAt, &updatedAt,
	)
	if err != nil {
		return StoredEnvDesiredProfile{}, err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO xworkmate_meta.account_storage_usage (
			tenant_id, account_id, profile_bytes, measured_at
		) VALUES ($1, $2, $3, now())
		ON CONFLICT (tenant_id, account_id) DO UPDATE SET
			profile_bytes = EXCLUDED.profile_bytes,
			measured_at   = EXCLUDED.measured_at
	`, tenantID, accountID, sizeBytes); err != nil {
		return StoredEnvDesiredProfile{}, err
	}

	if err := tx.Commit(); err != nil {
		return StoredEnvDesiredProfile{}, err
	}

	prof.TenantID = tenantID
	prof.AccountID = accountID
	prof.DesiredYAML = desiredYAML
	prof.SizeBytes = sizeBytes
	prof.ChecksumSHA256 = checksum
	prof.UpdatedByDeviceID = strings.TrimSpace(updatedByDeviceID)
	prof.CreatedAt = createdAt.UTC().Format(time.RFC3339Nano)
	prof.UpdatedAt = updatedAt.UTC().Format(time.RFC3339Nano)
	return prof, nil
}

func (s *PostgresEnvSyncStore) GetAccountStorageQuota(ctx context.Context, identity EnvAccountIdentity) (AccountStorageQuota, bool, error) {
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return AccountStorageQuota{}, false, err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return AccountStorageQuota{}, false, err
	}
	var (
		q         AccountStorageQuota
		updatedAt time.Time
	)
	err = s.db.QueryRowContext(ctx, `
		SELECT max_session_bytes, max_profile_bytes, max_workspace_file_bytes,
		       max_workspace_total_bytes, max_backup_bytes, max_memory_bytes,
		       max_env_snapshot_bytes, max_env_snapshots_per_edition, updated_at
		FROM xworkmate_meta.account_storage_quotas
		WHERE tenant_id = $1 AND account_id = $2
	`, tenantID, accountID).Scan(
		&q.MaxSessionBytes, &q.MaxProfileBytes, &q.MaxWorkspaceFileBytes,
		&q.MaxWorkspaceTotalBytes, &q.MaxBackupBytes, &q.MaxMemoryBytes,
		&q.MaxEnvSnapshotBytes, &q.MaxEnvSnapshotsPerEdition, &updatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AccountStorageQuota{TenantID: tenantID, AccountID: accountID}, false, nil
		}
		return AccountStorageQuota{}, false, err
	}
	q.TenantID = tenantID
	q.AccountID = accountID
	q.UpdatedAt = updatedAt.UTC().Format(time.RFC3339Nano)
	return q, true, nil
}

func (s *PostgresEnvSyncStore) GetAccountStorageUsage(ctx context.Context, identity EnvAccountIdentity) (AccountStorageUsage, bool, error) {
	tenantID, err := sanitizeSegment(identity.TenantID)
	if err != nil {
		return AccountStorageUsage{}, false, err
	}
	accountID, err := sanitizeSegment(identity.AccountID)
	if err != nil {
		return AccountStorageUsage{}, false, err
	}
	var (
		u          AccountStorageUsage
		measuredAt time.Time
	)
	err = s.db.QueryRowContext(ctx, `
		SELECT session_bytes, profile_bytes, workspace_bytes, backup_bytes,
		       memory_bytes, env_snapshot_bytes, env_snapshot_count, measured_at
		FROM xworkmate_meta.account_storage_usage
		WHERE tenant_id = $1 AND account_id = $2
	`, tenantID, accountID).Scan(
		&u.SessionBytes, &u.ProfileBytes, &u.WorkspaceBytes, &u.BackupBytes,
		&u.MemoryBytes, &u.EnvSnapshotBytes, &u.EnvSnapshotCount, &measuredAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AccountStorageUsage{TenantID: tenantID, AccountID: accountID}, false, nil
		}
		return AccountStorageUsage{}, false, err
	}
	u.TenantID = tenantID
	u.AccountID = accountID
	u.MeasuredAt = measuredAt.UTC().Format(time.RFC3339Nano)
	return u, true, nil
}

var _ EnvSyncStore = (*PostgresEnvSyncStore)(nil)
var _ EnvSyncStore = (*FileEnvSyncStore)(nil)
