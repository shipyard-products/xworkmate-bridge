-- Migration: 0001_xworkmate_meta_env_sync.sql
-- ADR-01: Dedicated PostgreSQL schema `xworkmate_meta` with three-role separation.
-- ADR-02: Personal `desired-env.yaml` lives in `xworkmate_meta.env_desired_profiles`
--         (public `tool-catalog.yaml` and Ansible Roles live in GitOps).
-- ADR-03: Cloud-Web tool reconciliation stays strictly user-scoped under
--         `/mnt/xworkmate/tenants/<tenantId>/<accountId>/env/mise` (zero sudo).
--
-- Three-role security contract (provisioned externally by IaC/Playbooks; no
-- hardcoded passwords, DSNs, or CREATE ROLE statements in this migration):
--   1. Migrator / Admin role (`xworkmate_meta_migrator`): owns schema and runs
--      DDL migrations only. Never used by the Bridge runtime or auditors.
--   2. Business App RW role (`xworkmate_meta_app`): non-superuser, no CREATEDB,
--      no CREATEROLE, no BYPASSRLS, no DDL. Granted USAGE + DML on these 4 tables.
--   3. Auditor RO role (`xworkmate_meta_auditor`): non-superuser, strictly SELECT
--      only, no write/DDL/elevation. Zero secrets are stored in this schema.

BEGIN;

CREATE SCHEMA IF NOT EXISTS xworkmate_meta;
REVOKE ALL ON SCHEMA xworkmate_meta FROM PUBLIC;

COMMENT ON SCHEMA xworkmate_meta IS
    'XWorkmate environment sync metadata schema (zero-secret, scoped by tenant_id and account_id).';

-- 1. Environment snapshots pushed by Desktop and Cloud-Web editions.
CREATE TABLE IF NOT EXISTS xworkmate_meta.env_snapshots (
    tenant_id       TEXT        NOT NULL CHECK (length(btrim(tenant_id)) > 0 AND length(tenant_id) <= 128),
    account_id      TEXT        NOT NULL CHECK (length(btrim(account_id)) > 0 AND length(account_id) <= 128),
    snapshot_id     TEXT        NOT NULL CHECK (length(btrim(snapshot_id)) > 0 AND length(snapshot_id) <= 128),
    schema_version  INTEGER     NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    device_id       TEXT        NOT NULL CHECK (length(btrim(device_id)) > 0 AND length(device_id) <= 128),
    edition         TEXT        NOT NULL CHECK (edition IN ('desktop', 'cloud-web')),
    platform        TEXT        NOT NULL CHECK (length(btrim(platform)) > 0 AND length(platform) <= 64),
    arch            TEXT        NOT NULL CHECK (length(btrim(arch)) > 0 AND length(arch) <= 64),
    os_version      TEXT        NOT NULL DEFAULT '' CHECK (length(os_version) <= 128),
    reported_at     TIMESTAMPTZ NOT NULL,
    inventory       JSONB       NOT NULL,
    size_bytes      BIGINT      NOT NULL CHECK (size_bytes >= 0),
    checksum_sha256 TEXT        NOT NULL CHECK (checksum_sha256 ~ '^[0-9a-f]{64}$'),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, account_id, snapshot_id)
);

CREATE INDEX IF NOT EXISTS idx_env_snapshots_owner_edition_reported
    ON xworkmate_meta.env_snapshots (tenant_id, account_id, edition, reported_at DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_env_snapshots_owner_created
    ON xworkmate_meta.env_snapshots (tenant_id, account_id, created_at DESC);

COMMENT ON TABLE xworkmate_meta.env_snapshots IS
    'Validated EnvInventoryV1 snapshots pushed by desktop/cloud-web; strictly zero-secret and scoped by (tenant_id, account_id).';

-- 2. Personal desired-env.yaml profiles (ADR-02).
CREATE TABLE IF NOT EXISTS xworkmate_meta.env_desired_profiles (
    tenant_id            TEXT        NOT NULL CHECK (length(btrim(tenant_id)) > 0 AND length(tenant_id) <= 128),
    account_id           TEXT        NOT NULL CHECK (length(btrim(account_id)) > 0 AND length(account_id) <= 128),
    schema_version       INTEGER     NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    revision             BIGINT      NOT NULL DEFAULT 1 CHECK (revision >= 1),
    desired_yaml         TEXT        NOT NULL,
    size_bytes           BIGINT      NOT NULL CHECK (size_bytes >= 0),
    checksum_sha256      TEXT        NOT NULL CHECK (checksum_sha256 ~ '^[0-9a-f]{64}$'),
    updated_by_device_id TEXT        NOT NULL DEFAULT '' CHECK (length(updated_by_device_id) <= 128),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, account_id)
);

COMMENT ON TABLE xworkmate_meta.env_desired_profiles IS
    'Per-account personal desired-env.yaml declarative profile (ADR-02); public tool-catalog.yaml lives in GitOps.';

-- 3. Per-account storage quotas.
CREATE TABLE IF NOT EXISTS xworkmate_meta.account_storage_quotas (
    tenant_id                     TEXT        NOT NULL CHECK (length(btrim(tenant_id)) > 0 AND length(tenant_id) <= 128),
    account_id                    TEXT        NOT NULL CHECK (length(btrim(account_id)) > 0 AND length(account_id) <= 128),
    max_session_bytes             BIGINT      NOT NULL CHECK (max_session_bytes >= 0),
    max_profile_bytes             BIGINT      NOT NULL CHECK (max_profile_bytes >= 0),
    max_workspace_file_bytes      BIGINT      NOT NULL CHECK (max_workspace_file_bytes >= 0),
    max_workspace_total_bytes     BIGINT      NOT NULL CHECK (max_workspace_total_bytes >= 0),
    max_backup_bytes              BIGINT      NOT NULL CHECK (max_backup_bytes >= 0),
    max_memory_bytes              BIGINT      NOT NULL CHECK (max_memory_bytes >= 0),
    max_env_snapshot_bytes        BIGINT      NOT NULL CHECK (max_env_snapshot_bytes >= 0),
    max_env_snapshots_per_edition INTEGER     NOT NULL DEFAULT 50 CHECK (max_env_snapshots_per_edition >= 1),
    updated_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, account_id)
);

COMMENT ON TABLE xworkmate_meta.account_storage_quotas IS
    'Authoritative per-(tenant_id, account_id) sync and env snapshot storage quotas.';

-- 4. Per-account storage usage counters.
CREATE TABLE IF NOT EXISTS xworkmate_meta.account_storage_usage (
    tenant_id          TEXT        NOT NULL CHECK (length(btrim(tenant_id)) > 0 AND length(tenant_id) <= 128),
    account_id         TEXT        NOT NULL CHECK (length(btrim(account_id)) > 0 AND length(account_id) <= 128),
    session_bytes      BIGINT      NOT NULL DEFAULT 0 CHECK (session_bytes >= 0),
    profile_bytes      BIGINT      NOT NULL DEFAULT 0 CHECK (profile_bytes >= 0),
    workspace_bytes    BIGINT      NOT NULL DEFAULT 0 CHECK (workspace_bytes >= 0),
    backup_bytes       BIGINT      NOT NULL DEFAULT 0 CHECK (backup_bytes >= 0),
    memory_bytes       BIGINT      NOT NULL DEFAULT 0 CHECK (memory_bytes >= 0),
    env_snapshot_bytes BIGINT      NOT NULL DEFAULT 0 CHECK (env_snapshot_bytes >= 0),
    env_snapshot_count INTEGER     NOT NULL DEFAULT 0 CHECK (env_snapshot_count >= 0),
    measured_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, account_id)
);

COMMENT ON TABLE xworkmate_meta.account_storage_usage IS
    'Per-(tenant_id, account_id) observed sync and env snapshot storage usage.';

-- Ensure no implicit PUBLIC privileges remain on schema objects.
REVOKE ALL ON TABLE
    xworkmate_meta.env_snapshots,
    xworkmate_meta.env_desired_profiles,
    xworkmate_meta.account_storage_quotas,
    xworkmate_meta.account_storage_usage
FROM PUBLIC;

-- Apply least-privilege grants when externally-provisioned roles exist.
-- Role passwords, connection strings, and membership are owned strictly by
-- Playbooks/Vault outside this migration.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xworkmate_meta_app') THEN
        GRANT USAGE ON SCHEMA xworkmate_meta TO xworkmate_meta_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
            xworkmate_meta.env_snapshots,
            xworkmate_meta.env_desired_profiles,
            xworkmate_meta.account_storage_quotas,
            xworkmate_meta.account_storage_usage
        TO xworkmate_meta_app;
    ELSE
        RAISE NOTICE 'role xworkmate_meta_app not present; apply RW grants via Playbooks role provisioning';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'xworkmate_meta_auditor') THEN
        GRANT USAGE ON SCHEMA xworkmate_meta TO xworkmate_meta_auditor;
        GRANT SELECT ON TABLE
            xworkmate_meta.env_snapshots,
            xworkmate_meta.env_desired_profiles,
            xworkmate_meta.account_storage_quotas,
            xworkmate_meta.account_storage_usage
        TO xworkmate_meta_auditor;
    ELSE
        RAISE NOTICE 'role xworkmate_meta_auditor not present; apply RO grants via Playbooks role provisioning';
    END IF;
END
$$;

COMMIT;
