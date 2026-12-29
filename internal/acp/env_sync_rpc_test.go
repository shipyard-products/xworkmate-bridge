package acp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xworkmate-bridge/internal/shared"
)

func newEnvSyncTestServer(t *testing.T) (*Server, *httptest.Server, string) {
	t.Helper()
	srv, httpSrv := newSyncTestServer(t, nil)
	envRoot := t.TempDir()
	t.Setenv("XWORKMATE_META_DATABASE_URL", "")
	srv.envSyncStore = NewFileEnvSyncStore(envRoot)
	return srv, httpSrv, envRoot
}

func validDesktopInventory() map[string]any {
	return map[string]any{
		"schemaVersion": 1,
		"deviceId":      "macbook-pro-01",
		"edition":       "desktop",
		"platform":      "darwin",
		"arch":          "arm64",
		"osVersion":     "15.2",
		"reportedAt":    "2026-12-29T06:00:00Z",
		"tools": []map[string]any{
			{"id": "node", "version": "22.12.0", "manager": "mise", "detectedAt": "2026-12-29T05:59:00Z"},
			{"id": "go", "version": "1.25.0", "manager": "mise"},
			{"id": "gh", "version": "2.62.0", "manager": "homebrew"},
		},
		"skills": []map[string]any{
			{
				"id":          "gin-go",
				"name":        "gin-go",
				"version":     "1.0.0",
				"source":      "user",
				"logicalPath": "~/.agents/skills/gin-go/SKILL.md",
				"sha256":      strings.Repeat("a", 64),
			},
			{
				"id":      "desktop-only-skill",
				"version": "0.1.0",
				"source":  "workspace",
				"sha256":  strings.Repeat("b", 64),
			},
		},
		"workspaces": []map[string]any{
			{
				"id":          "xworkmate-app",
				"name":        "xworkmate-app",
				"logicalPath": "~/workspaces/xworkmate-app",
				"gitRemote":   "https://github.com/shipyard-products/xworkmate-app.git",
				"branch":      "main",
			},
			{
				"id":          "xworkmate-bridge",
				"name":        "xworkmate-bridge",
				"logicalPath": "~/workspaces/xworkmate-bridge",
				"gitRemote":   "git@github.com:shipyard-products/xworkmate-bridge.git",
				"branch":      "main",
			},
		},
		"secretRefs": []map[string]any{
			{
				"key":        "OPENAI_API_KEY",
				"vaultPath":  "vault://kv/prod/users/tenantA/acc-a/openai",
				"configured": true,
			},
			{
				"key":        "GITHUB_TOKEN",
				"vaultPath":  "vault://kv/prod/users/tenantA/acc-a/github",
				"configured": true,
			},
		},
	}
}

func validCloudWebInventory() map[string]any {
	return map[string]any{
		"schemaVersion": 1,
		"deviceId":      "cloud-web-pod-01",
		"edition":       "cloud-web",
		"platform":      "linux",
		"arch":          "amd64",
		"osVersion":     "ubuntu-24.04",
		"reportedAt":    "2026-12-29T06:05:00Z",
		"tools": []map[string]any{
			{"id": "node", "version": "22.11.0", "manager": "mise"},
			{"id": "go", "version": "1.25.0", "manager": "mise"},
			{"id": "kubectl", "version": "1.31.0", "manager": "system"},
		},
		"skills": []map[string]any{
			{
				"id":          "gin-go",
				"name":        "gin-go",
				"version":     "1.0.0",
				"source":      "user",
				"logicalPath": "~/.agents/skills/gin-go/SKILL.md",
				"sha256":      strings.Repeat("a", 64),
			},
			{
				"id":      "cloud-only-skill",
				"version": "1.2.0",
				"source":  "plugin",
				"sha256":  strings.Repeat("c", 64),
			},
		},
		"workspaces": []map[string]any{
			{
				"id":          "xworkmate-app",
				"name":        "xworkmate-app",
				"logicalPath": "~/workspaces/xworkmate-app",
				"gitRemote":   "https://github.com/shipyard-products/xworkmate-app.git",
				"branch":      "feat/env-sync",
			},
			{
				"id":          "cloud-only-ws",
				"logicalPath": "~/workspaces/cloud-only-ws",
			},
		},
		"secretRefs": []map[string]any{
			{
				"key":        "OPENAI_API_KEY",
				"vaultPath":  "vault://kv/prod/users/tenantA/acc-a/openai",
				"configured": true,
			},
			{
				"key":        "GITHUB_TOKEN",
				"vaultPath":  "vault://kv/prod/users/tenantA/acc-a/github",
				"configured": false,
			},
			{
				"key":        "CLOUD_ONLY_KEY",
				"vaultPath":  "vault://kv/prod/users/tenantA/acc-a/cloud",
				"configured": true,
			},
		},
	}
}

func TestEnvInventoryValidationAndSecurityRejections(t *testing.T) {
	const callerToken = "tok-tenant-a-secret-123456"

	// Valid desktop inventory with vault://kv/.../users/... passes.
	inv, canonical, err := ValidateAndNormalizeEnvInventory(validDesktopInventory(), callerToken)
	if err != nil {
		t.Fatalf("expected valid desktop inventory, got error: %v", err)
	}
	if len(canonical) == 0 || inv.Edition != EnvEditionDesktop {
		t.Fatalf("unexpected normalized inventory: %+v", inv)
	}
	// Tools sorted deterministically by ID.
	if inv.Tools[0].ID != "gh" || inv.Tools[1].ID != "go" || inv.Tools[2].ID != "node" {
		t.Fatalf("expected sorted tools [gh go node], got %+v", inv.Tools)
	}

	cases := []struct {
		name    string
		mutate  func(map[string]any)
		wantErr string
	}{
		{
			name:    "bad schemaVersion",
			mutate:  func(m map[string]any) { m["schemaVersion"] = 2 },
			wantErr: "schemaVersion",
		},
		{
			name:    "invalid edition",
			mutate:  func(m map[string]any) { m["edition"] = "mobile" },
			wantErr: "edition",
		},
		{
			name:    "missing deviceId",
			mutate:  func(m map[string]any) { m["deviceId"] = "" },
			wantErr: "deviceId",
		},
		{
			name:    "invalid reportedAt",
			mutate:  func(m map[string]any) { m["reportedAt"] = "not-a-timestamp" },
			wantErr: "reportedAt",
		},
		{
			name: "unknown tool field path",
			mutate: func(m map[string]any) {
				m["tools"] = []map[string]any{{"id": "node", "version": "22", "manager": "mise", "path": "/opt/node"}}
			},
			wantErr: "unknown field",
		},
		{
			name: "forbidden secret value field in secretRefs",
			mutate: func(m map[string]any) {
				m["secretRefs"] = []map[string]any{{"key": "OPENAI_API_KEY", "vaultPath": "vault://kv/prod/users/t/a/o", "configured": true, "value": "sk-proj-secret"}}
			},
			wantErr: "forbidden secret or env field",
		},
		{
			name: "forbidden dotenv field at root",
			mutate: func(m map[string]any) {
				m[".env"] = "OPENAI_API_KEY=123"
			},
			wantErr: "forbidden secret or env field",
		},
		{
			name: "raw caller bearer token leaked in osVersion",
			mutate: func(m map[string]any) {
				m["osVersion"] = "15.2 " + callerToken
			},
			wantErr: "caller_bearer_token",
		},
		{
			name: "raw github token in tool version",
			mutate: func(m map[string]any) {
				m["tools"] = []map[string]any{{"id": "gh", "version": "ghp_1234567890abcdefghijklmnop", "manager": "brew"}}
			},
			wantErr: "token pattern",
		},
		{
			name: "raw private key marker",
			mutate: func(m map[string]any) {
				m["osVersion"] = "-----BEGIN RSA PRIVATE KEY-----"
			},
			wantErr: "private_key",
		},
		{
			name: "raw dotenv assignment in workspace name",
			mutate: func(m map[string]any) {
				m["workspaces"] = []map[string]any{{"id": "ws1", "name": "OPENAI_API_KEY=abc123", "logicalPath": "~/workspaces/ws1"}}
			},
			wantErr: "dotenv assignment",
		},
		{
			name: "raw postgres DSN with credentials",
			mutate: func(m map[string]any) {
				m["osVersion"] = "postgresql://admin:hunter2@db.local:5432/app"
			},
			wantErr: "credentialed git remote",
		},
		{
			name: "unnormalized macOS /Users/ path",
			mutate: func(m map[string]any) {
				m["workspaces"] = []map[string]any{{"id": "ws1", "logicalPath": "/Users/alice/workspaces/repo"}}
			},
			wantErr: "unnormalized",
		},
		{
			name: "unnormalized linux /home/ path",
			mutate: func(m map[string]any) {
				m["workspaces"] = []map[string]any{{"id": "ws1", "logicalPath": "/home/bob/workspaces/repo"}}
			},
			wantErr: "unnormalized",
		},
		{
			name: "unnormalized windows C:\\Users\\ path",
			mutate: func(m map[string]any) {
				m["workspaces"] = []map[string]any{{"id": "ws1", "logicalPath": `C:\Users\carol\workspaces\repo`}}
			},
			wantErr: "unnormalized",
		},
		{
			name: "unnormalized path smuggled in skill logicalPath",
			mutate: func(m map[string]any) {
				m["skills"] = []map[string]any{{"id": "s1", "logicalPath": "/Users/alice/.agents/skills/s1"}}
			},
			wantErr: "unnormalized",
		},
		{
			name: "credentialed https git remote user:token@",
			mutate: func(m map[string]any) {
				m["workspaces"] = []map[string]any{{"id": "ws1", "logicalPath": "~/workspaces/repo", "gitRemote": "https://user:token123@github.com/org/repo.git"}}
			},
			wantErr: "credentialed git remote",
		},
		{
			name: "https git remote with token username only",
			mutate: func(m map[string]any) {
				m["workspaces"] = []map[string]any{{"id": "ws1", "logicalPath": "~/workspaces/repo", "gitRemote": "https://ghp_onlytoken@github.com/org/repo.git"}}
			},
			wantErr: "credentialed git remote",
		},
		{
			name: "git remote with sensitive query param",
			mutate: func(m map[string]any) {
				m["workspaces"] = []map[string]any{{"id": "ws1", "logicalPath": "~/workspaces/repo", "gitRemote": "https://github.com/org/repo.git?token=secret"}}
			},
			wantErr: "credentialed git remote",
		},
		{
			name: "ssh git remote with password",
			mutate: func(m map[string]any) {
				m["workspaces"] = []map[string]any{{"id": "ws1", "logicalPath": "~/workspaces/repo", "gitRemote": "ssh://git:secret@github.com/org/repo.git"}}
			},
			wantErr: "credentialed git remote",
		},
		{
			name: "invalid vaultPath prefix",
			mutate: func(m map[string]any) {
				m["secretRefs"] = []map[string]any{{"key": "API_KEY", "vaultPath": "/etc/secrets/key", "configured": true}}
			},
			wantErr: "vault://",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := validDesktopInventory()
			tc.mutate(payload)
			_, _, err := ValidateAndNormalizeEnvInventory(payload, callerToken)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestEnvRPCPushListDiffAndCrossAccountIsolation(t *testing.T) {
	srv, httpSrv, envRoot := newEnvSyncTestServer(t)
	tokA := "tok-tenant-a-secret-123456"
	tokU1 := "tok-shared-u1-secret-111111"
	tokU2 := "tok-shared-u2-secret-222222"

	// 1. Unauthenticated -> 401 (-32001).
	status, _ := callSyncRPC(t, httpSrv.URL, "", "xworkmate.env.snapshot.list", map[string]any{})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", status)
	}

	// 2. Direct handleRequest without principal -> -32001.
	_, rpcErr := srv.handleRequest(context.Background(), shared.RPCRequest{
		ID:     "unauth-env",
		Method: "xworkmate.env.diff.get",
		Params: map[string]any{},
	}, nil)
	if rpcErr == nil || rpcErr.Code != -32001 {
		t.Fatalf("expected -32001 without principal, got %+v", rpcErr)
	}

	// 3. Cross-tenant & cross-account override -> -32003 (httpStatus 403).
	_, crossTenant := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.list", map[string]any{"tenantId": "tenantB"})
	if code, data := rpcErrorCode(crossTenant); code != -32003 || data["httpStatus"] != float64(403) {
		t.Fatalf("cross-tenant override expected -32003/403, got code=%d data=%v", code, data)
	}
	_, crossAccount := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.list", map[string]any{"accountId": "acc-b"})
	if code, data := rpcErrorCode(crossAccount); code != -32003 || data["httpStatus"] != float64(403) {
		t.Fatalf("cross-account override expected -32003/403, got code=%d data=%v", code, data)
	}
	_, sharedCross := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.env.diff.get", map[string]any{"accountId": "user-uuid-2"})
	if code, data := rpcErrorCode(sharedCross); code != -32003 || data["httpStatus"] != float64(403) {
		t.Fatalf("shared-tenant cross-account override expected -32003/403, got code=%d data=%v", code, data)
	}

	// 4. Reject bad inventory over RPC with -32602.
	badInv := validDesktopInventory()
	badInv["workspaces"] = []map[string]any{{"id": "ws", "logicalPath": "/Users/alice/ws"}}
	_, badResp := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.push", map[string]any{"inventory": badInv})
	if code, data := rpcErrorCode(badResp); code != -32602 || data["errorCode"] != "unnormalized_path" {
		t.Fatalf("expected unnormalized_path -32602, got %d %v", code, data)
	}

	// 5. Push desktop and cloud-web snapshots for tenantA/acc-a.
	_, pushD := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.push", map[string]any{
		"snapshotId": "snap-desktop-1",
		"inventory":  validDesktopInventory(),
	})
	if code, _ := rpcErrorCode(pushD); code != 0 {
		t.Fatalf("desktop push failed: %v", pushD)
	}
	resD := shared.AsMap(pushD["result"])
	if resD["miseDir"] != "/mnt/xworkmate/tenants/tenantA/acc-a/env/mise" {
		t.Fatalf("unexpected miseDir: %v", resD["miseDir"])
	}

	// Check file layout & 0600 mode on disk.
	snapPath := filepath.Join(envRoot, "tenants", "tenantA", "acc-a", "env", "snapshots", "desktop", "snap-desktop-1.json")
	info, err := os.Stat(snapPath)
	if err != nil {
		t.Fatalf("expected snapshot file at %s: %v", snapPath, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot file mode = %o, want 0600", info.Mode().Perm())
	}

	_, pushC := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.push", map[string]any{
		"snapshotId": "snap-cloud-1",
		"inventory":  validCloudWebInventory(),
	})
	if code, _ := rpcErrorCode(pushC); code != 0 {
		t.Fatalf("cloud-web push failed: %v", pushC)
	}

	// 6. List snapshots (all + filtered by edition).
	_, listAll := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.list", map[string]any{})
	allSnaps, _ := shared.AsMap(listAll["result"])["snapshots"].([]any)
	if len(allSnaps) != 2 {
		t.Fatalf("expected 2 snapshots, got %v", allSnaps)
	}
	_, listCloud := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.list", map[string]any{"edition": "cloud-web"})
	cloudSnaps, _ := shared.AsMap(listCloud["result"])["snapshots"].([]any)
	if len(cloudSnaps) != 1 {
		t.Fatalf("expected 1 cloud-web snapshot, got %v", cloudSnaps)
	}

	// 7. Diff calculation compares latest desktop vs cloud-web.
	_, diffResp := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.diff.get", map[string]any{})
	if code, _ := rpcErrorCode(diffResp); code != 0 {
		t.Fatalf("diff.get failed: %v", diffResp)
	}
	diff := shared.AsMap(shared.AsMap(diffResp["result"])["diff"])
	if diff["hasDesktop"] != true || diff["hasCloudWeb"] != true || diff["inSync"] != false {
		t.Fatalf("unexpected diff header: %v", diff)
	}
	toolsDiff := shared.AsMap(diff["tools"])
	if len(toolsDiff["onlyDesktop"].([]any)) != 1 || len(toolsDiff["onlyCloudWeb"].([]any)) != 1 || len(toolsDiff["changed"].([]any)) != 1 || len(toolsDiff["matching"].([]any)) != 1 {
		t.Fatalf("unexpected tools diff: %v", toolsDiff)
	}
	skillsDiff := shared.AsMap(diff["skills"])
	if len(skillsDiff["onlyDesktop"].([]any)) != 1 || len(skillsDiff["onlyCloudWeb"].([]any)) != 1 || len(skillsDiff["matching"].([]any)) != 1 {
		t.Fatalf("unexpected skills diff: %v", skillsDiff)
	}
	wsDiff := shared.AsMap(diff["workspaces"])
	if len(wsDiff["onlyDesktop"].([]any)) != 1 || len(wsDiff["onlyCloudWeb"].([]any)) != 1 || len(wsDiff["changed"].([]any)) != 1 {
		t.Fatalf("unexpected workspaces diff: %v", wsDiff)
	}
	srDiff := shared.AsMap(diff["secretRefs"])
	if len(srDiff["missingOnCloud"].([]any)) != 1 || len(srDiff["missingOnDesktop"].([]any)) != 1 || len(srDiff["changed"].([]any)) != 1 || len(srDiff["matching"].([]any)) != 1 {
		t.Fatalf("unexpected secretRefs diff: %v", srDiff)
	}

	// 8. Shared-tenant isolation: user-uuid-1 pushes, user-uuid-2 sees empty list & empty diff.
	_, u1Push := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.env.snapshot.push", map[string]any{"inventory": validDesktopInventory()})
	if code, _ := rpcErrorCode(u1Push); code != 0 {
		t.Fatalf("u1 push failed: %v", u1Push)
	}
	_, u2List := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.env.snapshot.list", map[string]any{})
	if len(shared.AsMap(u2List["result"])["snapshots"].([]any)) != 0 {
		t.Fatalf("u2 must NOT see u1 snapshots: %v", u2List)
	}
	_, u2Diff := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.env.diff.get", map[string]any{})
	u2DiffObj := shared.AsMap(shared.AsMap(u2Diff["result"])["diff"])
	if u2DiffObj["hasDesktop"] != false || u2DiffObj["hasCloudWeb"] != false {
		t.Fatalf("u2 diff must be empty, got %v", u2DiffObj)
	}

	// 9. acp.capabilities advertises envSync.
	_, capResp := callSyncRPC(t, httpSrv.URL, tokA, "acp.capabilities", map[string]any{})
	envCap := shared.AsMap(shared.AsMap(capResp["result"])["envSync"])
	if envCap["enabled"] != true {
		t.Fatalf("expected envSync capability enabled=true, got %v", capResp)
	}
}

func TestEnvSyncDesiredProfileUsageAndMigrationFile(t *testing.T) {
	store := NewFileEnvSyncStore(t.TempDir())
	id := EnvAccountIdentity{TenantID: "tenantA", AccountID: "acc-a"}

	// Desired profile optimistic concurrency & secret rejection.
	if _, err := store.PutDesiredEnvProfile(context.Background(), id, "AWS_SECRET_ACCESS_KEY=nope", nil, "dev1"); err == nil {
		t.Fatal("expected secret rejection in desired-env.yaml")
	}
	rev0 := int64(0)
	p1, err := store.PutDesiredEnvProfile(context.Background(), id, "version: 1\ntools:\n  - id: node\n    version: 22.12.0\n", &rev0, "dev1")
	if err != nil || p1.Revision != 1 {
		t.Fatalf("expected revision 1 desired profile, got %+v err=%v", p1, err)
	}
	if _, err := store.PutDesiredEnvProfile(context.Background(), id, "version: 1\n", &rev0, "dev1"); err == nil {
		t.Fatal("expected ErrSyncConflict on stale revision")
	}
	usage, exists, err := store.GetAccountStorageUsage(context.Background(), id)
	if err != nil || !exists || usage.ProfileBytes != p1.SizeBytes {
		t.Fatalf("unexpected usage: %+v exists=%v err=%v", usage, exists, err)
	}

	// Verify ADR-03 mise path helper.
	miseDir, err := EnvMiseDir(id)
	if err != nil || miseDir != "/mnt/xworkmate/tenants/tenantA/acc-a/env/mise" {
		t.Fatalf("unexpected miseDir: %q err=%v", miseDir, err)
	}

	// Verify ADR-01 SQL migration exists and defines all 4 tables + three-role separation.
	migPath := filepath.Join("..", "..", "migrations", "0001_xworkmate_meta_env_sync.sql")
	rawSQL, err := os.ReadFile(migPath)
	if err != nil {
		t.Fatalf("read migration %s: %v", migPath, err)
	}
	sqlStr := string(rawSQL)
	for _, needle := range []string{
		"CREATE SCHEMA IF NOT EXISTS xworkmate_meta",
		"xworkmate_meta.env_snapshots",
		"xworkmate_meta.env_desired_profiles",
		"xworkmate_meta.account_storage_quotas",
		"xworkmate_meta.account_storage_usage",
		"PRIMARY KEY (tenant_id, account_id",
		"xworkmate_meta_app",
		"xworkmate_meta_auditor",
		"REVOKE ALL ON SCHEMA xworkmate_meta FROM PUBLIC",
	} {
		if !strings.Contains(sqlStr, needle) {
			t.Fatalf("migration missing expected fragment %q", needle)
		}
	}
	for _, forbidden := range []string{"PASSWORD", "postgres://", "postgresql://"} {
		if strings.Contains(sqlStr, forbidden) {
			t.Fatalf("migration contains forbidden secret fragment %q", forbidden)
		}
	}
}
