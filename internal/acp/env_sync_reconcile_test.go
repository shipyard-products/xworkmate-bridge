package acp

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"xworkmate-bridge/internal/shared"
)

func validDesiredPayload() map[string]any {
	enabled := true
	disabled := false
	return map[string]any{
		"schemaVersion": 1,
		"tools": []map[string]any{
			{"id": "node", "versionPolicy": "minor", "version": "22.12.0"},
			{"id": "go", "versionPolicy": "exact", "version": "1.25.0"},
			{"id": "jq", "versionPolicy": "latest-stable"},
			{"id": "helm", "versionPolicy": "exact", "version": "3.16.0"},
		},
		"skills": []map[string]any{
			{"id": "gin-go", "version": "1.0.0", "source": "user"},
			{"id": "missing-skill", "version": "0.2.0", "source": "workspace"},
		},
		"plugins": []map[string]any{
			{"id": "@ai-workspace-lab/dsh-env-sync", "version": "0.1.0", "enabled": enabled},
			{"id": "@ai-workspace-lab/dsh-disabled", "enabled": disabled},
		},
		"secretRefs": []map[string]any{
			{"key": "OPENAI_API_KEY", "vaultPath": "vault://kv/prod/users/tenantA/acc-a/openai"},
			{"key": "GITHUB_TOKEN", "vaultPath": "vault://kv/prod/users/tenantA/acc-a/github"},
		},
	}
}

func TestEnvDesiredProfileValidationAndSecurity(t *testing.T) {
	const bearer = "tok-tenant-a-secret-123456"

	prof, yamlStr, err := ValidateAndNormalizeEnvDesiredProfile(validDesiredPayload(), bearer)
	if err != nil {
		t.Fatalf("expected valid desired profile, got %v", err)
	}
	if !strings.Contains(yamlStr, "versionPolicy: exact") || prof.Tools[0].ID != "go" {
		t.Fatalf("unexpected normalized desired profile: prof=%+v yaml=%s", prof, yamlStr)
	}

	cases := []struct {
		name    string
		mutate  func(map[string]any)
		wantErr string
	}{
		{
			name:    "bad schemaVersion",
			mutate:  func(m map[string]any) { m["schemaVersion"] = 9 },
			wantErr: "schemaVersion",
		},
		{
			name: "invalid versionPolicy",
			mutate: func(m map[string]any) {
				m["tools"] = []map[string]any{{"id": "node", "versionPolicy": "wildcard", "version": "22"}}
			},
			wantErr: "versionPolicy",
		},
		{
			name: "exact policy requires version",
			mutate: func(m map[string]any) {
				m["tools"] = []map[string]any{{"id": "node", "versionPolicy": "exact"}}
			},
			wantErr: "version is required",
		},
		{
			name: "minor policy requires version",
			mutate: func(m map[string]any) {
				m["tools"] = []map[string]any{{"id": "node", "versionPolicy": "minor"}}
			},
			wantErr: "version is required",
		},
		{
			name: "unknown field in tool",
			mutate: func(m map[string]any) {
				m["tools"] = []map[string]any{{"id": "node", "versionPolicy": "latest-stable", "command": "curl evil"}}
			},
			wantErr: "unknown field",
		},
		{
			name: "forbidden secret value in secretRefs",
			mutate: func(m map[string]any) {
				m["secretRefs"] = []map[string]any{{"key": "OPENAI_API_KEY", "vaultPath": "vault://kv/prod/users/t/a/o", "value": "sk-secret"}}
			},
			wantErr: "forbidden secret or env field",
		},
		{
			name: "forbidden dotenv field",
			mutate: func(m map[string]any) {
				m[".env"] = "OPENAI_API_KEY=123"
			},
			wantErr: "forbidden secret or env field",
		},
		{
			name: "unnormalized macOS path",
			mutate: func(m map[string]any) {
				m["skills"] = []map[string]any{{"id": "/Users/alice/skill"}}
			},
			wantErr: "unnormalized",
		},
		{
			name: "unnormalized linux path",
			mutate: func(m map[string]any) {
				m["plugins"] = []map[string]any{{"id": "/home/bob/plugin"}}
			},
			wantErr: "unnormalized",
		},
		{
			name: "unnormalized windows path",
			mutate: func(m map[string]any) {
				m["skills"] = []map[string]any{{"id": `C:\Users\carol\skill`}}
			},
			wantErr: "unnormalized",
		},
		{
			name: "credentialed remote in version",
			mutate: func(m map[string]any) {
				m["tools"] = []map[string]any{{"id": "git", "versionPolicy": "exact", "version": "https://user:token@github.com/org/repo.git"}}
			},
			wantErr: "credentialed git remote",
		},
		{
			name: "raw bearer token leaked",
			mutate: func(m map[string]any) {
				m["skills"] = []map[string]any{{"id": "s1", "source": bearer}}
			},
			wantErr: "caller_bearer_token",
		},
		{
			name: "dotenv assignment in source",
			mutate: func(m map[string]any) {
				m["skills"] = []map[string]any{{"id": "s1", "source": "GITHUB_TOKEN=ghp_abc"}}
			},
			wantErr: "dotenv assignment",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validDesiredPayload()
			tc.mutate(p)
			if _, _, err := ValidateAndNormalizeEnvDesiredProfile(p, bearer); err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			} else if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestVersionMatchesPolicy(t *testing.T) {
	cases := []struct {
		policy, desired, current string
		want                     bool
	}{
		{"exact", "1.25.0", "1.25.0", true},
		{"exact", "v1.25.0", "1.25.0", true},
		{"exact", "1.25.0", "1.25.1", false},
		{"minor", "22.12.0", "22.12.5", true},
		{"minor", "22.12.0", "22.11.9", false},
		{"minor", "22.12", "22.12.3", true},
		{"latest-stable", "", "1.0.0", true},
		{"latest-stable", "2.0.0", "2.1.0", true},
		{"latest-stable", "2.0.0", "1.9.9", false},
	}
	for _, tc := range cases {
		if got := versionMatchesPolicy(tc.policy, tc.desired, tc.current); got != tc.want {
			t.Fatalf("versionMatchesPolicy(%q, %q, %q) = %v, want %v", tc.policy, tc.desired, tc.current, got, tc.want)
		}
	}
}

func TestEnvDesiredAndReconcilePlanRPC(t *testing.T) {
	srv, httpSrv, _ := newEnvSyncTestServer(t)
	tokA := "tok-tenant-a-secret-123456"
	tokU1 := "tok-shared-u1-secret-111111"
	tokU2 := "tok-shared-u2-secret-222222"

	// 1. Unauthenticated rejected -> 401 (-32001).
	for _, method := range []string{"xworkmate.env.desired.get", "xworkmate.env.desired.upsert", "xworkmate.env.reconcile.plan"} {
		status, _ := callSyncRPC(t, httpSrv.URL, "", method, map[string]any{})
		if status != http.StatusUnauthorized {
			t.Fatalf("%s unauth status = %d, want 401", method, status)
		}
		_, rpcErr := srv.handleRequest(context.Background(), shared.RPCRequest{ID: "noauth", Method: method}, nil)
		if rpcErr == nil || rpcErr.Code != -32001 {
			t.Fatalf("%s direct unauth expected -32001, got %+v", method, rpcErr)
		}
	}

	// 2. Cross-account isolation -> -32003 (httpStatus 403).
	for _, method := range []string{"xworkmate.env.desired.get", "xworkmate.env.desired.upsert", "xworkmate.env.reconcile.plan"} {
		_, resp := callSyncRPC(t, httpSrv.URL, tokA, method, map[string]any{"accountId": "acc-b"})
		if code, data := rpcErrorCode(resp); code != -32003 || data["httpStatus"] != float64(403) {
			t.Fatalf("%s cross-account expected -32003/403, got code=%d data=%v", method, code, data)
		}
	}

	// 3. Empty desired profile returns revision 0.
	_, getEmpty := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.desired.get", map[string]any{})
	emptyRes := shared.AsMap(getEmpty["result"])
	if emptyRes["exists"] != false || emptyRes["revision"] != float64(0) {
		t.Fatalf("expected empty desired profile rev 0, got %v", emptyRes)
	}

	// 4. Push desktop + cloud-web snapshots before saving desired profile -> reconcile.plan falls back to peer-snapshot.
	_, _ = callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.push", map[string]any{"inventory": validDesktopInventory()})
	_, _ = callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.snapshot.push", map[string]any{"inventory": validCloudWebInventory()})

	_, peerPlanResp := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.reconcile.plan", map[string]any{
		"targetEdition": "cloud-web",
		"platform":      "linux",
	})
	if code, _ := rpcErrorCode(peerPlanResp); code != 0 {
		t.Fatalf("peer reconcile.plan failed: %v", peerPlanResp)
	}
	peerPlan := shared.AsMap(shared.AsMap(peerPlanResp["result"])["plan"])
	if peerPlan["source"] != "peer-snapshot" || peerPlan["dryRun"] != true || peerPlan["sudoRequired"] != false {
		t.Fatalf("unexpected peer plan header: %v", peerPlan)
	}
	if peerPlan["miseRoot"] != "/mnt/xworkmate/tenants/tenantA/acc-a/env/mise" {
		t.Fatalf("unexpected miseRoot: %v", peerPlan["miseRoot"])
	}
	if cmd, _ := peerPlan["recommendedCommand"].(string); !strings.Contains(cmd, "local-linux.yml --check --diff") {
		t.Fatalf("unexpected linux command: %q", cmd)
	}

	// 5. Upsert desired profile with expectedRevision=0 -> revision 1.
	_, up1 := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.desired.upsert", map[string]any{
		"desired":          validDesiredPayload(),
		"expectedRevision": 0,
		"deviceId":         "macbook-pro-01",
	})
	if code, _ := rpcErrorCode(up1); code != 0 {
		t.Fatalf("desired.upsert rev 1 failed: %v", up1)
	}
	if shared.AsMap(up1["result"])["revision"] != float64(1) {
		t.Fatalf("expected revision 1, got %v", up1["result"])
	}

	// 6. Stale expectedRevision=0 returns -32009 sync_conflict.
	_, conflict := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.desired.upsert", map[string]any{
		"desired":          validDesiredPayload(),
		"expectedRevision": 0,
	})
	if code, data := rpcErrorCode(conflict); code != -32009 || data["errorCode"] != "sync_conflict" || data["serverRevision"] != float64(1) {
		t.Fatalf("expected -32009 sync_conflict rev=1, got code=%d data=%v", code, data)
	}

	// 7. Reject forbidden secret in desired.upsert.
	badDesired := validDesiredPayload()
	badDesired["secretRefs"] = []map[string]any{{"key": "OPENAI_API_KEY", "value": "sk-raw"}}
	_, badUp := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.desired.upsert", map[string]any{"desired": badDesired})
	if code, data := rpcErrorCode(badUp); code != -32602 || data["errorCode"] != "forbidden_secret_field" {
		t.Fatalf("expected forbidden_secret_field -32602, got code=%d data=%v", code, data)
	}

	// 8. desired.get returns revision 1.
	_, get1 := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.desired.get", map[string]any{})
	get1Res := shared.AsMap(get1["result"])
	if get1Res["exists"] != true || get1Res["revision"] != float64(1) || len(get1Res["tools"].([]any)) != 4 {
		t.Fatalf("unexpected desired.get result: %v", get1Res)
	}

	// 9. reconcile.plan now uses authoritative desired profile for linux, darwin, windows.
	// Cloud-web snapshot has node 22.11.0 (minor mismatch vs 22.12.0), go 1.25.0 (match),
	// missing jq & helm, missing skill missing-skill, 1 enabled plugin (disabled skipped),
	// and GITHUB_TOKEN unconfigured.
	_, linResp := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.reconcile.plan", map[string]any{
		"targetEdition": "cloud-web",
		"platform":      "linux",
	})
	linPlan := shared.AsMap(shared.AsMap(linResp["result"])["plan"])
	if linPlan["source"] != "desired" || linPlan["desiredRevision"] != float64(1) || linPlan["inSync"] != false || linPlan["sudoRequired"] != false {
		t.Fatalf("unexpected linux desired plan: %v", linPlan)
	}
	if len(linPlan["missingTools"].([]any)) != 2 || len(linPlan["versionMismatches"].([]any)) != 1 || len(linPlan["missingSkills"].([]any)) != 1 || len(linPlan["missingPlugins"].([]any)) != 1 || len(linPlan["missingSecretRefs"].([]any)) != 1 {
		t.Fatalf("unexpected linux plan diffs: %v", linPlan)
	}
	// Verify missingSecretRefs exposes key/vaultPath only (never value).
	msr := shared.AsMap(linPlan["missingSecretRefs"].([]any)[0])
	if msr["key"] != "GITHUB_TOKEN" || len(msr) > 2 {
		t.Fatalf("unexpected missingSecretRefs entry: %v", msr)
	}

	_, darResp := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.reconcile.plan", map[string]any{
		"targetEdition": "desktop",
		"platform":      "darwin",
	})
	darPlan := shared.AsMap(shared.AsMap(darResp["result"])["plan"])
	if cmd, _ := darPlan["recommendedCommand"].(string); !strings.Contains(cmd, "local-darwin.yml --check --diff") {
		t.Fatalf("unexpected darwin command: %q", cmd)
	}

	_, winResp := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.reconcile.plan", map[string]any{
		"targetEdition": "desktop",
		"platform":      "windows",
	})
	winPlan := shared.AsMap(shared.AsMap(winResp["result"])["plan"])
	if cmd, _ := winPlan["recommendedCommand"].(string); cmd != "pwsh -File xworkmate-env-reconcile.ps1 -DryRun" {
		t.Fatalf("unexpected windows command: %q", cmd)
	}

	// 10. Shared-tenant isolation: u1 upserts, u2 sees revision 0.
	_, u1Up := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.env.desired.upsert", map[string]any{"desired": validDesiredPayload()})
	if code, _ := rpcErrorCode(u1Up); code != 0 {
		t.Fatalf("u1 desired.upsert failed: %v", u1Up)
	}
	_, u2Get := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.env.desired.get", map[string]any{})
	if shared.AsMap(u2Get["result"])["exists"] != false {
		t.Fatalf("u2 must NOT see u1 desired profile: %v", u2Get)
	}

	// 11. acp.capabilities & safeRPCMethodAttr include all 6 env methods.
	_, capResp := callSyncRPC(t, httpSrv.URL, tokA, "acp.capabilities", map[string]any{})
	envCap := shared.AsMap(shared.AsMap(capResp["result"])["envSync"])
	rawMethods, _ := envCap["methods"].([]any)
	gotMethods := make([]string, 0, len(rawMethods))
	for _, m := range rawMethods {
		if s, ok := m.(string); ok {
			gotMethods = append(gotMethods, s)
		}
	}
	for _, want := range []string{
		"xworkmate.env.snapshot.push",
		"xworkmate.env.snapshot.list",
		"xworkmate.env.diff.get",
		"xworkmate.env.desired.get",
		"xworkmate.env.desired.upsert",
		"xworkmate.env.reconcile.plan",
	} {
		if !slices.Contains(gotMethods, want) {
			t.Fatalf("acp.capabilities envSync.methods missing %q (got %v)", want, gotMethods)
		}
		if safeRPCMethodAttr(want) != want {
			t.Fatalf("safeRPCMethodAttr(%q) = %q", want, safeRPCMethodAttr(want))
		}
	}
}
