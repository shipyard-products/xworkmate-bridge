package acp

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"slices"
	"testing"

	"xworkmate-bridge/internal/shared"
)

func TestStorageTierDefaults(t *testing.T) {
	t.Setenv("XWORKMATE_STORAGE_DEFAULT_TIER", "")
	t.Setenv("XWORKMATE_STORAGE_HOT_LIMIT_BYTES", "")
	t.Setenv("XWORKMATE_STORAGE_ARCHIVE_LIMIT_BYTES", "")
	t.Setenv("XWORKMATE_STORAGE_RETENTION_DAYS", "")

	free := resolveStorageTierDefaults("free")
	if free.HotBytes != 1<<30 || free.ArchiveBytes != 5<<30 || free.RetentionDays != 7 {
		t.Fatalf("unexpected free tier defaults: %+v", free)
	}
	pro := resolveStorageTierDefaults("pro")
	if pro.HotBytes != 10<<30 || pro.ArchiveBytes != 100<<30 || pro.RetentionDays != 90 {
		t.Fatalf("unexpected pro tier defaults: %+v", pro)
	}
	team := resolveStorageTierDefaults("team")
	if team.Tier != "team" || team.HotBytes <= pro.HotBytes || team.ArchiveBytes <= pro.ArchiveBytes {
		t.Fatalf("unexpected team tier defaults: %+v", team)
	}
}

func TestAccountQuotaGetAndEnforceMinus32010(t *testing.T) {
	srv, httpSrv, _ := newEnvSyncTestServer(t)
	tokA := "tok-tenant-a-secret-123456"
	tokU1 := "tok-shared-u1-secret-111111"
	tokU2 := "tok-shared-u2-secret-222222"

	// 1. Unauthenticated rejected -> 401 / -32001.
	status, _ := callSyncRPC(t, httpSrv.URL, "", "xworkmate.env.quota.get", map[string]any{})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", status)
	}
	_, rpcErr := srv.handleRequest(context.Background(), shared.RPCRequest{ID: "q", Method: "xworkmate.env.quota.get"}, nil)
	if rpcErr == nil || rpcErr.Code != -32001 {
		t.Fatalf("expected -32001 without principal, got %+v", rpcErr)
	}

	// 2. Cross-account & cross-tenant -> -32003.
	_, crossResp := callSyncRPC(t, httpSrv.URL, tokA, "xworkmate.env.quota.get", map[string]any{"accountId": "acc-b"})
	if code, _ := rpcErrorCode(crossResp); code != -32003 {
		t.Fatalf("cross-account quota.get expected -32003, got %d (%v)", code, crossResp)
	}

	// 3. Configure tight hot/archive limits, enforcement OFF first -> writes succeed.
	t.Setenv("XWORKMATE_STORAGE_DEFAULT_TIER", "free")
	t.Setenv("XWORKMATE_STORAGE_HOT_LIMIT_BYTES", "50")
	t.Setenv("XWORKMATE_STORAGE_ARCHIVE_LIMIT_BYTES", "60")
	t.Setenv("XWORKMATE_STORAGE_QUOTA_ENFORCE", "false")

	smallHot := []byte("012345678901234567890123456789") // 30B
	_, okHot := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.sync.workspace.file.put", map[string]any{
		"workspaceId":   "ws-q",
		"path":          "a.txt",
		"contentBase64": base64.StdEncoding.EncodeToString(smallHot),
	})
	if code, _ := rpcErrorCode(okHot); code != 0 {
		t.Fatalf("expected write success with enforce=false, got %v", okHot)
	}

	// 4. Turn enforcement ON -> exceeding write returns -32010 / 413 without modifying existing file.
	t.Setenv("XWORKMATE_STORAGE_QUOTA_ENFORCE", "true")
	bigHot := bytes.Repeat([]byte("x"), 40) // 30 + 40 = 70 > 50
	_, denyHot := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.sync.workspace.file.put", map[string]any{
		"workspaceId":   "ws-q",
		"path":          "b.txt",
		"contentBase64": base64.StdEncoding.EncodeToString(bigHot),
	})
	code, data := rpcErrorCode(denyHot)
	if code != -32010 || data["errorCode"] != "quota_exceeded" || data["httpStatus"] != float64(413) || data["tier"] != "free" {
		t.Fatalf("expected -32010/quota_exceeded/413, got code=%d data=%v", code, data)
	}
	if _, exists := data["prunableItems"]; !exists {
		t.Fatalf("expected prunableItems in quota_exceeded data: %v", data)
	}

	// Confirm existing file a.txt is untouched and b.txt was NOT created.
	_, getA := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.sync.workspace.file.get", map[string]any{
		"workspaceId": "ws-q",
		"path":        "a.txt",
	})
	if shared.AsMap(getA["result"])["sizeBytes"] != float64(30) {
		t.Fatalf("existing file a.txt was modified: %v", getA)
	}
	_, getB := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.sync.workspace.file.get", map[string]any{
		"workspaceId": "ws-q",
		"path":        "b.txt",
	})
	if bCode, _ := rpcErrorCode(getB); bCode != -32004 {
		t.Fatalf("rejected file b.txt should not exist, got %d (%v)", bCode, getB)
	}

	// 5. Overwriting a.txt with 40B succeeds because replacingBytes (30) is subtracted (30 - 30 + 40 = 40 <= 50).
	_, replaceA := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.sync.workspace.file.put", map[string]any{
		"workspaceId":   "ws-q",
		"path":          "a.txt",
		"contentBase64": base64.StdEncoding.EncodeToString(bigHot),
	})
	if rCode, _ := rpcErrorCode(replaceA); rCode != 0 {
		t.Fatalf("in-place overwrite within quota failed: %v", replaceA)
	}

	// 6. Archive quota check on backup.push.
	bigArchive := bytes.Repeat([]byte("z"), 80) // 80 > 60
	_, denyArch := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.sync.backup.push", map[string]any{
		"date":          "2026-12-29",
		"filename":      "daily.tar.gz",
		"contentBase64": base64.StdEncoding.EncodeToString(bigArchive),
	})
	if aCode, aData := rpcErrorCode(denyArch); aCode != -32010 || aData["bucket"] != "archive" {
		t.Fatalf("expected archive -32010, got code=%d data=%v", aCode, aData)
	}

	// 7. quota.get returns accurate usage for u1 and 0 for isolated u2.
	_, q1 := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.env.quota.get", map[string]any{})
	q1Res := shared.AsMap(q1["result"])
	if q1Res["enforce"] != true || q1Res["tier"] != "free" || shared.AsMap(q1Res["hot"])["usedBytes"] != float64(40) {
		t.Fatalf("unexpected u1 quota.get: %v", q1Res)
	}
	_, q2 := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.env.quota.get", map[string]any{})
	if shared.AsMap(shared.AsMap(q2["result"])["hot"])["usedBytes"] != float64(0) {
		t.Fatalf("u2 must NOT see u1 usage: %v", q2)
	}

	// 8. acp.capabilities & safeRPCMethodAttr include xworkmate.env.quota.get.
	_, capResp := callSyncRPC(t, httpSrv.URL, tokA, "acp.capabilities", map[string]any{})
	rawMethods, _ := shared.AsMap(shared.AsMap(capResp["result"])["envSync"])["methods"].([]any)
	methods := make([]string, 0, len(rawMethods))
	for _, m := range rawMethods {
		if s, ok := m.(string); ok {
			methods = append(methods, s)
		}
	}
	if !slices.Contains(methods, "xworkmate.env.quota.get") || safeRPCMethodAttr("xworkmate.env.quota.get") != "xworkmate.env.quota.get" {
		t.Fatalf("xworkmate.env.quota.get not advertised properly: %v", methods)
	}
}
