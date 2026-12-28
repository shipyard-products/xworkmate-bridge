package acp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xworkmate-bridge/internal/service"
	"xworkmate-bridge/internal/shared"
)

func newSyncTestServer(t *testing.T, quotas *SyncQuotas) (*Server, *httptest.Server) {
	t.Helper()
	syncRoot := t.TempDir()
	t.Setenv("XWORKMATE_SYNC_ROOT", syncRoot)
	t.Setenv("XWORKMATE_SYNC_DEV_TENANT_ID", "")

	introspectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		switch body.Token {
		case "tok-tenant-a-secret-123456":
			_, _ = w.Write([]byte(`{"active":true,"accountId":"acc-a","tenantId":"tenantA","credentialId":"cred-a"}`))
		case "tok-tenant-b-secret-654321":
			_, _ = w.Write([]byte(`{"active":true,"accountId":"acc-b","tenantId":"tenantB","credentialId":"cred-b"}`))
		case "tok-account-only-secret-999":
			_, _ = w.Write([]byte(`{"active":true,"accountId":"acc-only-77","tenantId":"","credentialId":"cred-c"}`))
		case "tok-shared-u1-secret-111111":
			_, _ = w.Write([]byte(`{"active":true,"accountId":"user-uuid-1","tenantId":"svc-plus-xworkmate","credentialId":"cred-s1"}`))
		case "tok-shared-u2-secret-222222":
			_, _ = w.Write([]byte(`{"active":true,"accountId":"user-uuid-2","tenantId":"svc-plus-xworkmate","credentialId":"cred-s2"}`))
		case "tok-shared-noacct-secret-33":
			_, _ = w.Write([]byte(`{"active":true,"accountId":"","tenantId":"svc-plus-xworkmate","credentialId":"cred-s3"}`))
		default:
			_, _ = w.Write([]byte(`{"active":false}`))
		}
	}))
	t.Cleanup(introspectSrv.Close)

	t.Setenv("BRIDGE_ACCOUNTS_INTROSPECTION_URL", introspectSrv.URL)
	t.Setenv("BRIDGE_ACCOUNTS_SERVICE_TOKEN", "svc-secret")

	srv := NewServer()
	srv.syncStore = NewSyncStore(syncRoot, quotas)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	return srv, httpSrv
}

func callSyncRPC(t *testing.T, url, bearerToken, method string, params map[string]any) (int, map[string]any) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "req-1",
		"method":  method,
		"params":  params,
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, url+"/acp/rpc", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("rpc call %s failed: %v", method, err)
	}
	defer resp.Body.Close()
	var decoded map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		t.Fatalf("decode response for %s: %v", method, err)
	}
	return resp.StatusCode, decoded
}

func rpcErrorCode(resp map[string]any) (int, map[string]any) {
	errObj, _ := resp["error"].(map[string]any)
	if errObj == nil {
		return 0, nil
	}
	codeF, _ := errObj["code"].(float64)
	data, _ := errObj["data"].(map[string]any)
	return int(codeF), data
}

func TestSyncRPCAuthenticationAndCrossTenantIsolation(t *testing.T) {
	srv, httpSrv := newSyncTestServer(t, nil)

	// 1. Unauthenticated HTTP request -> 401 (-32001).
	status, resp := callSyncRPC(t, httpSrv.URL, "", "xworkmate.sync.session.list", map[string]any{})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401 (resp=%v)", status, resp)
	}

	// 2. Direct handleRequest without principal in ctx -> -32001.
	_, rpcErr := srv.handleRequest(context.Background(), shared.RPCRequest{
		ID:     "no-auth",
		Method: "xworkmate.sync.session.list",
		Params: map[string]any{},
	}, nil)
	if rpcErr == nil || rpcErr.Code != -32001 {
		t.Fatalf("expected -32001 without principal, got %+v", rpcErr)
	}

	// 3. Static token without XWORKMATE_SYNC_DEV_TENANT_ID fails closed with -32001.
	t.Setenv("BRIDGE_ACCOUNTS_INTROSPECTION_URL", "")
	t.Setenv("BRIDGE_ACCOUNTS_SERVICE_TOKEN", "")
	t.Setenv("BRIDGE_AUTH_TOKEN", "static-only-token")
	t.Setenv("XWORKMATE_SYNC_DEV_TENANT_ID", "")
	staticSrv := NewServer()
	staticHTTP := httptest.NewServer(staticSrv.Handler())
	defer staticHTTP.Close()
	status, resp = callSyncRPC(t, staticHTTP.URL, "static-only-token", "xworkmate.sync.session.list", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("static http status = %d, want 200 with JSON-RPC error", status)
	}
	if code, _ := rpcErrorCode(resp); code != -32001 {
		t.Fatalf("static token without dev tenant expected -32001, got %d (%v)", code, resp)
	}

	// 4. Cross-tenant override: tenantA passing tenantId="tenantB" -> -32003.
	status, resp = callSyncRPC(t, httpSrv.URL, "tok-tenant-a-secret-123456", "xworkmate.sync.session.list", map[string]any{
		"tenantId": "tenantB",
	})
	if status != http.StatusOK {
		t.Fatalf("cross-tenant http status = %d", status)
	}
	if code, _ := rpcErrorCode(resp); code != -32003 {
		t.Fatalf("cross-tenant expected -32003, got %d (%v)", code, resp)
	}

	// 5. Account-only principal (empty tenantId) falls back cleanly to sanitized accountId.
	status, resp = callSyncRPC(t, httpSrv.URL, "tok-account-only-secret-999", "xworkmate.sync.session.list", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("account-only status = %d", status)
	}
	res := shared.AsMap(resp["result"])
	if res["tenantId"] != "acc-only-77" {
		t.Fatalf("expected derived tenantId acc-only-77, got %v", res)
	}
}

func TestSyncRPCSessionPushPullReplayConflictAndList(t *testing.T) {
	_, httpSrv := newSyncTestServer(t, nil)
	tok := "tok-tenant-a-secret-123456"

	// Push initial session with 3 events.
	_, resp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.push", map[string]any{
		"sessionId":        "sess-1",
		"title":            "Refactor Sync",
		"expectedRevision": 0,
		"events": []map[string]any{
			{"seq": 1, "role": "user", "content": "hello"},
			{"seq": 2, "role": "assistant", "content": "hi"},
			{"seq": 3, "role": "user", "content": "sync me"},
		},
	})
	if code, _ := rpcErrorCode(resp); code != 0 {
		t.Fatalf("session.push failed: %v", resp)
	}
	res := shared.AsMap(resp["result"])
	if res["revision"] != float64(1) || res["lastSeq"] != float64(3) {
		t.Fatalf("unexpected push result: %v", res)
	}

	// Optimistic concurrency conflict when expectedRevision is stale (0 != 1).
	_, conflictResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.push", map[string]any{
		"sessionId":        "sess-1",
		"expectedRevision": 0,
		"events":           []map[string]any{},
	})
	code, data := rpcErrorCode(conflictResp)
	if code != -32009 || data["errorCode"] != "sync_conflict" || data["serverRevision"] != float64(1) {
		t.Fatalf("expected sync_conflict -32009, got code=%d data=%v", code, data)
	}

	// Pull with afterSeq=1 returns only seq 2 and 3, truncated=false.
	_, pullResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.pull", map[string]any{
		"sessionId": "sess-1",
		"afterSeq":  1,
	})
	pullRes := shared.AsMap(pullResp["result"])
	events, _ := pullRes["events"].([]any)
	if len(events) != 2 || pullRes["truncated"] != false {
		t.Fatalf("expected 2 replayed events, truncated=false; got %v", pullRes)
	}

	// Push compacted window starting at seq 10 -> pull afterSeq=2 reports truncated=true.
	_, _ = callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.push", map[string]any{
		"sessionId":        "sess-1",
		"expectedRevision": 1,
		"events": []map[string]any{
			{"seq": 10, "role": "assistant", "content": "compacted"},
		},
	})
	_, truncResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.pull", map[string]any{
		"sessionId": "sess-1",
		"afterSeq":  2,
	})
	if shared.AsMap(truncResp["result"])["truncated"] != true {
		t.Fatalf("expected truncated=true on gap replay, got %v", truncResp)
	}

	// List sessions returns sess-1 for tenantA, empty for tenantB.
	_, listA := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.list", map[string]any{})
	sessionsA, _ := shared.AsMap(listA["result"])["sessions"].([]any)
	if len(sessionsA) != 1 {
		t.Fatalf("expected 1 session for tenantA, got %v", sessionsA)
	}
	_, listB := callSyncRPC(t, httpSrv.URL, "tok-tenant-b-secret-654321", "xworkmate.sync.session.list", map[string]any{})
	sessionsB, _ := shared.AsMap(listB["result"])["sessions"].([]any)
	if len(sessionsB) != 0 {
		t.Fatalf("expected 0 sessions for tenantB, got %v", sessionsB)
	}
}

func TestSyncRPCWorkspaceBackupMemoryProfileAndSecurityGates(t *testing.T) {
	srv, httpSrv := newSyncTestServer(t, &SyncQuotas{
		MaxSessionBytes:        1024,
		MaxProfileBytes:        4096,
		MaxWorkspaceFileBytes:  256,
		MaxWorkspaceTotalBytes: 400,
		MaxBackupBytes:         512,
		MaxMemoryBytes:         1024,
	})
	tok := "tok-tenant-a-secret-123456"

	// 1. Workspace file put/get + manifest push/pull.
	helloBytes := []byte("hello cloud workspace")
	helloB64 := base64.StdEncoding.EncodeToString(helloBytes)
	helloSHA := sha256Hex(helloBytes)

	_, putResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.file.put", map[string]any{
		"workspaceId":   "ws-main",
		"path":          "src/main.txt",
		"contentBase64": helloB64,
		"sha256":        helloSHA,
	})
	if code, _ := rpcErrorCode(putResp); code != 0 {
		t.Fatalf("workspace.file.put failed: %v", putResp)
	}
	_, getResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.file.get", map[string]any{
		"workspaceId": "ws-main",
		"path":        "src/main.txt",
	})
	getRes := shared.AsMap(getResp["result"])
	if getRes["contentBase64"] != helloB64 || getRes["sha256"] != helloSHA {
		t.Fatalf("unexpected file.get result: %v", getRes)
	}

	_, manPush := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.manifest.push", map[string]any{
		"workspaceId": "ws-main",
		"files":       []map[string]any{{"path": "src/main.txt", "sha256": helloSHA, "sizeBytes": len(helloBytes)}},
	})
	if code, _ := rpcErrorCode(manPush); code != 0 {
		t.Fatalf("manifest.push failed: %v", manPush)
	}
	_, manPull := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.manifest.pull", map[string]any{
		"workspaceId": "ws-main",
	})
	if shared.AsMap(manPull["result"])["exists"] != true {
		t.Fatalf("expected manifest exists=true, got %v", manPull)
	}

	// 2. Path traversal ("../") and symlink escape rejected.
	_, travResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.file.put", map[string]any{
		"workspaceId":   "ws-main",
		"path":          "../escape.txt",
		"contentBase64": helloB64,
	})
	if code, data := rpcErrorCode(travResp); code != -32602 || data["errorCode"] != "invalid_path" {
		t.Fatalf("expected invalid_path on traversal, got %d %v", code, data)
	}

	outsideDir := t.TempDir()
	wsFilesDir := filepath.Join(srv.syncStore.root, "tenants", "tenantA", "sync", "workspaces", "ws-main", "files")
	_ = os.Symlink(outsideDir, filepath.Join(wsFilesDir, "linkout"))
	_, symResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.file.put", map[string]any{
		"workspaceId":   "ws-main",
		"path":          "linkout/pwn.txt",
		"contentBase64": helloB64,
	})
	if code, data := rpcErrorCode(symResp); code != -32602 || data["errorCode"] != "invalid_path" {
		t.Fatalf("expected symlink escape rejection, got %d %v", code, data)
	}

	// 3. Forbidden secret filenames rejected.
	for _, badFile := range []string{".env", "sub/.env.local", "tls/server.pem", "certs/app.key", ".ssh/id_rsa", ".vault-token", ".google-aistudio", ".guance-gfeature-token"} {
		_, r := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.file.put", map[string]any{
			"workspaceId":   "ws-main",
			"path":          badFile,
			"contentBase64": helloB64,
		})
		if code, data := rpcErrorCode(r); code != -32602 || data["errorCode"] != "forbidden_secret_filename" {
			t.Fatalf("file %q expected forbidden_secret_filename, got %d %v", badFile, code, data)
		}
	}

	// 4. Forbidden secret content rejected (PEM, AWS secret, PG DSN, caller's own bearer token).
	for _, secretPayload := range []string{
		"-----BEGIN RSA PRIVATE KEY-----\nabc",
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"postgresql://admin:hunter2@db.internal:5432/account",
		"leaked token: " + tok,
	} {
		b64 := base64.StdEncoding.EncodeToString([]byte(secretPayload))
		_, r := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.file.put", map[string]any{
			"workspaceId":   "ws-main",
			"path":          "safe.txt",
			"contentBase64": b64,
		})
		if code, data := rpcErrorCode(r); code != -32602 || data["errorCode"] != "forbidden_secret_content" {
			t.Fatalf("secret payload expected forbidden_secret_content, got %d %v", code, data)
		}
	}

	// 5. Quota enforcement (> 256 byte file rejected).
	big := bytes.Repeat([]byte("a"), 300)
	_, bigResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.workspace.file.put", map[string]any{
		"workspaceId":   "ws-main",
		"path":          "big.txt",
		"contentBase64": base64.StdEncoding.EncodeToString(big),
	})
	if code, data := rpcErrorCode(bigResp); code != -32602 || data["errorCode"] != "quota_exceeded" {
		t.Fatalf("expected quota_exceeded, got %d %v", code, data)
	}

	// 6. Backup push/list/pull with SHA-256 verification.
	bakBytes := []byte("backup-archive-payload")
	bakB64 := base64.StdEncoding.EncodeToString(bakBytes)
	bakSHA := sha256Hex(bakBytes)
	_, bakPush := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.backup.push", map[string]any{
		"date":          "2026-12-28",
		"filename":      "daily.tar.gz",
		"contentBase64": bakB64,
		"sha256":        bakSHA,
	})
	if code, _ := rpcErrorCode(bakPush); code != 0 {
		t.Fatalf("backup.push failed: %v", bakPush)
	}
	_, bakList := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.backup.list", map[string]any{})
	backups, _ := shared.AsMap(bakList["result"])["backups"].([]any)
	if len(backups) != 1 {
		t.Fatalf("expected 1 backup, got %v", backups)
	}
	_, bakPull := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.backup.pull", map[string]any{
		"date":     "2026-12-28",
		"filename": "daily.tar.gz",
	})
	if shared.AsMap(bakPull["result"])["sha256"] != bakSHA {
		t.Fatalf("unexpected backup.pull: %v", bakPull)
	}

	// 7. Memory namespace strictly enforced to tenant:<tenantId>:...
	_, badMem := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.memory.push", map[string]any{
		"namespace": "tenant:tenantB:user:u1",
		"entries":   []map[string]any{{"id": "m1", "text": "cross-tenant"}},
	})
	if code, _ := rpcErrorCode(badMem); code != -32003 {
		t.Fatalf("cross-tenant memory namespace expected -32003, got %d (%v)", code, badMem)
	}
	_, okMem := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.memory.push", map[string]any{
		"namespace": "tenant:tenantA:user:acc-a",
		"entries":   []map[string]any{{"id": "m1", "text": "remember this", "updatedAt": "2026-12-28T10:00:00Z"}},
	})
	if code, _ := rpcErrorCode(okMem); code != 0 {
		t.Fatalf("memory.push failed: %v", okMem)
	}
	_, pullMem := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.memory.pull", map[string]any{
		"namespace": "tenant:tenantA:user:acc-a",
	})
	if shared.AsMap(pullMem["result"])["exists"] != true {
		t.Fatalf("expected memory exists=true, got %v", pullMem)
	}

	// 8. Profile snapshot push/pull/list with canonical SHA-256 verification.
	snapBody := map[string]any{
		"schemaVersion": 1,
		"snapshotId":    "snap-001",
		"createdAt":     "2026-12-28T10:00:00Z",
		"profile":       map[string]any{"theme": "light"},
	}
	canonical, _ := canonicalJSONNoEscape(snapBody)
	snapBody["checksumSha256"] = sha256Hex(canonical)

	// Bad checksum rejected.
	badSnap := map[string]any{"snapshotId": "snap-bad", "checksumSha256": strings.Repeat("0", 64)}
	_, badProf := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.profile.push", map[string]any{"snapshot": badSnap})
	if code, data := rpcErrorCode(badProf); code != -32602 || data["errorCode"] != "checksum_mismatch" {
		t.Fatalf("bad profile checksum expected checksum_mismatch, got %d %v", code, data)
	}

	_, okProf := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.profile.push", map[string]any{"snapshot": snapBody})
	if code, _ := rpcErrorCode(okProf); code != 0 {
		t.Fatalf("profile.push failed: %v", okProf)
	}
	_, listProf := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.profile.list", map[string]any{})
	snaps, _ := shared.AsMap(listProf["result"])["snapshots"].([]any)
	if len(snaps) != 1 {
		t.Fatalf("expected 1 profile snapshot, got %v", snaps)
	}
	_, pullProf := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.profile.pull", map[string]any{"latest": true})
	if shared.AsMap(pullProf["result"])["snapshotId"] != "snap-001" {
		t.Fatalf("unexpected profile.pull: %v", pullProf)
	}

	// 9. acp.capabilities advertises sync methods.
	_, capResp := callSyncRPC(t, httpSrv.URL, tok, "acp.capabilities", map[string]any{})
	syncCap := shared.AsMap(shared.AsMap(capResp["result"])["sync"])
	if syncCap["enabled"] != true {
		t.Fatalf("expected sync capability enabled=true, got %v", capResp)
	}

	// Ensure unused service import check stays clean.
	_ = service.Principal{}
}

func TestSyncRPCSharedTenantPerAccountIsolation(t *testing.T) {
	srv, httpSrv := newSyncTestServer(t, nil)
	tokU1 := "tok-shared-u1-secret-111111"
	tokU2 := "tok-shared-u2-secret-222222"
	tokNoAcct := "tok-shared-noacct-secret-33"

	// 1. Shared tenant without accountId fails closed with -32001.
	_, noAcctResp := callSyncRPC(t, httpSrv.URL, tokNoAcct, "xworkmate.sync.session.list", map[string]any{})
	if code, _ := rpcErrorCode(noAcctResp); code != -32001 {
		t.Fatalf("shared tenant without accountId expected -32001, got %d (%v)", code, noAcctResp)
	}

	// 2. User 1 pushes session, workspace manifest, profile, and memory.
	_, p1 := callSyncRPC(t, httpSrv.URL, tokU1, "xworkmate.sync.session.push", map[string]any{
		"sessionId": "shared-sess-1",
		"title":     "User 1 Private Session",
		"events":    []map[string]any{{"seq": 1, "type": "message", "content": "u1-only"}},
	})
	if code, _ := rpcErrorCode(p1); code != 0 {
		t.Fatalf("u1 session.push failed: %v", p1)
	}
	if shared.AsMap(p1["result"])["tenantId"] != "svc-plus-xworkmate" {
		t.Fatalf("expected public tenantId svc-plus-xworkmate, got %v", p1["result"])
	}

	// Verify on-disk path is isolated under tenants/svc-plus-xworkmate/user-uuid-1/sync/sessions/.
	u1File := filepath.Join(srv.syncStore.root, "tenants", "svc-plus-xworkmate", "user-uuid-1", "sync", "sessions", "shared-sess-1.json")
	if _, err := os.Stat(u1File); err != nil {
		t.Fatalf("expected isolated u1 session file at %s: %v", u1File, err)
	}

	// 3. User 2 in the SAME shared tenant cannot list or pull User 1's session.
	_, l2 := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.sync.session.list", map[string]any{})
	if code, _ := rpcErrorCode(l2); code != 0 {
		t.Fatalf("u2 session.list failed: %v", l2)
	}
	sessions2, _ := shared.AsMap(l2["result"])["sessions"].([]any)
	if len(sessions2) != 0 {
		t.Fatalf("u2 must NOT see u1 sessions, got %v", sessions2)
	}
	_, pull2 := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.sync.session.pull", map[string]any{
		"sessionId": "shared-sess-1",
	})
	if code, _ := rpcErrorCode(pull2); code != -32004 {
		t.Fatalf("u2 pulling u1 session expected -32004, got %d (%v)", code, pull2)
	}

	// 4. User 2 attempting params.tenantId override to u1's scope is rejected (-32003).
	_, overrideResp := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.sync.session.list", map[string]any{
		"tenantId": "svc-plus-xworkmate/user-uuid-1",
	})
	if code, _ := rpcErrorCode(overrideResp); code != -32003 {
		t.Fatalf("u2 cross-account scope override expected -32003, got %d (%v)", code, overrideResp)
	}

	// 5. User 2 can push the same sessionId without colliding with User 1.
	_, p2 := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.sync.session.push", map[string]any{
		"sessionId": "shared-sess-1",
		"title":     "User 2 Private Session",
		"events":    []map[string]any{{"seq": 1, "type": "message", "content": "u2-only"}},
	})
	if code, _ := rpcErrorCode(p2); code != 0 {
		t.Fatalf("u2 session.push failed: %v", p2)
	}
	if shared.AsMap(p2["result"])["revision"] != float64(1) {
		t.Fatalf("u2 session must start at revision 1, got %v", p2["result"])
	}

	// 6. Shared-tenant memory namespace must be scoped to the caller's accountId.
	_, memDeny := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.sync.memory.push", map[string]any{
		"namespace": "tenant:svc-plus-xworkmate:user:user-uuid-1",
		"entries":   []map[string]any{{"id": "m-x", "text": "steal"}},
	})
	if code, _ := rpcErrorCode(memDeny); code != -32003 {
		t.Fatalf("u2 accessing u1 memory namespace expected -32003, got %d (%v)", code, memDeny)
	}
	_, memOk := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.sync.memory.push", map[string]any{
		"namespace": "tenant:svc-plus-xworkmate:user:user-uuid-2",
		"entries":   []map[string]any{{"id": "m-2", "text": "u2-mem"}},
	})
	if code, _ := rpcErrorCode(memOk); code != 0 {
		t.Fatalf("u2 own memory.push failed: %v", memOk)
	}
	_, memPull := callSyncRPC(t, httpSrv.URL, tokU2, "xworkmate.sync.memory.pull", map[string]any{
		"namespace": "tenant:svc-plus-xworkmate:user:user-uuid-2",
	})
	if shared.AsMap(memPull["result"])["exists"] != true {
		t.Fatalf("u2 memory.pull expected exists=true, got %v", memPull)
	}

	// 7. splitTenantScope rejects traversal and 3+ segment scopes.
	for _, bad := range []string{"../evil", "a/b/c", "a//b", "a/..", ""} {
		if _, err := splitTenantScope(bad); err == nil {
			t.Fatalf("splitTenantScope(%q) expected error, got nil", bad)
		}
	}
}
