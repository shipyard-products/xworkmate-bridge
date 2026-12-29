package acp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"xworkmate-bridge/internal/shared"
)

type mockVaultBroker struct {
	mu          sync.Mutex
	secrets     map[string]map[string]string // kvPath -> key -> value
	versions    map[string]int64
	lastReq     VaultTokenExchangeRequest
	failWithVal string
	returnTTL   int
}

func newMockVaultBroker() *mockVaultBroker {
	return &mockVaultBroker{
		secrets:  map[string]map[string]string{},
		versions: map[string]int64{},
	}
}

func (m *mockVaultBroker) ExchangeScopedToken(_ context.Context, req VaultTokenExchangeRequest) (VaultScopedToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastReq = req
	if m.failWithVal != "" {
		return VaultScopedToken{}, fmt.Errorf("vault upstream failed with leaked=%s", m.failWithVal)
	}
	ttl := req.RequestedTTL
	if m.returnTTL > 0 {
		ttl = m.returnTTL
	}
	return VaultScopedToken{
		Env:           req.Scope.Env,
		AllowedPrefix: req.Scope.AllowedPrefix(),
		TTLSeconds:    ttl,
		ExpiresAt:     time.Now().UTC().Add(time.Duration(clampVaultTTLSeconds(ttl)) * time.Second).Format(time.RFC3339),
		Token:         "hvs.mock-scoped-token-987654321",
	}, nil
}

func (m *mockVaultBroker) ListSecretKeys(_ context.Context, scope VaultUserKVScope, _ string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	bucket := m.secrets[scope.KVPath()]
	if len(bucket) == 0 {
		return []string{}, nil
	}
	keys := make([]string, 0, len(bucket))
	for k := range bucket {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys, nil
}

func (m *mockVaultBroker) PutSecret(_ context.Context, scope VaultUserKVScope, _, key, value string) (VaultSecretWriteResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failWithVal != "" {
		return VaultSecretWriteResult{}, fmt.Errorf("write failed echoing %s", m.failWithVal)
	}
	p := scope.KVPath()
	if m.secrets[p] == nil {
		m.secrets[p] = map[string]string{}
	}
	m.secrets[p][key] = value
	m.versions[p]++
	return VaultSecretWriteResult{Version: m.versions[p]}, nil
}

func (m *mockVaultBroker) GetSecret(_ context.Context, scope VaultUserKVScope, _, key string) (VaultSecretReadResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := scope.KVPath()
	val, ok := m.secrets[p][key]
	if !ok {
		return VaultSecretReadResult{}, errVaultSecretNotFound
	}
	return VaultSecretReadResult{Value: val, Version: m.versions[p]}, nil
}

func (m *mockVaultBroker) DeleteSecret(_ context.Context, scope VaultUserKVScope, _, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := scope.KVPath()
	if m.secrets[p] != nil {
		delete(m.secrets[p], key)
	}
	return nil
}

func callVaultRPCWithHeaders(t *testing.T, url, bearerToken, method string, params map[string]any) (int, http.Header, map[string]any) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "vault-req-1",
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
	return resp.StatusCode, resp.Header, decoded
}

func TestVaultUserKVFeatureFlagAndEnvFailClosed(t *testing.T) {
	srv, httpSrv := newSyncTestServer(t, nil)
	broker := newMockVaultBroker()
	srv.vaultBroker = broker
	tokA := "tok-tenant-a-secret-123456"

	// 1. Flag unset/false fails closed with -32003 / feature_disabled.
	t.Setenv("XWORKMATE_VAULT_USER_KV_ENABLED", "")
	t.Setenv("XWORKMATE_VAULT_ENV", "prod")
	_, headers, resp := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.token.exchange", map[string]any{})
	if code, data := rpcErrorCode(resp); code != -32003 || data["errorCode"] != "feature_disabled" || data["httpStatus"] != float64(403) {
		t.Fatalf("expected -32003/feature_disabled, got code=%d data=%v", code, data)
	}
	if headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on vault error, got %q", headers.Get("Cache-Control"))
	}

	// 2. Enabled but invalid/missing XWORKMATE_VAULT_ENV fails closed.
	t.Setenv("XWORKMATE_VAULT_USER_KV_ENABLED", "true")
	for _, badEnv := range []string{"", "dev", "staging", "kv/shared", "prod/../uat"} {
		t.Setenv("XWORKMATE_VAULT_ENV", badEnv)
		_, _, envResp := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.secret.list", map[string]any{"category": "cli"})
		if code, data := rpcErrorCode(envResp); code != -32003 || data["errorCode"] != "invalid_vault_env" {
			t.Fatalf("env=%q expected -32003/invalid_vault_env, got code=%d data=%v", badEnv, code, data)
		}
	}

	// 3. acp.capabilities reflects flag state and lists all 5 vault methods.
	t.Setenv("XWORKMATE_VAULT_USER_KV_ENABLED", "false")
	_, capOff := callSyncRPC(t, httpSrv.URL, tokA, "acp.capabilities", map[string]any{})
	vaultCap := shared.AsMap(shared.AsMap(capOff["result"])["vaultUserKV"])
	if vaultCap["enabled"] != false {
		t.Fatalf("expected vaultUserKV.enabled=false, got %v", vaultCap)
	}
	rawMethods, _ := vaultCap["methods"].([]any)
	gotMethods := make([]string, 0, len(rawMethods))
	for _, m := range rawMethods {
		if s, ok := m.(string); ok {
			gotMethods = append(gotMethods, s)
		}
	}
	for _, want := range []string{
		"xworkmate.vault.token.exchange",
		"xworkmate.vault.secret.list",
		"xworkmate.vault.secret.put",
		"xworkmate.vault.secret.get",
		"xworkmate.vault.secret.delete",
	} {
		if !slices.Contains(gotMethods, want) {
			t.Fatalf("missing vault method %q in capabilities: %v", want, gotMethods)
		}
		if safeRPCMethodAttr(want) != want {
			t.Fatalf("safeRPCMethodAttr(%q) = %q", want, safeRPCMethodAttr(want))
		}
	}
}

func TestVaultUserKVCRUDIsolationAndRedaction(t *testing.T) {
	srv, httpSrv := newSyncTestServer(t, nil)
	broker := newMockVaultBroker()
	srv.vaultBroker = broker
	t.Setenv("XWORKMATE_VAULT_USER_KV_ENABLED", "true")
	t.Setenv("XWORKMATE_VAULT_ENV", "prod")

	tokA := "tok-tenant-a-secret-123456"
	tokU1 := "tok-shared-u1-secret-111111"
	tokU2 := "tok-shared-u2-secret-222222"

	// 1. Unauthenticated rejected -> 401.
	status, _, _ := callVaultRPCWithHeaders(t, httpSrv.URL, "", "xworkmate.vault.token.exchange", map[string]any{})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", status)
	}

	// 2. Direct handleRequest without principal -> -32001.
	_, rpcErr := srv.handleRequest(context.Background(), shared.RPCRequest{ID: "noauth", Method: "xworkmate.vault.secret.list", Params: map[string]any{"category": "cli"}}, nil)
	if rpcErr == nil || rpcErr.Code != -32001 {
		t.Fatalf("direct unauth expected -32001, got %+v", rpcErr)
	}

	// 3. Token exchange clamps TTL <= 900s even if client & broker request/return more.
	broker.returnTTL = 3600
	_, headers, tokResp := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.token.exchange", map[string]any{"ttlSeconds": 7200})
	if code, _ := rpcErrorCode(tokResp); code != 0 {
		t.Fatalf("token.exchange failed: %v", tokResp)
	}
	if headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", headers.Get("Cache-Control"))
	}
	tokRes := shared.AsMap(tokResp["result"])
	if tokRes["env"] != "prod" || tokRes["allowedPrefix"] != "kv/prod/users/tenantA/acc-a/*" || tokRes["ttlSeconds"] != float64(900) {
		t.Fatalf("unexpected token.exchange result: %v", tokRes)
	}
	broker.returnTTL = 0

	// 4. Cross-account, cross-tenant, cross-env, kv/shared, traversal, invalid category -> -32003.
	badCases := []struct {
		name   string
		params map[string]any
	}{
		{"cross-account", map[string]any{"category": "cli", "accountId": "acc-b"}},
		{"cross-tenant", map[string]any{"category": "cli", "tenantId": "tenantB"}},
		{"cross-env param", map[string]any{"category": "cli", "env": "uat"}},
		{"cross-env vaultPath", map[string]any{"vaultPath": "vault://kv/uat/users/tenantA/acc-a/cli#OPENAI_API_KEY"}},
		{"cross-account vaultPath", map[string]any{"vaultPath": "vault://kv/prod/users/tenantA/other-acc/cli#OPENAI_API_KEY"}},
		{"kv/shared path", map[string]any{"vaultPath": "vault://kv/shared/prod/cli#OPENAI_API_KEY"}},
		{"path traversal", map[string]any{"vaultPath": "vault://kv/prod/users/tenantA/acc-a/../acc-b/cli#KEY"}},
		{"invalid category", map[string]any{"category": "root"}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, r := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.secret.list", tc.params)
			if code, data := rpcErrorCode(r); code != -32003 || data["httpStatus"] != float64(403) {
				t.Fatalf("%s expected -32003/403, got code=%d data=%v", tc.name, code, data)
			}
		})
	}

	// 5. PUT -> never echoes value; LIST -> key metadata only (never value); GET -> returns value with no-store; DELETE -> removes key.
	const secretVal = "sk-super-secret-value-never-echo-999"
	_, putHeaders, putResp := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.secret.put", map[string]any{
		"vaultPath": "vault://kv/prod/users/tenantA/acc-a/cli#OPENAI_API_KEY",
		"value":     secretVal,
	})
	if code, _ := rpcErrorCode(putResp); code != 0 {
		t.Fatalf("secret.put failed: %v", putResp)
	}
	if putHeaders.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected no-store on secret.put")
	}
	putBytes, _ := json.Marshal(putResp)
	if strings.Contains(string(putBytes), secretVal) {
		t.Fatalf("secret.put MUST NOT echo secret value: %s", string(putBytes))
	}
	putRes := shared.AsMap(putResp["result"])
	if putRes["configured"] != true || putRes["key"] != "OPENAI_API_KEY" || putRes["vaultPath"] != "vault://kv/prod/users/tenantA/acc-a/cli#OPENAI_API_KEY" {
		t.Fatalf("unexpected secret.put result: %v", putRes)
	}

	_, _, listResp := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.secret.list", map[string]any{"category": "cli"})
	listBytes, _ := json.Marshal(listResp)
	if strings.Contains(string(listBytes), secretVal) {
		t.Fatalf("secret.list MUST NOT expose secret value: %s", string(listBytes))
	}
	listKeys := shared.AsMap(listResp["result"])["keys"].([]any)
	if len(listKeys) != 1 || listKeys[0] != "OPENAI_API_KEY" {
		t.Fatalf("unexpected secret.list keys: %v", listKeys)
	}

	_, getHeaders, getResp := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.secret.get", map[string]any{
		"category": "cli",
		"key":      "OPENAI_API_KEY",
	})
	if getHeaders.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected no-store on secret.get")
	}
	if shared.AsMap(getResp["result"])["value"] != secretVal {
		t.Fatalf("secret.get returned unexpected value")
	}

	// Shared-tenant isolation: u1 puts, u2 gets not_found and empty list.
	_, _, u1Put := callVaultRPCWithHeaders(t, httpSrv.URL, tokU1, "xworkmate.vault.secret.put", map[string]any{
		"category": "mcp",
		"key":      "MCP_TOKEN",
		"value":    "u1-private-mcp-token",
	})
	if code, _ := rpcErrorCode(u1Put); code != 0 {
		t.Fatalf("u1 put failed: %v", u1Put)
	}
	_, _, u2List := callVaultRPCWithHeaders(t, httpSrv.URL, tokU2, "xworkmate.vault.secret.list", map[string]any{"category": "mcp"})
	if len(shared.AsMap(u2List["result"])["keys"].([]any)) != 0 {
		t.Fatalf("u2 must NOT see u1 keys: %v", u2List)
	}
	_, _, u2Get := callVaultRPCWithHeaders(t, httpSrv.URL, tokU2, "xworkmate.vault.secret.get", map[string]any{"category": "mcp", "key": "MCP_TOKEN"})
	if code, _ := rpcErrorCode(u2Get); code != -32004 {
		t.Fatalf("u2 reading u1 secret expected -32004, got %d (%v)", code, u2Get)
	}

	// Delete removes secret.
	_, _, delResp := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.secret.delete", map[string]any{
		"category": "cli",
		"key":      "OPENAI_API_KEY",
	})
	if shared.AsMap(delResp["result"])["deleted"] != true {
		t.Fatalf("expected deleted=true, got %v", delResp)
	}
	_, _, afterDel := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.secret.get", map[string]any{"category": "cli", "key": "OPENAI_API_KEY"})
	if code, _ := rpcErrorCode(afterDel); code != -32004 {
		t.Fatalf("expected -32004 after delete, got %d", code)
	}

	// Error redaction: leaked secret in broker error is stripped from RPC error message.
	broker.failWithVal = secretVal
	_, _, errResp := callVaultRPCWithHeaders(t, httpSrv.URL, tokA, "xworkmate.vault.secret.put", map[string]any{
		"category": "cli",
		"key":      "OPENAI_API_KEY",
		"value":    secretVal,
	})
	errBytes, _ := json.Marshal(errResp)
	if strings.Contains(string(errBytes), secretVal) {
		t.Fatalf("error response MUST redact secret value: %s", string(errBytes))
	}
}

func TestHTTPVaultBrokerEndToEndWithMockServer(t *testing.T) {
	var seenPaths []string
	var mu sync.Mutex
	kv := map[string]map[string]any{}

	vaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/token/create":
			_, _ = w.Write([]byte(`{"auth":{"client_token":"hvs.child-900","lease_duration":1800}}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
			doc, ok := kv[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     doc,
					"metadata": map[string]any{"version": 2},
				},
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
			var body struct {
				Data map[string]any `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			kv[r.URL.Path] = body.Data
			_, _ = w.Write([]byte(`{"data":{"version":2}}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
			delete(kv, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer vaultSrv.Close()

	broker := &HTTPVaultBroker{
		BaseURL:     vaultSrv.URL,
		BrokerToken: "hvs.broker-token-never-root",
	}
	scope := VaultUserKVScope{Env: "sit", TenantID: "t1", AccountID: "a1", Category: "cli"}

	tok, err := broker.ExchangeScopedToken(context.Background(), VaultTokenExchangeRequest{
		Scope:        scope,
		RequestedTTL: 2000,
	})
	if err != nil {
		t.Fatalf("ExchangeScopedToken failed: %v", err)
	}
	if tok.TTLSeconds != 900 || tok.AllowedPrefix != "kv/sit/users/t1/a1/*" {
		t.Fatalf("unexpected token: %+v", tok)
	}
	if _, err := broker.PutSecret(context.Background(), scope, tok.Token, "ANTHROPIC_API_KEY", "test-val-123"); err != nil {
		t.Fatalf("PutSecret failed: %v", err)
	}
	keys, err := broker.ListSecretKeys(context.Background(), scope, tok.Token)
	if err != nil || len(keys) != 1 || keys[0] != "ANTHROPIC_API_KEY" {
		t.Fatalf("ListSecretKeys failed: keys=%v err=%v", keys, err)
	}
	got, err := broker.GetSecret(context.Background(), scope, tok.Token, "ANTHROPIC_API_KEY")
	if err != nil || got.Value != "test-val-123" || got.Version != 2 {
		t.Fatalf("GetSecret failed: got=%+v err=%v", got, err)
	}
	if err := broker.DeleteSecret(context.Background(), scope, tok.Token, "ANTHROPIC_API_KEY"); err != nil {
		t.Fatalf("DeleteSecret failed: %v", err)
	}
	if _, err := broker.GetSecret(context.Background(), scope, tok.Token, "ANTHROPIC_API_KEY"); err == nil {
		t.Fatal("expected not found after delete")
	}
	mu.Lock()
	pathsCopy := append([]string(nil), seenPaths...)
	mu.Unlock()
	if !slices.Contains(pathsCopy, "POST /v1/auth/token/create") || !slices.Contains(pathsCopy, "POST /v1/kv/data/sit/users/t1/a1/cli") {
		t.Fatalf("unexpected Vault HTTP paths called: %v", pathsCopy)
	}
}
