package acp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// VaultUserKVMaxTTLSeconds caps scoped per-user Vault tokens at 15 minutes.
	VaultUserKVMaxTTLSeconds = 900
	// VaultUserKVMount is the dedicated KV v2 mount for per-user secrets.
	VaultUserKVMount = "kv"
	// VaultUserKVMaxSecretValueBytes bounds individual secret payloads.
	VaultUserKVMaxSecretValueBytes = 64 * 1024
)

var (
	errVaultFeatureDisabled = errors.New("vault user KV feature is disabled")
	errVaultInvalidEnv      = errors.New("invalid or missing XWORKMATE_VAULT_ENV")
	errVaultScopeDenied     = errors.New("vault path or scope denied")
	errVaultInvalidInput    = errors.New("invalid vault request parameter")
	errVaultSecretNotFound  = errors.New("vault secret not found")
	errVaultUnavailable     = errors.New("vault broker unavailable")

	allowedVaultEnvs = map[string]struct{}{
		"sit":  {},
		"uat":  {},
		"prod": {},
	}
	allowedVaultCategories = map[string]struct{}{
		"cli":     {},
		"mcp":     {},
		"backup":  {},
		"pqc-kek": {},
	}
	validVaultSecretKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)
)

// VaultUserKVScope represents the server-authoritative Vault KV v2 scope:
// kv/<env>/users/<tenantId>/<accountId>/<category>
type VaultUserKVScope struct {
	Env       string
	TenantID  string
	AccountID string
	Category  string
}

// AllowedPrefix returns the user-scoped wildcard prefix for Vault token policies.
func (s VaultUserKVScope) AllowedPrefix() string {
	return fmt.Sprintf("%s/%s/users/%s/%s/*", VaultUserKVMount, s.Env, s.TenantID, s.AccountID)
}

// KVPath returns the KV v2 logical path relative to the `kv` mount.
func (s VaultUserKVScope) KVPath() string {
	return fmt.Sprintf("%s/users/%s/%s/%s", s.Env, s.TenantID, s.AccountID, s.Category)
}

// VaultURI returns the canonical vault:// URI for the category (or key when non-empty).
func (s VaultUserKVScope) VaultURI(key string) string {
	base := fmt.Sprintf("vault://%s/%s/users/%s/%s/%s", VaultUserKVMount, s.Env, s.TenantID, s.AccountID, s.Category)
	if trimmed := strings.TrimSpace(key); trimmed != "" {
		return base + "#" + trimmed
	}
	return base
}

// VaultTokenExchangeRequest describes a request for a short-lived scoped user token.
type VaultTokenExchangeRequest struct {
	Scope          VaultUserKVScope
	RawBearerToken string
	RequestedTTL   int
}

// VaultScopedToken represents a 15-minute max scoped Vault token.
type VaultScopedToken struct {
	Env           string
	AllowedPrefix string
	TTLSeconds    int
	ExpiresAt     string
	Token         string
}

// VaultSecretWriteResult contains write metadata only (never the secret value).
type VaultSecretWriteResult struct {
	Version int64
}

// VaultSecretReadResult holds a secret value strictly in memory for runtime injection.
type VaultSecretReadResult struct {
	Value   string
	Version int64
}

// VaultBroker abstracts Vault token exchange and per-account KV v2 operations.
type VaultBroker interface {
	ExchangeScopedToken(ctx context.Context, req VaultTokenExchangeRequest) (VaultScopedToken, error)
	ListSecretKeys(ctx context.Context, scope VaultUserKVScope, token string) ([]string, error)
	PutSecret(ctx context.Context, scope VaultUserKVScope, token, key, value string) (VaultSecretWriteResult, error)
	GetSecret(ctx context.Context, scope VaultUserKVScope, token, key string) (VaultSecretReadResult, error)
	DeleteSecret(ctx context.Context, scope VaultUserKVScope, token, key string) error
}

func isVaultUserKVEnabled() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_USER_KV_ENABLED")), "true")
}

func resolveConfiguredVaultEnv() (string, error) {
	env := strings.ToLower(strings.TrimSpace(os.Getenv("XWORKMATE_VAULT_ENV")))
	if env == "" {
		return "", fmt.Errorf("%w: must be one of sit, uat, prod", errVaultInvalidEnv)
	}
	if _, ok := allowedVaultEnvs[env]; !ok {
		return "", fmt.Errorf("%w: must be one of sit, uat, prod", errVaultInvalidEnv)
	}
	return env, nil
}

func clampVaultTTLSeconds(requested int) int {
	if requested <= 0 || requested > VaultUserKVMaxTTLSeconds {
		return VaultUserKVMaxTTLSeconds
	}
	return requested
}

// redactSecretString strips known sensitive values from error strings.
func redactSecretString(msg string, secrets ...string) string {
	out := msg
	for _, s := range secrets {
		trimmed := strings.TrimSpace(s)
		if len(trimmed) >= 4 {
			out = strings.ReplaceAll(out, trimmed, "[REDACTED]")
		}
	}
	return out
}

// validateVaultUserCategory validates the allowed secret category segment.
func validateVaultUserCategory(category string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(category))
	if norm == "" {
		return "", fmt.Errorf("%w: category is required (cli, mcp, backup, pqc-kek)", errVaultScopeDenied)
	}
	if _, ok := allowedVaultCategories[norm]; !ok {
		return "", fmt.Errorf("%w: category must be one of cli, mcp, backup, pqc-kek", errVaultScopeDenied)
	}
	return norm, nil
}

// validateVaultUserPathURI validates an optional explicit vaultPath/path parameter
// strictly against the authenticated (env, tenantId, accountId) scope, rejecting
// kv/shared, traversal, cross-env, cross-tenant, cross-account, and bad categories.
func validateVaultUserPathURI(rawPath, expectedEnv, expectedTenant, expectedAccount, expectedCategory string) (string, string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return expectedCategory, "", nil
	}
	if strings.Contains(trimmed, "..") || strings.ContainsRune(trimmed, '\\') || strings.ContainsRune(trimmed, '\x00') {
		return "", "", fmt.Errorf("%w: path traversal is forbidden", errVaultScopeDenied)
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "kv/shared") || strings.Contains(lower, "shared/") {
		return "", "", fmt.Errorf("%w: kv/shared is forbidden", errVaultScopeDenied)
	}

	var keyFromURI string
	body := trimmed
	if strings.HasPrefix(lower, "vault://") {
		body = trimmed[len("vault://"):]
	}
	if idx := strings.IndexRune(body, '#'); idx >= 0 {
		keyFromURI = strings.TrimSpace(body[idx+1:])
		body = body[:idx]
		if !validVaultSecretKeyRe.MatchString(keyFromURI) {
			return "", "", fmt.Errorf("%w: invalid secret key in vaultPath", errVaultInvalidInput)
		}
	}
	body = strings.Trim(body, "/")
	parts := strings.Split(body, "/")
	// Expected: kv/<env>/users/<tenantId>/<accountId>/<category>
	if len(parts) != 6 {
		return "", "", fmt.Errorf("%w: path must match kv/<env>/users/<tenantId>/<accountId>/<category>", errVaultScopeDenied)
	}
	if parts[0] != VaultUserKVMount || parts[2] != "users" {
		return "", "", fmt.Errorf("%w: path must match kv/<env>/users/<tenantId>/<accountId>/<category>", errVaultScopeDenied)
	}
	if strings.ToLower(parts[1]) != expectedEnv {
		return "", "", fmt.Errorf("%w: vault environment mismatch", errVaultScopeDenied)
	}
	if parts[3] != expectedTenant || parts[4] != expectedAccount {
		return "", "", fmt.Errorf("%w: cross-account vault path forbidden", errVaultScopeDenied)
	}
	cat, err := validateVaultUserCategory(parts[5])
	if err != nil {
		return "", "", err
	}
	if expectedCategory != "" && cat != expectedCategory {
		return "", "", fmt.Errorf("%w: vaultPath category does not match params.category", errVaultScopeDenied)
	}
	return cat, keyFromURI, nil
}

// HTTPVaultBroker talks to HashiCorp Vault KV v2 APIs using a least-privilege
// broker token or JWT auth role (never VAULT_SERVER_ROOT_ACCESS_TOKEN).
type HTTPVaultBroker struct {
	BaseURL     string
	Namespace   string
	BrokerToken string
	AuthMount   string
	JWTRole     string
	HTTPClient  *http.Client
}

// NewHTTPVaultBrokerFromEnv initializes an HTTPVaultBroker from environment settings.
func NewHTTPVaultBrokerFromEnv() (*HTTPVaultBroker, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("VAULT_SERVER_URL")), "/")
	if baseURL == "" {
		baseURL = strings.TrimRight(strings.TrimSpace(os.Getenv("VAULT_ADDR")), "/")
	}
	if baseURL == "" {
		return nil, fmt.Errorf("%w: VAULT_SERVER_URL not configured", errVaultUnavailable)
	}
	authMount := strings.Trim(strings.TrimSpace(os.Getenv("VAULT_USER_KV_AUTH_MOUNT")), "/")
	if authMount == "" {
		authMount = "jwt"
	}
	return &HTTPVaultBroker{
		BaseURL:     baseURL,
		Namespace:   strings.TrimSpace(os.Getenv("VAULT_NAMESPACE")),
		BrokerToken: strings.TrimSpace(os.Getenv("VAULT_USER_KV_BROKER_TOKEN")),
		AuthMount:   authMount,
		JWTRole:     strings.TrimSpace(os.Getenv("VAULT_USER_KV_JWT_ROLE")),
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}, nil
}

func (b *HTTPVaultBroker) client() *http.Client {
	if b.HTTPClient != nil {
		return b.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (b *HTTPVaultBroker) doJSON(ctx context.Context, method, path, token string, payload map[string]any, secretsToRedact ...string) (int, map[string]any, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("%w: encode vault request", errVaultUnavailable)
		}
		body = bytes.NewReader(encoded)
	}
	target := strings.TrimRight(b.BaseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: build vault request", errVaultUnavailable)
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if b.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", b.Namespace)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.client().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %s", errVaultUnavailable, redactSecretString(err.Error(), append([]string{token}, secretsToRedact...)...))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%w: read vault response", errVaultUnavailable)
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, map[string]any{}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Never forward raw Vault error bodies, which may echo path metadata or tokens.
		return resp.StatusCode, nil, fmt.Errorf("%w: vault returned HTTP %d", errVaultUnavailable, resp.StatusCode)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return resp.StatusCode, map[string]any{}, nil
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%w: decode vault response", errVaultUnavailable)
	}
	return resp.StatusCode, decoded, nil
}

func (b *HTTPVaultBroker) ExchangeScopedToken(ctx context.Context, req VaultTokenExchangeRequest) (VaultScopedToken, error) {
	ttl := clampVaultTTLSeconds(req.RequestedTTL)
	prefix := req.Scope.AllowedPrefix()

	var decoded map[string]any
	var err error
	if b.JWTRole != "" && strings.TrimSpace(req.RawBearerToken) != "" {
		authPath := fmt.Sprintf("/v1/auth/%s/login", url.PathEscape(b.AuthMount))
		_, decoded, err = b.doJSON(ctx, http.MethodPost, authPath, "", map[string]any{
			"role": b.JWTRole,
			"jwt":  req.RawBearerToken,
		}, req.RawBearerToken)
	} else if b.BrokerToken != "" {
		_, decoded, err = b.doJSON(ctx, http.MethodPost, "/v1/auth/token/create", b.BrokerToken, map[string]any{
			"ttl":              fmt.Sprintf("%ds", ttl),
			"explicit_max_ttl": fmt.Sprintf("%ds", VaultUserKVMaxTTLSeconds),
			"renewable":        false,
			"meta": map[string]any{
				"env":        req.Scope.Env,
				"tenant_id":  req.Scope.TenantID,
				"account_id": req.Scope.AccountID,
				"prefix":     prefix,
			},
		}, b.BrokerToken, req.RawBearerToken)
	} else {
		return VaultScopedToken{}, fmt.Errorf("%w: neither VAULT_USER_KV_JWT_ROLE nor VAULT_USER_KV_BROKER_TOKEN configured", errVaultUnavailable)
	}
	if err != nil {
		return VaultScopedToken{}, err
	}

	authBlock, _ := decoded["auth"].(map[string]any)
	clientToken, _ := authBlock["client_token"].(string)
	clientToken = strings.TrimSpace(clientToken)
	if clientToken == "" {
		return VaultScopedToken{}, fmt.Errorf("%w: vault auth response missing client_token", errVaultUnavailable)
	}
	lease := ttl
	if rawLease, ok := authBlock["lease_duration"].(float64); ok && rawLease > 0 {
		if int(rawLease) < lease {
			lease = int(rawLease)
		}
	}
	lease = clampVaultTTLSeconds(lease)
	expiresAt := time.Now().UTC().Add(time.Duration(lease) * time.Second).Format(time.RFC3339)

	return VaultScopedToken{
		Env:           req.Scope.Env,
		AllowedPrefix: prefix,
		TTLSeconds:    lease,
		ExpiresAt:     expiresAt,
		Token:         clientToken,
	}, nil
}

func (b *HTTPVaultBroker) kvDataPath(scope VaultUserKVScope) string {
	return fmt.Sprintf("/v1/%s/data/%s", VaultUserKVMount, encodeVaultPathSegments(scope.KVPath()))
}

func (b *HTTPVaultBroker) readCategoryMap(ctx context.Context, scope VaultUserKVScope, token string) (map[string]any, int64, bool, error) {
	status, decoded, err := b.doJSON(ctx, http.MethodGet, b.kvDataPath(scope), token, nil)
	if err != nil {
		return nil, 0, false, err
	}
	if status == http.StatusNotFound {
		return map[string]any{}, 0, false, nil
	}
	outer, _ := decoded["data"].(map[string]any)
	inner, _ := outer["data"].(map[string]any)
	if inner == nil {
		inner = map[string]any{}
	}
	var version int64
	if meta, ok := outer["metadata"].(map[string]any); ok {
		if v, ok := meta["version"].(float64); ok {
			version = int64(v)
		}
	}
	return inner, version, true, nil
}

func (b *HTTPVaultBroker) ListSecretKeys(ctx context.Context, scope VaultUserKVScope, token string) ([]string, error) {
	inner, _, exists, err := b.readCategoryMap(ctx, scope, token)
	if err != nil {
		return nil, err
	}
	if !exists || len(inner) == 0 {
		return []string{}, nil
	}
	keys := make([]string, 0, len(inner))
	for k := range inner {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func (b *HTTPVaultBroker) PutSecret(ctx context.Context, scope VaultUserKVScope, token, key, value string) (VaultSecretWriteResult, error) {
	existing, _, _, err := b.readCategoryMap(ctx, scope, token)
	if err != nil {
		return VaultSecretWriteResult{}, err
	}
	merged := make(map[string]any, len(existing)+1)
	for k, v := range existing {
		merged[k] = v
	}
	merged[key] = value
	_, decoded, err := b.doJSON(ctx, http.MethodPost, b.kvDataPath(scope), token, map[string]any{
		"data": merged,
	}, value)
	if err != nil {
		return VaultSecretWriteResult{}, err
	}
	var version int64 = 1
	if dataBlock, ok := decoded["data"].(map[string]any); ok {
		if v, ok := dataBlock["version"].(float64); ok && int64(v) > 0 {
			version = int64(v)
		}
	}
	return VaultSecretWriteResult{Version: version}, nil
}

func (b *HTTPVaultBroker) GetSecret(ctx context.Context, scope VaultUserKVScope, token, key string) (VaultSecretReadResult, error) {
	inner, version, exists, err := b.readCategoryMap(ctx, scope, token)
	if err != nil {
		return VaultSecretReadResult{}, err
	}
	if !exists {
		return VaultSecretReadResult{}, errVaultSecretNotFound
	}
	rawVal, ok := inner[key]
	if !ok {
		return VaultSecretReadResult{}, errVaultSecretNotFound
	}
	strVal, ok := rawVal.(string)
	if !ok {
		return VaultSecretReadResult{}, fmt.Errorf("%w: secret value is not a string", errVaultUnavailable)
	}
	return VaultSecretReadResult{
		Value:   strVal,
		Version: version,
	}, nil
}

func (b *HTTPVaultBroker) DeleteSecret(ctx context.Context, scope VaultUserKVScope, token, key string) error {
	existing, _, exists, err := b.readCategoryMap(ctx, scope, token)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if _, present := existing[key]; !present {
		return nil
	}
	delete(existing, key)
	if len(existing) == 0 {
		_, _, err = b.doJSON(ctx, http.MethodDelete, b.kvDataPath(scope), token, nil)
		return err
	}
	_, _, err = b.doJSON(ctx, http.MethodPost, b.kvDataPath(scope), token, map[string]any{
		"data": existing,
	})
	return err
}

func encodeVaultPathSegments(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}
