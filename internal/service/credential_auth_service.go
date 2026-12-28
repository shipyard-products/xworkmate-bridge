package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"xworkmate-bridge/internal/telemetry"
)

// Principal represents the server-verified caller identity returned by
// Accounts credential introspection or explicitly configured dev auth.
type Principal struct {
	Active       bool   `json:"active"`
	AccountID    string `json:"accountId"`
	TenantID     string `json:"tenantId"`
	CredentialID string `json:"credentialId"`
}

// PrincipalResolver validates an Authorization header and returns the
// authoritative caller Principal when authenticated.
type PrincipalResolver interface {
	ResolveAuthorizationHeader(header string) (Principal, bool)
}

// CredentialTokenAuthService validates a user credential with Accounts. It is
// deliberately fail-closed: a missing endpoint, malformed header, timeout or
// non-2xx reply is never accepted.
type CredentialTokenAuthService struct {
	endpoint     string
	serviceToken string
	client       *http.Client
}

func NewCredentialTokenAuthService(endpoint, serviceToken string) *CredentialTokenAuthService {
	return &CredentialTokenAuthService{
		endpoint:     strings.TrimSpace(endpoint),
		serviceToken: strings.TrimSpace(serviceToken),
		client: &http.Client{
			Timeout:   5 * time.Second,
			Transport: telemetry.WrapHTTPTransport(nil),
		},
	}
}

func (s *CredentialTokenAuthService) ResolveAuthorizationHeader(header string) (Principal, bool) {
	return s.ResolveAuthorizationHeaderContext(context.Background(), header)
}

func (s *CredentialTokenAuthService) ResolveAuthorizationHeaderContext(ctx context.Context, header string) (Principal, bool) {
	if s == nil || s.endpoint == "" || s.serviceToken == "" {
		return Principal{}, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	header = strings.TrimSpace(header)
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return Principal{}, false
	}
	token := strings.TrimSpace(header[len("Bearer "):])
	if token == "" {
		return Principal{}, false
	}
	body, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		return Principal{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return Principal{}, false
	}
	// Accounts internal routes authenticate service callers with this dedicated
	// header. The user credential never leaves the bridge boundary.
	req.Header.Set("X-Service-Token", s.serviceToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return Principal{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Principal{}, false
	}
	var payload Principal
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return Principal{}, false
	}
	if !payload.Active {
		return Principal{}, false
	}
	payload.AccountID = strings.TrimSpace(payload.AccountID)
	payload.TenantID = strings.TrimSpace(payload.TenantID)
	payload.CredentialID = strings.TrimSpace(payload.CredentialID)
	return payload, true
}

func (s *CredentialTokenAuthService) ValidateAuthorizationHeader(header string) bool {
	_, ok := s.ResolveAuthorizationHeader(header)
	return ok
}
