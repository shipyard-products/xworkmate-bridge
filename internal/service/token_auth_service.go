package service

import (
	"os"
	"strings"
)

type StaticTokenAuthService struct {
	expectedTokens map[string]struct{}
	devPrincipal   *Principal
}

func NewStaticTokenAuthService(expectedToken string, extraTokens ...string) *StaticTokenAuthService {
	tokens := map[string]struct{}{}
	for _, token := range append([]string{expectedToken}, extraTokens...) {
		trimmed := strings.TrimSpace(token)
		if trimmed != "" {
			tokens[trimmed] = struct{}{}
		}
	}
	return &StaticTokenAuthService{expectedTokens: tokens}
}

// WithDevPrincipal configures an explicit local-development Principal for
// ResolveAuthorizationHeader. Without it (and without XWORKMATE_SYNC_DEV_TENANT_ID),
// ResolveAuthorizationHeader fails closed so static tokens cannot access tenant sync.
func (s *StaticTokenAuthService) WithDevPrincipal(p Principal) *StaticTokenAuthService {
	if s == nil {
		return nil
	}
	copied := p
	s.devPrincipal = &copied
	return s
}

func (s *StaticTokenAuthService) ValidateToken(token string) bool {
	token = strings.TrimSpace(token)
	if len(s.expectedTokens) == 0 {
		return true
	}
	_, ok := s.expectedTokens[token]
	return ok
}

func (s *StaticTokenAuthService) ValidateAuthorizationHeader(header string) bool {
	header = strings.TrimSpace(header)
	if len(s.expectedTokens) == 0 {
		return true
	}
	if header == "" {
		return false
	}
	if s.ValidateToken(header) {
		return true
	}
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return false
	}
	return s.ValidateToken(strings.TrimSpace(header[len("Bearer "):]))
}

// ResolveAuthorizationHeader fails closed by default for tenant-scoped sync
// unless a dev principal or XWORKMATE_SYNC_DEV_TENANT_ID is explicitly configured.
func (s *StaticTokenAuthService) ResolveAuthorizationHeader(header string) (Principal, bool) {
	if s == nil || !s.ValidateAuthorizationHeader(header) {
		return Principal{}, false
	}
	if s.devPrincipal != nil && s.devPrincipal.Active {
		return *s.devPrincipal, true
	}
	if devTenant := strings.TrimSpace(os.Getenv("XWORKMATE_SYNC_DEV_TENANT_ID")); devTenant != "" {
		return Principal{
			Active:    true,
			AccountID: devTenant,
			TenantID:  devTenant,
		}, true
	}
	return Principal{}, false
}
