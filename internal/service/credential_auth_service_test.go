package service

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCredentialTokenAuthServiceUsesInternalServiceHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Service-Token"); got != "accounts-service-token" {
			t.Fatalf("X-Service-Token = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Fatalf("unexpected forwarded Authorization header %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":true}`))
	}))
	defer server.Close()

	service := NewCredentialTokenAuthService(server.URL, "accounts-service-token")
	if !service.ValidateAuthorizationHeader("Bearer user-tenant-token") {
		t.Fatal("expected Accounts-backed credential to be accepted")
	}
}

func TestCredentialTokenAuthServiceFailsClosed(t *testing.T) {
	service := NewCredentialTokenAuthService("", "")
	if service.ValidateAuthorizationHeader("Bearer user-tenant-token") {
		t.Fatal("missing introspection configuration must not authorize")
	}
}

func TestCredentialTokenAuthServiceResolvesPrincipal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":true,"accountId":"acc-1","tenantId":"tenant-alpha","credentialId":"cred-9"}`))
	}))
	defer server.Close()

	svc := NewCredentialTokenAuthService(server.URL, "accounts-service-token")
	principal, ok := svc.ResolveAuthorizationHeader("Bearer user-token")
	if !ok {
		t.Fatal("expected principal to resolve")
	}
	if !principal.Active || principal.AccountID != "acc-1" || principal.TenantID != "tenant-alpha" || principal.CredentialID != "cred-9" {
		t.Fatalf("unexpected principal: %+v", principal)
	}
}
