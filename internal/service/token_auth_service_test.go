package service

import "testing"

func TestStaticTokenAuthServiceValidateToken(t *testing.T) {
	svc := NewStaticTokenAuthService("secret")
	if !svc.ValidateToken("secret") {
		t.Fatal("expected valid token")
	}
	if svc.ValidateToken("wrong") {
		t.Fatal("expected invalid token")
	}
}

func TestStaticTokenAuthServiceValidateAuthorizationHeaderPermissive(t *testing.T) {
	svc := NewStaticTokenAuthService("")
	if !svc.ValidateAuthorizationHeader("Bearer test-token") {
		t.Fatal("expected bearer header to be accepted")
	}
	if !svc.ValidateAuthorizationHeader("Basic abc") {
		t.Fatal("expected any header to be accepted when no token is set")
	}
}

func TestStaticTokenAuthServiceValidateAuthorizationHeaderStrictWhenSet(t *testing.T) {
	svc := NewStaticTokenAuthService("secret")
	if !svc.ValidateAuthorizationHeader("Bearer secret") {
		t.Fatal("expected bearer header to be accepted")
	}
	if svc.ValidateAuthorizationHeader("Bearer wrong") {
		t.Fatal("expected wrong bearer token to be rejected")
	}
	if svc.ValidateAuthorizationHeader("Basic abc") {
		t.Fatal("expected non-bearer header to be rejected")
	}
}

func TestStaticTokenAuthServiceValidateAuthorizationHeaderAcceptsReviewToken(t *testing.T) {
	svc := NewStaticTokenAuthService("production-secret", "review-secret")
	if !svc.ValidateAuthorizationHeader("Bearer production-secret") {
		t.Fatal("expected production bearer header to be accepted")
	}
	if !svc.ValidateAuthorizationHeader("Bearer review-secret") {
		t.Fatal("expected review bearer header to be accepted")
	}
	if svc.ValidateAuthorizationHeader("Bearer disabled-review-secret") {
		t.Fatal("expected unconfigured review bearer header to be rejected")
	}
}

func TestStaticTokenAuthServiceResolvePrincipalFailClosedByDefault(t *testing.T) {
	t.Setenv("XWORKMATE_SYNC_DEV_TENANT_ID", "")
	svc := NewStaticTokenAuthService("dev-token")
	if p, ok := svc.ResolveAuthorizationHeader("Bearer dev-token"); ok || p.Active {
		t.Fatalf("expected fail-closed principal without dev tenant, got %+v ok=%v", p, ok)
	}

	t.Setenv("XWORKMATE_SYNC_DEV_TENANT_ID", "dev-tenant-1")
	p, ok := svc.ResolveAuthorizationHeader("Bearer dev-token")
	if !ok || !p.Active || p.TenantID != "dev-tenant-1" || p.AccountID != "dev-tenant-1" {
		t.Fatalf("expected env dev principal, got %+v ok=%v", p, ok)
	}

	if _, ok := svc.ResolveAuthorizationHeader("Bearer wrong"); ok {
		t.Fatal("expected invalid token to fail closed even with dev tenant env")
	}

	explicit := NewStaticTokenAuthService("dev-token").WithDevPrincipal(Principal{
		Active:    true,
		AccountID: "acc-dev",
		TenantID:  "tenant-dev",
	})
	ep, ok := explicit.ResolveAuthorizationHeader("Bearer dev-token")
	if !ok || ep.TenantID != "tenant-dev" || ep.AccountID != "acc-dev" {
		t.Fatalf("expected explicit dev principal, got %+v ok=%v", ep, ok)
	}
}
