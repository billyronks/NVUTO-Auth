package authz

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

func TestClaimsNormalizer27ClaimGuardAndCrossTenantIDORDefense(t *testing.T) {
	norm := StandardClaimsNormalizer{
		AllowedIssuers: map[string]bool{
			"https://auth.nvuto.example":       true,
			"https://authentik.legacy.example": true,
		},
	}

	// 1. Valid target NVUTO/Hydra access token.
	p1, err := norm.Normalize(map[string]any{
		"iss":                 "https://auth.nvuto.example",
		"sub":                 "11111111-1111-4111-8111-111111111111",
		"tenant_id":           "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"strato_token_class":  "access",
		"strato_account_type": "human",
		"role":                "owner",
		"acr":                 "aal2",
	})
	if err != nil || p1.TenantID != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" || p1.AAL != 2 {
		t.Fatalf("valid Hydra claims rejected: %+v (%v)", p1, err)
	}

	// 2. Valid legacy Authentik migration token normalized identically.
	p2, err := norm.Normalize(map[string]any{
		"iss":                 "https://authentik.legacy.example",
		"sub":                 "11111111-1111-4111-8111-111111111111",
		"ak_tenant_id":        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"strato_token_class":  "access",
		"strato_account_type": "service",
		"ak_role":             "member",
	})
	if err != nil || p2.TenantID != p1.TenantID || p2.Role != "member" {
		t.Fatalf("legacy Authentik claims normalization failed: %+v (%v)", p2, err)
	}

	// 3. Adversarial 27-claim ambiguity attacks (conflicting tenant aliases, refresh token used as access, unknown 28th claim).
	attacks := []map[string]any{
		{
			"iss": "https://auth.nvuto.example", "sub": "u1",
			"tenant_id": "tenant-a", "ak_tenant_id": "tenant-b",
			"strato_token_class": "access", "role": "owner",
		},
		{
			"iss": "https://auth.nvuto.example", "sub": "u1",
			"tenant_id": "tenant-a", "strato_token_class": "refresh", "role": "owner",
		},
		{
			"iss": "https://auth.nvuto.example", "sub": "u1",
			"tenant_id": "tenant-a", "strato_token_class": "access", "role": "owner",
			"unrecognized_admin_bypass": true,
		},
	}
	for i, bad := range attacks {
		if _, err := norm.Normalize(bad); err == nil {
			t.Fatalf("attack case %d accepted: %+v", i, bad)
		}
	}

	// 4. Cross-tenant horizontal IDOR fuzzing + SpiceDB timeout fail-closed proof.
	for i := 0; i < 50; i++ {
		otherTenant := uuid.NewString()
		err := AuthorizeResource(context.Background(), p1, otherTenant, "mutate", "res-1", func(context.Context, string, string, string, string) (bool, error) {
			return true, nil // Even if a buggy mock returned true, cross-tenant pre-gate MUST block!
		})
		if err != ErrCrossTenantAccess {
			t.Fatalf("iter %d: expected ErrCrossTenantAccess on horizontal IDOR, got %v", i, err)
		}
	}
	err = AuthorizeResource(context.Background(), p1, p1.TenantID, "mutate", "res-1", func(context.Context, string, string, string, string) (bool, error) {
		return false, errors.New("spicedb context deadline exceeded")
	})
	if err != ErrPDPUnavailableClosed {
		t.Fatalf("expected ErrPDPUnavailableClosed on SpiceDB timeout, got %v", err)
	}

	if err := ValidateSpiceDBSchemaFile(filepath.Join("..", "..", "authz", "schema.zed")); err != nil {
		t.Fatalf("schema.zed validation failed: %v", err)
	}
}
