package scim

import "testing"

func TestSCIMDeprovisioningRevokesImmediatelyAndBlocksAutoMergeAndOwnerLockout(t *testing.T) {
	revoked := ""
	dir := NewDirectory(func(tenantID, subjectID string) error {
		revoked = tenantID + ":" + subjectID
		return nil
	})
	if err := dir.Provision("t-1", UserResource{ID: "u-mem", TenantID: "t-1", ExternalID: "okta-1", UserName: "mem@example.com", Role: "member", Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := dir.Provision("t-1", UserResource{ID: "u-own", TenantID: "t-1", ExternalID: "okta-own", UserName: "own@example.com", Role: "owner", Active: true}); err != nil {
		t.Fatal(err)
	}
	// Cross-tenant SCIM deactivation rejected.
	if err := dir.Deactivate("t-2", "u-mem"); err == nil {
		t.Fatal("cross-tenant SCIM deactivation accepted")
	}
	// Break-glass owner protected against IdP lockout.
	if err := dir.Deactivate("t-1", "u-own"); err != ErrBreakGlassProtected {
		t.Fatalf("expected ErrBreakGlassProtected, got %v", err)
	}
	// Member deactivation triggers immediate session/Hydra revocation callback.
	if err := dir.Deactivate("t-1", "u-mem"); err != nil || revoked != "t-1:u-mem" {
		t.Fatalf("expected immediate revocation on SCIM deactivation, got err=%v revoked=%q", err, revoked)
	}

	if err := ValidateFederatedAssertion(false, false, false); err != ErrUnverifiedDomainLink {
		t.Fatal("unverified DNS-TXT IdP domain accepted")
	}
	if err := ValidateFederatedAssertion(true, true, false); err != ErrAutoMergeForbidden {
		t.Fatal("unverified email auto-merge into password account accepted")
	}
}
