package federation

import (
	"testing"
	"time"
)

func TestBrokerBlocksUnverifiedDomainAutoMergeAndBreakGlassLockout(t *testing.T) {
	now := time.Unix(1_764_000_000, 0)
	base := BrokerAssertion{
		TenantID:             "tenant-1",
		Email:                "sso@corp.example",
		DomainVerifiedDNSTXT: true,
		SignatureVerified:    true,
		Audience:             "https://auth.nvuto.example",
		ExpectedAudience:     "https://auth.nvuto.example",
		ExpiresAt:            now.Add(5 * time.Minute),
	}
	if err := ValidateBrokeredLogin(base, now); err != nil {
		t.Fatalf("valid brokered assertion rejected: %v", err)
	}
	unverified := base
	unverified.DomainVerifiedDNSTXT = false
	if err := ValidateBrokeredLogin(unverified, now); err != ErrUnverifiedDomain {
		t.Fatal("unverified DNS-TXT domain accepted")
	}
	autoMerge := base
	autoMerge.ExistingPasswordMatch = true
	if err := ValidateBrokeredLogin(autoMerge, now); err != ErrAutoMergeForbidden {
		t.Fatal("silent auto-merge into password account accepted")
	}
	breakGlass := base
	breakGlass.TargetIsBreakGlass = true
	if err := ValidateBrokeredLogin(breakGlass, now); err != ErrBreakGlassProtected {
		t.Fatal("break-glass admin subjected to external IdP lockout")
	}
}
