package privacy

import (
	"strings"
	"testing"
)

func TestTestDSARErasureTombstoneResidencyAndLegalHold(t *testing.T) {
	store := NewStore()
	err := store.Put(PrincipalRecord{
		SubjectID:       "11111111-1111-4111-8111-111111111111",
		TenantID:        "tenant-eu",
		ResidencyRegion: "EU",
		Email:           "citizen@example.eu",
		Name:            "EU Citizen",
		MFASecret:       "v1:ciphertext",
		RecoveryCount:   10,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Step-up required for DSAR export and erasure.
	if _, err := store.ExportDSAR("11111111-1111-4111-8111-111111111111", "tenant-eu", false); err != ErrStepUpRequiredForDSAR {
		t.Fatalf("expected ErrStepUpRequiredForDSAR, got %v", err)
	}
	exported, err := store.ExportDSAR("11111111-1111-4111-8111-111111111111", "tenant-eu", true)
	if err != nil || strings.Contains(string(exported), "v1:ciphertext") {
		t.Fatalf("DSAR export failed or leaked raw MFA ciphertext: %s (%v)", string(exported), err)
	}

	// Right to erasure wipes PII and permanently blocks subject_id recycling.
	if err := store.ErasePrincipal("11111111-1111-4111-8111-111111111111", "tenant-eu", true); err != nil {
		t.Fatal(err)
	}
	err = store.Put(PrincipalRecord{
		SubjectID:       "11111111-1111-4111-8111-111111111111",
		TenantID:        "tenant-eu",
		ResidencyRegion: "EU",
		Email:           "reused@example.eu",
	})
	if err != ErrSubjectTombstoned {
		t.Fatalf("erased subject_id recycled: got %v", err)
	}

	// Sovereign EU -> US PII crossover rejected fail-closed.
	if err := ValidateResidencyTransfer("EU", "US"); err != ErrCrossRegionCrossover {
		t.Fatalf("cross-region PII transfer accepted: %v", err)
	}
	if err := ValidateResidencyTransfer("NG", "NG"); err != nil {
		t.Fatal(err)
	}
	if !ShouldRetainAuditUnderLegalHold("LH-2026-042") || ShouldRetainAuditUnderLegalHold("") {
		t.Fatal("legal-hold retention predicate mismatch")
	}
}
