package main

import (
	"strings"
	"testing"
)

func TestInspectClaimsExplains27ClaimRejectionWithoutLeakingPII(t *testing.T) {
	okOut, err := InspectClaimsJSON(`{"iss":"https://auth.nvuto.example","sub":"u-1","tenant_id":"t-1","strato_token_class":"access","role":"member","email":"secret@example.test"}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(okOut, "secret@example.test") || !strings.Contains(okOut, "VALID_ACCESS_CLAIMS") {
		t.Fatalf("unexpected diagnostic output: %s", okOut)
	}

	_, err = InspectClaimsJSON(`{"iss":"https://auth.nvuto.example","sub":"u-1","tenant_id":"t-1","ak_tenant_id":"t-2","strato_token_class":"access","role":"member"}`)
	if err == nil || !strings.Contains(err.Error(), "rejected_fail_closed") {
		t.Fatalf("expected 27-claim ambiguity rejection, got %v", err)
	}
}
