package risk

import (
	"errors"
	"strings"
	"testing"
)

func TestBrivasSIMSwapDemotesSMSFailsClosedAndValidatesFAPI20(t *testing.T) {
	hashed, err := HashMSISDN("+2348012345678", "tenant-secret-pepper-01")
	if err != nil || strings.Contains(hashed, "2348012345678") {
		t.Fatalf("MSISDN hash failed or leaked plaintext digits: %s (%v)", hashed, err)
	}
	if EvaluateBrivasSIMSwap(hashed, 12, nil) != RequirePhishResistantMFA {
		t.Fatal("recent 12h SIM swap failed to demote SMS OTP")
	}
	if EvaluateBrivasSIMSwap(hashed, 200, errors.New("brivas timeout")) != RequirePhishResistantMFA {
		t.Fatal("brivas provider outage failed open instead of requiring Passkey/TOTP")
	}
	if EvaluateBrivasSIMSwap(hashed, 200, nil) != AllowSMSFallback {
		t.Fatal("clean 200h SIM age unexpectedly blocked")
	}

	if err := ValidateFAPI20DynamicLinking("urn:ietf:params:oauth:request_uri:abc", strings.Repeat("d", 43), "250.00 NGN", "Merchant-A"); err != nil {
		t.Fatalf("valid FAPI 2.0 PAR+DPoP+PSD2 payload rejected: %v", err)
	}
	if err := ValidateFAPI20DynamicLinking("https://plain-query", strings.Repeat("d", 43), "250.00", "Merchant-A"); err == nil {
		t.Fatal("non-PAR FAPI 2.0 request accepted")
	}
}
