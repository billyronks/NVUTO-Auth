package risk

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

type FactorDecision string

const (
	AllowSMSFallback         FactorDecision = "allow_sms_otp"
	RequirePhishResistantMFA FactorDecision = "demote_sms_require_passkey_or_totp"
)

func HashMSISDN(e164Phone, pepper string) (string, error) {
	trimmed := strings.TrimSpace(e164Phone)
	if !strings.HasPrefix(trimmed, "+") || len(trimmed) < 8 || len(pepper) < 16 {
		return "", errors.New("valid E.164 MSISDN and >=16-byte pepper required")
	}
	sum := sha256.Sum256([]byte(pepper + "|" + trimmed))
	return hex.EncodeToString(sum[:]), nil
}

// EvaluateBrivasSIMSwap demotes SMS OTP to Passkey/TOTP on recent SIM-swap (<72h) or lookup failure (fail-closed).
func EvaluateBrivasSIMSwap(msisdnHash string, simSwapAgeHours int, providerErr error) FactorDecision {
	if providerErr != nil || msisdnHash == "" || simSwapAgeHours < 72 {
		return RequirePhishResistantMFA
	}
	return AllowSMSFallback
}

func ValidateFAPI20DynamicLinking(parRequestURI, dpopThumbprint, txAmount, txPayee string) error {
	if !strings.HasPrefix(parRequestURI, "urn:ietf:params:oauth:request_uri:") {
		return errors.New("FAPI 2.0 requires Pushed Authorization Request (PAR) request_uri")
	}
	if len(dpopThumbprint) < 32 {
		return errors.New("FAPI 2.0 requires sender-constrained DPoP JWK thumbprint")
	}
	if strings.TrimSpace(txAmount) == "" || strings.TrimSpace(txPayee) == "" {
		return errors.New("PSD2 SCA dynamic linking requires non-empty amount and payee")
	}
	return nil
}
