package federation

import (
	"errors"
	"strings"
	"time"
)

var (
	ErrUnverifiedDomain      = errors.New("IdP domain lacks verified DNS-TXT ownership proof")
	ErrAutoMergeForbidden    = errors.New("unverified federated account cannot auto-merge into existing password identity")
	ErrBreakGlassProtected   = errors.New("IdP misconfiguration cannot lock out break-glass workspace owner")
	ErrAssertionInvalidOrExp = errors.New("SAML/OIDC assertion signature, audience, or validity window invalid")
)

type BrokerAssertion struct {
	TenantID              string
	Email                 string
	DomainVerifiedDNSTXT  bool
	SignatureVerified     bool
	Audience              string
	ExpectedAudience      string
	ExpiresAt             time.Time
	ExistingPasswordMatch bool
	TargetIsBreakGlass    bool
}

func ValidateBrokeredLogin(a BrokerAssertion, now time.Time) error {
	if a.TargetIsBreakGlass {
		return ErrBreakGlassProtected
	}
	if !a.DomainVerifiedDNSTXT {
		return ErrUnverifiedDomain
	}
	if !a.SignatureVerified || a.Audience == "" || a.Audience != a.ExpectedAudience || !now.Before(a.ExpiresAt) {
		return ErrAssertionInvalidOrExp
	}
	if a.ExistingPasswordMatch {
		return ErrAutoMergeForbidden
	}
	if !strings.Contains(a.Email, "@") {
		return errors.New("invalid federated email")
	}
	return nil
}
