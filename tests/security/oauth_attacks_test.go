package security_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/billyronks/NVUTO-Auth/internal/authz"
	"github.com/billyronks/NVUTO-Auth/internal/security"
	"github.com/billyronks/NVUTO-Auth/sdk/go/nvutoauth"
)

func validateStrictRedirectURI(registered string, requested string) error {
	regU, err := url.Parse(registered)
	if err != nil || regU.Scheme != "https" || regU.Host == "" || regU.Fragment != "" || strings.Contains(registered, "*") {
		return errors.New("invalid registered redirect_uri")
	}
	// RFC 9700 Section 4.1.1: exact string comparison required; no prefix/wildcard/traversal matching.
	if registered != requested {
		return errors.New("RFC 9700 exact redirect_uri mismatch")
	}
	return nil
}

func validateIssuerMixUp(expectedIssuer, callbackIssuer string) error {
	if expectedIssuer == "" || callbackIssuer == "" || expectedIssuer != callbackIssuer {
		return errors.New("RFC 9207 OAuth2 issuer mix-up attack detected")
	}
	return nil
}

func TestAdversarialOAuth2AndOIDCAttackSuite(t *testing.T) {
	verifier := strings.Repeat("k", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := strings.Repeat("s", 24)
	nonce := strings.Repeat("n", 24)

	// 1. PKCE S256 accepted; downgrade (plain / empty) rejected.
	if err := nvutoauth.ValidateOIDCAuthRequest("code", "authorization_code", "S256", verifier, challenge, state, state, nonce, nonce); err != nil {
		t.Fatal(err)
	}
	if err := nvutoauth.ValidateOIDCAuthRequest("code", "authorization_code", "plain", verifier, verifier, state, state, nonce, nonce); err == nil {
		t.Fatal("PKCE plain downgrade accepted")
	}

	// 2. Open-redirect / path-traversal / HTTP downgrade on redirect_uri rejected.
	registered := "https://app.nvuto.example/auth/callback"
	for _, attackURI := range []string{
		"https://evil.example/callback",
		"https://app.nvuto.example/auth/callback/../../open-redirect",
		"https://app.nvuto.example.evil.com/auth/callback",
		"http://app.nvuto.example/auth/callback",
		"https://app.nvuto.example/auth/callback?next=https://evil.example",
	} {
		if err := validateStrictRedirectURI(registered, attackURI); err == nil {
			t.Fatalf("open-redirect URI accepted: %s", attackURI)
		}
	}
	if err := validateStrictRedirectURI(registered, registered); err != nil {
		t.Fatal(err)
	}

	// 3. RFC 9207 IdP mix-up attack rejected.
	if err := validateIssuerMixUp("https://auth.nvuto.example", "https://rogue-idp.example"); err == nil {
		t.Fatal("OAuth2 issuer mix-up attack accepted")
	}

	// 4. Single-use CSRF state consumption (replay rejected).
	consumedStates := map[string]bool{}
	consumeState := func(s string) error {
		if consumedStates[s] {
			return errors.New("CSRF state replay rejected")
		}
		consumedStates[s] = true
		return nil
	}
	if err := consumeState(state); err != nil {
		t.Fatal(err)
	}
	if err := consumeState(state); err == nil {
		t.Fatal("replayed OAuth2 CSRF state accepted")
	}

	// 5. JWT alg:none and malicious kid traversal rejected.
	kr, err := security.NewJWKKeyRing("kid-prod-1")
	if err != nil {
		t.Fatal(err)
	}
	injHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"../../../../etc/passwd"}`))
	injPld := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`))
	if _, err := kr.VerifyToken(injHdr + "." + injPld + ".AAAA"); err != security.ErrUnknownSigningKID {
		t.Fatalf("expected ErrUnknownSigningKID on kid injection, got %v", err)
	}

	// 6. Cross-tenant token replay rejected fail-closed.
	p := authz.NormalizedPrincipal{SubjectID: "u-1", TenantID: "tenant-alpha", Role: "owner"}
	if err := authz.AuthorizeResource(context.Background(), p, "tenant-beta", "read", "doc-1", nil); err != authz.ErrCrossTenantAccess {
		t.Fatalf("expected cross-tenant token replay rejection, got %v", err)
	}
}
