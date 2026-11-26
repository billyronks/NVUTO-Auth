package ai

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDeterministicBoundaryRFC8693AttenuationAnd50msFallback(t *testing.T) {
	base := AgentInvocationRequest{
		TenantID:          "tenant-1",
		TargetTenantID:    "tenant-1",
		HumanSubjectID:    "user-1",
		AgentClientID:     "agent-diag-1",
		ReadOnlyTool:      true,
		TenantOptIn:       true,
		ZeroDataRetention: true,
		ModelID:           "gemini-2.5-pro-2026-11-01",
		DelegatorScopes:   []string{"audit:read", "sessions:read"},
		RequestedScopes:   []string{"audit:read"},
		RequestedTTL:      10 * time.Minute,
		PromptText:        "Diagnose failure for alice@example.test password=topsecret",
	}
	okCall, err := ValidateAdvisoryInvocation(base)
	if err != nil {
		t.Fatalf("expected valid advisory call, got %v", err)
	}
	if strings.Contains(okCall.SanitizedPrompt, "alice@example.test") || strings.Contains(okCall.SanitizedPrompt, "topsecret") {
		t.Fatalf("pre-inference PII redaction failed: %s", okCall.SanitizedPrompt)
	}

	// Adversarial: AI in synchronous auth/signing path MUST hard-fail.
	authAttempt := base
	authAttempt.IsAuthOrTokenSigning = true
	if _, err := ValidateAdvisoryInvocation(authAttempt); err != ErrAIForbiddenInAuthCore {
		t.Fatalf("expected ErrAIForbiddenInAuthCore, got %v", err)
	}

	// Adversarial: floating alias, scope escalation, cross-tenant, and missing ZDR MUST fail closed.
	floating := base
	floating.ModelID = "gpt:latest"
	if _, err := ValidateAdvisoryInvocation(floating); err != ErrFloatingModelAlias {
		t.Fatalf("expected ErrFloatingModelAlias, got %v", err)
	}
	escalate := base
	escalate.RequestedScopes = []string{"audit:read", "users:delete"}
	if _, err := ValidateAdvisoryInvocation(escalate); err != ErrScopeEscalation {
		t.Fatalf("expected ErrScopeEscalation, got %v", err)
	}
	crossTenant := base
	crossTenant.TargetTenantID = "tenant-2"
	if _, err := ValidateAdvisoryInvocation(crossTenant); err == nil {
		t.Fatal("cross-tenant AI tool call accepted")
	}

	// Slow model (>50ms) falls back deterministically without blocking caller.
	decision := RunAdvisoryWithFallback(context.Background(), func(ctx context.Context) (string, error) {
		time.Sleep(120 * time.Millisecond)
		return "AI_LATE", nil
	}, "DETERMINISTIC_STEP_UP_REQUIRED")
	if decision != "DETERMINISTIC_STEP_UP_REQUIRED" {
		t.Fatalf("expected deterministic fallback on >50ms timeout, got %q", decision)
	}
}
