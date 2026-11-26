package saga

import (
	"errors"
	"testing"
)

func TestChaosMidBatchCrashRecoveryAndMonotonicVersionGuard(t *testing.T) {
	coord := NewCoordinator()
	var nvutoCalls, hydraCalls, spiceCalls int
	failHydraOnce := true

	targets := PlaneTargets{
		RevokeNVUTOSessions: func(tenant, sub string) error { nvutoCalls++; return nil },
		RevokeHydraTokens: func(tenant, sub string) error {
			hydraCalls++
			if failHydraOnce {
				failHydraOnce = false
				return errors.New("simulated mid-saga worker crash / network partition")
			}
			return nil
		},
		PruneSpiceDBTuples: func(tenant, sub string) error { spiceCalls++; return nil },
	}

	cmd := RevocationCommand{IdempotencyKey: "deprov-001", TenantID: "t-1", SubjectID: "u-1", Version: 5}
	// First run crashes mid-saga on Hydra plane after NVUTO-Auth sessions are revoked.
	if err := coord.ExecuteRevocation(cmd, targets); err == nil {
		t.Fatal("expected mid-saga failure on first run")
	}
	// Crash recovery retry with same IdempotencyKey completes remaining planes without re-running completed step 1.
	if err := coord.ExecuteRevocation(cmd, targets); err != nil {
		t.Fatalf("expected clean idempotent recovery on retry, got %v", err)
	}
	// Duplicate delivery of same IdempotencyKey is a strict no-op.
	if err := coord.ExecuteRevocation(cmd, targets); err != nil {
		t.Fatal(err)
	}
	if nvutoCalls != 1 || hydraCalls != 2 || spiceCalls != 1 {
		t.Fatalf("unexpected step invocation counts: nvuto=%d hydra=%d spice=%d", nvutoCalls, hydraCalls, spiceCalls)
	}

	// Adversarial stale replay (version 4 < high-water version 5) must fail closed.
	stale := RevocationCommand{IdempotencyKey: "stale-000", TenantID: "t-1", SubjectID: "u-1", Version: 4}
	if err := coord.ExecuteRevocation(stale, targets); err != ErrStaleCredentialVersion {
		t.Fatalf("expected ErrStaleCredentialVersion on out-of-order replay, got %v", err)
	}
}
