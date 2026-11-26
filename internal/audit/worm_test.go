package audit

import "testing"

func TestWORMAuditHashChainDetectsTamperingAndRowDeletion(t *testing.T) {
	entries := []Entry{
		{ID: 1, TenantID: "t1", ActorID: "u1", Event: "session_issued", TargetID: "u1", CreatedAt: "2026-11-26T10:00:00Z"},
		{ID: 2, TenantID: "t1", ActorID: "u1", Event: "stepup", TargetID: "u1", CreatedAt: "2026-11-26T10:01:00Z"},
		{ID: 3, TenantID: "t1", ActorID: "u1", Event: "password_changed", TargetID: "u1", CreatedAt: "2026-11-26T10:02:00Z"},
	}
	sealed := SealChain(entries, "")
	if err := VerifyChain(sealed, ""); err != nil {
		t.Fatalf("valid WORM chain failed: %v", err)
	}

	// Tamper middle event -> must fail closed.
	tampered := append([]SealedEntry(nil), sealed...)
	tampered[1].Event = "benign_noop"
	if err := VerifyChain(tampered, ""); err == nil {
		t.Fatal("tampered WORM audit entry accepted")
	}

	// Delete middle row -> must fail closed via broken prev_hash link.
	deleted := []SealedEntry{sealed[0], sealed[2]}
	if err := VerifyChain(deleted, ""); err == nil {
		t.Fatal("deleted WORM audit entry accepted")
	}
}
