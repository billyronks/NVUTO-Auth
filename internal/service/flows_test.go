package service

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestFlowStateMachineRejectsIllegalTransitionsWithoutEnumeration(t *testing.T) {
	s, err := NextJourneyState(StateUnregistered, EventRegister)
	if err != nil || s != StatePendingVerify {
		t.Fatalf("expected pending_email_verify, got %q (%v)", s, err)
	}
	s, err = NextJourneyState(s, EventVerifyEmail)
	if err != nil || s != StateVerifiedActive {
		t.Fatalf("expected verified_active, got %q (%v)", s, err)
	}
	s, err = NextJourneyState(s, EventMFARequired)
	if err != nil || s != StateMFAChallenged {
		t.Fatalf("expected mfa_challenged, got %q (%v)", s, err)
	}
	s, err = NextJourneyState(s, EventVerifyMFAOK)
	if err != nil || s != StateAuthenticated {
		t.Fatalf("expected authenticated, got %q (%v)", s, err)
	}

	// Adversarial illegal transitions must fail closed deterministically.
	illegal := []struct {
		from  JourneyState
		event JourneyEvent
	}{
		{StatePendingVerify, EventPrimaryPasswordOK},
		{StateMFAChallenged, EventRotateRefreshOK},
		{StateRestrictedEnroll, EventRotateRefreshOK},
		{StateFamilyRevoked, EventRotateRefreshOK},
		{StateSuspended, EventPrimaryPasswordOK},
	}
	for _, tc := range illegal {
		if next, err := NextJourneyState(tc.from, tc.event); err == nil {
			t.Fatalf("illegal transition (%s + %s -> %s) must fail closed", tc.from, tc.event, next)
		}
	}
}

func TestRefreshReuseTransitionsToFamilyRevokedAndAudits(t *testing.T) {
	next, err := NextJourneyState(StateAuthenticated, EventReuseRefresh)
	if err != nil || next != StateFamilyRevoked {
		t.Fatalf("expected session_family_revoked, got %q (%v)", next, err)
	}
	if _, err := NextJourneyState(next, EventRotateRefreshOK); err == nil {
		t.Fatal("revoked session family must never rotate again")
	}
	src, err := os.ReadFile("sessions.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `"refresh_reuse"`) {
		t.Fatal("refresh reuse detection must emit refresh_reuse audit event")
	}
}

func TestStepUpFiveMinuteSessionAndFactorBinding(t *testing.T) {
	for _, act := range []SensitiveAction{
		ActionChangePassword, ActionMFASetup, ActionMFADisable,
		ActionInviteMember, ActionAdminMFAReset, ActionAdminUserState,
		ActionDSARExport, ActionDSARErase,
	} {
		if !RequiresStepUp(act) {
			t.Fatalf("sensitive action %q must require step-up", act)
		}
	}
	now := time.Unix(1_764_000_000, 0)
	if err := ValidateStepUpBinding("sess-1", "sess-1", 3, 3, true, true, now.Add(-4*time.Minute), now); err != nil {
		t.Fatalf("valid 4-minute step-up proof rejected: %v", err)
	}
	// Cross-session replay, stale version, MFA bypass, and >5m expiry must all fail closed.
	if err := ValidateStepUpBinding("sess-1", "sess-2", 3, 3, true, true, now, now); err == nil {
		t.Fatal("cross-session step-up replay accepted")
	}
	if err := ValidateStepUpBinding("sess-1", "sess-1", 2, 3, true, true, now, now); err == nil {
		t.Fatal("stale-version step-up proof accepted")
	}
	if err := ValidateStepUpBinding("sess-1", "sess-1", 3, 3, true, false, now, now); err == nil {
		t.Fatal("password-only step-up accepted for MFA-enrolled account")
	}
	if err := ValidateStepUpBinding("sess-1", "sess-1", 3, 3, false, false, now.Add(-5*time.Minute-time.Second), now); err == nil {
		t.Fatal("expired (>5m) step-up proof accepted")
	}
}

func TestCeremonySingleUseOriginRPIDAndCloneDefense(t *testing.T) {
	store := NewPasskeyCeremonyStore()
	now := time.Unix(1_764_000_000, 0)
	ch, err := store.Begin("user-1", "tenant-1", "https://auth.example.test", "auth.example.test", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteAssertion(ch.Challenge, "user-1", "tenant-1", "https://auth.example.test", "auth.example.test", "cred-1", 10, now.Add(30*time.Second)); err != nil {
		t.Fatalf("expected valid assertion to succeed, got %v", err)
	}
	// Replay of single-use challenge MUST fail closed.
	if err := store.CompleteAssertion(ch.Challenge, "user-1", "tenant-1", "https://auth.example.test", "auth.example.test", "cred-1", 11, now.Add(31*time.Second)); err == nil {
		t.Fatal("replayed WebAuthn challenge accepted")
	}

	// Phishing origin mismatch MUST fail closed and burn challenge.
	chPhish, _ := store.Begin("user-1", "tenant-1", "https://auth.example.test", "auth.example.test", now)
	if err := store.CompleteAssertion(chPhish.Challenge, "user-1", "tenant-1", "https://evil-phish.example", "auth.example.test", "cred-1", 12, now.Add(10*time.Second)); err == nil {
		t.Fatal("phished origin accepted")
	}
	if err := store.CompleteAssertion(chPhish.Challenge, "user-1", "tenant-1", "https://auth.example.test", "auth.example.test", "cred-1", 12, now.Add(11*time.Second)); err == nil {
		t.Fatal("challenge survived failed phishing attempt")
	}

	// Cloned authenticator (non-incrementing signCount) MUST fail closed.
	chClone, _ := store.Begin("user-1", "tenant-1", "https://auth.example.test", "auth.example.test", now)
	if err := store.CompleteAssertion(chClone.Challenge, "user-1", "tenant-1", "https://auth.example.test", "auth.example.test", "cred-1", 10, now.Add(15*time.Second)); err == nil {
		t.Fatal("cloned authenticator signCount rollback accepted")
	}
}

