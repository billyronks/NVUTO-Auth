package outbox

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestBackoffJitterDeadLetterWebhookHMACAndCircuitBreaker(t *testing.T) {
	for a := 0; a < 8; a++ {
		sec := BackoffSeconds(a)
		if sec < 60 || sec > 3615 {
			t.Fatalf("attempt %d backoff out of bounds: %ds", a, sec)
		}
	}
	if IsDeadLetterQuarantined(9, false) || !IsDeadLetterQuarantined(10, false) || IsDeadLetterQuarantined(10, true) {
		t.Fatal("dead-letter quarantine threshold mismatch")
	}

	secret := bytes.Repeat([]byte("s"), 32)
	now := time.Unix(1_764_000_000, 0).UTC()
	body := []byte(`{"event":"sessions_revoked","tenant_id":"t-1","subject_id":"u-1"}`)
	hdr, err := SignWebhookPayload(secret, body, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyWebhookSignature(secret, body, hdr, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("valid webhook rejected within 5m window: %v", err)
	}
	// Replay >5m old must fail closed.
	if err := VerifyWebhookSignature(secret, body, hdr, now.Add(6*time.Minute)); err == nil {
		t.Fatal("replayed stale webhook (>5m) accepted")
	}
	// Tampered body must fail closed.
	if err := VerifyWebhookSignature(secret, []byte(`{"event":"forged"}`), hdr, now); err == nil {
		t.Fatal("tampered webhook body accepted")
	}
	// Secret-bearing payload must fail closed before signing.
	if _, err := SignWebhookPayload(secret, []byte(`{"refresh_token":"leaked"}`), now); err == nil {
		t.Fatal("secret-bearing webhook payload signed")
	}

	cb := NewCircuitBreaker(3)
	for i := 0; i < 3; i++ {
		_ = cb.Execute(func() error { return errors.New("downstream 503") })
	}
	if err := cb.Execute(func() error { return nil }); err == nil {
		t.Fatal("expected open circuit breaker after 3 consecutive failures")
	}
}
