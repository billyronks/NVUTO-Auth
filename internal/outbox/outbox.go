package outbox

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	MaxAttempts         = 10
	WebhookReplayWindow = 5 * time.Minute
)

var forbiddenPayloadPattern = regexp.MustCompile(`(?i)("password"|"new_password"|"mfa_secret"|"refresh_token"|"access_token"|otpauth://)`)

// BackoffSeconds computes exponential backoff (base 60s * 2^attempts, capped at 3600s) plus 0..15s CSPRNG jitter.
func BackoffSeconds(attempts int) int {
	if attempts < 0 {
		attempts = 0
	}
	shift := attempts
	if shift > 6 {
		shift = 6
	}
	base := 60 * (1 << shift)
	if base > 3600 {
		base = 3600
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	jitter := int(binary.BigEndian.Uint16(b[:]) % 16)
	return base + jitter
}

func IsDeadLetterQuarantined(attempts int, delivered bool) bool {
	return !delivered && attempts >= MaxAttempts
}

type WebhookHeaders struct {
	Timestamp string
	Signature string
}

func SignWebhookPayload(secret []byte, body []byte, now time.Time) (WebhookHeaders, error) {
	if len(secret) < 32 {
		return WebhookHeaders{}, errors.New("webhook signing secret must be at least 256 bits")
	}
	if forbiddenPayloadPattern.Match(body) {
		return WebhookHeaders{}, errors.New("webhook payload rejected: raw credential or secret detected")
	}
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(ts))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return WebhookHeaders{
		Timestamp: ts,
		Signature: "sha256=" + hex.EncodeToString(mac.Sum(nil)),
	}, nil
}

func VerifyWebhookSignature(secret []byte, body []byte, headers WebhookHeaders, now time.Time) error {
	if len(secret) < 32 {
		return errors.New("webhook signing secret must be at least 256 bits")
	}
	unixTS, err := strconv.ParseInt(headers.Timestamp, 10, 64)
	if err != nil {
		return errors.New("invalid X-NVUTO-Timestamp")
	}
	delta := now.UTC().Sub(time.Unix(unixTS, 0))
	if delta < -WebhookReplayWindow || delta > WebhookReplayWindow {
		return errors.New("webhook timestamp outside 5-minute replay window")
	}
	expected, err := SignWebhookPayload(secret, body, time.Unix(unixTS, 0))
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(expected.Signature), []byte(headers.Signature)) != 1 {
		return errors.New("invalid X-NVUTO-Signature")
	}
	return nil
}

type CircuitBreaker struct {
	mu                  sync.Mutex
	consecutiveFailures int
	threshold           int
}

func NewCircuitBreaker(threshold int) *CircuitBreaker {
	if threshold <= 0 {
		threshold = 3
	}
	return &CircuitBreaker{threshold: threshold}
}

func (cb *CircuitBreaker) Execute(fn func() error) error {
	cb.mu.Lock()
	if cb.consecutiveFailures >= cb.threshold {
		cb.mu.Unlock()
		return fmt.Errorf("webhook circuit breaker open after %d consecutive failures", cb.threshold)
	}
	cb.mu.Unlock()

	err := fn()
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if err != nil {
		cb.consecutiveFailures++
		return err
	}
	cb.consecutiveFailures = 0
	return nil
}
