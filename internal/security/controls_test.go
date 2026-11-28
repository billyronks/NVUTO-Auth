package security

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRateBucketsDualKeyRotationAndLogScrubbing(t *testing.T) {
	// 1. Dual-key seamless JWK rollover + alg:none rejection.
	kr, err := NewJWKKeyRing("kid-2026-10")
	if err != nil {
		t.Fatal(err)
	}
	tokOld, err := kr.SignPayload(map[string]any{"sub": "u-1", "tenant_id": "t-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.RotateActiveKey("kid-2026-11"); err != nil {
		t.Fatal(err)
	}
	tokNew, err := kr.SignPayload(map[string]any{"sub": "u-1", "tenant_id": "t-1"})
	if err != nil {
		t.Fatal(err)
	}
	// Both active and retained prior key verify seamlessly during rollover window.
	if _, err := kr.VerifyToken(tokOld); err != nil {
		t.Fatalf("prior key token failed during seamless rollover: %v", err)
	}
	if _, err := kr.VerifyToken(tokNew); err != nil {
		t.Fatalf("new key token failed: %v", err)
	}

	// Adversarial alg:none JWT forgery MUST fail closed.
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	nonePld := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	for _, forged := range []string{noneHdr + "." + nonePld + ".", noneHdr + "." + nonePld + ".fakesig"} {
		if _, err := kr.VerifyToken(forged); err == nil {
			t.Fatalf("unsigned/alg:none JWT accepted: %s", forged)
		}
	}

	// 2. Multi-dimensional rate-limit buckets never collide across tenant boundaries.
	ip1, acctA, tenA := RateLimitBuckets("203.0.113.5", "tenant-alpha", "user@example.test")
	ip2, acctB, tenB := RateLimitBuckets("203.0.113.5", "tenant-beta", "user@example.test")
	if ip1 != ip2 || acctA == acctB || tenA == tenB {
		t.Fatal("rate-limit bucket collision or IP mismatch across tenants")
	}

	// 3. Log scrubber strips passwords, bearer tokens, otpauth URIs, and emails.
	fixtureEmail := "alice@example.test"
	fixturePassword := strings.Repeat("pass", 4)
	fixtureBearer := strings.Repeat("test", 3)
	fixtureTOTP := strings.Repeat("TEST", 4)
	rawLog := "login failed email=" + fixtureEmail + " password=" + fixturePassword +
		" Authorization: Bearer " + fixtureBearer + " url=otpauth://totp/NVUTO?secret=" + fixtureTOTP
	scrubbed := ScrubLogLine(rawLog)
	for _, field := range []string{fixtureEmail, fixturePassword, fixtureBearer, fixtureTOTP} {
		if strings.Contains(scrubbed, field) {
			t.Fatal("log scrubber retained a sensitive field")
		}
	}

	// 4. Verify all 30 threats T-01..T-30 are mapped in security/threat-model.yaml.
	tmRaw, err := os.ReadFile(filepath.Join("..", "..", "security", "threat-model.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`"id":\s*"(T-\d{2})"`).FindAllStringSubmatch(string(tmRaw), -1)
	if len(ids) != 30 {
		t.Fatalf("expected 30 threats (T-01..T-30) in security/threat-model.yaml, found %d", len(ids))
	}
}
