package service

import (
	"encoding/base64"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestCryptographicFloorsAndConstantTimeInvariants(t *testing.T) {
	seen := make(map[string]struct{}, 512)
	var freq [256]int
	totalBytes := 0
	for i := 0; i < 512; i++ {
		tok := randomToken()
		if len(tok) != 43 {
			t.Fatalf("expected 43-char base64url token, got len=%d", len(tok))
		}
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || len(raw) != 32 {
			t.Fatalf("expected 256-bit (32-byte) CSPRNG token, got len=%d err=%v", len(raw), err)
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("duplicate CSPRNG token generated at iteration %d", i)
		}
		seen[tok] = struct{}{}
		for _, b := range raw {
			freq[b]++
			totalBytes++
		}
	}
	entropy := 0.0
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / float64(totalBytes)
			entropy -= p * math.Log2(p)
		}
	}
	if entropy < 7.5 {
		t.Fatalf("CSPRNG byte Shannon entropy unexpectedly low: %.3f bits/byte", entropy)
	}

	d1 := digest("token-alpha")
	d2 := digest("token-beta")
	if !constantTimeEqualDigest(d1, d1) {
		t.Fatal("constantTimeEqualDigest rejected identical digest")
	}
	if constantTimeEqualDigest(d1, d2) || constantTimeEqualDigest(d1, d1[:32]) || constantTimeEqualDigest("", "") {
		t.Fatal("constantTimeEqualDigest accepted unequal or empty digests")
	}

	// AES-256-GCM AAD tamper test: identical raw key material under two key IDs MUST reject cross-key-ID prefix swap.
	sameKey := []byte(strings.Repeat("k", 32))
	cfg := Config{ActiveKey: "v1", Keys: map[string][]byte{"v1": sameKey, "v2": sameKey}}
	ct, err := cfg.encrypt("totp-seed-material")
	if err != nil {
		t.Fatal(err)
	}
	tamperedAAD := "v2:" + strings.TrimPrefix(ct, "v1:")
	if _, err := cfg.decrypt(tamperedAAD); err == nil {
		t.Fatal("AES-256-GCM failed to authenticate key-ID AAD against prefix swap")
	}

	// Bcrypt cost floor >= 12.
	pwHash, err := hashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	cost, err := bcrypt.Cost([]byte(pwHash))
	if err != nil || cost < 12 {
		t.Fatalf("expected bcrypt cost >= 12, got %d (err=%v)", cost, err)
	}
}

func TestCONTRA001RefreshUsesDatabaseClockPredicate(t *testing.T) {
	if !strings.Contains(refreshLockQuery, "clock_timestamp()") {
		t.Fatalf("refreshLockQuery must evaluate expiry via PostgreSQL clock_timestamp(): %s", refreshLockQuery)
	}
	src, err := os.ReadFile("sessions.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "time.Now()") {
		t.Fatal("CONTRA-001 regression: sessions.go must not use host time.Now() for session expiry")
	}
}

func TestCONTRA002StrictOpenAPIDecodeValidation(t *testing.T) {
	s := &Service{Config: Config{PublicURL: "https://auth.example.test", Registration: true}}
	mux := s.Routes()

	badCases := []struct {
		name string
		path string
		body string
	}{
		{"null string rejected", "/api/v1/auth/login", `{"tenant":null,"email":"a@example.test","password":"valid-passphrase-15"}`},
		{"numeric field rejected", "/api/v1/auth/login", `{"tenant":123,"email":"a@example.test","password":"valid-passphrase-15"}`},
		{"missing required tenant on forgot-password", "/api/v1/auth/forgot-password", `{"email":"a@example.test"}`},
		{"uppercase invalid tenant slug rejected", "/api/v1/auth/forgot-password", `{"tenant":"Bad_Slug","email":"a@example.test"}`},
		{"malformed email rejected on login", "/api/v1/auth/login", `{"tenant":"workspace","email":"not-an-email","password":"valid-passphrase-15"}`},
		{"oversized 73-byte password rejected on login", "/api/v1/auth/login", `{"tenant":"workspace","email":"a@example.test","password":"` + strings.Repeat("p", 73) + `"}`},
		{"name exceeding 120 runes rejected", "/api/v1/auth/register", `{"tenant":"workspace","email":"a@example.test","password":"valid-passphrase-15","name":"` + strings.Repeat("n", 121) + `"}`},
		{"embedded NUL byte rejected", "/api/v1/auth/verify-email", "{\"token\":\"abc\\u0000def\"}"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Pattern = "POST " + tc.path
			if _, err := decode(req); err == nil {
				t.Fatalf("expected decode() to reject %s (%s)", tc.name, tc.body)
			}
			_ = mux
		})
	}
}
