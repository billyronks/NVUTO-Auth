package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func assertAPIErrorCode(t *testing.T, err error, wantStatus int, wantCode string) {
	t.Helper()
	var ae apiError
	if !errors.As(err, &ae) {
		t.Fatalf("expected apiError(%d, %q), got %v", wantStatus, wantCode, err)
	}
	if ae.status != wantStatus || ae.code != wantCode {
		t.Fatalf("got apiError(%d, %q), want (%d, %q)", ae.status, ae.code, wantStatus, wantCode)
	}
}

func TestConsumerContractOptionalFieldsLimitsAndErrorCodes(t *testing.T) {
	// 1. Omitted optional `name` on register and invitations succeeds in decode().
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", strings.NewReader(`{"tenant":"workspace","email":"alice@example.test","password":"a-valid-15-char-passphrase"}`))
	req.Pattern = "POST /api/v1/auth/register"
	if q, err := decode(req); err != nil || q.Name != "" {
		t.Fatalf("register without optional name failed: %v", err)
	}

	// 2. Multibyte Unicode `name` up to 120 runes (e.g. 100 CJK runes = 300 UTF-8 bytes) succeeds.
	cjk100 := strings.Repeat("語", 100)
	body, _ := json.Marshal(map[string]string{
		"tenant":   "workspace",
		"email":    "alice@example.test",
		"password": "a-valid-15-char-passphrase",
		"name":     cjk100,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(body))
	req.Pattern = "POST /api/v1/auth/register"
	if q, err := decode(req); err != nil || q.Name != cjk100 {
		t.Fatalf("100-rune multibyte name (300 UTF-8 bytes) rejected: %v", err)
	}

	// 3. Oversized `name` (>120 runes, including >256 ASCII bytes) preserves `name_too_long`.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", strings.NewReader(`{"tenant":"workspace","email":"alice@example.test","password":"a-valid-15-char-passphrase","name":"`+strings.Repeat("x", 260)+`"}`))
	req.Pattern = "POST /api/v1/auth/register"
	_, err := decode(req)
	assertAPIErrorCode(t, err, 400, "name_too_long")

	// 4. Oversized `password` (>256 bytes) on register/reset/change preserves `password_policy`.
	for _, tc := range []struct {
		pattern string
		field   string
		extra   string
	}{
		{"POST /api/v1/auth/register", "password", `"tenant":"workspace","email":"alice@example.test",`},
		{"POST /api/v1/auth/reset-password", "new_password", `"token":"` + strings.Repeat("t", 43) + `",`},
		{"POST /api/v1/auth/change-password", "new_password", `"proof":"` + strings.Repeat("p", 43) + `",`},
		{"POST /api/v1/auth/invitations/accept", "new_password", `"token":"` + strings.Repeat("i", 43) + `",`},
	} {
		raw := `{` + tc.extra + `"` + tc.field + `":"` + strings.Repeat("p", 300) + `"}`
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(raw))
		r.Pattern = tc.pattern
		_, decErr := decode(r)
		assertAPIErrorCode(t, decErr, 400, "password_policy")
	}

	// 5. Omitted optional MFA fields on `step-up` and `mfa/verify` succeed in decode().
	rStep := httptest.NewRequest(http.MethodPost, "/api/v1/auth/step-up", strings.NewReader(`{"password":"wrong-short"}`))
	rStep.Pattern = "POST /api/v1/auth/step-up"
	if _, err := decode(rStep); err != nil {
		t.Fatalf("step-up without optional code/recovery_code failed decode: %v", err)
	}
	rMFA := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", strings.NewReader(`{"token":"`+strings.Repeat("c", 43)+`","code":"123456"}`))
	rMFA.Pattern = "POST /api/v1/auth/mfa/verify"
	if _, err := decode(rMFA); err != nil {
		t.Fatalf("mfa/verify with omitted recovery_code failed decode: %v", err)
	}

	// 6. 16 KiB MaxBytesReader request limit rejects >16 KiB JSON payloads with 400 invalid_request.
	oversized := `{"tenant":"workspace","email":"a@b.test","password":"` + strings.Repeat("a", 17*1024) + `"}`
	w := httptest.NewRecorder()
	rBig := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(oversized))
	rBig.Pattern = "POST /api/v1/auth/login"
	rBig.Body = http.MaxBytesReader(w, rBig.Body, 16*1024)
	_, err = decode(rBig)
	assertAPIErrorCode(t, err, 400, "invalid_request")
}
