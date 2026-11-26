package nvutoauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSDKClient503PreservationAndRFC9700Guards(t *testing.T) {
	status := http.StatusServiceUnavailable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"data":{"id":"u1","email":"a@example.test"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"error":"service_unavailable"}`))
	}))
	defer srv.Close()

	cli, err := NewClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	err = cli.DoJSON(context.Background(), http.MethodGet, "/api/v1/auth/me", strings.Repeat("t", 43), nil, &out)
	var apiErr APIError
	if !errors.As(err, &apiErr) || !apiErr.IsUnavailable() || apiErr.Status != 503 {
		t.Fatalf("expected 503 APIError, got %v", err)
	}
	status = http.StatusOK
	if err := cli.DoJSON(context.Background(), http.MethodGet, "/api/v1/auth/me", strings.Repeat("t", 43), nil, &out); err != nil {
		t.Fatal(err)
	}

	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := strings.Repeat("s", 24)
	nonce := strings.Repeat("n", 24)

	if err := ValidateOIDCAuthRequest("code", "authorization_code", "S256", verifier, challenge, state, state, nonce, nonce); err != nil {
		t.Fatalf("valid PKCE S256 rejected: %v", err)
	}
	// Implicit, ROPC, PKCE plain, and state mismatch must all fail closed.
	if err := ValidateOIDCAuthRequest("token", "implicit", "S256", verifier, challenge, state, state, nonce, nonce); err == nil {
		t.Fatal("Implicit flow accepted")
	}
	if err := ValidateOIDCAuthRequest("code", "password", "S256", verifier, challenge, state, state, nonce, nonce); err == nil {
		t.Fatal("ROPC password grant accepted")
	}
	if err := ValidateOIDCAuthRequest("code", "authorization_code", "plain", verifier, verifier, state, state, nonce, nonce); err == nil {
		t.Fatal("PKCE plain downgrade accepted")
	}
	if err := ValidateOIDCAuthRequest("code", "authorization_code", "S256", verifier, challenge, state, "forged-state-123456", nonce, nonce); err == nil {
		t.Fatal("state mismatch accepted")
	}

	cache := NewJWKSCache(map[string]string{"kid-1": "pub-1"})
	key, err := cache.ResolveKey("kid-2", func() (map[string]string, error) {
		return map[string]string{"kid-1": "pub-1", "kid-2": "pub-2"}, nil
	})
	if err != nil || key != "pub-2" {
		t.Fatalf("JWKS rollover failed: key=%q err=%v", key, err)
	}
}
