package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestResourceServerPreserves503AndFailsClosed(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	var upstreamMode string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch upstreamMode {
		case "503":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"service_unavailable"}`))
		case "429":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
		case "401":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_credentials"}`))
		case "redirect":
			w.Header().Set("Location", "https://attacker.example/me")
			w.WriteHeader(http.StatusFound)
		case "wrong-tenant":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"id":"22222222-2222-2222-2222-222222222222","tenant_id":"99999999-9999-9999-9999-999999999999"}}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"id":"22222222-2222-2222-2222-222222222222","tenant_id":"` + tenant + `"}}`))
		}
	}))
	defer upstream.Close()

	handler, err := newResourceHandler(upstream.URL, tenant, &http.Client{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		mode   string
		auth   string
		wantSC int
	}{
		{"ok", "", http.StatusUnauthorized},
		{"503", "Bearer " + strings.Repeat("a", 43), http.StatusServiceUnavailable},
		{"429", "Bearer " + strings.Repeat("a", 43), http.StatusServiceUnavailable},
		{"redirect", "Bearer " + strings.Repeat("a", 43), http.StatusServiceUnavailable},
		{"401", "Bearer " + strings.Repeat("a", 43), http.StatusUnauthorized},
		{"wrong-tenant", "Bearer " + strings.Repeat("a", 43), http.StatusForbidden},
		{"ok", "Bearer " + strings.Repeat("a", 43), http.StatusOK},
	}

	for _, tc := range cases {
		upstreamMode = tc.mode
		req := httptest.NewRequest(http.MethodGet, "/resource", nil)
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.wantSC {
			t.Fatalf("mode=%s auth=%q: got %d, want %d", tc.mode, tc.auth, rec.Code, tc.wantSC)
		}
	}
}
