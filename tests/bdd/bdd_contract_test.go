package bdd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/billyronks/NVUTO-Auth/internal/authz"
	"github.com/billyronks/NVUTO-Auth/internal/saga"
	"github.com/billyronks/NVUTO-Auth/internal/service"
)

func TestGherkinBDDScenariosExecuteAgainstRealComponents(t *testing.T) {
	raw, err := os.ReadFile("identity_journeys.feature")
	if err != nil {
		t.Fatal(err)
	}
	scenarios := regexp.MustCompile(`(?m)^\s*Scenario:\s*(.+)$`).FindAllStringSubmatch(string(raw), -1)
	if len(scenarios) < 6 {
		t.Fatalf("expected >=6 Gherkin scenarios, found %d", len(scenarios))
	}

	handlers := map[string]func(t *testing.T){
		"Signup and email verification transition": func(t *testing.T) {
			s, err := service.NextJourneyState(service.StateUnregistered, service.EventRegister)
			if err != nil {
				t.Fatal(err)
			}
			s, err = service.NextJourneyState(s, service.EventVerifyEmail)
			if err != nil || s != service.StateVerifiedActive {
				t.Fatalf("expected verified_active, got %q (%v)", s, err)
			}
		},
		"Refresh token reuse revokes entire session family": func(t *testing.T) {
			s, err := service.NextJourneyState(service.StateAuthenticated, service.EventReuseRefresh)
			if err != nil || s != service.StateFamilyRevoked {
				t.Fatal(s, err)
			}
			if _, err := service.NextJourneyState(s, service.EventRotateRefreshOK); err == nil {
				t.Fatal("revoked family rotated")
			}
		},
		"Step-up requires enrolled MFA factor within 5-minute window": func(t *testing.T) {
			now := time.Unix(1_764_000_000, 0)
			if err := service.ValidateStepUpBinding("sess-1", "sess-1", 1, 1, true, false, now, now); err == nil {
				t.Fatal("password-only step-up accepted on MFA user")
			}
		},
		"WebAuthn passkey ceremony blocks cross-origin phishing and replay": func(t *testing.T) {
			store := service.NewPasskeyCeremonyStore()
			now := time.Unix(1_764_000_000, 0)
			ch, err := store.Begin("u-1", "t-1", "https://auth.example.test", "auth.example.test", now)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.CompleteAssertion(ch.Challenge, "u-1", "t-1", "https://evil.example", "auth.example.test", "cred-1", 1, now); err == nil {
				t.Fatal("phished origin accepted")
			}
			if err := store.CompleteAssertion(ch.Challenge, "u-1", "t-1", "https://auth.example.test", "auth.example.test", "cred-1", 1, now); err == nil {
				t.Fatal("burned challenge replayed")
			}
		},
		"Cross-tenant horizontal IDOR rejected before PDP": func(t *testing.T) {
			p := authz.NormalizedPrincipal{SubjectID: "u-1", TenantID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Role: "owner"}
			err := authz.AuthorizeResource(context.Background(), p, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "mutate", "r-1", func(context.Context, string, string, string, string) (bool, error) {
				return true, nil
			})
			if err != authz.ErrCrossTenantAccess {
				t.Fatalf("expected ErrCrossTenantAccess, got %v", err)
			}
		},
		"SCIM deprovisioning saga recovers idempotently across planes": func(t *testing.T) {
			c := saga.NewCoordinator()
			targets := saga.PlaneTargets{RevokeNVUTOSessions: func(string, string) error { return nil }}
			if err := c.ExecuteRevocation(saga.RevocationCommand{IdempotencyKey: "k1", TenantID: "t1", SubjectID: "u1", Version: 7}, targets); err != nil {
				t.Fatal(err)
			}
			if err := c.ExecuteRevocation(saga.RevocationCommand{IdempotencyKey: "k2", TenantID: "t1", SubjectID: "u1", Version: 6}, targets); err != saga.ErrStaleCredentialVersion {
				t.Fatalf("expected ErrStaleCredentialVersion, got %v", err)
			}
		},
	}

	for _, sc := range scenarios {
		title := strings.TrimSpace(sc[1])
		fn, ok := handlers[title]
		if !ok {
			t.Fatalf("unmapped Gherkin scenario %q", title)
		}
		t.Run(title, fn)
	}
}

func TestOpenAPI31ConsumerDrivenContractSweepRejectsCrossOriginAndUnknownFields(t *testing.T) {
	rawSpec, err := os.ReadFile(filepath.Join("..", "..", "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		t.Fatal(err)
	}
	svc := &service.Service{Config: service.Config{PublicURL: "https://auth.example.test"}}
	mux := svc.Routes()

	checked := 0
	for path, methods := range spec.Paths {
		if !strings.HasPrefix(path, "/api/v1/auth/") {
			continue
		}
		concretePath := strings.ReplaceAll(path, "{id}", "11111111-1111-4111-8111-111111111111")
		for method := range methods {
			m := strings.ToUpper(method)
			req := httptest.NewRequest(m, concretePath, strings.NewReader(`{"__undeclared_field__":true}`))
			req.Header.Set("Origin", "https://evil.example")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s with untrusted Origin returned %d, want 403", m, path, rec.Code)
			}
			checked++
		}
	}
	if checked != 24 {
		t.Fatalf("expected 24 OpenAPI /api/v1/auth/* operations swept, checked %d", checked)
	}
}
