package domain

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestDomainValueObjectsAndImmutableSubjectRegistry(t *testing.T) {
	v4 := uuid.New().String()
	v7, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	sub4, err := ParseSubjectID(v4)
	if err != nil || sub4.String() != v4 {
		t.Fatalf("expected valid UUIDv4 subject_id, got %v", err)
	}
	sub7, err := ParseSubjectID(v7.String())
	if err != nil || sub7.String() != v7.String() {
		t.Fatalf("expected valid UUIDv7 subject_id, got %v", err)
	}
	if _, err := ParseSubjectID(uuid.Nil.String()); err == nil {
		t.Fatal("nil UUID must be rejected")
	}

	email, err := ParseNormalizedEmail("  Alice.Owner@Example.TEST ")
	if err != nil || email.String() != "alice.owner@example.test" {
		t.Fatalf("expected lowercase normalized email, got %q (%v)", email.String(), err)
	}
	for _, badEmail := range []string{"", "Display <alice@example.test>", "plainaddress", "a@b\x00.com"} {
		if _, err := ParseNormalizedEmail(badEmail); err == nil {
			t.Fatalf("expected malformed email %q to fail closed", badEmail)
		}
	}

	tenantA, _ := ParseTenantID(uuid.New().String())
	tenantB, _ := ParseTenantID(uuid.New().String())
	reg := NewSubjectRegistry()
	if err := reg.Allocate(sub4, tenantA); err != nil {
		t.Fatal(err)
	}
	// Even after erasure/retirement, recycling the same SubjectID in the same or another tenant MUST fail closed.
	if err := reg.Allocate(sub4, tenantA); err != ErrSubjectIDRecycled {
		t.Fatalf("expected ErrSubjectIDRecycled on intra-tenant reuse, got %v", err)
	}
	if err := reg.Allocate(sub4, tenantB); err != ErrSubjectIDRecycled {
		t.Fatalf("expected ErrSubjectIDRecycled on cross-tenant reuse, got %v", err)
	}
}

func TestPropertyNoAggregateTransitionCrossesTenantBoundary(t *testing.T) {
	for i := 0; i < 64; i++ {
		tA, _ := ParseTenantID(uuid.New().String())
		tB, _ := ParseTenantID(uuid.New().String())
		slugA, _ := ParseTenantSlug("tenant-a")
		email, _ := ParseNormalizedEmail("shared@example.test")
		ownerID, _ := ParseSubjectID(uuid.New().String())
		memberID, _ := ParseSubjectID(uuid.New().String())
		sessID, _ := ParseSessionFamilyID(uuid.New().String())

		tenantA := Tenant{ID: tA, Slug: slugA, Active: true}
		ownerA := User{ID: ownerID, TenantID: tA, Email: email, Role: "owner", Version: 1, Active: true, Verified: true}
		// Identical email in Tenant B must remain strictly isolated and never link or permit admin mutation from Tenant A.
		memberB := User{ID: memberID, TenantID: tB, Email: email, Role: "member", Version: 1, Active: true, Verified: true}

		if _, err := IssueSessionFamily(tenantA, memberB, sessID); err != ErrCrossTenantViolation {
			t.Fatalf("iter %d: cross-tenant session issuance must fail with ErrCrossTenantViolation, got %v", i, err)
		}
		sessA, err := IssueSessionFamily(tenantA, ownerA, sessID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := IssueStepUpGrant(memberB, sessA); err != ErrCrossTenantViolation {
			t.Fatalf("iter %d: cross-tenant step-up grant must fail with ErrCrossTenantViolation, got %v", i, err)
		}
		grantA, err := IssueStepUpGrant(ownerA, sessA)
		if err != nil {
			t.Fatal(err)
		}
		if err := AuthorizeTenantAdminMutation(ownerA, memberB, &grantA, sessA); err != ErrCrossTenantViolation {
			t.Fatalf("iter %d: cross-tenant admin mutation must fail with ErrCrossTenantViolation, got %v", i, err)
		}
	}
}

func TestUbiquitousLanguageGlossaryMatchesOpenAPIAndSchemaSQL(t *testing.T) {
	root := filepath.Join("..", "..")
	rawGlossary, err := os.ReadFile(filepath.Join(root, "docs", "domain", "glossary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var glossary struct {
		BoundedContexts []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"bounded_contexts"`
		Terms []struct {
			Term          string   `json:"term"`
			Context       string   `json:"context"`
			OpenAPISchema string   `json:"openapi_schema"`
			SQLTables     []string `json:"sql_tables"`
			SQLColumns    []string `json:"sql_columns"`
		} `json:"terms"`
	}
	if err := json.Unmarshal(rawGlossary, &glossary); err != nil {
		t.Fatal(err)
	}
	if len(glossary.BoundedContexts) < 5 || len(glossary.Terms) < 9 {
		t.Fatalf("incomplete glossary: %d contexts, %d terms", len(glossary.BoundedContexts), len(glossary.Terms))
	}

	rawOpenAPI, err := os.ReadFile(filepath.Join(root, "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	var openapi struct {
		Components struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(rawOpenAPI, &openapi); err != nil {
		t.Fatal(err)
	}

	rawSQL, err := os.ReadFile(filepath.Join(root, "internal", "service", "schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	sqlText := string(rawSQL)

	for _, term := range glossary.Terms {
		if term.OpenAPISchema != "" {
			if _, ok := openapi.Components.Schemas[term.OpenAPISchema]; !ok {
				t.Fatalf("glossary term %q references missing OpenAPI schema %q", term.Term, term.OpenAPISchema)
			}
		}
		for _, tbl := range term.SQLTables {
			if !strings.Contains(sqlText, "CREATE TABLE IF NOT EXISTS "+tbl) {
				t.Fatalf("glossary term %q references missing SQL table %q", term.Term, tbl)
			}
		}
		for _, col := range term.SQLColumns {
			if !strings.Contains(sqlText, col) {
				t.Fatalf("glossary term %q references missing SQL column %q", term.Term, col)
			}
		}
	}
}

