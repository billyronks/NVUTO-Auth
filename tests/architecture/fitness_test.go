package architecture

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..")
}

func TestUnidirectionalPackageDependencies(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()

	forbiddenGlobal := []string{
		"stratoid",
		"ory/hydra",
		"authzed/spicedb",
		"yugabyte",
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".cache" || name == ".local" || name == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		parsed, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", relSlash, err)
		}
		for _, imp := range parsed.Imports {
			pkg := strings.Trim(imp.Path.Value, `"`)
			lower := strings.ToLower(pkg)
			for _, banned := range forbiddenGlobal {
				if strings.Contains(lower, banned) {
					t.Fatalf("ADR-001/004 violation in %s: forbidden import %q", relSlash, pkg)
				}
			}
			if strings.HasPrefix(relSlash, "internal/domain/") && !strings.HasSuffix(relSlash, "_test.go") {
				if pkg == "net/http" || strings.Contains(pkg, "internal/service") || strings.Contains(pkg, "jackc/pgx") {
					t.Fatalf("DDD boundary violation in %s: domain layer must not import %q", relSlash, pkg)
				}
			}
			if strings.HasPrefix(relSlash, "internal/config/") && !strings.HasSuffix(relSlash, "_test.go") {
				if strings.Contains(pkg, "internal/service") || strings.Contains(pkg, "jackc/pgx") {
					t.Fatalf("layering violation in %s: config layer must not import %q", relSlash, pkg)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProductionNetworkAndLeastPrivilegeBoundaries(t *testing.T) {
	root := repoRoot(t)
	prodBytes, err := os.ReadFile(filepath.Join(root, "compose.production.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	prod := string(prodBytes)
	if !strings.Contains(prod, "ports: !override []") {
		t.Fatal("C4 network boundary violation: compose.production.yaml must clear auth published ports")
	}
	for _, bannedPort := range []string{"4445:", ":4445", "5432:5432", "5433:"} {
		if strings.Contains(prod, bannedPort) {
			t.Fatalf("C4 network boundary violation: forbidden admin/database port %q exposed in compose.production.yaml", bannedPort)
		}
	}

	regBytes, err := os.ReadFile(filepath.Join(root, "docs", "architecture", "adr-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		ADRs []struct {
			ID             string   `json:"id"`
			EnforcingRules []string `json:"enforcing_rules"`
		} `json:"adrs"`
	}
	if err := json.Unmarshal(regBytes, &reg); err != nil {
		t.Fatal(err)
	}
	if len(reg.ADRs) < 11 {
		t.Fatalf("expected ADR-001..010 + ADR-DI-001 in registry, got %d entries", len(reg.ADRs))
	}
}
