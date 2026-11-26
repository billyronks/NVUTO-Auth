package service

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestMigrationsAlignWithEmbeddedSchemaAndFailClosedOnRollback(t *testing.T) {
	root := filepath.Join("..", "..")
	mig0001, err := os.ReadFile(filepath.Join(root, "migrations", "0001_init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	tableRe := regexp.MustCompile(`CREATE TABLE IF NOT EXISTS ([a-z_]+)`)
	embeddedTables := tableRe.FindAllStringSubmatch(Schema, -1)
	migTables := tableRe.FindAllStringSubmatch(string(mig0001), -1)
	if len(embeddedTables) != 10 || len(migTables) != 10 {
		t.Fatalf("expected 10 auth_* tables in both schema.sql and 0001_init.sql, got %d and %d", len(embeddedTables), len(migTables))
	}
	for i := range embeddedTables {
		if embeddedTables[i][1] != migTables[i][1] {
			t.Fatalf("table order mismatch at %d: %s vs %s", i, embeddedTables[i][1], migTables[i][1])
		}
	}
	for _, checkExpr := range []string{
		"CHECK(email=lower(email))",
		"CHECK(char_length(name)<=120)",
		"auth_single_owner",
	} {
		if !strings.Contains(string(mig0001), checkExpr) {
			t.Fatalf("0001_init.sql missing constraint/index %q", checkExpr)
		}
	}

	down, err := os.ReadFile(filepath.Join(root, "migrations", "0001_init.down.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(down), "nvuto.allow_destructive_rollback") {
		t.Fatal("rollback script must enforce explicit fail-closed confirmation guard")
	}

	mig0002, err := os.ReadFile(filepath.Join(root, "migrations", "0002_hotpath_indexes.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mig0002), "CREATE INDEX CONCURRENTLY") {
		t.Fatal("0002_hotpath_indexes.sql must use non-blocking CREATE INDEX CONCURRENTLY")
	}
}

func TestCONTRA005SingleActiveSessionQueryInAdminChange(t *testing.T) {
	src, err := os.ReadFile("sessions.go")
	if err != nil {
		t.Fatal(err)
	}
	count := strings.Count(string(src), "SELECT EXISTS(SELECT 1 FROM auth_sessions")
	if count != 1 {
		t.Fatalf("CONTRA-005 regression: expected exactly 1 canonical activeSession query in sessions.go, found %d", count)
	}
}
