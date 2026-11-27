package analyzer

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryPassesAllVolume34ASTRatchets(t *testing.T) {
	root := filepath.Join("..", "..")
	findings, err := ScanRepository(root)
	if err != nil {
		t.Fatalf("ScanRepository failed: %v", err)
	}
	if len(findings) > 0 {
		var lines []string
		for _, f := range findings {
			lines = append(lines, f.String())
		}
		t.Fatalf("expected 0 Volume 34 AST violations in repository, got %d:\n%s", len(findings), strings.Join(lines, "\n"))
	}
}

func TestAdversarialContra001NolintAndUnclosedBodyRejected(t *testing.T) {
	badSrc := []byte(`package sample

import (
	"net/http"
	"time"
)

//nolint:errcheck
func CheckSession(db interface{ QueryRow(string, ...any) }, httpClient *http.Client, req *http.Request, expires time.Time) bool {
	if time.Now().After(expires) {
		return false
	}
	db.QueryRow("SELECT 1 WHERE expires > $1", time.Now())
	resp, err := httpClient.Do(req)
	_ = resp
	_ = err
	return true
}
`)
	findings, err := InspectSource("internal/service/bad_sample.go", badSrc)
	if err != nil {
		t.Fatalf("InspectSource error: %v", err)
	}
	rules := map[string]int{}
	for _, f := range findings {
		rules[f.Rule]++
	}
	if rules["NVA-V34-CONTRA-001"] < 2 {
		t.Fatalf("expected >=2 NVA-V34-CONTRA-001 findings (After + SQL arg), got %v", findings)
	}
	if rules["NVA-V34-NOLINT"] != 1 {
		t.Fatalf("expected 1 NVA-V34-NOLINT finding, got %v", findings)
	}
	if rules["NVA-V34-HTTP-BODY"] != 1 {
		t.Fatalf("expected 1 NVA-V34-HTTP-BODY finding, got %v", findings)
	}
}
