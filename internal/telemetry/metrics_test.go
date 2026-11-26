package telemetry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLowCardinalityMetricsBlockPIILabelsAndMatchAlertRunbooks(t *testing.T) {
	reg := NewRegistry()
	if err := reg.IncCounter("auth_login_total", map[string]string{"outcome": "ok", "plane": "standalone"}); err != nil {
		t.Fatal(err)
	}
	if reg.Value("auth_login_total{outcome=ok,plane=standalone}") != 1 {
		t.Fatal("counter increment missing")
	}

	// High-cardinality / PII labels (user_id, email, ip, session_id) MUST fail closed.
	for _, bannedKey := range []string{"user_id", "email", "ip", "session_id", "tenant_id"} {
		if err := reg.IncCounter("auth_login_total", map[string]string{bannedKey: "val"}); err != ErrHighCardinalityOrPIILabel {
			t.Fatalf("banned high-cardinality label %q accepted", bannedKey)
		}
	}
	if err := reg.IncCounter("auth_login_total", map[string]string{"outcome": "alice@example.test"}); err != ErrHighCardinalityOrPIILabel {
		t.Fatal("email value inside allowed label key accepted")
	}

	alertsRaw, err := os.ReadFile(filepath.Join("..", "..", "ops", "prometheus", "alerts.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(alertsRaw), "ops/runbooks/RB-01-RefreshReuseAndDBOutage.md") {
		t.Fatal("alerts.yaml must map 1:1 to ops/runbooks/RB-01-RefreshReuseAndDBOutage.md")
	}
}
