package nvutomcp

import "testing"

type stubProvider struct {
	leak string
}

func (p stubProvider) HealthStatus() string        { return "alive" }
func (p stubProvider) ReadyStatus() (bool, string) { return true, "ready" }
func (p stubProvider) OpenAPIOperationCount() int  { return 24 }
func (p stubProvider) RedactedAuditTail(tenant string, limit int) ([]AuditRecord, error) {
	ev := "session_issued"
	if p.leak != "" {
		ev = p.leak
	}
	return []AuditRecord{{ID: 1, TenantID: tenant, Event: ev}}, nil
}

func TestReadOnlyMCPBlocksMutationsCrossTenantAndSecretLeaks(t *testing.T) {
	srv := NewServer(stubProvider{})
	res := srv.Handle(MCPRequest{JSONRPC: "2.0", ID: 1, Method: "tools/call", Params: map[string]any{"name": "nvuto_health"}})
	if res.Error != "" {
		t.Fatalf("unexpected health error: %s", res.Error)
	}

	// Mutating or secret-reading tool call must fail closed.
	resMut := srv.Handle(MCPRequest{JSONRPC: "2.0", ID: 2, Method: "tools/call", Params: map[string]any{"name": "admin_delete_user"}})
	if resMut.Error == "" {
		t.Fatal("mutating MCP tool call accepted")
	}

	// Missing tenant_id on audit tail must fail closed (no cross-tenant global dump).
	resNoTenant := srv.Handle(MCPRequest{JSONRPC: "2.0", ID: 3, Method: "tools/call", Params: map[string]any{"name": "nvuto_redacted_audit_tail"}})
	if resNoTenant.Error == "" {
		t.Fatal("unscoped cross-tenant audit tail accepted")
	}

	// Redaction guard: if upstream accidentally includes an email or otpauth URI, MCP refuses to serialize it.
	leaky := NewServer(stubProvider{leak: "user@example.test"})
	resLeak := leaky.Handle(MCPRequest{JSONRPC: "2.0", ID: 4, Method: "tools/call", Params: map[string]any{"name": "nvuto_redacted_audit_tail", "tenant_id": "t-1"}})
	if resLeak.Error != "redaction_guard_blocked_sensitive_output" {
		t.Fatalf("expected redaction guard to block PII/secret output, got %+v", resLeak)
	}
}
