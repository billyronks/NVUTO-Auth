package nvutomcp

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

type AuditRecord struct {
	ID       int64  `json:"id"`
	TenantID string `json:"tenant_id"`
	Event    string `json:"event"`
}

type DiagnosticProvider interface {
	HealthStatus() string
	ReadyStatus() (bool, string)
	OpenAPIOperationCount() int
	RedactedAuditTail(tenantID string, limit int) ([]AuditRecord, error)
}

type MCPRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
}

type MCPResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   string `json:"error,omitempty"`
}

var secretOrEmailPattern = regexp.MustCompile(`(?i)(password|mfa_secret|refresh_token|access_token|otpauth://|[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})`)

type Server struct {
	provider DiagnosticProvider
}

func NewServer(provider DiagnosticProvider) *Server {
	return &Server{provider: provider}
}

func (s *Server) Handle(req MCPRequest) MCPResponse {
	if req.JSONRPC != "2.0" {
		return MCPResponse{JSONRPC: "2.0", ID: req.ID, Error: "invalid_jsonrpc_version"}
	}
	switch req.Method {
	case "tools/list":
		return MCPResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  []string{"nvuto_health", "nvuto_ready", "nvuto_openapi_summary", "nvuto_redacted_audit_tail"},
		}
	case "tools/call":
		name, _ := req.Params["name"].(string)
		out, err := s.callTool(name, req.Params)
		if err != nil {
			return MCPResponse{JSONRPC: "2.0", ID: req.ID, Error: err.Error()}
		}
		serialized, err := json.Marshal(out)
		if err != nil || secretOrEmailPattern.Match(serialized) {
			return MCPResponse{JSONRPC: "2.0", ID: req.ID, Error: "redaction_guard_blocked_sensitive_output"}
		}
		return MCPResponse{JSONRPC: "2.0", ID: req.ID, Result: out}
	default:
		return MCPResponse{JSONRPC: "2.0", ID: req.ID, Error: "method_not_allowed_readonly_mcp"}
	}
}

func (s *Server) callTool(name string, params map[string]any) (any, error) {
	if strings.HasPrefix(name, "admin_") || strings.Contains(name, "write") || strings.Contains(name, "secret") || strings.Contains(name, "delete") {
		return nil, errors.New("write_or_secret_tool_forbidden")
	}
	switch name {
	case "nvuto_health":
		return map[string]any{"status": s.provider.HealthStatus(), "read_only": true}, nil
	case "nvuto_ready":
		ok, detail := s.provider.ReadyStatus()
		return map[string]any{"ready": ok, "detail": detail}, nil
	case "nvuto_openapi_summary":
		return map[string]any{"standalone_operations": s.provider.OpenAPIOperationCount(), "security": "bearer_opaque_256"}, nil
	case "nvuto_redacted_audit_tail":
		tenantID, _ := params["tenant_id"].(string)
		if tenantID == "" {
			return nil, errors.New("tenant_id_required_for_isolated_audit_tail")
		}
		records, err := s.provider.RedactedAuditTail(tenantID, 10)
		if err != nil {
			return nil, err
		}
		return map[string]any{"tenant_id": tenantID, "events": records}, nil
	default:
		return nil, errors.New("unknown_readonly_tool")
	}
}
