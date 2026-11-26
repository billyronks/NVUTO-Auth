# NVUTO-CONTRACT-06: Executable OPA/Rego Policy-as-Code & Compliance-as-Code Contract
# Enforces: Zero-Trust, MFA, RBAC/ABAC, Zero-Trust Data Isolation, Policy-as-Code,
#           Compliance-as-Code, Immutable Audit Trail, ADR-004 & ADR-010.
package nvuto.guardrails

default allow_auth_request = false
default allow_ai_tool_call = false
default allow_deployment = false

# 1. Zero-Trust + 27-Claim Ambiguity Guard + MFA Step-Up
allow_auth_request if {
    input.token.strato_token_class == "access"
    input.token.ambiguous_claims_count == 0
    input.token.tenant_id == input.resource.tenant_id
    input.token.exp > input.db_clock_unix
    mfa_satisfied(input)
}

mfa_satisfied(req) if {
    not req.action.privileged
}

mfa_satisfied(req) if {
    req.action.privileged
    req.session.mfa_verified == true
    req.session.step_up_age_seconds <= 300
    req.session.aal >= 2
}

# 2. Zero-Trust Data Isolation + RBAC/ABAC Gating for AI Tool Calls
allow_ai_tool_call if {
    input.ai.read_only == true
    input.ai.pii_redacted == true
    input.ai.zero_data_retention == true
    input.ai.tenant_opt_in == true
    input.ai.model_pinned == true
    input.principal.tenant_id == input.target.tenant_id
    not input.action.is_auth_or_token_signing
}

# 3. Compliance-as-Code Deployment Gate (ADR-004, ADR-010, CIS, WORM Audit)
deny_deployment[msg] if {
    input.hydra.enabled == true
    not startswith(input.hydra.dsn, "postgres://")
    not startswith(input.hydra.dsn, "postgresql://")
    msg := "ADR-004 VIOLATION: Ory Hydra OSS must use supported PostgreSQL 18 only (never YugabyteDB OSS)"
}

deny_deployment[msg] if {
    input.ci.creates_github_actions == true
    msg := "ADR-010 VIOLATION: New GitHub Actions workflows are prohibited; use local/Jenkins runners"
}

deny_deployment[msg] if {
    input.container.run_as_user != 65532
    msg := "CIS VIOLATION: NVUTO-Auth container must run as non-root UID 65532"
}

deny_deployment[msg] if {
    input.audit.worm_immutable_enabled != true
    msg := "IMMUTABLE AUDIT VIOLATION: Append-only WORM audit trail must be enabled"
}

deny_deployment[msg] if {
    input.privacy.subject_id_recyclable == true
    msg := "ZERO-TRUST DATA ISOLATION VIOLATION: Erased subject_id tombstones must never be recycled"
}

allow_deployment if {
    count(deny_deployment) == 0
}
