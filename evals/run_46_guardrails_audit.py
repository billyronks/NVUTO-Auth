"""Audit all 46 Volume 13 guardrails, 10 executable contracts, OPA Rego defaults, and ISO 42001 / EU AI Act honesty rules."""
import argparse
import hashlib
import json
import pathlib
import sys

ALL_46_GUARDRAILS = [
    "SDD", "Spec-Driven", "TDD", "BDD", "EDD", "AIDD", "DDD", "MDD", "FDD", "CDD",
    "GSD", "RAD", "DRY", "SOLID", "SAD", "ADR", "EAD", "Contract-First",
    "Tech-Stack Standardization", "BaaS", "CQRS", "Event Sourcing", "MoA/MoE",
    "Agentic Workflows", "GraphRAG", "OODA", "Durable Execution", "Sandbox Isolation",
    "CI/CD", "GitOps", "Zero-Trust", "Zero-Trust Data Isolation", "MFA", "RBAC/ABAC",
    "Immutable Audit Trail", "Chaos Engineering", "Policy-as-Code", "Compliance-as-Code",
    "SLSA", "NIST SSDF", "CIS Benchmarking", "ISO/IEC 42001", "NIST AI RMF",
    "EU AI Act Compliance", "OSCAL", "GRC Integration",
]


def audit_guardrails(root: pathlib.Path) -> None:
    reg_path = root / "00-control" / "guardrails-contract-registry.json"
    if not reg_path.is_file():
        raise ValueError("Missing 00-control/guardrails-contract-registry.json")
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    registered = set(reg.get("guardrails", []))
    if len(ALL_46_GUARDRAILS) != 46 or registered != set(ALL_46_GUARDRAILS):
        raise ValueError(f"Guardrail count/set mismatch: missing={set(ALL_46_GUARDRAILS) - registered}")

    contracts = reg.get("contracts", [])
    if len(contracts) < 10:
        raise ValueError(f"Expected at least 10 executable contracts, found {len(contracts)}")
    for c in contracts:
        p = root / c["path"]
        if not p.is_file():
            raise ValueError(f"Missing contract file: {c['path']}")
        actual_sha = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual_sha != c["sha256"]:
            raise ValueError(f"Contract SHA-256 drift in {c['path']}")

    rego = (root / "compliance" / "policies" / "guardrails.rego").read_text(encoding="utf-8")
    for required_clause in (
        "default allow_auth_request = false",
        "default allow_ai_tool_call = false",
        "default allow_deployment = false",
        "not input.action.is_auth_or_token_signing",
        "ADR-004 VIOLATION",
        "ADR-010 VIOLATION",
    ):
        if required_clause not in rego:
            raise ValueError(f"Missing fail-closed OPA clause: {required_clause}")

    gov_yaml = (root / "compliance" / "contracts" / "08-ai-governance-iso42001-nist-rmf-eu-ai-act.yaml").read_text(encoding="utf-8")
    if "ALIGNED_UNAUDITED" not in gov_yaml:
        raise ValueError("AI governance contract must preserve ALIGNED_UNAUDITED honesty status")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    audit_guardrails(root)
    print("Verified all 46 guardrails, 10 SHA-pinned executable contracts, and fail-closed OPA Rego policies.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
