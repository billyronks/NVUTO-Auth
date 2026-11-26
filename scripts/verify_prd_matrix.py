"""Strict verifier for Volume 01 PRD acceptance matrix, Gates G0-G7 checklist, and standalone /api/v1/auth/* negative-scope guards."""
import argparse
import json
import pathlib
import re
import sys

ALLOWED_REPOS = {
    "NVUTO-Auth",
    "StratoID",
    "Nvuto-Platform_Services",
    "brivas-verify",
    "atlas-design-system",
}
ALLOWED_TRACKS = {"Standalone-MIT", "Track-A", "Track-B", "Dual-Mode"}
ALLOWED_MOSCOW = {"Must", "Should", "Could", "Wont-v0.1.0-Standalone"}
ALLOWED_STATES = {
    "VERIFIED_IMPLEMENTED",
    "VERIFIED_TESTED",
    "PARTIAL",
    "PROPOSED",
    "PLANNED",
    "BLOCKED_EXTERNAL",
    "NOT_RUN",
}
FORBIDDEN_CLAIMS = {"GA_READY", "GA_CERTIFIED", "OIDF_CERTIFIED", "PENTEST_PASSED", "SOC2_CERTIFIED"}

BASELINE_STANDALONE_OPERATIONS = {
    ("POST", "/api/v1/auth/register"),
    ("POST", "/api/v1/auth/verify-email"),
    ("POST", "/api/v1/auth/resend-verification"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/mfa/verify"),
    ("POST", "/api/v1/auth/refresh"),
    ("GET", "/api/v1/auth/me"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/auth/forgot-password"),
    ("POST", "/api/v1/auth/reset-password"),
    ("POST", "/api/v1/auth/step-up"),
    ("POST", "/api/v1/auth/change-password"),
    ("POST", "/api/v1/auth/mfa/setup"),
    ("POST", "/api/v1/auth/mfa/confirm"),
    ("POST", "/api/v1/auth/mfa/disable"),
    ("GET", "/api/v1/auth/sessions"),
    ("DELETE", "/api/v1/auth/sessions/{id}"),
    ("POST", "/api/v1/auth/sessions/revoke-others"),
    ("POST", "/api/v1/auth/invitations"),
    ("POST", "/api/v1/auth/invitations/{id}/resend"),
    ("DELETE", "/api/v1/auth/invitations/{id}"),
    ("POST", "/api/v1/auth/invitations/accept"),
    ("POST", "/api/v1/auth/admin/mfa-reset"),
    ("POST", "/api/v1/auth/admin/user-state"),
}


def load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_yaml_document(path: pathlib.Path) -> dict:
    """Parse canonical YAML 1.2 PRD matrix using stdlib (with flow-JSON items) so zero external pip deps are required."""
    text = path.read_text(encoding="utf-8")
    doc = {"requirements": []}
    in_reqs = False
    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "requirements:":
            in_reqs = True
            continue
        if in_reqs and stripped.startswith("- "):
            payload = stripped[2:].strip()
            try:
                item = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid YAML flow mapping: {exc}") from exc
            doc["requirements"].append(item)
            continue
        in_reqs = False
        if ":" in stripped:
            key, val = stripped.split(":", 1)
            val = val.strip()
            if val.startswith('"') and val.endswith('"'):
                val = json.loads(val)
            doc[key.strip()] = val
    return doc


def collect_repo_test_symbols(root: pathlib.Path) -> set[str]:
    symbols = set()
    for go_test in root.rglob("*_test.go"):
        if ".cache" in go_test.parts or ".local" in go_test.parts:
            continue
        for fn in re.findall(r"func\s+(Test[A-Za-z0-9_]+)\s*\(", go_test.read_text(encoding="utf-8")):
            symbols.add(fn)
    for py_test in (root / "scripts").glob("test_*.py"):
        for fn in re.findall(r"def\s+(test_[A-Za-z0-9_]+)\s*\(", py_test.read_text(encoding="utf-8")):
            symbols.add(fn)
    return symbols


def validate_prd_matrix(matrix: dict, root: pathlib.Path) -> None:
    for meta_key in ("schema_version", "volume", "baseline_sha"):
        if not matrix.get(meta_key):
            raise ValueError(f"missing top-level matrix key: {meta_key}")
    reqs = matrix.get("requirements", [])
    if len(reqs) != 144:
        raise ValueError(f"expected exactly 144 NVA-V01-* requirements, found {len(reqs)}")

    seen_ids = set()
    test_symbols = collect_repo_test_symbols(root)
    expected_prefixes = {"STR", "PER", "CRD", "MFA", "SES", "TRKA", "TEN", "FED", "DIF", "UX", "MIG", "REL"}
    found_prefixes = set()

    for req in reqs:
        rid = req.get("id", "")
        if not re.match(r"^NVA-V01-[A-Z]+-\d{2}$", rid):
            raise ValueError(f"invalid requirement ID: {rid!r}")
        if rid in seen_ids:
            raise ValueError(f"duplicate requirement ID: {rid}")
        seen_ids.add(rid)
        found_prefixes.add(rid.split("-")[2])

        repo = req.get("owning_repository", "")
        if repo not in ALLOWED_REPOS:
            raise ValueError(f"{rid}: invalid owning_repository {repo!r}")
        track = req.get("track", "")
        if track not in ALLOWED_TRACKS:
            raise ValueError(f"{rid}: invalid track {track!r}")
        moscow = req.get("moscow", "")
        if moscow not in ALLOWED_MOSCOW:
            raise ValueError(f"{rid}: invalid moscow tag {moscow!r}")
        state = req.get("evidence_state", "")
        if state in FORBIDDEN_CLAIMS or state not in ALLOWED_STATES:
            raise ValueError(f"{rid}: forbidden or invalid evidence_state {state!r}")
        test_id = req.get("automated_test_id", "")
        if not test_id:
            raise ValueError(f"{rid}: missing automated_test_id")
        if repo == "NVUTO-Auth" and state in {"VERIFIED_IMPLEMENTED", "VERIFIED_TESTED"}:
            if ":" in test_id:
                _, sym = test_id.split(":", 1)
                if sym not in test_symbols:
                    raise ValueError(f"{rid}: local test symbol {sym!r} not found in repository")

    if found_prefixes != expected_prefixes:
        raise ValueError(f"missing requirement category prefixes: {expected_prefixes ^ found_prefixes}")


def validate_standalone_contract_guard(contract: dict, root: pathlib.Path) -> None:
    paths = contract.get("paths", {})
    actual_ops = {
        (method.upper(), path)
        for path, ops in paths.items()
        if path.startswith("/api/v1/auth/")
        for method in ops
    }
    if not BASELINE_STANDALONE_OPERATIONS.issubset(actual_ops):
        missing = BASELINE_STANDALONE_OPERATIONS - actual_ops
        raise ValueError(f"breaking standalone /api/v1/auth/* route removal detected: {sorted(missing)}")

    schemes = contract.get("components", {}).get("securitySchemes", {})
    bearer = schemes.get("bearerAuth", {})
    if bearer.get("type") != "http" or bearer.get("scheme") != "bearer":
        raise ValueError("standalone bearerAuth security scheme altered")
    for name, scheme in schemes.items():
        if scheme.get("type") == "apiKey" and scheme.get("in") == "cookie":
            raise ValueError(f"forbidden ambient cookie auth introduced on standalone contract: {name}")

    gomod = (root / "go.mod").read_text(encoding="utf-8").lower()
    for forbidden_dep in ("ory/hydra", "authzed/spicedb", "yugabyte"):
        if forbidden_dep in gomod:
            raise ValueError(f"standalone MIT go.mod contaminated with enterprise/forbidden dependency: {forbidden_dep}")

    for compose_name in ("compose.yaml", "compose.production.yaml"):
        compose_txt = (root / compose_name).read_text(encoding="utf-8").lower()
        if "yugabyte" in compose_txt or "ysql" in compose_txt:
            raise ValueError(f"ADR-004 violation in {compose_name}: YugabyteDB detected")

    workflows_dir = root / ".github" / "workflows"
    if workflows_dir.is_dir():
        wf_files = {p.name for p in workflows_dir.iterdir() if p.is_file()}
        if wf_files - {"ci.yml"}:
            raise ValueError(f"ADR-010 violation: unauthorized GitHub Actions workflows {sorted(wf_files - {'ci.yml'})}")


def validate_gates_checklist(root: pathlib.Path) -> None:
    checklist = (root / "docs" / "acceptance" / "gates-g0-g7-checklist.md").read_text(encoding="utf-8")
    if "StratoID/docs/finalization/GA_EVIDENCE.md" not in checklist:
        raise ValueError("Gates checklist must link to StratoID/docs/finalization/GA_EVIDENCE.md")
    if "NO-GO" not in checklist:
        raise ValueError("Gates checklist must preserve honest NO-GO overall verdict until external gates pass")
    for gate in ("G0", "G1", "G2", "G3", "G4", "G5", "G6", "G7"):
        if f"| `{gate}` |" not in checklist:
            raise ValueError(f"Gates checklist missing gate {gate}")
    for blk in ("BLK-001", "BLK-002", "BLK-003", "BLK-004"):
        if blk not in checklist:
            raise ValueError(f"Gates checklist missing known blocker {blk}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--strict", action="store_true", help="Run all strict PRD, Gate, and standalone contract guards")
    parser.parse_args(argv)

    root = pathlib.Path(__file__).resolve().parents[1]
    matrix_path = root / "docs" / "acceptance" / "prd-acceptance-matrix.yaml"
    if not matrix_path.is_file():
        raise SystemExit(f"Missing PRD acceptance matrix: {matrix_path}")

    matrix = load_yaml_document(matrix_path)
    validate_prd_matrix(matrix, root)
    contract = load_json(root / "openapi.json")
    validate_standalone_contract_guard(contract, root)
    validate_gates_checklist(root)
    print("Verified 144 NVA-V01-* PRD requirements, Gates G0-G7 checklist, and standalone /api/v1/auth/* negative-scope guards.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

