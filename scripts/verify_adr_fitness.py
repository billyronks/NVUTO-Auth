"""Architectural fitness verifier enforcing ADR-001..010, ADR-DI-001, C4 network isolation, and PostgreSQL 18 Hydra law."""
import json
import pathlib
import sys


def check_adr004_manifests(manifest_texts: dict[str, str]) -> None:
    for name, content in manifest_texts.items():
        lower = content.lower()
        if "yugabyte" in lower or "ysql://" in lower or ":5433" in lower:
            raise ValueError(f"ADR-004 violation in {name}: YugabyteDB detected; Ory Hydra OSS requires PostgreSQL 18")
        if "4445:4445" in lower or "0.0.0.0:4445" in lower:
            raise ValueError(f"C4 ingress violation in {name}: Hydra Admin port 4445 must never be publicly exposed")


def check_c4_production_compose(prod_compose_text: str) -> None:
    if "ports: !override []" not in prod_compose_text:
        raise ValueError("C4 isolation violation: auth service must override ports to empty in production")
    if "5432:5432" in prod_compose_text:
        raise ValueError("C4 isolation violation: PostgreSQL port 5432 must not be published on host in production")


def check_adr010_workflows(workflow_names: set[str]) -> None:
    extra = workflow_names - {"ci.yml"}
    if extra:
        raise ValueError(f"ADR-010 violation: unauthorized GitHub Actions workflow files {sorted(extra)}")


def check_dual_surface_ui(root: pathlib.Path) -> None:
    if (root / "package.json").exists():
        raise ValueError("ADR-DI-001 violation: root package.json detected in standalone NVUTO-Auth")
    account_html = (root / "internal" / "service" / "account.html").read_text(encoding="utf-8").lower()
    for banned in ("unpkg.com", "cdn.jsdelivr.net", "react.production.min.js"):
        if banned in account_html:
            raise ValueError(f"ADR-DI-001 violation: external JS framework/CDN {banned} in /account")


def check_adr_registry(registry: dict) -> None:
    adrs = registry.get("adrs", [])
    ids = {a.get("id") for a in adrs}
    required = {f"ADR-00{i}" for i in range(1, 10)} | {"ADR-010", "ADR-DI-001"}
    missing = required - ids
    if missing:
        raise ValueError(f"ADR registry missing required records: {sorted(missing)}")
    for entry in adrs:
        if not entry.get("enforcing_rules"):
            raise ValueError(f"{entry.get('id')}: must bind at least one enforcing CI rule")


def verify_repository(root: pathlib.Path) -> None:
    manifests = {}
    for rel in ("compose.yaml", "compose.production.yaml", "Dockerfile", "deploy/Dockerfile.postgres", "deploy/Caddyfile"):
        p = root / rel
        if p.is_file():
            manifests[rel] = p.read_text(encoding="utf-8")
    check_adr004_manifests(manifests)
    check_c4_production_compose(manifests["compose.production.yaml"])

    wf_dir = root / ".github" / "workflows"
    wf_names = {p.name for p in wf_dir.iterdir() if p.is_file()} if wf_dir.is_dir() else set()
    check_adr010_workflows(wf_names)
    check_dual_surface_ui(root)

    reg = json.loads((root / "docs" / "architecture" / "adr-registry.json").read_text(encoding="utf-8"))
    check_adr_registry(reg)


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    verify_repository(root)
    print("Verified ADR-001..010 + ADR-DI-001 registry, C4 network isolation, and PostgreSQL 18 fitness guards.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
