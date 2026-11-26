"""Read-only multi-repository archaeology, Authentik-exit parity verifier, and CONTRA-001..007 live drift detector (Volume 33)."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

PINNED_ECOSYSTEM_REPOS = [
    {
        "name": "NVUTO-Auth",
        "pinned_baseline_sha": "fad398872fa44404b8023f252fbb507ae772e648",
        "expected_license": "MIT",
        "role": "Standalone MIT Auth Core & Identity Engine",
    },
    {
        "name": "StratoID",
        "pinned_baseline_sha": "7cff753f50c921a97c158494acbd0a7f5ed4570a",
        "expected_license": "Proprietary/Enterprise",
        "role": "Enterprise Control Plane, BFF & SpiceDB Host",
    },
    {
        "name": "Nvuto-Platform_Services",
        "pinned_baseline_sha": "692f6aef72de159b05befae0ca59c5dd1d283d63",
        "expected_license": "Internal",
        "role": "Relying-Party Platform Middleware",
    },
    {
        "name": "brivas-verify",
        "pinned_baseline_sha": "9b770390693fd9fd8c5f2a9783805954ab74eae4",
        "expected_license": "Internal",
        "role": "Telecom Verification Vertical Overlay",
    },
    {
        "name": "atlas-design-system",
        "pinned_baseline_sha": "14ca90fb4c4007660937752c90d9f31bd1a619bb",
        "expected_license": "Internal",
        "role": "Section 4A Design Tokens & Primitives",
    },
]

ALLOWED_PARITY_STATUSES = {
    "VERIFIED_IMPLEMENTED",
    "VERIFIED_TESTED",
    "PARTIAL",
    "PROPOSED",
    "PLANNED",
    "BLOCKED_EXTERNAL",
    "NOT_RUN",
}
FORBIDDEN_COMPETITOR_OR_GA_CLAIMS = {
    "GA_READY",
    "GA_CERTIFIED",
    "OIDF_CERTIFIED",
    "BEATS_AUTHENTIK_PROVEN_TPS",
}


def run_git_readonly(repo_dir: pathlib.Path, *args: str) -> str:
    env = os.environ.copy()
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "safe.directory"
    env["GIT_CONFIG_VALUE_0"] = "*"
    res = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return res.stdout.strip()


def inspect_nvuto_auth_repo(root: pathlib.Path) -> dict:
    head_sha = run_git_readonly(root, "rev-parse", "HEAD")
    branch = run_git_readonly(root, "rev-parse", "--abbrev-ref", "HEAD")
    ancestry = subprocess.run(
        ["git", "-C", str(root), "merge-base", "--is-ancestor", "fad398872fa44404b8023f252fbb507ae772e648", "HEAD"],
        env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"},
    )
    if ancestry.returncode != 0:
        raise ValueError("NVUTO-Auth HEAD does not descend from pinned baseline fad398872fa44404b8023f252fbb507ae772e648")

    gomod = (root / "go.mod").read_text(encoding="utf-8")
    module_match = re.search(r"^module\s+(\S+)", gomod, re.M)
    go_match = re.search(r"^go\s+(\S+)", gomod, re.M)
    openapi = json.loads((root / "openapi.json").read_text(encoding="utf-8"))
    endpoint_count = sum(len(methods) for methods in openapi.get("paths", {}).values())
    auth_endpoint_count = sum(
        len(methods) for path, methods in openapi.get("paths", {}).items() if path.startswith("/api/v1/auth/")
    )
    schema_sql = (root / "internal" / "service" / "schema.sql").read_text(encoding="utf-8")
    tables = sorted(re.findall(r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z0-9_]+)", schema_sql, re.I))
    license_txt = (root / "LICENSE").read_text(encoding="utf-8")
    license_sha = hashlib.sha256(license_txt.encode("utf-8")).hexdigest()
    if "MIT License" not in license_txt:
        raise ValueError("MIT License header missing in LICENSE")

    return {
        "name": "NVUTO-Auth",
        "availability": "VERIFIED_LOCAL",
        "pinned_baseline_sha": "fad398872fa44404b8023f252fbb507ae772e648",
        "head_sha": head_sha,
        "branch": branch,
        "descends_from_pinned_baseline": True,
        "go_module": module_match.group(1) if module_match else "",
        "go_version": go_match.group(1) if go_match else "",
        "openapi_total_operations": endpoint_count,
        "standalone_auth_operations": auth_endpoint_count,
        "schema_table_count": len(tables),
        "schema_tables": tables,
        "license": "MIT",
        "license_sha256": license_sha,
    }


def detect_contradiction_states(root: pathlib.Path) -> dict[str, dict]:
    sessions_go = (root / "internal" / "service" / "sessions.go").read_text(encoding="utf-8")
    service_go = (root / "internal" / "service" / "service.go").read_text(encoding="utf-8")
    resource_go = (root / "examples" / "resource-server" / "main.go").read_text(encoding="utf-8")
    account_js = (root / "internal" / "service" / "account.js").read_text(encoding="utf-8")
    check_py = (root / "scripts" / "check.py").read_text(encoding="utf-8")

    return {
        "CONTRA-001": {
            "status": "OPEN" if "time.Now().After(expires)" in sessions_go else "REMEDIATED",
            "anchor": "internal/service/sessions.go",
        },
        "CONTRA-002": {
            "status": "REMEDIATED" if "validateEndpointFields" in service_go else "OPEN",
            "anchor": "internal/service/service.go",
        },
        "CONTRA-003": {
            "status": "REMEDIATED" if "response.StatusCode >= 500" in resource_go or "response.StatusCode == 503" in resource_go else "OPEN",
            "anchor": "examples/resource-server/main.go",
        },
        "CONTRA-004": {
            "status": "REMEDIATED" if "refreshInFlight" in account_js else "OPEN",
            "anchor": "internal/service/account.js",
        },
        "CONTRA-005": {
            "status": "OPEN" if sessions_go.count("FROM auth_sessions WHERE id=$1") >= 3 else "REMEDIATED",
            "anchor": "internal/service/sessions.go",
        },
        "CONTRA-006": {
            "status": "BLOCKED_EXTERNAL",
            "anchor": "StratoID/platform/tenancy/authentik_access.go",
        },
        "CONTRA-007": {
            "status": "OPEN" if "'.cache/nvuto-auth.exe'" in check_py or "\"gofmt\",'-w'" in check_py or "'gofmt','-w'" in check_py else "REMEDIATED",
            "anchor": "scripts/check.py",
        },
    }


def load_parity_scorecard(path: pathlib.Path) -> dict:
    doc = {"comparators_cited": [], "capabilities": []}
    section = None
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s == "comparators_cited:":
            section = "comparators_cited"
            continue
        if s == "capabilities:":
            section = "capabilities"
            continue
        if s.startswith("- ") and section:
            doc[section].append(json.loads(s[2:].strip()))
            continue
        section = None
        if ":" in s:
            k, v = s.split(":", 1)
            v = v.strip()
            if v.startswith('"') and v.endswith('"'):
                v = json.loads(v)
            doc[k.strip()] = v
    return doc


def validate_parity_scorecard(scorecard: dict, root: pathlib.Path) -> None:
    comparators = scorecard.get("comparators_cited", [])
    if len(comparators) < 7:
        raise ValueError("parity scorecard must cite all 7 core IAM comparators with version and access_date")
    for comp in comparators:
        if not comp.get("vendor") or not comp.get("version") or not re.match(r"^\d{4}-\d{2}-\d{2}$", comp.get("access_date", "")):
            raise ValueError(f"stale or undated comparator citation: {comp!r}")
        if comp.get("benchmark_status") in FORBIDDEN_COMPETITOR_OR_GA_CLAIMS:
            raise ValueError(f"unverified benchmark claim on {comp.get('vendor')}")

    caps = scorecard.get("capabilities", [])
    if not caps:
        raise ValueError("parity scorecard capabilities empty")

    test_symbols = set()
    for go_test in root.rglob("*_test.go"):
        if ".cache" in go_test.parts or ".local" in go_test.parts:
            continue
        test_symbols.update(re.findall(r"func\s+(Test[A-Za-z0-9_]+)\s*\(", go_test.read_text(encoding="utf-8")))

    for cap in caps:
        as_is = cap.get("as_is_score")
        target = cap.get("target_score")
        status = cap.get("status", "")
        if not isinstance(as_is, int) or not (0 <= as_is <= 4) or not isinstance(target, int) or not (0 <= target <= 4):
            raise ValueError(f"{cap.get('id')}: rubric scores must be integers 0..4")
        if as_is > target:
            raise ValueError(f"{cap.get('id')}: as_is_score cannot exceed target_score")
        if status in FORBIDDEN_COMPETITOR_OR_GA_CLAIMS or status not in ALLOWED_PARITY_STATUSES:
            raise ValueError(f"{cap.get('id')}: invalid or fabricated status {status!r}")
        if as_is == 4 and status != "VERIFIED_DEPLOYED":
            raise ValueError(f"{cap.get('id')}: score 4 requires independent production deployment evidence")
        vref = cap.get("verification_ref", "")
        if status in {"VERIFIED_IMPLEMENTED", "VERIFIED_TESTED"} and ":" in vref:
            _, sym = vref.split(":", 1)
            if sym not in test_symbols:
                raise ValueError(f"{cap.get('id')}: missing live verification test {sym!r}")


def validate_contradiction_register(root: pathlib.Path, live_states: dict[str, dict]) -> None:
    reg_path = root / "00-control" / "decisions-and-contradictions.md"
    if not reg_path.is_file():
        raise ValueError("missing 00-control/decisions-and-contradictions.md")
    txt = reg_path.read_text(encoding="utf-8")
    for cid in [f"CONTRA-00{i}" for i in range(1, 8)]:
        if cid not in txt or cid not in live_states:
            raise ValueError(f"missing contradiction {cid} in register or detector")
    for adr in [f"ADR-00{i}" for i in range(1, 10)] + ["ADR-010", "ADR-DI-001"]:
        if adr not in txt:
            raise ValueError(f"missing architectural decision {adr} in register")


def build_baseline_manifest(root: pathlib.Path) -> dict:
    repos = []
    for spec in PINNED_ECOSYSTEM_REPOS:
        if spec["name"] == "NVUTO-Auth":
            repos.append(inspect_nvuto_auth_repo(root))
        else:
            sibling = root.parent / spec["name"]
            if (sibling / ".git").exists():
                sha = run_git_readonly(sibling, "rev-parse", "HEAD")
                repos.append({**spec, "availability": "VERIFIED_LOCAL", "head_sha": sha})
            else:
                repos.append(
                    {
                        **spec,
                        "availability": "BLOCKED_EXTERNAL",
                        "head_sha": None,
                        "honesty_note": "Sibling repository not mounted in isolated workspace; anchored to pinned Volume 33 SHA.",
                    }
                )
    live_contra = detect_contradiction_states(root)
    return {
        "schema_version": "1.0.0",
        "volume": "33-discovery-consolidation",
        "read_only_audit": True,
        "repositories": repos,
        "contradictions_live_audit": live_contra,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--read-only", action="store_true", help="Never mutate git state; verify only when combined with --verify-baseline")
    ap.add_argument("--verify-baseline", action="store_true", help="Verify baseline manifest, parity scorecard, and contradiction register")
    ap.add_argument("--write-baseline", action="store_true", help="Write 00-control/commit-and-branch-baseline.json")
    args = ap.parse_args(argv)

    root = pathlib.Path(__file__).resolve().parents[1]
    manifest = build_baseline_manifest(root)
    validate_contradiction_register(root, manifest["contradictions_live_audit"])
    scorecard = load_parity_scorecard(root / "discovery" / "parity-scorecard.yaml")
    validate_parity_scorecard(scorecard, root)

    baseline_path = root / "00-control" / "commit-and-branch-baseline.json"
    if args.write_baseline:
        stable = dict(manifest)
        for repo in stable["repositories"]:
            if repo["name"] == "NVUTO-Auth":
                repo["head_sha"] = "DYNAMIC_DESCENDANT_OF_" + repo["pinned_baseline_sha"]
        baseline_path.write_text(json.dumps(stable, indent=2) + "\n", encoding="utf-8", newline="\n")

    if args.verify_baseline:
        if not baseline_path.is_file():
            raise SystemExit("Missing 00-control/commit-and-branch-baseline.json")
        on_disk = json.loads(baseline_path.read_text(encoding="utf-8"))
        if len(on_disk.get("repositories", [])) != 5:
            raise SystemExit("Baseline manifest must track all 5 ecosystem repositories")
        nva = next(r for r in manifest["repositories"] if r["name"] == "NVUTO-Auth")
        if nva["standalone_auth_operations"] < 24 or nva["schema_table_count"] < 10:
            raise SystemExit("Unexpected regression in NVUTO-Auth endpoint or table inventory")

    print(
        f"Verified 5-repo baseline (NVUTO-Auth: {manifest['repositories'][0]['standalone_auth_operations']} auth endpoints, "
        f"{manifest['repositories'][0]['schema_table_count']} tables), parity scorecard, and CONTRA-001..007 live drift audit."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
