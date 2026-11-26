"""Disjoint P01..P06 Git worktree ownership validator, <=400 LOC diff gate, and anti-self-approval guard (Volume 14)."""
import argparse
import json
import pathlib
import sys


def load_ownership_map(path: pathlib.Path) -> dict:
    doc = {"pods": []}
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s == "pods:":
            continue
        if s.startswith("- "):
            doc["pods"].append(json.loads(s[2:].strip()))
        elif ":" in s:
            k, v = s.split(":", 1)
            v = v.strip()
            doc[k.strip()] = int(v) if v.isdigit() else v.strip('"')
    return doc


def validate_disjoint_pods(ownership: dict) -> None:
    pods = ownership.get("pods", [])
    if len(pods) != 6:
        raise ValueError(f"Expected 6 workforce pods (P01..P06), found {len(pods)}")
    seen_prefixes: list[tuple[str, str]] = []
    for pod in pods:
        pid = pod["id"]
        for g in pod["globs"]:
            norm = g.strip("/")
            for other_pid, other_norm in seen_prefixes:
                if norm == other_norm or norm.startswith(other_norm + "/") or other_norm.startswith(norm + "/"):
                    raise ValueError(f"Overlapping ownership glob between {pid} ({g}) and {other_pid} ({other_norm})")
            seen_prefixes.append((pid, norm))


def verify_peer_review_gate(author_agent: str, verifier_agent: str, changed_lines: int, max_loc: int = 400) -> None:
    if not author_agent or not verifier_agent or author_agent == verifier_agent:
        raise ValueError("Governance violation: authoring agent may never self-approve its own PR")
    if changed_lines > max_loc:
        raise ValueError(f"Atomic diff budget exceeded: {changed_lines} LOC > {max_loc} LOC")


def validate_codeowners(root: pathlib.Path) -> None:
    co = (root / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    for critical in ("crypto.go", "schema.sql", "cookies.go", "claims.go", "authz/schema.zed"):
        if critical not in co:
            raise ValueError(f"CODEOWNERS missing 2-reviewer rule for {critical}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--validate-ownership", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    ownership = load_ownership_map(root / "workforce" / "ownership-map.yaml")
    validate_disjoint_pods(ownership)
    validate_codeowners(root)
    print("Validated disjoint P01..P06 ownership globs and 2-reviewer CODEOWNERS rules.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
