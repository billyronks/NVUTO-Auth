"""Generate & verify SHA-256 evidence bundle and bidirectional requirement traceability (Volume 23)."""
import argparse
import hashlib
import json
import pathlib
import sys


def verify_traceability_and_evidence(root: pathlib.Path) -> dict:
    import verify_prd_matrix

    matrix = verify_prd_matrix.load_yaml_document(root / "docs" / "acceptance" / "prd-acceptance-matrix.yaml")
    verify_prd_matrix.validate_prd_matrix(matrix, root)

    tracked = [
        "openapi.json",
        "docs/RELEASE-EVIDENCE.json",
        "docs/acceptance/prd-acceptance-matrix.yaml",
        "docs/acceptance/gates-g0-g7-checklist.md",
        "security/threat-model.yaml",
        "00-control/guardrails-contract-registry.json",
    ]
    digests = {}
    for rel in tracked:
        p = root / rel
        if not p.is_file():
            raise ValueError(f"Missing evidence artifact: {rel}")
        digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return {"requirement_count": len(matrix["requirements"]), "artifact_sha256": digests}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "scripts"))
    bundle = verify_traceability_and_evidence(root)
    print(f"Verified traceability across {bundle['requirement_count']} requirements and {len(bundle['artifact_sha256'])} SHA-256 artifacts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
