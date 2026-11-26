"""Verify 22-framework compliance matrix, baseline crypto/TTL/retention floors, and zero fake certification claims (Volume 24)."""
import json
import pathlib
import sys


def load_control_matrix(path: pathlib.Path) -> dict:
    doc = {"frameworks": [], "baseline_floors": {}}
    in_floors = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s == "baseline_floors:":
            in_floors = True
            continue
        if s == "frameworks:":
            in_floors = False
            continue
        if s.startswith("- "):
            doc["frameworks"].append(json.loads(s[2:].strip()))
        elif ":" in s:
            k, v = s.split(":", 1)
            v = v.strip().strip('"')
            target = doc["baseline_floors"] if in_floors else doc
            target[k.strip()] = int(v) if v.isdigit() else v
    return doc


def validate_compliance(doc: dict, root: pathlib.Path) -> None:
    if doc.get("external_certificates_claimed") != 0:
        raise ValueError("Zero-Fabrication violation: external_certificates_claimed must be 0 before accredited audit")
    fws = doc.get("frameworks", [])
    if len(fws) != 22:
        raise ValueError(f"Expected 22 frameworks in compliance matrix, found {len(fws)}")
    for fw in fws:
        if fw.get("posture") != "ALIGNED_UNAUDITED":
            raise ValueError(f"{fw.get('id')}: forbidden fabricated certification posture {fw.get('posture')!r}")
        if not (root / fw["control_ref"]).is_file():
            raise ValueError(f"{fw.get('id')}: missing control_ref {fw['control_ref']}")

    floors = doc.get("baseline_floors", {})
    if int(floors.get("max_access_token_ttl_seconds", 9999)) > 900:
        raise ValueError("Compliance drift: access token TTL exceeds 900s ceiling")
    if int(floors.get("min_bcrypt_cost", 0)) < 12:
        raise ValueError("Compliance drift: bcrypt cost below 12 floor")
    if int(floors.get("min_audit_retention_days", 0)) < 180:
        raise ValueError("Compliance drift: audit retention below 180-day floor")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    doc = load_control_matrix(root / "compliance" / "control-matrix.yaml")
    validate_compliance(doc, root)
    print("Verified 22-framework ALIGNED_UNAUDITED compliance matrix and baseline security floors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

