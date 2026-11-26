"""Verify ADR/RFC templates, immutable baseline ADR-001..010 preservation, and <=30-day time-boxed exception waivers (Volume 29)."""
import argparse
import datetime
import json
import pathlib
import sys

REQUIRED_SECTIONS = ("## Context", "## Options", "## Decision", "## Consequences", "## Reversibility")


def verify_adr_rfc_governance(root: pathlib.Path, exceptions_doc: dict | None = None) -> None:
    for rel in ("docs/adr/TEMPLATE.md", "docs/rfc/TEMPLATE.md"):
        txt = (root / rel).read_text(encoding="utf-8")
        for sec in REQUIRED_SECTIONS:
            if sec not in txt:
                raise ValueError(f"{rel} missing mandatory section {sec!r}")
        if "Fitness Function" not in txt:
            raise ValueError(f"{rel} missing Fitness Function section")

    reg = json.loads((root / "docs" / "architecture" / "adr-registry.json").read_text(encoding="utf-8"))
    ids = {a["id"] for a in reg.get("adrs", [])}
    required_adrs = {f"ADR-00{i}" for i in range(1, 10)} | {"ADR-010", "ADR-DI-001"}
    if required_adrs - ids:
        raise ValueError(f"Deleted or missing baseline ADRs: {sorted(required_adrs - ids)}")

    exc = exceptions_doc if exceptions_doc is not None else json.loads((root / "docs" / "adr" / "exceptions-register.json").read_text(encoding="utf-8"))
    for w in exc.get("active_exceptions", []):
        created = datetime.date.fromisoformat(w["created_at"])
        expires = datetime.date.fromisoformat(w["expires_at"])
        if (expires - created).days > 30 or expires <= created:
            raise ValueError(f"Waiver {w.get('id')}: security/architecture exceptions must expire within <=30 days")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify-all", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    verify_adr_rfc_governance(root)
    print("Verified ADR/RFC templates, immutable ADR-001..010 registry, and <=30-day exception bounds.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
