"""Evaluate Gates G0..G8 and 7-role sign-off with non-waivable security/honesty vetoes (Volume 31)."""
import argparse
import pathlib
import sys

REQUIRED_ROLES = ("Architect", "Security", "SRE", "QA", "DPO", "Product", "Executive")
VETO_ROLES = {"Security", "SRE", "QA", "DPO"}


def compute_ga_decision(gates: dict[str, str], role_approvals: dict[str, str]) -> str:
    for g in [f"G{i}" for i in range(9)]:
        state = gates.get(g, "NOT_RUN")
        if state in ("NOT_RUN", "BLOCKED_EXTERNAL", "FAIL", "PARTIAL", "PENDING"):
            return "NO-GO (PENDING EXTERNAL/STAGING GATES)"
        if state != "VERIFIED_SIGNED":
            return "NO-GO (PENDING EXTERNAL/STAGING GATES)"

    for role in REQUIRED_ROLES:
        verdict = role_approvals.get(role, "PENDING")
        if role in VETO_ROLES and verdict == "VETO":
            return "NO-GO (NON-WAIVABLE DOMAIN VETO)"
        if verdict != "APPROVED":
            return "NO-GO (INCOMPLETE 7-ROLE SIGN-OFF)"
    return "GO"


def verify_current_passport(root: pathlib.Path) -> str:
    ev_doc = (root / "docs" / "finalization" / "GA_EVIDENCE.md").read_text(encoding="utf-8")
    current_gates = {
        "G0": "PASS_LOCAL",
        "G1": "PASS_LOCAL",
        "G2": "NOT_RUN",
        "G3": "PARTIAL",
        "G4": "BLOCKED_EXTERNAL",
        "G5": "PASS_LOCAL",
        "G6": "NOT_RUN",
        "G7": "BLOCKED_EXTERNAL",
        "G8": "PENDING",
    }
    decision = compute_ga_decision(current_gates, {})
    if decision not in ev_doc:
        raise ValueError(f"GA_EVIDENCE.md must record honest {decision!r} verdict")
    return decision


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict-honesty", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    decision = verify_current_passport(root)
    print("Evaluated G0..G8 GA Passport strictly:", decision)
    return 0


if __name__ == "__main__":
    sys.exit(main())
