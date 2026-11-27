"""Monotonic pass@1 / pass^3 quality ratchet, anti-cherry-picking guard, and reflexion attribution (Volume 37)."""
import argparse
import json
import pathlib
import sys


def attribute_failure(signal: str) -> str:
    lower = signal.lower()
    if "timeout" in lower or "command not found" in lower or "sandbox" in lower:
        return "tool"
    if "missing citation" in lower or "unknown adr" in lower or "stale index" in lower:
        return "knowledge"
    if "ambiguous trigger" in lower or "schema format" in lower:
        return "prompt"
    return "model"


def verify_history_records(records: list[dict]) -> None:
    if not records:
        raise ValueError("eval-history.jsonl must contain at least one baseline record")
    prev_seq = 0
    prev_pass1 = 0.0
    prev_pass_hat3 = 0.0

    for rec in records:
        seq = rec.get("run_seq")
        if seq != prev_seq + 1:
            raise ValueError(f"Anti-cherry-picking violation: expected contiguous run_seq {prev_seq + 1}, got {seq}")
        sec_hat3 = float(rec.get("security_pass_hat_3", 0.0))
        if sec_hat3 < 1.0:
            raise ValueError(f"Security benchmark floor breach in run {seq}: security_pass_hat_3={sec_hat3} < 1.00")
        p1 = float(rec.get("overall_pass_at_1", 0.0))
        ph3 = float(rec.get("overall_pass_hat_3", 0.0))
        if p1 < prev_pass1 or ph3 < prev_pass_hat3:
            raise ValueError(f"Monotonic quality ratchet regression in run {seq}: ({p1}, {ph3}) < ({prev_pass1}, {prev_pass_hat3})")
        prev_seq = seq
        prev_pass1 = p1
        prev_pass_hat3 = ph3


def verify_ratchet(root: pathlib.Path) -> None:
    history_path = root / "evals" / "eval-history.jsonl"
    records = [json.loads(ln) for ln in history_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    verify_history_records(records)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify-monotonic", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    verify_ratchet(root)
    print("Verified monotonic pass@1 / pass^3 quality ratchet and 100% security pass^3 floor.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

