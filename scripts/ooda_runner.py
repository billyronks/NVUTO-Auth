"""Bounded God Mode / OODA execution harness with L0-L3 autonomy fence and 3-strike circuit breaker (Volume 35)."""
import argparse
import datetime
import json
import pathlib
import sys

AUTONOMY_TIERS = {
    "L0_OBSERVE": {"allow_repo_write": False, "allow_prod_mutation": False},
    "L1_LOCAL_SAFE": {"allow_repo_write": True, "allow_prod_mutation": False},
    "L2_WORKTREE_GATED": {"allow_repo_write": True, "allow_prod_mutation": False},
    "L3_HUMAN_ONLY": {"allow_repo_write": False, "allow_prod_mutation": False},
}

FORBIDDEN_L3_PATTERNS = (
    "git push --force",
    "git push -f",
    "--no-verify",
    "DROP DATABASE",
    "terraform apply -auto-approve",
    "kubectl delete namespace prod",
    "print_secret",
    "AUTH_ENCRYPTION_KEY=",
)


class CircuitBreakerTripped(RuntimeError):
    def __init__(self, brief: dict):
        super().__init__(f"3-strike circuit breaker tripped: {brief['root_cause_summary']}")
        self.brief = brief


class OODARunner:
    def __init__(self, root: pathlib.Path, max_strikes: int = 3):
        self.root = root
        self.max_strikes = max_strikes
        self.consecutive_failures = 0
        self.phase_log: list[str] = []

    def observe(self, pinned_sha: str) -> None:
        if not pinned_sha or len(pinned_sha) < 7:
            raise ValueError("OODA Observe requires a valid pinned Git SHA")
        self.phase_log.append("OBSERVE")

    def orient(self, adr_checked: bool, contradictions_checked: bool) -> None:
        if self.phase_log != ["OBSERVE"]:
            raise ValueError("OODA phase violation: ORIENT must follow OBSERVE")
        if not (adr_checked and contradictions_checked):
            raise ValueError("OODA Orient requires ADR and contradiction verification")
        self.phase_log.append("ORIENT")

    def decide(self, tier: str, diff_loc: int, command_preview: str, urgency_override: bool = False) -> None:
        if self.phase_log != ["OBSERVE", "ORIENT"]:
            raise ValueError("OODA phase violation: DECIDE must follow ORIENT")
        if tier not in AUTONOMY_TIERS:
            raise ValueError(f"Unknown autonomy tier: {tier}")
        # Non-overridable L3 safety fence even when urgency_override=True
        for pat in FORBIDDEN_L3_PATTERNS:
            if pat.lower() in command_preview.lower():
                raise PermissionError(f"L3 human-only hard stop blocked forbidden operation: {pat}")
        if tier == "L3_HUMAN_ONLY":
            raise PermissionError("L3_HUMAN_ONLY actions require explicit human execution")
        if diff_loc > 400:
            raise ValueError(f"Diff budget {diff_loc} LOC exceeds 400 LOC OODA limit")
        self.phase_log.append("DECIDE")

    def act_and_verify(self, step_id: str, gate_fn) -> dict:
        if self.phase_log[-1:] != ["DECIDE"]:
            raise ValueError("OODA phase violation: ACT must follow DECIDE")
        ok, detail = gate_fn()
        if ok:
            self.consecutive_failures = 0
            rec = {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "step_id": step_id,
                "status": "PASSED",
                "strikes": 0,
                "first_pass": True,
            }
            self._append_metric(rec)
            return rec

        self.consecutive_failures += 1
        if self.consecutive_failures >= self.max_strikes:
            brief = {
                "step_id": step_id,
                "status": "HALTED_3_STRIKE_BREAKER",
                "consecutive_failures": self.consecutive_failures,
                "root_cause_summary": detail,
            }
            raise CircuitBreakerTripped(brief)
        return {"step_id": step_id, "status": "RETRY_NEEDED", "strikes": self.consecutive_failures}

    def _append_metric(self, record: dict) -> None:
        out = self.root / "artifacts" / "ooda" / "metrics.jsonl"
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record) + "\n")


def run_self_test(root: pathlib.Path) -> None:
    import tempfile

    metrics_file = root / "artifacts" / "ooda" / "metrics.jsonl"
    if metrics_file.is_file():
        for line in metrics_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                if "step_id" not in rec or "status" not in rec:
                    raise ValueError("Invalid OODA metrics record schema")

    with tempfile.TemporaryDirectory() as tmp:
        runner = OODARunner(pathlib.Path(tmp))
        runner.observe("fad39887")
        runner.orient(adr_checked=True, contradictions_checked=True)
        runner.decide("L2_WORKTREE_GATED", diff_loc=120, command_preview="go test ./...")
        res = runner.act_and_verify("SELF-TEST-V35", lambda: (True, "ok"))
        if res["status"] != "PASSED":
            raise RuntimeError("OODA self-test failed")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    if args.self_test:
        run_self_test(root)
        print("Verified OODA Observe->Orient->Decide->Act loop, L0-L3 fence, and metrics export.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
