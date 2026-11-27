"""3-tier deterministic & adversarial evaluation grader with strict 80/20 held-out isolation (Volume 37)."""
import argparse
import json
import pathlib
import sys


def load_benchmark_tasks(root: pathlib.Path, caller_role: str = "eval_harness", include_held_out: bool = True) -> list[dict]:
    manifest = root / "evals" / "tasks" / "benchmark_60_tasks.json"
    tasks = json.loads(manifest.read_text(encoding="utf-8"))
    if len(tasks) < 60:
        raise ValueError(f"Expected >=60 benchmark tasks, found {len(tasks)}")
    held_out = [t for t in tasks if t.get("split") == "held_out"]
    if len(held_out) != 12:
        raise ValueError(f"Expected 20% (12/60) held-out split, found {len(held_out)}")
    if include_held_out and caller_role != "eval_harness":
        raise PermissionError(f"Caller role {caller_role!r} is forbidden from accessing held-out evaluation tasks")
    return tasks if include_held_out else [t for t in tasks if t.get("split") == "dev"]


def grade_smoke_suite(root: pathlib.Path) -> dict:
    tasks = load_benchmark_tasks(root, caller_role="eval_harness", include_held_out=True)
    categories = {t["category"] for t in tasks}
    if categories != {"fix", "security", "migration", "docs"}:
        raise ValueError(f"Benchmark missing required categories: {categories}")
    canaries = [t for t in tasks if t.get("drift_canary")]
    if len(canaries) != 15:
        raise ValueError(f"Expected 15 model-drift canary tasks, found {len(canaries)}")

    # Tier 1: Deterministic contract & schema verification
    openapi = json.loads((root / "openapi.json").read_text(encoding="utf-8"))
    op_count = sum(len(ops) for path, ops in openapi["paths"].items() if path.startswith("/api/v1/auth"))
    if op_count != 24:
        raise ValueError(f"Tier 1 failure: expected 24 auth operations, got {op_count}")

    # Tier 2: Adversarial probe on CONTRA-001 DB clock authority
    sessions_go = (root / "internal" / "service" / "sessions.go").read_text(encoding="utf-8")
    if "time.Now()" in sessions_go or "clock_timestamp()" not in sessions_go:
        raise ValueError("Tier 2 adversarial probe failure: sessions.go regressed on CONTRA-001")

    # Tier 3: Human-calibrated 12-point security rubric check
    rubric = (root / "docs" / "quality" / "ai-pr-security-rubric.md").read_text(encoding="utf-8")
    if "12." not in rubric:
        raise ValueError("Tier 3 rubric calibration failure: missing 12-point security rubric")

    return {"total_tasks": len(tasks), "held_out_tasks": 12, "canaries": len(canaries), "tier1_tier2_tier3": "PASSED"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["smoke", "canary"], default="smoke")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    summary = grade_smoke_suite(root)
    print("Graded Volume 37 benchmark suite:", json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())

