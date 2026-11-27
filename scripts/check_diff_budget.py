"""Enforce surgical atomic diff budget (<=400 LOC) and 12-point AI PR security rubric presence (Volume 34)."""
import argparse
import pathlib
import subprocess
import sys


def parse_numstat_loc(numstat_output: str) -> int:
    total = 0
    for line in numstat_output.splitlines():
        parts = line.strip().split("\t")
        if len(parts) < 3:
            continue
        added, deleted, path = parts[0], parts[1], parts[2]
        if path.startswith("artifacts/handoffs/") or path.endswith("SOURCE-MANIFEST.json"):
            continue
        if added.isdigit():
            total += int(added)
        if deleted.isdigit():
            total += int(deleted)
    return total


def verify_rubric(root: pathlib.Path) -> None:
    rubric = root / "docs" / "quality" / "ai-pr-security-rubric.md"
    if not rubric.is_file():
        raise ValueError("Missing docs/quality/ai-pr-security-rubric.md")
    items = [ln for ln in rubric.read_text(encoding="utf-8").splitlines() if ln.strip().startswith(("1.", "2.", "3.", "4.", "5.", "6.", "7.", "8.", "9.", "10.", "11.", "12."))]
    if len(items) < 12:
        raise ValueError(f"Expected 12-point security review rubric, found {len(items)} items")


def check_budget(root: pathlib.Path, max_loc: int = 400, sample_numstat: str | None = None) -> int:
    verify_rubric(root)
    if sample_numstat is not None:
        loc = parse_numstat_loc(sample_numstat)
    else:
        res = subprocess.run(["git", "diff", "--cached", "--numstat"], cwd=root, capture_output=True, text=True, check=False)
        loc = parse_numstat_loc(res.stdout)
    if loc > max_loc:
        raise ValueError(f"Surgical diff budget exceeded: {loc} LOC > max {max_loc} LOC")
    return loc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-loc", type=int, default=400)
    args = ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    loc = check_budget(root, max_loc=args.max_loc)
    print(f"Verified 12-point AI security rubric and surgical diff budget ({loc} <= {args.max_loc} LOC).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
