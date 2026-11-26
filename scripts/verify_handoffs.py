"""Verify all typed JSON handoff manifests in artifacts/handoffs/ against real Git commits and zero-secret-leakage rules."""
import json
import os
import pathlib
import re
import subprocess
import sys

SECRET_PATTERN = re.compile(r"(?i)(BEGIN PRIVATE KEY|otpauth://|AUTH_ENCRYPTION_KEYS=v1:[0-9a-f]{64})")


def verify_handoffs(root: pathlib.Path) -> None:
    handoff_dir = root / "artifacts" / "handoffs"
    index_path = handoff_dir / "INDEX.json"
    if not index_path.is_file():
        raise ValueError("Missing artifacts/handoffs/INDEX.json")
    index = json.loads(index_path.read_text(encoding="utf-8"))
    completed = index.get("completed_prompts", {})
    if not completed:
        raise ValueError("No completed prompts recorded in INDEX.json")

    env = {
        **os.environ,
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "safe.directory",
        "GIT_CONFIG_VALUE_0": "*",
    }

    for pid, meta in sorted(completed.items()):
        hp = root / meta["handoff"]
        if not hp.is_file():
            raise ValueError(f"Missing handoff file for {pid}: {meta['handoff']}")
        raw_txt = hp.read_text(encoding="utf-8")
        if SECRET_PATTERN.search(raw_txt):
            raise ValueError(f"Secret leakage detected in {hp}")
        doc = json.loads(raw_txt)
        for req_field in ("prompt_id", "volume", "branch", "commit_sha", "files_changed", "commands_run", "pass_fail", "honesty_tags"):
            if req_field not in doc:
                raise ValueError(f"{pid}: missing handoff field {req_field}")
        sha = doc["commit_sha"]
        chk = subprocess.run(["git", "-C", str(root), "cat-file", "-e", f"{sha}^{{commit}}"], env=env)
        if chk.returncode != 0:
            raise ValueError(f"{pid}: fabricated or missing Git commit SHA {sha}")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    verify_handoffs(root)
    print("Verified all handoff JSON manifests and commit SHAs cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
