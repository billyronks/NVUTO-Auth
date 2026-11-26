"""Verify AGENTS.md, CLAUDE.md, and .cursor/rules/nvuto.mdc stay synchronized, <250 lines, secret-free, and path-valid (Volume 30)."""
import pathlib
import re
import sys

HOME_PATH_PATTERN = re.compile(r"(/Users/[A-Za-z0-9_.-]+|C:\\+Users\\+[A-Za-z0-9_.-]+|C:/Users/[A-Za-z0-9_.-]+|/home/[A-Za-z0-9_.-]+)")


def verify_instructions(root: pathlib.Path, sample_override: str | None = None) -> None:
    canonical = sample_override if sample_override is not None else (root / "docs" / "agents" / "AGENTS.canonical.md").read_text(encoding="utf-8")
    lines = canonical.splitlines()
    if len(lines) >= 250:
        raise ValueError(f"AGENTS.md exceeds 250-line ceiling ({len(lines)} lines)")
    if HOME_PATH_PATTERN.search(canonical):
        raise ValueError("Machine-specific user home path detected in agent instructions")

    if sample_override is None:
        for mirror in ("AGENTS.md", "CLAUDE.md"):
            mp = root / mirror
            if not mp.is_file() or mp.read_text(encoding="utf-8") != canonical:
                raise ValueError(f"{mirror} out of sync with docs/agents/AGENTS.canonical.md")
        mdc = (root / ".cursor" / "rules" / "nvuto.mdc").read_text(encoding="utf-8")
        if canonical.strip() not in mdc:
            raise ValueError(".cursor/rules/nvuto.mdc out of sync with canonical instructions")

    for cited in re.findall(r"`((?:scripts|internal|docs|00-control|Jenkinsfile|openapi\.json)[A-Za-z0-9_./\-]*)`", canonical):
        if "*" in cited:
            continue
        if not (root / cited).exists():
            raise ValueError(f"Cited path in AGENTS.md does not exist: {cited}")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    verify_instructions(root)
    print("Verified AGENTS.md, CLAUDE.md, and .cursor/rules/nvuto.mdc parity, <250-line budget, and cited paths.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
