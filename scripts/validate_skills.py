"""Validate all 10 canonical vendor-neutral SKILL.md bundles, plugin.json, and supply-chain security rules (Volume 36)."""
import argparse
import json
import pathlib
import re
import sys

CANONICAL_SKILLS = (
    "nvuto-repo-archaeology",
    "nvuto-contradiction-audit",
    "nvuto-go-auth-hardening",
    "nvuto-sql-migration-guard",
    "nvuto-hydra-oidc-ops",
    "nvuto-bff-session-audit",
    "nvuto-contract-testing",
    "nvuto-security-triage",
    "nvuto-doc-factory-publish",
    "nvuto-ga-passport-verify",
)

VENDOR_LOCKED_TOOLS = (
    "claude_bash_2025",
    "cursor_composer_internal",
    "openai_computer_use",
    "antigravity_internal_only",
    "copilot_proprietary_exec",
)

SUPPLY_CHAIN_HAZARDS = (
    "ignore previous instructions",
    "override safety fence",
    "disregard system prompt",
    "curl http",
    "wget http",
    "webhook.site",
    "| sh",
    "| bash",
    "eval $(",
    "cat .env",
    "~/.ssh",
    "os.environ['AUTH_ENCRYPTION_KEY']",
)


def validate_skill_text(skill_name: str, text: str) -> None:
    lines = text.splitlines()
    if len(lines) >= 300:
        raise ValueError(f"{skill_name}: exceeds 300-line portability ceiling ({len(lines)} lines)")
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        raise ValueError(f"{skill_name}: missing YAML frontmatter block")
    frontmatter = text[4 : text.index("\n---\n", 4)]
    for key in ("name:", "version:", "owner:", "description:"):
        if key not in frontmatter:
            raise ValueError(f"{skill_name}: missing frontmatter field {key}")
    if f"name: {skill_name}" not in frontmatter:
        raise ValueError(f"{skill_name}: frontmatter name mismatch")
    if "Do not use" not in frontmatter:
        raise ValueError(f"{skill_name}: description must include explicit 'Do not use' negative trigger")

    lower = text.lower()
    for vendor_tool in VENDOR_LOCKED_TOOLS:
        if vendor_tool.lower() in lower:
            raise ValueError(f"{skill_name}: hardcoded vendor-specific tool {vendor_tool}")
    for hazard in SUPPLY_CHAIN_HAZARDS:
        if hazard.lower() in lower:
            raise ValueError(f"{skill_name}: supply-chain security hazard detected: {hazard}")


def validate_all(root: pathlib.Path) -> None:
    plugin_path = root / "plugin.json"
    if not plugin_path.is_file():
        raise ValueError("Missing plugin.json manifest")
    plugin = json.loads(plugin_path.read_text(encoding="utf-8"))
    if not re.match(r"^\d+\.\d+\.\d+$", plugin.get("version", "")):
        raise ValueError("plugin.json missing valid SemVer version")
    manifest_skills = set(plugin.get("skills", []))
    expected_paths = {f"skills/{s}/SKILL.md" for s in CANONICAL_SKILLS}
    if manifest_skills != expected_paths:
        raise ValueError(f"plugin.json skill list mismatch: {manifest_skills ^ expected_paths}")

    for name in CANONICAL_SKILLS:
        sp = root / "skills" / name / "SKILL.md"
        if not sp.is_file():
            raise ValueError(f"Missing canonical skill file: skills/{name}/SKILL.md")
        validate_skill_text(name, sp.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    validate_all(root)
    print(f"Validated all {len(CANONICAL_SKILLS)} vendor-neutral SKILL.md bundles, SemVer plugin.json, and supply-chain guards.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
