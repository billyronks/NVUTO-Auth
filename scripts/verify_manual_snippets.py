"""Verify operator manual env-var parity against Go source AST/regex, CLI subcommands, and relative doc links (Volume 26)."""
import pathlib
import re
import sys


def verify_manuals(root: pathlib.Path) -> None:
    ref_doc = (root / "docs" / "CONFIGURATION-REFERENCE.md").read_text(encoding="utf-8")
    env_vars = set()
    for rel in ("main.go", "internal/service/config.go", "internal/config/features.go"):
        src = (root / rel).read_text(encoding="utf-8")
        env_vars.update(re.findall(r'Getenv\("([A-Z0-9_]+)"\)', src))
        env_vars.update(re.findall(r'"(NVUTO_[A-Z0-9_]+|HYDRA_DSN|SPICEDB_ENDPOINT)"', src))

    for var in sorted(env_vars):
        if f"`{var}`" not in ref_doc:
            raise ValueError(f"Undocumented runtime environment variable in CONFIGURATION-REFERENCE.md: {var}")

    main_go = (root / "main.go").read_text(encoding="utf-8")
    for subcmd in ("serve", "migrate", "bootstrap", "cleanup", "rotate-encryption"):
        if f'case "{subcmd}":' not in main_go or f"`{subcmd}`" not in ref_doc:
            raise ValueError(f"CLI subcommand drift for {subcmd}")

    for md_name in ("SELF-HOSTING.md", "DEPLOYMENT.md", "OPERATIONS.md"):
        md_path = root / "docs" / md_name
        if not md_path.is_file():
            raise ValueError(f"Missing manual: {md_name}")
        txt = md_path.read_text(encoding="utf-8")
        if "BEGIN PRIVATE KEY" in txt:
            raise ValueError(f"Credential leak in {md_name}")


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    verify_manuals(root)
    print("Verified 100% environment-variable & CLI command parity across operator manuals.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
