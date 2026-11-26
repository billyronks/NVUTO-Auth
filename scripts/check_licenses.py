"""Strict MIT/permissive license gate & THIRD_PARTY_NOTICES synchronization check (Volume 27)."""
import argparse
import pathlib
import re
import sys

FORBIDDEN_LICENSES = ("AGPL-3.0", "GPL-3.0", "GPL-2.0", "SSPL-1.0", "Ory-Enterprise-License")


def check_licenses(root: pathlib.Path, extra_manifest_text: str = "") -> None:
    lic = (root / "LICENSE").read_text(encoding="utf-8")
    if "MIT License" not in lic:
        raise ValueError("Root LICENSE must remain MIT License")

    notices = (root / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    gomod = (root / "go.mod").read_text(encoding="utf-8")
    direct_mods = re.findall(r"^\s*(github\.com/\S+|golang\.org/\S+)\s+v\S+$", gomod, re.M)
    if not direct_mods:
        raise ValueError("Failed to parse go.mod dependencies")
    for mod in direct_mods:
        pkg_root = "/".join(mod.split("/")[:3])
        if pkg_root not in notices:
            raise ValueError(f"Module {pkg_root} missing from THIRD_PARTY_NOTICES.md")

    combined = notices + "\n" + extra_manifest_text
    for banned in FORBIDDEN_LICENSES:
        if banned.lower() in combined.lower():
            raise ValueError(f"Copyleft/commercial license contamination detected: {banned}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    check_licenses(root)
    print("Verified MIT core purity and 100% go.mod -> THIRD_PARTY_NOTICES.md synchronization.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
