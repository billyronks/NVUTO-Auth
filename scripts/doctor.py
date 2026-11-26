"""Cross-platform local environment doctor with zero hardcoded user home paths (Volume 30)."""
import pathlib
import shutil
import subprocess
import sys


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    go_bin = shutil.which("go")
    if not go_bin:
        raise SystemExit("Missing `go` binary on PATH")
    go_ver = subprocess.check_output([go_bin, "version"], cwd=root, text=True).strip()
    if not (root / "go.mod").is_file() or not (root / "openapi.json").is_file():
        raise SystemExit("Repository root sanity check failed")
    print(f"Environment doctor OK | Python {sys.version.split()[0]} | {go_ver}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
