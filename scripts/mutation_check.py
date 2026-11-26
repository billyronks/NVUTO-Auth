"""Targeted security mutation testing runner on crypto.go and stepup.go enforcing >= 85% mutation kill rate (Volume 17)."""
import os
import pathlib
import shutil
import subprocess
import sys
import uuid

MUTANTS = [
    (
        "internal/service/crypto.go",
        "subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1",
        "subtle.ConstantTimeCompare([]byte(a), []byte(b)) != 1",
    ),
    (
        "internal/service/crypto.go",
        "const bcryptMinCost = 12",
        "const bcryptMinCost = 4",
    ),
    (
        "internal/service/stepup.go",
        "if mfaEnrolled && !factorVerified {",
        "if false && mfaEnrolled && !factorVerified {",
    ),
    (
        "internal/service/stepup.go",
        "if now.Before(issuedAt) || now.Sub(issuedAt) > stepUpTTL {",
        "if false {",
    ),
]


def run_mutations(root: pathlib.Path) -> tuple[int, int]:
    sandbox_dir = root / ".cache" / ("mut-" + uuid.uuid4().hex[:8])
    shutil.copytree(
        root,
        sandbox_dir,
        ignore=shutil.ignore_patterns(".git", ".cache", ".local", "dist", "artifacts"),
    )
    env = os.environ.copy()
    env["GOCACHE"] = str(root / ".cache/go-build")
    env["GOMODCACHE"] = str(root / ".cache/go-mod")
    env["GOFLAGS"] = "-p=2"

    killed = 0
    try:
        for rel_file, original, mutated in MUTANTS:
            target = sandbox_dir / rel_file
            src = target.read_text(encoding="utf-8")
            if original not in src:
                raise RuntimeError(f"Mutant anchor missing in {rel_file}: {original}")
            target.write_text(src.replace(original, mutated, 1), encoding="utf-8")
            try:
                res = subprocess.run(
                    ["go", "test", "./internal/service/..."],
                    cwd=sandbox_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    killed += 1
            finally:
                target.write_text(src, encoding="utf-8")
    finally:
        shutil.rmtree(sandbox_dir, ignore_errors=True)
    return killed, len(MUTANTS)


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    killed, total = run_mutations(root)
    rate = killed / total
    print(f"Security mutation kill rate: {killed}/{total} ({rate:.0%})")
    if rate < 0.85:
        raise SystemExit(f"Mutation kill rate {rate:.0%} below 85% floor")
    return 0


if __name__ == "__main__":
    sys.exit(main())

