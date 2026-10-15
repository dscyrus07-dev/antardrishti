"""Rebuild the cross-platform fixtures with zig cc (pip install ziglang).

The compiled outputs are committed, so running the tests never needs a
compiler; this script documents exactly how they were produced.

    python tests/fixtures/build_fixtures.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"

# (output name, zig target, optimization, source)
BUILDS = [
    ("features_x64.elf", "x86_64-linux-gnu", "-O2", "features.c"),
    ("features_arm64.elf", "aarch64-linux-gnu", "-O2", "features.c"),
    ("features_arm64.macho", "aarch64-macos", "-O2", "features.c"),
    ("features_x64.macho", "x86_64-macos", "-O1", "features.c"),
    ("features_riscv64.elf", "riscv64-linux-gnu", "-O2", "features.c"),
    ("sample_arm64.elf", "aarch64-linux-gnu", "-O1", "sample.c"),
    ("sample_x64.elf", "x86_64-linux-gnu", "-O1", "sample.c"),
    # Stripped builds: no symbols, so names must come from signatures.
    ("features_x64_stripped.elf", "x86_64-linux-gnu", "-O2 -s", "features.c"),
    ("stress_musl_x64.elf", "x86_64-linux-musl", "-O2 -static -s", "stress.c"),
    ("stress_musl_arm64.elf", "aarch64-linux-musl", "-O2 -static -s", "stress.c"),
]


def main() -> int:
    zig = [sys.executable, "-m", "ziglang"]
    failed = 0
    for out, target, opt, src in BUILDS:
        cmd = zig + ["cc", "-target", target, *opt.split(), "-fno-inline-functions", "-fno-stack-protector", "-o", str(HERE / out), str(SRC / src)]
        if src == "stress.c":
            cmd.append("-lm")
        res = subprocess.run(cmd, capture_output=True, text=True)
        status = "ok" if res.returncode == 0 else "FAILED"
        print(f"{status:6} {out:24} {target} {opt}")
        if res.returncode:
            failed += 1
            print(res.stderr.strip()[:2000])
    for junk in HERE.glob("*.pdb"):
        junk.unlink()
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
