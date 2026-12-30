#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Kernel Hardening Atlas: Standalone Z3 SMT-LIB2 Proof Outcome Verifier.

Invokes the native `z3` binary on each `.smt2` proof artifact and strictly
asserts the expected sequence of UNSAT proofs and SAT counterexample witnesses.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

EXPECTED_OUTCOMES: dict[str, list[str]] = {
    "wx_sptm_reachability.smt2": ["unsat", "sat"],
    "cheri_vs_pac_mte.smt2": ["unsat", "sat", "sat", "unsat"],
    "xous_sv32_lending.smt2": ["unsat", "sat", "sat", "unsat"],
}


def main() -> int:
    z3_bin = shutil.which("z3")
    if not z3_bin:
        print("[Z3-SMT2] ERROR: `z3` binary not found in PATH.", file=sys.stderr)
        return 1

    z3_dir = Path(__file__).resolve().parent
    for fname, expected in EXPECTED_OUTCOMES.items():
        path = z3_dir / fname
        proc = subprocess.run(
            [z3_bin, str(path)],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            print(f"[Z3-SMT2] ERROR running {fname}:\n{proc.stderr}", file=sys.stderr)
            return proc.returncode
        actual = [
            line.strip()
            for line in proc.stdout.splitlines()
            if line.strip() in ("sat", "unsat", "unknown")
        ]
        if actual != expected:
            print(
                f"[Z3-SMT2] MISMATCH in {fname}: expected {expected}, got {actual}\n{proc.stdout}",
                file=sys.stderr,
            )
            return 1
        print(f"[Z3-SMT2] VERIFIED {fname}: outcomes={actual}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
