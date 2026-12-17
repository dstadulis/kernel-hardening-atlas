#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for stateless .agents/hooks/tcb_guard.py TCB lifecycle hook."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HOOK_PATH = REPO_ROOT / ".agents" / "hooks" / "tcb_guard.py"


class TestTcbGuardHook(unittest.TestCase):
    def _run_hook(self, raw: bytes, phase: str = "pre") -> tuple[int, dict[str, object]]:
        proc = subprocess.run(
            [sys.executable, "-B", str(HOOK_PATH), "--phase", phase],
            input=raw,
            capture_output=True,
            check=False,
        )
        return proc.returncode, json.loads(proc.stdout.decode("utf-8"))

    def test_malformed_json_fails_closed(self) -> None:
        rc, out = self._run_hook(b"{not-valid-json")
        self.assertNotEqual(rc, 0)
        self.assertEqual(out["decision"], "deny")

    def test_blocks_destructive_git_and_gh_merge(self) -> None:
        for cmd in (
            "git reset --hard HEAD~1",
            "git push --force origin main",
            "gh pr merge 42",
            "make -f GNUmakefile verify-all",
            "git commit -m 'unknown: bad subsystem'",
            "git commit -m 'forge: Capitalized summary'",
            "git commit -m 'forge: trailing period.'",
        ):
            payload = json.dumps({"tool_input": {"CommandLine": cmd}}).encode("utf-8")
            rc, out = self._run_hook(payload)
            self.assertNotEqual(rc, 0, f"expected deny for {cmd}")
            self.assertEqual(out["decision"], "deny")

    def test_allows_valid_commit_and_commands(self) -> None:
        for cmd in (
            "make verify-python",
            "git commit -m 'forge: initialize schema and pipeline'",
        ):
            payload = json.dumps({"tool_input": {"CommandLine": cmd}}).encode("utf-8")
            rc, out = self._run_hook(payload)
            self.assertEqual(rc, 0, f"expected allow for {cmd}: {out}")
            self.assertEqual(out["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
