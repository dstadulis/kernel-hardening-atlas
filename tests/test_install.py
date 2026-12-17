#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hermetic tests for `make install` and `make uninstall` using DESTDIR/PREFIX staging."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestMakeInstallUninstall(unittest.TestCase):
    def test_hermetic_install_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            destdir = tmp_path / "stage"
            prefix = Path("/opt/kha-test-prefix")
            fake_home = tmp_path / "home"
            fake_home.mkdir()

            # Pre-create parent prefix dir with non-0700 perms to verify make install never chmods it
            pre_prefix = destdir / prefix.relative_to("/")
            pre_prefix.mkdir(parents=True)
            os.chmod(pre_prefix, 0o755)

            # Place an unrelated sentinel file in bin/ to prove uninstall never uses broad rm -rf
            pre_bin = pre_prefix / "bin"
            pre_bin.mkdir()
            os.chmod(pre_bin, 0o755)
            sentinel = pre_bin / "unrelated-tool"
            sentinel.write_text("#!/bin/sh\necho keep\n", encoding="utf-8")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(fake_home),
                "TMPDIR": str(tmp_path),
            }

            subprocess.run(
                ["make", "install", f"DESTDIR={destdir}", f"PREFIX={prefix}"],
                cwd=REPO_ROOT,
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )

            installed_bin = pre_bin / "kha-atlas"
            installed_schema = pre_prefix / "share" / "kha-atlas" / "schemas" / "knowledge_graph.schema.json"
            installed_audit = pre_prefix / "share" / "kha-atlas" / "pipeline" / "audit_corpus.py"

            self.assertTrue(installed_bin.is_file())
            self.assertTrue(installed_schema.is_file())
            self.assertTrue(installed_audit.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(installed_bin).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(installed_schema).st_mode), 0o644)
            # Pre-existing parent permissions untouched
            self.assertEqual(stat.S_IMODE(os.lstat(pre_prefix).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(pre_bin).st_mode), 0o755)

            # Installed CLI executes cleanly and locates its staged share/kha-atlas root
            proc = subprocess.run(
                [str(installed_bin), "paths", "--json"],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(
                os.path.realpath(payload["asset_root"]),
                os.path.realpath(pre_prefix / "share" / "kha-atlas"),
            )

            # Verify running installed CLI audit writes zero __pycache__ bytecode into PREFIX
            installed_corpus = pre_prefix / "share" / "kha-atlas" / "data" / "corpus.json"
            if installed_corpus.is_file():
                subprocess.run(
                    [str(installed_bin), "audit", "--json"],
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertFalse(
                    (pre_prefix / "share" / "kha-atlas" / "pipeline" / "__pycache__").exists()
                )

            # Verify make uninstall removes exact installed files and app dirs while preserving sentinel
            subprocess.run(
                ["make", "uninstall", f"DESTDIR={destdir}", f"PREFIX={prefix}"],
                cwd=REPO_ROOT,
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertFalse(installed_bin.exists())
            self.assertFalse(installed_schema.exists())
            self.assertFalse(installed_audit.exists())
            self.assertFalse((pre_prefix / "share" / "kha-atlas").exists())
            self.assertTrue(sentinel.is_file())


if __name__ == "__main__":
    unittest.main()
