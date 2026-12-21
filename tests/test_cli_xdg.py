#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for bin/kha-atlas XDG Base Directory Specification v0.8 compliance and CLI commands."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.test_pipeline import _make_valid_corpus

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "bin" / "kha-atlas"


def _load_cli_module():
    loader = importlib.machinery.SourceFileLoader("kha_atlas_cli", str(CLI_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


CLI = _load_cli_module()


class TestXdgCompliance(unittest.TestCase):
    def test_unset_empty_and_relative_xdg_fall_back_to_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()

            # Unset
            res_unset = CLI.resolve_xdg_dirs({"HOME": str(home)})
            self.assertEqual(res_unset["config_dir"], str(home / ".config" / "kha-atlas"))
            self.assertEqual(res_unset["data_dir"], str(home / ".local" / "share" / "kha-atlas"))
            self.assertEqual(res_unset["state_dir"], str(home / ".local" / "state" / "kha-atlas"))
            self.assertEqual(res_unset["cache_dir"], str(home / ".cache" / "kha-atlas"))

            # Empty strings
            res_empty = CLI.resolve_xdg_dirs(
                {
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": "",
                    "XDG_DATA_HOME": "",
                    "XDG_STATE_HOME": "",
                    "XDG_CACHE_HOME": "",
                }
            )
            self.assertEqual(res_empty, res_unset)

            # Relative paths MUST be ignored per XDG spec v0.8
            res_rel = CLI.resolve_xdg_dirs(
                {
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": "rel/cfg",
                    "XDG_DATA_HOME": "./rel/data",
                    "XDG_STATE_HOME": "../rel/state",
                    "XDG_CACHE_HOME": "cache_only",
                    "XDG_CONFIG_DIRS": "rel/a::/etc/xdg/custom:../bad",
                    "XDG_DATA_DIRS": "foo:./bar",
                }
            )
            self.assertEqual(res_rel["config_dir"], str(home / ".config" / "kha-atlas"))
            self.assertEqual(res_rel["data_dir"], str(home / ".local" / "share" / "kha-atlas"))
            self.assertEqual(res_rel["state_dir"], str(home / ".local" / "state" / "kha-atlas"))
            self.assertEqual(res_rel["cache_dir"], str(home / ".cache" / "kha-atlas"))
            self.assertEqual(res_rel["config_dirs"], ["/etc/xdg/custom"])
            self.assertEqual(res_rel["data_dirs"], ["/usr/local/share", "/usr/share"])

    def test_valid_absolute_xdg_overrides_honored(self) -> None:
        env = {
            "XDG_CONFIG_HOME": "/opt/xdg/config",
            "XDG_DATA_HOME": "/opt/xdg/data",
            "XDG_STATE_HOME": "/opt/xdg/state",
            "XDG_CACHE_HOME": "/opt/xdg/cache",
            "XDG_CONFIG_DIRS": "/etc/custom:/etc/xdg",
            "XDG_DATA_DIRS": "/opt/share:/usr/share",
        }
        # Note: HOME intentionally omitted; must still succeed when all 4 XDG_* are valid absolute!
        res = CLI.resolve_xdg_dirs(env)
        self.assertEqual(res["config_dir"], "/opt/xdg/config/kha-atlas")
        self.assertEqual(res["data_dir"], "/opt/xdg/data/kha-atlas")
        self.assertEqual(res["state_dir"], "/opt/xdg/state/kha-atlas")
        self.assertEqual(res["cache_dir"], "/opt/xdg/cache/kha-atlas")
        self.assertEqual(res["config_dirs"], ["/etc/custom", "/etc/xdg"])
        self.assertEqual(res["data_dirs"], ["/opt/share", "/usr/share"])

    def test_missing_or_relative_home_fails_cleanly_when_needed(self) -> None:
        with self.assertRaises(ValueError):
            CLI.resolve_xdg_dirs({})
        with self.assertRaises(ValueError):
            CLI.resolve_xdg_dirs({"HOME": "relative/home"})

    def test_xdg_runtime_dir_validation_and_secure_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()

            # 1. Unset -> fallback under TMPDIR (mode 0700), NEVER under HOME
            rt_unset, warn_unset, used_fb = CLI.validate_xdg_runtime_dir(
                {"HOME": str(home), "TMPDIR": str(tmp_path)}, create_fallback=True
            )
            self.assertTrue(used_fb)
            self.assertIsNotNone(warn_unset)
            assert rt_unset is not None
            self.assertFalse(str(rt_unset).startswith(str(home)))
            self.assertEqual(stat.S_IMODE(os.lstat(rt_unset).st_mode), 0o700)

            # 2. Relative XDG_RUNTIME_DIR -> rejected
            rt_rel, warn_rel, fb_rel = CLI.validate_xdg_runtime_dir(
                {"XDG_RUNTIME_DIR": "./rt", "TMPDIR": str(tmp_path)}, create_fallback=True
            )
            self.assertTrue(fb_rel)
            self.assertIn("relative", warn_rel or "")
            assert rt_rel is not None
            self.assertEqual(stat.S_IMODE(os.lstat(rt_rel).st_mode), 0o700)

            # 3. Wrong permissions (0755) -> rejected
            bad_mode_dir = tmp_path / "bad_mode_rt"
            bad_mode_dir.mkdir(mode=0o755)
            os.chmod(bad_mode_dir, 0o755)
            _, warn_mode, fb_mode = CLI.validate_xdg_runtime_dir(
                {"XDG_RUNTIME_DIR": str(bad_mode_dir), "TMPDIR": str(tmp_path)},
                create_fallback=False,
            )
            self.assertTrue(fb_mode)
            self.assertIn("0o700", warn_mode or "")

            # 4. Symlink to valid 0700 dir -> rejected
            good_dir = tmp_path / "good_rt"
            good_dir.mkdir(mode=0o700)
            os.chmod(good_dir, 0o700)
            sym_dir = tmp_path / "sym_rt"
            os.symlink(good_dir, sym_dir)
            _, warn_sym, fb_sym = CLI.validate_xdg_runtime_dir(
                {"XDG_RUNTIME_DIR": str(sym_dir), "TMPDIR": str(tmp_path)},
                create_fallback=False,
            )
            self.assertTrue(fb_sym)
            self.assertIn("symlink", warn_sym or "")

            # 5. Valid existing owned non-symlink 0700 dir -> accepted
            rt_ok, warn_ok, fb_ok = CLI.validate_xdg_runtime_dir(
                {"XDG_RUNTIME_DIR": str(good_dir)}, create_fallback=True
            )
            self.assertFalse(fb_ok)
            self.assertIsNone(warn_ok)
            self.assertEqual(rt_ok, good_dir / "kha-atlas")
            self.assertEqual(stat.S_IMODE(os.lstat(rt_ok).st_mode), 0o700)

    def test_ensure_private_dir_never_chmods_existing_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "preexisting_config"
            parent.mkdir()
            os.chmod(parent, 0o755)
            child = parent / "kha-atlas"

            CLI.ensure_private_dir(child)
            self.assertEqual(stat.S_IMODE(os.lstat(parent).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(child).st_mode), 0o700)

    def test_cli_subcommands_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            corpus_file = tmp_path / "corpus.json"
            corpus_file.write_text(json.dumps(_make_valid_corpus()), encoding="utf-8")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "TMPDIR": str(tmp_path),
            }
            # stats
            proc = subprocess.run(
                [sys.executable, str(CLI_PATH), "stats", "--corpus", str(corpus_file), "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            stats = json.loads(proc.stdout)
            self.assertEqual(stats["counts"]["nodes"], 2)
            self.assertEqual(stats["counts"]["leaf_nodes"], 1)

            # query --leaf-only
            proc_q = subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "query",
                    "--corpus",
                    str(corpus_file),
                    "--leaf-only",
                    "--json",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            nodes = json.loads(proc_q.stdout)
            self.assertEqual([n["id"] for n in nodes], ["node_leaf"])

            # show
            proc_s = subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "show",
                    "node_leaf",
                    "--corpus",
                    str(corpus_file),
                    "--json",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            dossier = json.loads(proc_s.stdout)
            self.assertEqual(dossier["node"]["short_label"], "XNU SPTM")
            self.assertEqual(len(dossier["claims"]), 1)

            # audit
            proc_a = subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "audit",
                    "--corpus",
                    str(corpus_file),
                    "--json",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            audit_res = json.loads(proc_a.stdout)
            self.assertTrue(audit_res["ok"])

    def test_serve_port_conflict_exits_cleanly_without_leaking_runtime_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "tmpdir"
            rt_tmp.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "TMPDIR": str(rt_tmp),
            }

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
                blocker.bind(("127.0.0.1", 0))
                blocker.listen(1)
                busy_port = blocker.getsockname()[1]

                proc = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_PATH),
                        "serve",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(busy_port),
                        "--web-dir",
                        str(web_dir),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertIn("ERROR: cannot bind", proc.stderr)
            self.assertIn("already in use", proc.stderr)
            self.assertIn("--port 0", proc.stderr)
            self.assertEqual(list(rt_tmp.iterdir()), [])
            self.assertFalse((home / ".local" / "state" / "kha-atlas").exists())

    def test_serve_invalid_port_and_missing_web_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            empty_web = tmp_path / "empty_web"
            empty_web.mkdir()
            valid_web = tmp_path / "valid_web"
            valid_web.mkdir()
            (valid_web / "index.html").write_text("<!doctype html>\n", encoding="utf-8")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "TMPDIR": str(tmp_path),
            }

            for bad_port in ("-1", "70000"):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_PATH),
                        "serve",
                        "--port",
                        bad_port,
                        "--web-dir",
                        str(valid_web),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertIn("Port must be between 0 and 65535", proc.stderr)

            proc_missing = subprocess.run(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "serve",
                    "--port",
                    "0",
                    "--web-dir",
                    str(empty_web),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_missing.returncode, 1)
            self.assertIn("index.html not found", proc_missing.stderr)

    def test_serve_lifecycle_cleans_up_pid_and_fallback_runtime_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "tmpdir"
            rt_tmp.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "TMPDIR": str(rt_tmp),
            }
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "serve",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--web-dir",
                    str(web_dir),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                line = proc.stdout.readline().strip()
                self.assertRegex(line, r"^Serving Kernel Hardening Atlas .* on http://127\.0\.0\.1:\d+/$")
                rt_dirs = list(rt_tmp.glob("kha-atlas-runtime-*"))
                self.assertEqual(len(rt_dirs), 1)
                pid_file = rt_dirs[0] / "serve.pid"
                self.assertTrue(pid_file.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(pid_file).st_mode), 0o600)
                self.assertEqual(pid_file.read_text(encoding="utf-8").strip(), str(proc.pid))

                serve_log = home / ".local" / "state" / "kha-atlas" / "serve.log"
                self.assertTrue(serve_log.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(serve_log).st_mode), 0o600)
                self.assertIn("http://127.0.0.1:", serve_log.read_text(encoding="utf-8"))
            finally:
                proc.terminate()
                _, stderr = proc.communicate(timeout=5)

            self.assertEqual(proc.returncode, 0)
            self.assertIn("WARNING: XDG_RUNTIME_DIR", stderr)
            self.assertEqual(list(rt_tmp.iterdir()), [])

    def test_serve_lifecycle_with_valid_xdg_runtime_dir_preserves_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_root = tmp_path / "xdg_rt"
            rt_root.mkdir(mode=0o700)
            os.chmod(rt_root, 0o700)
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "TMPDIR": str(tmp_path),
                "XDG_RUNTIME_DIR": str(rt_root),
            }
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(CLI_PATH),
                    "serve",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--web-dir",
                    str(web_dir),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                line = proc.stdout.readline().strip()
                self.assertRegex(line, r"^Serving Kernel Hardening Atlas .* on http://127\.0\.0\.1:\d+/$")
                app_rt = rt_root / "kha-atlas"
                pid_file = app_rt / "serve.pid"
                self.assertTrue(pid_file.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(pid_file).st_mode), 0o600)
                self.assertEqual(pid_file.read_text(encoding="utf-8").strip(), str(proc.pid))
            finally:
                proc.terminate()
                _, stderr = proc.communicate(timeout=5)

            self.assertEqual(proc.returncode, 0)
            self.assertEqual(stderr, "")
            self.assertFalse((rt_root / "kha-atlas" / "serve.pid").exists())
            self.assertTrue((rt_root / "kha-atlas").is_dir())


if __name__ == "__main__":
    unittest.main()
