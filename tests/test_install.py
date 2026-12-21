#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hermetic tests for `make install` and `make uninstall` using DESTDIR/PREFIX staging."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import select
import stat
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

PIPELINE_MODULES = (
    "__init__.py",
    "schema_check.py",
    "audit_corpus.py",
    "build_corpus.py",
    "export_formal.py",
    "audit_formal.py",
)

SERVE_BANNER_RE = re.compile(
    r"^Serving Kernel Hardening Atlas \((.+)\) on (http://127\.0\.0\.1:(\d+)/)$"
)


@dataclass(frozen=True)
class StagedInstall:
    tmp_path: Path
    destdir: Path
    prefix: Path
    pre_prefix: Path
    pre_bin: Path
    pre_share: Path
    share_dir: Path
    installed_bin: Path
    bin_sentinel: Path
    share_sentinel: Path
    fake_home: Path
    rt_tmp: Path
    env: dict[str, str]


def _snapshot_tree(root: Path) -> dict[str, tuple[int, int]]:
    """Capture relative path -> (permission_mode, file_size_or_-1) under root."""
    snapshot: dict[str, tuple[int, int]] = {}
    for entry in sorted(root.rglob("*")):
        st = os.lstat(entry)
        size = st.st_size if stat.S_ISREG(st.st_mode) else -1
        snapshot[str(entry.relative_to(root))] = (stat.S_IMODE(st.st_mode), size)
    return snapshot


def _is_sandbox_eperm(exc: BaseException) -> bool:
    """Return True only when an OS/URL error is caused by sandbox loopback connect EPERM."""
    if isinstance(exc, PermissionError):
        return True
    if isinstance(exc, OSError) and exc.errno in (errno.EPERM, errno.EACCES):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        return _is_sandbox_eperm(exc.reason)
    return False


def _read_first_line(proc: subprocess.Popen[str], timeout: float = 10.0) -> str:
    """Read a single startup line from proc.stdout with a bounded timeout."""
    assert proc.stdout is not None
    ready, _, _ = select.select([proc.stdout.fileno()], [], [], timeout)
    if not ready:
        raise TimeoutError(f"Timed out after {timeout}s waiting for serve startup banner")
    return proc.stdout.readline().strip()


@contextlib.contextmanager
def _staged_install() -> Iterator[StagedInstall]:
    """Run `make install` into an isolated TemporaryDirectory DESTDIR/PREFIX."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        destdir = tmp_path / "stage"
        prefix = Path("/opt/kha-test-prefix")
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        rt_tmp = tmp_path / "tmpdir"
        rt_tmp.mkdir()

        # Pre-create parent prefix/bin/share dirs with 0755 to verify install never chmods them.
        pre_prefix = destdir / prefix.relative_to("/")
        pre_bin = pre_prefix / "bin"
        pre_share = pre_prefix / "share"
        pre_prefix.mkdir(parents=True)
        os.chmod(pre_prefix, 0o755)
        pre_bin.mkdir()
        os.chmod(pre_bin, 0o755)
        pre_share.mkdir()
        os.chmod(pre_share, 0o755)

        # Place unrelated sentinel files to verify uninstall never uses broad rm -rf.
        bin_sentinel = pre_bin / "unrelated-tool"
        bin_sentinel.write_text("#!/bin/sh\necho keep\n", encoding="utf-8")
        os.chmod(bin_sentinel, 0o755)
        share_sentinel = pre_share / "unrelated-app-marker"
        share_sentinel.write_text("keep-me\n", encoding="utf-8")
        os.chmod(share_sentinel, 0o644)

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(fake_home),
            "TMPDIR": str(rt_tmp),
        }

        subprocess.run(
            ["make", "install", f"DESTDIR={destdir}", f"PREFIX={prefix}"],
            cwd=REPO_ROOT,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )

        yield StagedInstall(
            tmp_path=tmp_path,
            destdir=destdir,
            prefix=prefix,
            pre_prefix=pre_prefix,
            pre_bin=pre_bin,
            pre_share=pre_share,
            share_dir=pre_prefix / "share" / "kha-atlas",
            installed_bin=pre_bin / "kha-atlas",
            bin_sentinel=bin_sentinel,
            share_sentinel=share_sentinel,
            fake_home=fake_home,
            rt_tmp=rt_tmp,
            env=env,
        )


class TestMakeInstallUninstall(unittest.TestCase):
    def _run_uninstall(self, staged: StagedInstall) -> None:
        subprocess.run(
            ["make", "uninstall", f"DESTDIR={staged.destdir}", f"PREFIX={staged.prefix}"],
            cwd=REPO_ROOT,
            env=staged.env,
            check=True,
            capture_output=True,
            text=True,
        )

    def _assert_uninstalled_cleanly(self, staged: StagedInstall) -> None:
        self.assertFalse(staged.installed_bin.exists())
        self.assertFalse((staged.share_dir / "schemas" / "knowledge_graph.schema.json").exists())
        for mod in PIPELINE_MODULES:
            self.assertFalse((staged.share_dir / "pipeline" / mod).exists())
        self.assertFalse((staged.share_dir / "data" / "corpus.json").exists())
        self.assertFalse((staged.share_dir / "data" / "z3_exploit_matrix.json").exists())
        self.assertFalse((staged.share_dir / "web").exists())
        self.assertFalse(staged.share_dir.exists())

        # Unrelated sentinels and pre-existing parent directory modes remain intact.
        self.assertTrue(staged.bin_sentinel.is_file())
        self.assertEqual(
            staged.bin_sentinel.read_text(encoding="utf-8"), "#!/bin/sh\necho keep\n"
        )
        self.assertEqual(stat.S_IMODE(os.lstat(staged.bin_sentinel).st_mode), 0o755)
        self.assertTrue(staged.share_sentinel.is_file())
        self.assertEqual(staged.share_sentinel.read_text(encoding="utf-8"), "keep-me\n")
        self.assertEqual(stat.S_IMODE(os.lstat(staged.pre_prefix).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.lstat(staged.pre_bin).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.lstat(staged.pre_share).st_mode), 0o755)

    def test_install_artifacts_permissions_and_clean_uninstall(self) -> None:
        with _staged_install() as staged:
            # Binary installed with 0755 as a regular file.
            bin_st = os.lstat(staged.installed_bin)
            self.assertTrue(stat.S_ISREG(bin_st.st_mode))
            self.assertEqual(stat.S_IMODE(bin_st.st_mode), 0o755)

            # Schema installed with 0644.
            installed_schema = staged.share_dir / "schemas" / "knowledge_graph.schema.json"
            self.assertTrue(installed_schema.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(installed_schema).st_mode), 0o644)

            # All pipeline modules installed with 0644.
            for mod in PIPELINE_MODULES:
                installed_mod = staged.share_dir / "pipeline" / mod
                self.assertTrue(installed_mod.is_file(), f"Missing installed pipeline/{mod}")
                self.assertEqual(stat.S_IMODE(os.lstat(installed_mod).st_mode), 0o644)

            # Data files installed with 0644 whenever present in the repository.
            for data_name in ("corpus.json", "z3_exploit_matrix.json"):
                src_data = REPO_ROOT / "data" / data_name
                if src_data.is_file():
                    dst_data = staged.share_dir / "data" / data_name
                    self.assertTrue(dst_data.is_file(), f"Missing installed data/{data_name}")
                    dst_st = os.lstat(dst_data)
                    self.assertEqual(stat.S_IMODE(dst_st.st_mode), 0o644)
                    self.assertEqual(dst_st.st_size, src_data.stat().st_size)

            # Built web/dist files installed recursively with 0644 whenever present.
            src_web_dist = REPO_ROOT / "web" / "dist"
            if src_web_dist.is_dir():
                src_files = sorted(p for p in src_web_dist.rglob("*") if p.is_file())
                self.assertGreater(len(src_files), 0)
                for src_file in src_files:
                    rel = src_file.relative_to(src_web_dist)
                    dst_file = staged.share_dir / "web" / "dist" / rel
                    self.assertTrue(dst_file.is_file(), f"Missing installed web/dist/{rel}")
                    dst_st = os.lstat(dst_file)
                    self.assertEqual(stat.S_IMODE(dst_st.st_mode), 0o644)
                    self.assertEqual(dst_st.st_size, src_file.stat().st_size)

            # Pre-existing parent directories retain original 0755 permissions.
            self.assertEqual(stat.S_IMODE(os.lstat(staged.pre_prefix).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(staged.pre_bin).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(staged.pre_share).st_mode), 0o755)

            # Zero __pycache__ artifacts installed.
            self.assertEqual(list(staged.pre_prefix.rglob("__pycache__")), [])

            # Uninstall removes every installed artifact and app directory cleanly; idempotent.
            self._run_uninstall(staged)
            self._assert_uninstalled_cleanly(staged)
            self._run_uninstall(staged)
            self._assert_uninstalled_cleanly(staged)

    def test_installed_cli_executes_paths_stats_query_show_and_audit(self) -> None:
        with _staged_install() as staged:
            prefix_snapshot = _snapshot_tree(staged.pre_prefix)
            real_share = os.path.realpath(staged.share_dir)

            # 1. `paths` (JSON + text) resolves asset_root to staged share/kha-atlas.
            proc_paths_json = subprocess.run(
                [str(staged.installed_bin), "paths", "--json"],
                cwd=staged.tmp_path,
                env=staged.env,
                check=True,
                capture_output=True,
                text=True,
            )
            paths_payload = json.loads(proc_paths_json.stdout)
            self.assertEqual(os.path.realpath(paths_payload["asset_root"]), real_share)
            self.assertEqual(
                paths_payload["config_dir"], str(staged.fake_home / ".config" / "kha-atlas")
            )
            self.assertEqual(
                paths_payload["data_dir"],
                str(staged.fake_home / ".local" / "share" / "kha-atlas"),
            )
            self.assertEqual(
                paths_payload["state_dir"],
                str(staged.fake_home / ".local" / "state" / "kha-atlas"),
            )
            self.assertEqual(
                paths_payload["cache_dir"], str(staged.fake_home / ".cache" / "kha-atlas")
            )
            self.assertTrue(paths_payload["runtime_fallback"])
            self.assertIsNone(paths_payload["runtime_dir"])

            proc_paths_txt = subprocess.run(
                [str(staged.installed_bin), "paths"],
                cwd=staged.tmp_path,
                env=staged.env,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn(f"asset_root: {real_share}", proc_paths_txt.stdout)
            self.assertIn("config_dir:", proc_paths_txt.stdout)
            self.assertIn("state_dir:", proc_paths_txt.stdout)

            src_corpus = REPO_ROOT / "data" / "corpus.json"
            if src_corpus.is_file():
                installed_corpus = staged.share_dir / "data" / "corpus.json"
                self.assertTrue(installed_corpus.is_file())
                corpus = json.loads(src_corpus.read_text(encoding="utf-8"))
                expected_nodes = len(corpus["nodes"])
                expected_leaves = sum(1 for n in corpus["nodes"] if n["is_leaf"])
                expected_cheri_leaves = [
                    n["id"]
                    for n in corpus["nodes"]
                    if n["os_lineage"] == "cheri" and n["is_leaf"]
                ]
                self.assertGreater(expected_nodes, 0)
                self.assertGreater(expected_leaves, 0)
                self.assertGreater(len(expected_cheri_leaves), 0)

                # 2. `stats` (JSON + text) reports exact corpus counts from staged data/.
                proc_stats_json = subprocess.run(
                    [str(staged.installed_bin), "stats", "--json"],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                stats_payload = json.loads(proc_stats_json.stdout)
                self.assertEqual(stats_payload["counts"]["nodes"], expected_nodes)
                self.assertEqual(stats_payload["counts"]["leaf_nodes"], expected_leaves)
                self.assertEqual(stats_payload["counts"]["edges"], len(corpus["edges"]))
                self.assertEqual(
                    stats_payload["counts"]["cross_links"], len(corpus["cross_links"])
                )
                self.assertEqual(stats_payload["counts"]["claims"], len(corpus["claims"]))
                self.assertEqual(stats_payload["counts"]["sources"], len(corpus["sources"]))
                self.assertEqual(
                    stats_payload["counts"]["hardware_primitives"],
                    len(corpus["hardware_primitives"]),
                )
                self.assertIn("cheri", stats_payload["nodes_by_lineage"])
                self.assertEqual(
                    stats_payload["leaves_by_lineage"]["cheri"], len(expected_cheri_leaves)
                )

                proc_stats_txt = subprocess.run(
                    [str(staged.installed_bin), "stats"],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn(
                    f"{expected_nodes} nodes ({expected_leaves} leaves)",
                    proc_stats_txt.stdout,
                )
                self.assertIn("Lineages:", proc_stats_txt.stdout)
                self.assertIn("Hardware Coupling Tiers:", proc_stats_txt.stdout)
                self.assertIn("cheri", proc_stats_txt.stdout)

                # 3. `query --lineage cheri --leaf-only` (JSON + text).
                proc_query_json = subprocess.run(
                    [
                        str(staged.installed_bin),
                        "query",
                        "--lineage",
                        "cheri",
                        "--leaf-only",
                        "--json",
                    ],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                query_nodes = json.loads(proc_query_json.stdout)
                self.assertGreater(len(query_nodes), 0)
                self.assertEqual([n["id"] for n in query_nodes], expected_cheri_leaves)
                self.assertTrue(
                    all(n["os_lineage"] == "cheri" and n["is_leaf"] for n in query_nodes)
                )

                proc_query_txt = subprocess.run(
                    [
                        str(staged.installed_bin),
                        "query",
                        "--lineage",
                        "cheri",
                        "--leaf-only",
                    ],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn("[LEAF]", proc_query_txt.stdout)
                self.assertIn("cheri", proc_query_txt.stdout)
                self.assertIn(expected_cheri_leaves[0], proc_query_txt.stdout)
                self.assertIn(f"Total: {len(query_nodes)} node(s)", proc_query_txt.stdout)

                # 4. `show xnu_sptm` (JSON + text) and unknown node failure.
                proc_show_json = subprocess.run(
                    [str(staged.installed_bin), "show", "xnu_sptm", "--json"],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                dossier = json.loads(proc_show_json.stdout)
                self.assertEqual(dossier["node"]["id"], "xnu_sptm")
                self.assertTrue(dossier["node"]["is_leaf"])
                self.assertIsInstance(dossier["node"]["reconstruction_spec"], dict)
                self.assertGreater(len(dossier["claims"]), 0)
                self.assertGreater(len(dossier["sources"]), 0)
                self.assertGreater(len(dossier["hardware_primitives"]), 0)

                proc_show_txt = subprocess.run(
                    [str(staged.installed_bin), "show", "xnu_sptm"],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn("(xnu_sptm)", proc_show_txt.stdout)
                self.assertIn(dossier["node"]["name"], proc_show_txt.stdout)
                self.assertIn("Clean-Room Specification:", proc_show_txt.stdout)
                self.assertIn("Claims (", proc_show_txt.stdout)
                self.assertIn("Sources (", proc_show_txt.stdout)

                for extra_args in ([], ["--json"]):
                    proc_show_missing = subprocess.run(
                        [
                            str(staged.installed_bin),
                            "show",
                            "nonexistent_node_id",
                            *extra_args,
                        ],
                        cwd=staged.tmp_path,
                        env=staged.env,
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(proc_show_missing.returncode, 1)
                    self.assertEqual(proc_show_missing.stdout, "")
                    self.assertNotIn("Traceback", proc_show_missing.stderr)
                    self.assertIn("nonexistent_node_id", proc_show_missing.stderr)
                    self.assertIn("not found", proc_show_missing.stderr)

                # 5. `audit` (JSON + text) passes with ZERO __pycache__ written into PREFIX.
                proc_audit_json = subprocess.run(
                    [str(staged.installed_bin), "audit", "--json"],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                audit_payload = json.loads(proc_audit_json.stdout)
                self.assertTrue(audit_payload["ok"])
                self.assertEqual(audit_payload["errors"], [])
                self.assertEqual(audit_payload["stats"]["nodes"], expected_nodes)
                self.assertEqual(audit_payload["stats"]["leaf_nodes"], expected_leaves)

                proc_audit_txt = subprocess.run(
                    [str(staged.installed_bin), "audit"],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn("[PASS]", proc_audit_txt.stdout)
                self.assertIn(os.path.realpath(installed_corpus), proc_audit_txt.stdout)
                self.assertIn(
                    f"nodes={expected_nodes} leaves={expected_leaves}",
                    proc_audit_txt.stdout,
                )

            # No bytecode, no new files, no permission drift in PREFIX, and no $HOME dotfiles.
            self.assertEqual(list(staged.pre_prefix.rglob("__pycache__")), [])
            self.assertEqual(list(staged.pre_prefix.rglob("*.pyc")), [])
            self.assertEqual(_snapshot_tree(staged.pre_prefix), prefix_snapshot)
            self.assertFalse((staged.fake_home / ".kha-atlas").exists())
            self.assertFalse((staged.fake_home / ".kha-atlasrc").exists())

            self._run_uninstall(staged)
            self._assert_uninstalled_cleanly(staged)

    def test_installed_cli_serve_lifecycle_and_duplicate_conflict(self) -> None:
        if not (REPO_ROOT / "web" / "dist" / "index.html").is_file():
            self.skipTest("web/dist/index.html not built; run `make verify-web` first")

        with _staged_install() as staged:
            installed_web_dist = staged.share_dir / "web" / "dist"
            self.assertTrue((installed_web_dist / "index.html").is_file())
            prefix_snapshot = _snapshot_tree(staged.pre_prefix)

            proc = subprocess.Popen(
                [str(staged.installed_bin), "serve", "--port", "0"],
                cwd=staged.tmp_path,
                env=staged.env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                banner = _read_first_line(proc)
                if not banner:
                    _, err_out = proc.communicate(timeout=5)
                    self.fail(f"Installed `kha-atlas serve` exited early: {err_out!r}")

                match = SERVE_BANNER_RE.match(banner)
                self.assertIsNotNone(match, f"Unexpected serve banner: {banner!r}")
                assert match is not None
                served_root_str, hosted_url, port_str = match.groups()
                self.assertEqual(
                    os.path.realpath(served_root_str), os.path.realpath(installed_web_dist)
                )

                # Probe live HTTP serving (bypassing proxies) when loopback connect is permitted.
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    with opener.open(hosted_url, timeout=3) as resp:
                        body = resp.read().decode("utf-8", errors="replace")
                        self.assertEqual(resp.status, 200)
                        self.assertIn("<!doctype html>", body.lower())
                        self.assertIn("Kernel Hardening Atlas", body)
                except (PermissionError, OSError, urllib.error.URLError) as exc:
                    if not _is_sandbox_eperm(exc):
                        raise

                # Verify isolated 0700 fallback runtime dir + 0600 serve.pid under TMPDIR (not HOME).
                rt_dirs = list(staged.rt_tmp.glob("kha-atlas-runtime-*"))
                self.assertEqual(len(rt_dirs), 1)
                rt_dir = rt_dirs[0]
                self.assertFalse(str(rt_dir).startswith(str(staged.fake_home)))
                self.assertEqual(stat.S_IMODE(os.lstat(rt_dir).st_mode), 0o700)

                pid_file = rt_dir / "serve.pid"
                self.assertTrue(pid_file.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(pid_file).st_mode), 0o600)
                self.assertEqual(pid_file.read_text(encoding="utf-8").strip(), str(proc.pid))

                # Verify 0700 XDG state dir + 0600 serve.log + 0600 serve_instances.json under HOME.
                state_dir = staged.fake_home / ".local" / "state" / "kha-atlas"
                self.assertEqual(stat.S_IMODE(os.lstat(state_dir).st_mode), 0o700)
                serve_log = state_dir / "serve.log"
                self.assertTrue(serve_log.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(serve_log).st_mode), 0o600)
                log_text = serve_log.read_text(encoding="utf-8")
                self.assertIn(hosted_url, log_text)
                self.assertIn(served_root_str, log_text)

                registry_file = state_dir / "serve_instances.json"
                self.assertTrue(registry_file.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(registry_file).st_mode), 0o600)
                reg_payload = json.loads(registry_file.read_text(encoding="utf-8"))
                self.assertEqual(reg_payload["version"], 1)
                self.assertEqual(len(reg_payload["instances"]), 1)
                inst = reg_payload["instances"][0]
                self.assertEqual(inst["pid"], proc.pid)
                self.assertEqual(inst["host"], "127.0.0.1")
                self.assertEqual(inst["port"], int(port_str))
                self.assertEqual(inst["url"], hosted_url)
                self.assertEqual(
                    os.path.realpath(inst["web_root"]), os.path.realpath(installed_web_dist)
                )
                self.assertRegex(inst["started_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

                # Launch a second installed `kha-atlas serve` on the exact same port.
                dup = subprocess.run(
                    [str(staged.installed_bin), "serve", "--port", port_str],
                    cwd=staged.tmp_path,
                    env=staged.env,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(dup.returncode, 1)
                self.assertEqual(dup.stdout, "")
                self.assertNotIn("Traceback", dup.stderr)
                expected_conflict = (
                    f"ERROR: Kernel Hardening Atlas is already running at {hosted_url} "
                    f"(pid {proc.pid}). Open {hosted_url} or start a separate instance "
                    "with --port <port> (or --port 0)."
                )
                self.assertIn(expected_conflict, dup.stderr)
                # Second failing instance must NOT leak another fallback runtime dir
                # and must leave the first server alive and registered.
                self.assertEqual(list(staged.rt_tmp.glob("kha-atlas-runtime-*")), [rt_dir])
                self.assertIsNone(proc.poll())
                reg_after_dup = json.loads(registry_file.read_text(encoding="utf-8"))
                self.assertEqual(len(reg_after_dup["instances"]), 1)
                self.assertEqual(reg_after_dup["instances"][0]["pid"], proc.pid)
            finally:
                proc.terminate()
                try:
                    _, stderr = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    _, stderr = proc.communicate(timeout=5)
                    self.fail("Installed `kha-atlas serve` did not exit cleanly on SIGTERM")

            self.assertEqual(proc.returncode, 0)
            self.assertIn("WARNING: XDG_RUNTIME_DIR", stderr)
            self.assertFalse(pid_file.exists())
            self.assertEqual(list(staged.rt_tmp.iterdir()), [])
            self.assertEqual(stat.S_IMODE(os.lstat(registry_file).st_mode), 0o600)
            self.assertEqual(
                json.loads(registry_file.read_text(encoding="utf-8")),
                {"version": 1, "instances": []},
            )
            self.assertEqual(_snapshot_tree(staged.pre_prefix), prefix_snapshot)
            self.assertEqual(list(staged.pre_prefix.rglob("__pycache__")), [])
            self.assertEqual(list(staged.pre_prefix.rglob("*.pyc")), [])
            self.assertFalse((staged.fake_home / ".kha-atlas").exists())
            self.assertFalse((staged.fake_home / ".kha-atlasrc").exists())

            self._run_uninstall(staged)
            self._assert_uninstalled_cleanly(staged)


if __name__ == "__main__":
    unittest.main()
