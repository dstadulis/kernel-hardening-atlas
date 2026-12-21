#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for bin/kha-atlas XDG Base Directory Specification v0.8 compliance and CLI commands."""

from __future__ import annotations

import contextlib
import copy
import errno
import functools
import http.client
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from tests.test_pipeline import _make_valid_corpus, _sample_spec

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "bin" / "kha-atlas"
REAL_CORPUS_PATH = REPO_ROOT / "data" / "corpus.json"
REAL_WEB_DIST = REPO_ROOT / "web" / "dist"
SCHEMA_PATH = REPO_ROOT / "schemas" / "knowledge_graph.schema.json"


def _load_cli_module():
    loader = importlib.machinery.SourceFileLoader("kha_atlas_cli", str(CLI_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


CLI = _load_cli_module()


def _base_env(home: Path, tmpdir: Path, **extra: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "TMPDIR": str(tmpdir),
    }
    env.update(extra)
    return env


def _run_cli(
    args: list[str],
    env: dict[str, str],
    *,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(CLI_PATH), *args],
        env=env,
        capture_output=True,
        text=True,
        check=check,
    )


def _make_rich_corpus() -> dict[str, Any]:
    """Build a schema-valid synthetic corpus spanning multiple eras, lineages, tiers, and categories."""
    doc: dict[str, Any] = copy.deepcopy(_make_valid_corpus())
    doc["eras"].append(
        {
            "id": "era_foundations",
            "name": "Early Software Mitigations Era",
            "start_year": 1998,
            "end_year": 2012,
            "summary": "Compiler and kernel-space software mitigations emerged to raise exploitation cost.",
            "defining_shift": "In-kernel software hardening on commodity CPUs.",
        }
    )
    doc["hardware_primitives"].append(
        {
            "id": "hw_cheri_cap",
            "name": "CHERI Architectural Capabilities",
            "architecture_family": "cheri",
            "introduced_year": 2014,
            "coupling_tier": "hardware_capability",
            "isa_contract": "128-bit tagged pointers carrying hardware-enforced base, length, and permissions.",
            "registers_and_instructions": ["CSETBOUNDS", "CANDPERM", "CLD"],
            "description": "Hardware capability ISA providing fine-grained spatial safety.",
            "source_ids": ["src_primary_1"],
        }
    )
    doc["exploit_classes"].append(
        {
            "id": "ec_spatial_oob",
            "name": "Spatial Out-of-Bounds Memory Corruption",
            "category": "spatial_memory",
            "severity": "high",
            "description": "Out-of-bounds buffer reads or writes corrupting adjacent kernel objects.",
            "historical_exemplar_cves": ["CVE-2017-1000112"],
        }
    )
    doc["nodes"].extend(
        [
            {
                "id": "node_linux_fortify",
                "name": "Linux FORTIFY_SOURCE Kernel Bounds",
                "short_label": "Linux FORTIFY",
                "scent_tags": ["Bounds Check", "FORTIFY"],
                "os_lineage": "linux",
                "era_id": "era_foundations",
                "year": 2008,
                "end_year": None,
                "is_leaf": True,
                "stack_layer": "kernel_core_mm",
                "categories": ["spatial_memory"],
                "mitigated_exploit_class_ids": ["ec_spatial_oob"],
                "hardware_coupling_tier": "software_only",
                "hardware_deps": [],
                "adoption_status": "mandatory_default",
                "maturity_score": 4,
                "blast_radius_reduction": 3,
                "summary": "Compile-time and runtime string and memcpy bounds checks inside monolithic Linux.",
                "divergence_note": "Pure software compiler instrumentation without custom silicon monitors.",
                "reconstruction_spec": _sample_spec(),
                "claim_ids": ["clm_linux_1"],
                "source_ids": ["src_primary_1"],
            },
            {
                "id": "node_cheri_morello",
                "name": "CHERI Morello Pure-Capability Kernel",
                "short_label": "CHERI Morello",
                "scent_tags": ["Tagged Capability", "Morello"],
                "os_lineage": "cheri",
                "era_id": "era_modern",
                "year": 2022,
                "end_year": None,
                "is_leaf": True,
                "stack_layer": "silicon_isa",
                "categories": ["spatial_memory", "control_flow"],
                "mitigated_exploit_class_ids": ["ec_spatial_oob"],
                "hardware_coupling_tier": "hardware_capability",
                "hardware_deps": ["hw_cheri_cap"],
                "adoption_status": "research_production",
                "maturity_score": 4,
                "blast_radius_reduction": 5,
                "summary": "Pure-capability kernel pointers enforce spatial bounds and provenance tags in hardware.",
                "divergence_note": "Replaces conventional integer pointers with unforgeable architectural capabilities.",
                "reconstruction_spec": _sample_spec(),
                "claim_ids": ["clm_cheri_1"],
                "source_ids": ["src_primary_1", "src_primary_2"],
            },
        ]
    )
    doc["claims"].extend(
        [
            {
                "id": "clm_linux_1",
                "node_id": "node_linux_fortify",
                "statement": "FORTIFY_SOURCE traps provably out-of-bounds memcpy calls in Linux kernel code.",
                "provenance_tier": "PRIMARY_SOURCE_CODE",
                "verification_status": "verified_primary",
                "source_ids": ["src_primary_1"],
            },
            {
                "id": "clm_cheri_1",
                "node_id": "node_cheri_morello",
                "statement": "CHERI capabilities trap dereferences exceeding hardware-encoded base and length bounds.",
                "provenance_tier": "PEER_REVIEWED_PAPER",
                "verification_status": "corroborated_multi_source",
                "source_ids": ["src_primary_1", "src_primary_2"],
            },
        ]
    )
    return doc


def _http_get_via_handler(
    web_root: Path, request_path: str, base_path: str = "/"
) -> tuple[int, dict[str, str], bytes]:
    """Issue a real HTTP/1.1 GET through kha-atlas's serve handler over an in-process socketpair."""
    base_factory = CLI._build_serve_handler(web_root, base_path)
    base_cls = base_factory.func

    class QuietHandler(base_cls):  # type: ignore[valid-type,misc]
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    handler_cls = functools.partial(QuietHandler, directory=str(web_root))
    server_sock, client_sock = socket.socketpair()
    err_holder: list[BaseException] = []

    class _DummyServer:
        server_name = "127.0.0.1"
        server_port = 8080

    def _run_handler() -> None:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                handler_cls(server_sock, ("127.0.0.1", 0), _DummyServer())
        except BaseException as exc:  # pragma: no cover - surfaced in main thread
            err_holder.append(exc)
        finally:
            server_sock.close()

    worker = threading.Thread(target=_run_handler, daemon=True)
    worker.start()
    try:
        raw_req = (
            f"GET {request_path} HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        client_sock.sendall(raw_req)
        resp = http.client.HTTPResponse(client_sock)
        resp.begin()
        status = resp.status
        headers = {k.lower(): v for k, v in resp.getheaders()}
        body = resp.read()
        resp.close()
    finally:
        client_sock.close()
        worker.join(timeout=5)
    if err_holder:
        raise err_holder[0]
    return status, headers, body


def _find_dead_pid() -> int:
    """Return a positive integer PID guaranteed not to refer to any live process."""
    proc = subprocess.Popen([sys.executable, "-B", "-c", "pass"])
    dead_pid = proc.pid
    proc.wait(timeout=5)
    if not CLI._is_pid_alive(dead_pid):
        return dead_pid
    for candidate in range(99_999_999, 99_990_000, -1):
        if not CLI._is_pid_alive(candidate):
            return candidate
    raise RuntimeError("Unable to locate a dead PID for test")


def _start_serve(
    extra_args: list[str],
    env: dict[str, str],
) -> tuple[subprocess.Popen[str], str, int, str]:
    """Start `kha-atlas serve`, read its startup banner, and return (proc, url, port, banner)."""
    proc = subprocess.Popen(
        [sys.executable, "-B", str(CLI_PATH), "serve", *extra_args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    banner = proc.stdout.readline().strip()
    if not banner:
        _, stderr = proc.communicate(timeout=5)
        raise AssertionError(
            f"kha-atlas serve exited prematurely (rc={proc.returncode}): {stderr!r}"
        )
    match = re.search(r"(http://(?:\[[^\]]+\]|[^:/]+):(\d+)(?:/[^\s]*)?)$", banner)
    if match is None:
        proc.terminate()
        _, stderr = proc.communicate(timeout=5)
        raise AssertionError(f"Unexpected serve banner {banner!r} (stderr={stderr!r})")
    return proc, match.group(1), int(match.group(2)), banner


def _stop_serve(proc: subprocess.Popen[str]) -> tuple[int, str]:
    """Terminate a running `kha-atlas serve` process and return (returncode, stderr)."""
    if proc.poll() is None:
        proc.terminate()
    _, stderr = proc.communicate(timeout=5)
    return proc.returncode, stderr


def _make_asset_root(root: Path, corpus_doc: dict[str, Any]) -> Path:
    """Create a standalone asset root directory containing data/corpus.json and schemas/."""
    (root / "data").mkdir(parents=True, exist_ok=True)
    (root / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "data" / "corpus.json").write_text(json.dumps(corpus_doc), encoding="utf-8")
    shutil.copy2(SCHEMA_PATH, root / "schemas" / "knowledge_graph.schema.json")
    shutil.copytree(REPO_ROOT / "pipeline", root / "pipeline", dirs_exist_ok=True)
    return root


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

            # 5. Regular file -> rejected
            file_rt = tmp_path / "file_rt"
            file_rt.write_text("not a dir", encoding="utf-8")
            os.chmod(file_rt, 0o700)
            _, warn_file, fb_file = CLI.validate_xdg_runtime_dir(
                {"XDG_RUNTIME_DIR": str(file_rt), "TMPDIR": str(tmp_path)},
                create_fallback=False,
            )
            self.assertTrue(fb_file)
            self.assertIn("not a directory", warn_file or "")

            # 6. Valid existing owned non-symlink 0700 dir -> accepted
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

    def test_locate_asset_root_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            dir_explicit = tmp_path / "explicit_assets"
            dir_env = tmp_path / "env_assets"
            (dir_explicit / "schemas").mkdir(parents=True)
            (dir_explicit / "schemas" / "knowledge_graph.schema.json").write_text("{}", encoding="utf-8")
            (dir_env / "data").mkdir(parents=True)
            (dir_env / "data" / "corpus.json").write_text("{}", encoding="utf-8")

            # Explicit overrides KHA_ATLAS_DATA_DIR
            resolved_explicit = CLI.locate_asset_root(
                explicit_dir=dir_explicit,
                env={"HOME": str(home), "KHA_ATLAS_DATA_DIR": str(dir_env)},
            )
            self.assertEqual(resolved_explicit, dir_explicit)

            # KHA_ATLAS_DATA_DIR used when explicit is None
            resolved_env = CLI.locate_asset_root(
                explicit_dir=None,
                env={"HOME": str(home), "KHA_ATLAS_DATA_DIR": str(dir_env)},
            )
            self.assertEqual(resolved_env, dir_env)


class TestCliSubcommands(unittest.TestCase):
    def test_paths_text_json_ensure_dirs_runtime_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "rt_tmp"
            rt_tmp.mkdir()

            # Pre-existing parent with 0755 must NOT be chmodded by --ensure-dirs
            pre_cfg = tmp_path / "cfg_base"
            pre_cfg.mkdir()
            os.chmod(pre_cfg, 0o755)
            pre_data = tmp_path / "data_base"
            pre_data.mkdir()
            os.chmod(pre_data, 0o755)
            pre_state = tmp_path / "state_base"
            pre_state.mkdir()
            os.chmod(pre_state, 0o755)
            pre_cache = tmp_path / "cache_base"
            pre_cache.mkdir()
            os.chmod(pre_cache, 0o755)

            env_valid_xdg = _base_env(
                home,
                rt_tmp,
                XDG_CONFIG_HOME=str(pre_cfg),
                XDG_DATA_HOME=str(pre_data),
                XDG_STATE_HOME=str(pre_state),
                XDG_CACHE_HOME=str(pre_cache),
            )

            # 1. Text mode without --ensure-dirs: should not create app dirs
            proc_text = _run_cli(["paths"], env=env_valid_xdg, check=True)
            self.assertIn(f"config_dir: {pre_cfg / 'kha-atlas'}", proc_text.stdout)
            self.assertIn("runtime_fallback: True", proc_text.stdout)
            self.assertIn("asset_root:", proc_text.stdout)
            self.assertIn("XDG_RUNTIME_DIR is unset or empty", proc_text.stderr)
            self.assertFalse((pre_cfg / "kha-atlas").exists())

            # 2. JSON mode with --ensure-dirs and --ensure-runtime (fallback under TMPDIR)
            proc_ens = _run_cli(
                ["paths", "--ensure-dirs", "--ensure-runtime", "--json"],
                env=env_valid_xdg,
                check=True,
            )
            payload = json.loads(proc_ens.stdout)
            self.assertEqual(payload["config_dir"], str(pre_cfg / "kha-atlas"))
            self.assertEqual(payload["data_dir"], str(pre_data / "kha-atlas"))
            self.assertEqual(payload["state_dir"], str(pre_state / "kha-atlas"))
            self.assertEqual(payload["cache_dir"], str(pre_cache / "kha-atlas"))
            self.assertTrue(payload["runtime_fallback"])
            self.assertIsNotNone(payload["runtime_dir"])
            rt_created = Path(payload["runtime_dir"])
            self.assertTrue(rt_created.is_dir())
            self.assertTrue(str(rt_created).startswith(str(rt_tmp)))
            self.assertFalse(str(rt_created).startswith(str(home)))
            self.assertEqual(stat.S_IMODE(os.lstat(rt_created).st_mode), 0o700)
            self.assertIn("WARNING: XDG_RUNTIME_DIR", proc_ens.stderr)

            for base in (pre_cfg, pre_data, pre_state, pre_cache):
                self.assertEqual(stat.S_IMODE(os.lstat(base).st_mode), 0o755)
                app_dir = base / "kha-atlas"
                self.assertTrue(app_dir.is_dir())
                self.assertEqual(stat.S_IMODE(os.lstat(app_dir).st_mode), 0o700)

            # 3. Valid 0700 XDG_RUNTIME_DIR -> no fallback, no stderr warning, 0700 app dir created
            good_rt = tmp_path / "good_xdg_rt"
            good_rt.mkdir(mode=0o700)
            os.chmod(good_rt, 0o700)
            env_good_rt = _base_env(home, rt_tmp, XDG_RUNTIME_DIR=str(good_rt))
            proc_rt = _run_cli(["paths", "--ensure-runtime", "--json"], env=env_good_rt, check=True)
            rt_payload = json.loads(proc_rt.stdout)
            self.assertEqual(proc_rt.stderr, "")
            self.assertFalse(rt_payload["runtime_fallback"])
            self.assertIsNone(rt_payload["runtime_warning"])
            self.assertEqual(rt_payload["runtime_dir"], str(good_rt / "kha-atlas"))
            self.assertEqual(stat.S_IMODE(os.lstat(good_rt / "kha-atlas").st_mode), 0o700)

            # 4. Relative/invalid XDG_* env vars ignored in CLI subprocess
            env_rel = _base_env(
                home,
                rt_tmp,
                XDG_CONFIG_HOME="rel/config",
                XDG_DATA_HOME="./rel/data",
                XDG_STATE_HOME="../rel/state",
                XDG_CACHE_HOME="rel_cache",
                XDG_RUNTIME_DIR="./rel_rt",
                XDG_CONFIG_DIRS="relative:/etc/custom/xdg",
                XDG_DATA_DIRS="bad:./also_bad",
            )
            proc_rel = _run_cli(["paths", "--json"], env=env_rel, check=True)
            rel_payload = json.loads(proc_rel.stdout)
            self.assertEqual(rel_payload["config_dir"], str(home / ".config" / "kha-atlas"))
            self.assertEqual(rel_payload["data_dir"], str(home / ".local" / "share" / "kha-atlas"))
            self.assertEqual(rel_payload["state_dir"], str(home / ".local" / "state" / "kha-atlas"))
            self.assertEqual(rel_payload["cache_dir"], str(home / ".cache" / "kha-atlas"))
            self.assertEqual(rel_payload["config_dirs"], ["/etc/custom/xdg"])
            self.assertEqual(rel_payload["data_dirs"], ["/usr/local/share", "/usr/share"])
            self.assertTrue(rel_payload["runtime_fallback"])
            self.assertIn("relative", rel_payload["runtime_warning"] or "")

            # 5. All 4 XDG_*_HOME set to valid absolute paths WITHOUT HOME -> succeeds (exit 0)
            env_no_home_abs = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "XDG_CONFIG_HOME": str(pre_cfg),
                "XDG_DATA_HOME": str(pre_data),
                "XDG_STATE_HOME": str(pre_state),
                "XDG_CACHE_HOME": str(pre_cache),
            }
            proc_no_home_ok = _run_cli(["paths", "--json"], env=env_no_home_abs, check=True)
            no_home_payload = json.loads(proc_no_home_ok.stdout)
            self.assertEqual(no_home_payload["config_dir"], str(pre_cfg / "kha-atlas"))

            # 6. Missing HOME (and relative HOME) -> exit code 2, clean error, no traceback
            for bad_env in (
                {"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "relative/home"},
            ):
                proc_bad = _run_cli(["paths"], env=bad_env, check=False)
                self.assertEqual(proc_bad.returncode, 2)
                self.assertEqual(proc_bad.stdout, "")
                self.assertNotIn("Traceback", proc_bad.stderr)
                self.assertIn("ERROR: HOME must be set", proc_bad.stderr)

    def test_stats_text_and_json_synthetic_and_real_corpus(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            env = _base_env(home, tmp_path)

            corpus_file = tmp_path / "rich_corpus.json"
            corpus_file.write_text(json.dumps(_make_rich_corpus()), encoding="utf-8")

            # Synthetic --json
            proc_json = _run_cli(["stats", "--corpus", str(corpus_file), "--json"], env=env, check=True)
            stats = json.loads(proc_json.stdout)
            self.assertEqual(stats["schema_version"], "1.0.0")
            self.assertEqual(stats["counts"]["nodes"], 4)
            self.assertEqual(stats["counts"]["leaf_nodes"], 3)
            self.assertEqual(stats["counts"]["eras"], 2)
            self.assertEqual(stats["counts"]["hardware_primitives"], 2)
            self.assertEqual(stats["counts"]["edges"], 1)
            self.assertEqual(stats["nodes_by_lineage"], {"cheri": 1, "linux": 1, "xnu_darwin": 2})
            self.assertEqual(stats["leaves_by_lineage"], {"cheri": 1, "linux": 1, "xnu_darwin": 1})
            self.assertEqual(
                stats["nodes_by_coupling_tier"],
                {"custom_silicon_tcb": 2, "hardware_capability": 1, "software_only": 1},
            )

            # Synthetic text
            proc_text = _run_cli(["stats", "--corpus", str(corpus_file)], env=env, check=True)
            self.assertIn("Kernel Hardening Atlas v1.0.0: 4 nodes (3 leaves)", proc_text.stdout)
            self.assertIn("Lineages:", proc_text.stdout)
            self.assertIn("xnu_darwin", proc_text.stdout)
            self.assertIn("Hardware Coupling Tiers:", proc_text.stdout)
            self.assertIn("hardware_capability", proc_text.stdout)

            # Missing corpus -> exit code 1 + clean stderr
            missing_path = tmp_path / "no_such_corpus.json"
            proc_miss = _run_cli(["stats", "--corpus", str(missing_path)], env=env, check=False)
            self.assertEqual(proc_miss.returncode, 1)
            self.assertNotIn("Traceback", proc_miss.stderr)
            self.assertIn("ERROR: Corpus file not found", proc_miss.stderr)

            # Real repository data/corpus.json when present
            if REAL_CORPUS_PATH.is_file():
                real_json_proc = _run_cli(["stats", "--json"], env=env, check=True)
                real_stats = json.loads(real_json_proc.stdout)
                self.assertGreaterEqual(real_stats["counts"]["nodes"], 100)
                self.assertGreaterEqual(real_stats["counts"]["leaf_nodes"], 50)
                self.assertIn("xnu_darwin", real_stats["nodes_by_lineage"])
                self.assertIn("linux", real_stats["nodes_by_lineage"])
                self.assertIn("cheri", real_stats["nodes_by_lineage"])

                real_text_proc = _run_cli(["stats"], env=env, check=True)
                self.assertIn(
                    f"{real_stats['counts']['nodes']} nodes ({real_stats['counts']['leaf_nodes']} leaves)",
                    real_text_proc.stdout,
                )

    def test_query_filters_text_json_combined_and_zero_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            env = _base_env(home, tmp_path)

            corpus_file = tmp_path / "rich_corpus.json"
            corpus_file.write_text(json.dumps(_make_rich_corpus()), encoding="utf-8")

            def run_query_json(*extra_args: str) -> list[dict[str, Any]]:
                p = _run_cli(
                    ["query", "--corpus", str(corpus_file), *extra_args, "--json"],
                    env=env,
                    check=True,
                )
                return json.loads(p.stdout)

            # Unfiltered returns all 4 nodes
            self.assertEqual(len(run_query_json()), 4)

            # Individual filters
            self.assertEqual(
                [n["id"] for n in run_query_json("--lineage", "xnu_darwin")],
                ["node_parent", "node_leaf"],
            )
            self.assertEqual(
                [n["id"] for n in run_query_json("--tier", "hardware_capability")],
                ["node_cheri_morello"],
            )
            self.assertEqual(
                [n["id"] for n in run_query_json("--category", "spatial_memory")],
                ["node_linux_fortify", "node_cheri_morello"],
            )
            self.assertEqual(
                [n["id"] for n in run_query_json("--era", "era_foundations")],
                ["node_linux_fortify"],
            )
            self.assertEqual(
                [n["id"] for n in run_query_json("--leaf-only")],
                ["node_leaf", "node_linux_fortify", "node_cheri_morello"],
            )

            # Case-insensitive --search across scent_tags, summary, divergence_note
            self.assertEqual(
                [n["id"] for n in run_query_json("--search", "morello")],
                ["node_cheri_morello"],
            )
            self.assertEqual(
                [n["id"] for n in run_query_json("--search", "UNFORGEABLE")],
                ["node_cheri_morello"],
            )
            self.assertEqual(
                [n["id"] for n in run_query_json("--search", "FORTIFY")],
                ["node_linux_fortify"],
            )

            # Combined filters
            combined = run_query_json(
                "--lineage",
                "xnu_darwin",
                "--tier",
                "custom_silicon_tcb",
                "--category",
                "code_signing_supply_chain",
                "--era",
                "era_modern",
                "--leaf-only",
                "--search",
                "gl2",
            )
            self.assertEqual([n["id"] for n in combined], ["node_leaf"])

            # Text output formatting for matching query
            proc_text = _run_cli(
                ["query", "--corpus", str(corpus_file), "--lineage", "xnu_darwin"],
                env=env,
                check=True,
            )
            self.assertIn("node_parent", proc_text.stdout)
            self.assertIn("node_leaf", proc_text.stdout)
            self.assertIn("[LEAF]", proc_text.stdout)
            self.assertIn("[GL2 Monitor]", proc_text.stdout)
            self.assertIn("Total: 2 node(s)", proc_text.stdout)

            # Zero-match result in both --json and text
            self.assertEqual(run_query_json("--lineage", "nonexistent_lineage"), [])
            proc_zero_text = _run_cli(
                ["query", "--corpus", str(corpus_file), "--search", "zzz_no_such_mechanism_zzz"],
                env=env,
                check=True,
            )
            self.assertEqual(proc_zero_text.stdout.strip(), "Total: 0 node(s)")

    def test_show_leaf_non_leaf_and_unknown_node(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            env = _base_env(home, tmp_path)

            corpus_file = tmp_path / "corpus.json"
            corpus_file.write_text(json.dumps(_make_valid_corpus()), encoding="utf-8")

            # 1. Leaf node JSON
            proc_leaf_json = _run_cli(
                ["show", "node_leaf", "--corpus", str(corpus_file), "--json"],
                env=env,
                check=True,
            )
            leaf_dossier = json.loads(proc_leaf_json.stdout)
            self.assertEqual(leaf_dossier["node"]["id"], "node_leaf")
            self.assertIsNotNone(leaf_dossier["node"]["reconstruction_spec"])
            self.assertEqual([h["id"] for h in leaf_dossier["hardware_primitives"]], ["hw_gl2"])
            self.assertEqual([c["id"] for c in leaf_dossier["claims"]], ["clm_leaf_1"])
            self.assertEqual(len(leaf_dossier["sources"]), 2)

            # 2. Leaf node text (full Clean-Room Specification rendered)
            proc_leaf_text = _run_cli(
                ["show", "node_leaf", "--corpus", str(corpus_file)],
                env=env,
                check=True,
            )
            for expected_fragment in (
                "Secure Page Table Monitor (node_leaf)",
                "Lineage: xnu_darwin | Year: 2023",
                "Leaf: True",
                "Scent tags:",
                "Categories:",
                "Summary:",
                "Architectural Divergence:",
                "Clean-Room Specification:",
                "Algorithm:",
                "Data Structures & Invariants:",
                "Hardware ISA Contract:",
                "Source Anchors:",
                "Known Bypasses/Limits:",
                "Verification Criteria:",
                "Claims (1):",
                "Sources (2):",
            ):
                self.assertIn(expected_fragment, proc_leaf_text.stdout)

            # 3. Non-leaf node JSON & text (reconstruction_spec is None)
            proc_parent_json = _run_cli(
                ["show", "node_parent", "--corpus", str(corpus_file), "--json"],
                env=env,
                check=True,
            )
            parent_dossier = json.loads(proc_parent_json.stdout)
            self.assertEqual(parent_dossier["node"]["id"], "node_parent")
            self.assertIsNone(parent_dossier["node"]["reconstruction_spec"])

            proc_parent_text = _run_cli(
                ["show", "node_parent", "--corpus", str(corpus_file)],
                env=env,
                check=True,
            )
            self.assertIn("Page Protection Layer (node_parent)", proc_parent_text.stdout)
            self.assertIn("Leaf: False", proc_parent_text.stdout)
            self.assertNotIn("Clean-Room Specification:", proc_parent_text.stdout)
            self.assertIn("Claims (1):", proc_parent_text.stdout)
            self.assertIn("Sources (1):", proc_parent_text.stdout)

            # 4. Unknown node ID -> exit code 1 + clean stderr, no traceback
            proc_unknown = _run_cli(
                ["show", "does_not_exist_node", "--corpus", str(corpus_file)],
                env=env,
                check=False,
            )
            self.assertEqual(proc_unknown.returncode, 1)
            self.assertEqual(proc_unknown.stdout, "")
            self.assertNotIn("Traceback", proc_unknown.stderr)
            self.assertIn("ERROR: node 'does_not_exist_node' not found", proc_unknown.stderr)

            # 5. Real corpus leaf check when present
            if REAL_CORPUS_PATH.is_file():
                proc_real = _run_cli(["show", "xnu_sptm", "--json"], env=env, check=True)
                real_dossier = json.loads(proc_real.stdout)
                self.assertEqual(real_dossier["node"]["id"], "xnu_sptm")
                self.assertTrue(real_dossier["node"]["is_leaf"])
                self.assertIsNotNone(real_dossier["node"]["reconstruction_spec"])

    def test_audit_valid_invalid_and_corrupt_corpus_text_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            env = _base_env(home, tmp_path)

            # 1. Valid synthetic corpus (text + --json)
            valid_file = tmp_path / "valid_corpus.json"
            valid_file.write_text(json.dumps(_make_rich_corpus()), encoding="utf-8")

            proc_ok_json = _run_cli(["audit", "--corpus", str(valid_file), "--json"], env=env, check=False)
            self.assertEqual(proc_ok_json.returncode, 0, proc_ok_json.stderr)
            ok_report = json.loads(proc_ok_json.stdout)
            self.assertTrue(ok_report["ok"])
            self.assertEqual(ok_report["errors"], [])
            self.assertEqual(ok_report["stats"]["nodes"], 4)
            self.assertEqual(ok_report["stats"]["leaf_nodes"], 3)

            proc_ok_text = _run_cli(["audit", "--corpus", str(valid_file)], env=env, check=False)
            self.assertEqual(proc_ok_text.returncode, 0, proc_ok_text.stderr)
            self.assertIn(f"[PASS] {valid_file}", proc_ok_text.stdout)
            self.assertIn("nodes=4 leaves=3", proc_ok_text.stdout)
            self.assertEqual(proc_ok_text.stderr, "")

            # 2. Invalid corpus (leaf node missing reconstruction_spec + dangling source)
            invalid_doc = _make_valid_corpus()
            invalid_doc["nodes"][1]["reconstruction_spec"] = None  # type: ignore[index]
            invalid_doc["nodes"][1]["source_ids"].append("src_missing_ref")  # type: ignore[index]
            invalid_file = tmp_path / "invalid_corpus.json"
            invalid_file.write_text(json.dumps(invalid_doc), encoding="utf-8")

            proc_bad_json = _run_cli(
                ["audit", "--corpus", str(invalid_file), "--json"], env=env, check=False
            )
            self.assertEqual(proc_bad_json.returncode, 1)
            bad_report = json.loads(proc_bad_json.stdout)
            self.assertFalse(bad_report["ok"])
            self.assertTrue(len(bad_report["errors"]) >= 1)

            proc_bad_text = _run_cli(["audit", "--corpus", str(invalid_file)], env=env, check=False)
            self.assertEqual(proc_bad_text.returncode, 1)
            self.assertIn(f"[FAIL] {invalid_file}", proc_bad_text.stdout)
            self.assertIn("ERROR:", proc_bad_text.stderr)
            self.assertNotIn("Traceback", proc_bad_text.stderr)

            # 3. Corrupt JSON file -> exit code 1 + clean errors, no traceback
            corrupt_file = tmp_path / "corrupt_corpus.json"
            corrupt_file.write_text("{not valid json", encoding="utf-8")

            proc_corrupt_json = _run_cli(
                ["audit", "--corpus", str(corrupt_file), "--json"], env=env, check=False
            )
            self.assertEqual(proc_corrupt_json.returncode, 1)
            corrupt_report = json.loads(proc_corrupt_json.stdout)
            self.assertFalse(corrupt_report["ok"])
            self.assertTrue(len(corrupt_report["errors"]) >= 1)

            proc_corrupt_text = _run_cli(["audit", "--corpus", str(corrupt_file)], env=env, check=False)
            self.assertEqual(proc_corrupt_text.returncode, 1)
            self.assertIn(f"[FAIL] {corrupt_file}", proc_corrupt_text.stdout)
            self.assertIn("ERROR:", proc_corrupt_text.stderr)
            self.assertNotIn("Traceback", proc_corrupt_text.stderr)

            # 4. Explicit --schema flag and missing corpus file
            proc_schema = _run_cli(
                ["audit", "--corpus", str(valid_file), "--schema", str(SCHEMA_PATH), "--json"],
                env=env,
                check=False,
            )
            self.assertEqual(proc_schema.returncode, 0, proc_schema.stderr)
            self.assertTrue(json.loads(proc_schema.stdout)["ok"])

            missing_corpus = tmp_path / "missing_audit_corpus.json"
            proc_missing_audit = _run_cli(
                ["audit", "--corpus", str(missing_corpus), "--json"], env=env, check=False
            )
            self.assertEqual(proc_missing_audit.returncode, 1)
            self.assertFalse(json.loads(proc_missing_audit.stdout)["ok"])

            # 5. Real corpus audit when present
            if REAL_CORPUS_PATH.is_file():
                proc_real = _run_cli(["audit", "--json"], env=env, check=False)
                self.assertEqual(proc_real.returncode, 0, proc_real.stderr)
                self.assertTrue(json.loads(proc_real.stdout)["ok"])

    def test_asset_root_resolution_via_data_dir_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()

            # Build two distinct asset roots with different node counts to prove which was selected
            root_env = _make_asset_root(tmp_path / "assets_from_env", _make_valid_corpus())
            root_flag = _make_asset_root(tmp_path / "assets_from_flag", _make_rich_corpus())

            # 1. KHA_ATLAS_DATA_DIR resolves asset_root for paths, stats, query, show, audit
            env_with_var = _base_env(home, tmp_path, KHA_ATLAS_DATA_DIR=str(root_env))
            p_paths = _run_cli(["paths", "--json"], env=env_with_var, check=True)
            self.assertEqual(json.loads(p_paths.stdout)["asset_root"], str(root_env))

            p_stats = _run_cli(["stats", "--json"], env=env_with_var, check=True)
            self.assertEqual(json.loads(p_stats.stdout)["counts"]["nodes"], 2)

            p_query = _run_cli(["query", "--leaf-only", "--json"], env=env_with_var, check=True)
            self.assertEqual([n["id"] for n in json.loads(p_query.stdout)], ["node_leaf"])

            p_show = _run_cli(["show", "node_leaf", "--json"], env=env_with_var, check=True)
            self.assertEqual(json.loads(p_show.stdout)["node"]["short_label"], "XNU SPTM")

            p_audit = _run_cli(["audit", "--json"], env=env_with_var, check=True)
            self.assertTrue(json.loads(p_audit.stdout)["ok"])

            # 2. --data-dir takes precedence over KHA_ATLAS_DATA_DIR
            p_paths_flag = _run_cli(
                ["--data-dir", str(root_flag), "paths", "--json"],
                env=env_with_var,
                check=True,
            )
            self.assertEqual(json.loads(p_paths_flag.stdout)["asset_root"], str(root_flag))

            p_stats_flag = _run_cli(
                ["--data-dir", str(root_flag), "stats", "--json"],
                env=env_with_var,
                check=True,
            )
            self.assertEqual(json.loads(p_stats_flag.stdout)["counts"]["nodes"], 4)

            p_query_flag = _run_cli(
                ["--data-dir", str(root_flag), "query", "--lineage", "cheri", "--json"],
                env=env_with_var,
                check=True,
            )
            self.assertEqual([n["id"] for n in json.loads(p_query_flag.stdout)], ["node_cheri_morello"])

            p_show_flag = _run_cli(
                ["--data-dir", str(root_flag), "show", "node_cheri_morello", "--json"],
                env=env_with_var,
                check=True,
            )
            self.assertEqual(json.loads(p_show_flag.stdout)["node"]["os_lineage"], "cheri")

            p_audit_flag = _run_cli(
                ["--data-dir", str(root_flag), "audit", "--json"],
                env=env_with_var,
                check=True,
            )
            self.assertTrue(json.loads(p_audit_flag.stdout)["ok"])


class TestServeLifecycleAndDiagnostics(unittest.TestCase):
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

            env = _base_env(home, rt_tmp)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
                blocker.bind(("127.0.0.1", 0))
                blocker.listen(1)
                busy_port = blocker.getsockname()[1]

                proc = _run_cli(
                    [
                        "serve",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(busy_port),
                        "--web-dir",
                        str(web_dir),
                    ],
                    env=env,
                    check=False,
                )

            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertIn(f"ERROR: cannot bind http://127.0.0.1:{busy_port}/:", proc.stderr)
            self.assertIn("address already in use by another service", proc.stderr)
            self.assertIn("--port 0", proc.stderr)
            self.assertNotIn("INFO: Kernel Hardening Atlas is already hosted", proc.stderr)
            self.assertEqual(list(rt_tmp.iterdir()), [])
            self.assertFalse((home / ".local" / "state" / "kha-atlas").exists())

    def test_serve_already_running_same_port_and_loopback_equivalence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp1 = tmp_path / "rt1"
            rt_tmp1.mkdir()
            rt_tmp2 = tmp_path / "rt2"
            rt_tmp2.mkdir()
            rt_tmp3 = tmp_path / "rt3"
            rt_tmp3.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")

            env1 = _base_env(home, rt_tmp1)
            proc1, url1, port1, _ = _start_serve(
                ["--host", "127.0.0.1", "--port", "0", "--web-dir", str(web_dir)],
                env=env1,
            )
            state_dir = home / ".local" / "state" / "kha-atlas"
            registry_file = state_dir / CLI.SERVE_REGISTRY_FILENAME
            try:
                # Verify registry created with mode 0600 and exact schema
                self.assertTrue(registry_file.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(registry_file).st_mode), 0o600)
                reg_data = json.loads(registry_file.read_text(encoding="utf-8"))
                self.assertEqual(reg_data["version"], 1)
                self.assertEqual(len(reg_data["instances"]), 1)
                inst = reg_data["instances"][0]
                self.assertEqual(inst["pid"], proc1.pid)
                self.assertEqual(inst["host"], "127.0.0.1")
                self.assertEqual(inst["port"], port1)
                self.assertEqual(inst["url"], url1)
                self.assertEqual(inst["web_root"], str(web_dir))
                self.assertRegex(inst["started_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

                # Second serve on exact same host & port -> exits 1 with hosted URL + PID, no leaked rt dir
                env2 = _base_env(home, rt_tmp2)
                proc2 = _run_cli(
                    [
                        "serve",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(port1),
                        "--web-dir",
                        str(web_dir),
                    ],
                    env=env2,
                    check=False,
                )
                self.assertEqual(proc2.returncode, 1)
                self.assertEqual(proc2.stdout, "")
                self.assertNotIn("Traceback", proc2.stderr)
                expected_msg = (
                    f"ERROR: Kernel Hardening Atlas is already running at {url1} "
                    f"(pid {proc1.pid}). Open {url1} or start a separate instance "
                    "with --port <port> (or --port 0)."
                )
                self.assertIn(expected_msg, proc2.stderr)
                self.assertEqual(list(rt_tmp2.iterdir()), [])

                # Third serve on equivalent wildcard (0.0.0.0) and localhost hosts & same port -> also detects conflict!
                for alt_host in ("0.0.0.0", "localhost"):
                    env3 = _base_env(home, rt_tmp3)
                    proc3 = _run_cli(
                        [
                            "serve",
                            "--host",
                            alt_host,
                            "--port",
                            str(port1),
                            "--web-dir",
                            str(web_dir),
                        ],
                        env=env3,
                        check=False,
                    )
                    self.assertEqual(proc3.returncode, 1)
                    self.assertNotIn("Traceback", proc3.stderr)
                    self.assertIn(f"already running at {url1} (pid {proc1.pid})", proc3.stderr)
                    self.assertEqual(list(rt_tmp3.iterdir()), [])

                # First server remains healthy and still registered
                self.assertIsNone(proc1.poll())
                rt_dirs1 = list(rt_tmp1.glob("kha-atlas-runtime-*"))
                self.assertEqual(len(rt_dirs1), 1)
                self.assertTrue((rt_dirs1[0] / "serve.pid").is_file())
                reg_after = json.loads(registry_file.read_text(encoding="utf-8"))
                self.assertEqual(len(reg_after["instances"]), 1)
                self.assertEqual(reg_after["instances"][0]["pid"], proc1.pid)
            finally:
                rc1, _ = _stop_serve(proc1)

            self.assertEqual(rc1, 0)
            self.assertEqual(list(rt_tmp1.iterdir()), [])
            reg_final = json.loads(registry_file.read_text(encoding="utf-8"))
            self.assertEqual(reg_final, {"version": 1, "instances": []})

    def test_serve_foreign_port_conflict_reports_other_live_atlas_instance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_live = tmp_path / "rt_live"
            rt_live.mkdir()
            rt_conflict = tmp_path / "rt_conflict"
            rt_conflict.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")

            env_live = _base_env(home, rt_live)
            live_proc, live_url, live_port, _ = _start_serve(
                ["--host", "127.0.0.1", "--port", "0", "--web-dir", str(web_dir)],
                env=env_live,
            )
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as foreign:
                    foreign.bind(("127.0.0.1", 0))
                    foreign.listen(1)
                    port_a = foreign.getsockname()[1]
                    self.assertNotEqual(port_a, live_port)

                    env_conflict = _base_env(home, rt_conflict)
                    conflict_proc = _run_cli(
                        [
                            "serve",
                            "--host",
                            "127.0.0.1",
                            "--port",
                            str(port_a),
                            "--web-dir",
                            str(web_dir),
                        ],
                        env=env_conflict,
                        check=False,
                    )

                self.assertEqual(conflict_proc.returncode, 1)
                self.assertEqual(conflict_proc.stdout, "")
                self.assertNotIn("Traceback", conflict_proc.stderr)
                self.assertIn(
                    f"ERROR: cannot bind http://127.0.0.1:{port_a}/: "
                    "address already in use by another service.",
                    conflict_proc.stderr,
                )
                self.assertIn(
                    f"INFO: Kernel Hardening Atlas is already hosted at {live_url} (pid {live_proc.pid}).",
                    conflict_proc.stderr,
                )
                self.assertEqual(list(rt_conflict.iterdir()), [])
                self.assertIsNone(live_proc.poll())
            finally:
                rc, _ = _stop_serve(live_proc)

            self.assertEqual(rc, 0)
            self.assertEqual(list(rt_live.iterdir()), [])

    def test_serve_prunes_stale_dead_pid_and_ignores_corrupt_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "rt_tmp"
            rt_tmp.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")

            state_dir = home / ".local" / "state" / "kha-atlas"
            CLI.ensure_private_dir(state_dir)
            registry_file = state_dir / CLI.SERVE_REGISTRY_FILENAME
            dead_pid = _find_dead_pid()
            env = _base_env(home, rt_tmp)

            # 1. Dead PID entry on a port occupied by a foreign socket -> pruned, no false "already running"
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as foreign:
                foreign.bind(("127.0.0.1", 0))
                foreign.listen(1)
                busy_port = foreign.getsockname()[1]

                stale_payload = {
                    "version": 1,
                    "instances": [
                        {
                            "pid": dead_pid,
                            "host": "127.0.0.1",
                            "port": busy_port,
                            "url": f"http://127.0.0.1:{busy_port}/",
                            "web_root": str(web_dir),
                            "started_at": "2026-01-01T00:00:00Z",
                        }
                    ],
                }
                registry_file.write_text(json.dumps(stale_payload), encoding="utf-8")
                os.chmod(registry_file, 0o600)

                proc_conflict = _run_cli(
                    [
                        "serve",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(busy_port),
                        "--web-dir",
                        str(web_dir),
                    ],
                    env=env,
                    check=False,
                )

            self.assertEqual(proc_conflict.returncode, 1)
            self.assertNotIn("Traceback", proc_conflict.stderr)
            self.assertIn("address already in use by another service", proc_conflict.stderr)
            self.assertNotIn("already running", proc_conflict.stderr)
            self.assertNotIn("already hosted", proc_conflict.stderr)
            self.assertEqual(list(rt_tmp.iterdir()), [])
            pruned_data = json.loads(registry_file.read_text(encoding="utf-8"))
            self.assertEqual(pruned_data, {"version": 1, "instances": []})
            self.assertEqual(stat.S_IMODE(os.lstat(registry_file).st_mode), 0o600)

            # 2. Dead PID entry on a free port -> does NOT block new startup and gets pruned
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                free_port = probe.getsockname()[1]

            stale_free = {
                "version": 1,
                "instances": [
                    {
                        "pid": dead_pid,
                        "host": "127.0.0.1",
                        "port": free_port,
                        "url": f"http://127.0.0.1:{free_port}/",
                        "web_root": str(web_dir),
                        "started_at": "2026-01-01T00:00:00Z",
                    }
                ],
            }
            registry_file.write_text(json.dumps(stale_free), encoding="utf-8")
            proc_live, _, actual_port, _ = _start_serve(
                ["--host", "127.0.0.1", "--port", str(free_port), "--web-dir", str(web_dir)],
                env=env,
            )
            try:
                self.assertEqual(actual_port, free_port)
                live_reg = json.loads(registry_file.read_text(encoding="utf-8"))
                self.assertEqual([(i["pid"], i["port"]) for i in live_reg["instances"]], [(proc_live.pid, free_port)])
            finally:
                rc_live, _ = _stop_serve(proc_live)
            self.assertEqual(rc_live, 0)

            # 3. Corrupt JSON in serve_instances.json -> gracefully ignored on conflict and replaced on start
            registry_file.write_text("{corrupt json!!!", encoding="utf-8")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as foreign2:
                foreign2.bind(("127.0.0.1", 0))
                foreign2.listen(1)
                busy_port2 = foreign2.getsockname()[1]
                proc_corrupt = _run_cli(
                    [
                        "serve",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(busy_port2),
                        "--web-dir",
                        str(web_dir),
                    ],
                    env=env,
                    check=False,
                )
            self.assertEqual(proc_corrupt.returncode, 1)
            self.assertNotIn("Traceback", proc_corrupt.stderr)
            self.assertIn("address already in use by another service", proc_corrupt.stderr)

            proc_recover, _, rec_port, _ = _start_serve(
                ["--host", "127.0.0.1", "--port", "0", "--web-dir", str(web_dir)],
                env=env,
            )
            try:
                recovered = json.loads(registry_file.read_text(encoding="utf-8"))
                self.assertEqual(recovered["version"], 1)
                self.assertEqual(
                    [(i["pid"], i["port"]) for i in recovered["instances"]],
                    [(proc_recover.pid, rec_port)],
                )
            finally:
                rc_rec, _ = _stop_serve(proc_recover)
            self.assertEqual(rc_rec, 0)

    def test_serve_multiple_concurrent_instances_coexist_and_unregister_independently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt1 = tmp_path / "rt1"
            rt1.mkdir()
            rt2 = tmp_path / "rt2"
            rt2.mkdir()
            rt3 = tmp_path / "rt3"
            rt3.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")

            proc1, url1, port1, _ = _start_serve(
                ["--host", "127.0.0.1", "--port", "0", "--web-dir", str(web_dir)],
                env=_base_env(home, rt1),
            )
            proc2: subprocess.Popen[str] | None = None
            registry_file = home / ".local" / "state" / "kha-atlas" / CLI.SERVE_REGISTRY_FILENAME
            try:
                proc2, url2, port2, _ = _start_serve(
                    ["--host", "127.0.0.1", "--port", "0", "--web-dir", str(web_dir)],
                    env=_base_env(home, rt2),
                )
                self.assertNotEqual(port1, port2)

                # Both live instances coexist in serve_instances.json with mode 0600
                self.assertEqual(stat.S_IMODE(os.lstat(registry_file).st_mode), 0o600)
                both = json.loads(registry_file.read_text(encoding="utf-8"))["instances"]
                self.assertEqual(
                    {(i["pid"], i["port"], i["url"]) for i in both},
                    {(proc1.pid, port1, url1), (proc2.pid, port2, url2)},
                )

                # Foreign conflict on a third port reports BOTH hosted instances sorted by port
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as foreign:
                    foreign.bind(("127.0.0.1", 0))
                    foreign.listen(1)
                    port3 = foreign.getsockname()[1]
                    proc_c = _run_cli(
                        [
                            "serve",
                            "--host",
                            "127.0.0.1",
                            "--port",
                            str(port3),
                            "--web-dir",
                            str(web_dir),
                        ],
                        env=_base_env(home, rt3),
                        check=False,
                    )
                self.assertEqual(proc_c.returncode, 1)
                ordered = sorted([(port1, url1, proc1.pid), (port2, url2, proc2.pid)])
                expected_info = (
                    "INFO: Kernel Hardening Atlas is already hosted at "
                    f"{ordered[0][1]} (pid {ordered[0][2]}), {ordered[1][1]} (pid {ordered[1][2]})."
                )
                self.assertIn(expected_info, proc_c.stderr)
                self.assertEqual(list(rt3.iterdir()), [])

                # Terminate proc1 -> removes ONLY proc1 while preserving proc2
                rc1, _ = _stop_serve(proc1)
                self.assertEqual(rc1, 0)
                self.assertEqual(list(rt1.iterdir()), [])
                self.assertIsNone(proc2.poll())

                remaining = json.loads(registry_file.read_text(encoding="utf-8"))["instances"]
                self.assertEqual(
                    [(i["pid"], i["port"], i["url"]) for i in remaining],
                    [(proc2.pid, port2, url2)],
                )
            finally:
                if proc1.poll() is None:
                    _stop_serve(proc1)
                if proc2 is not None and proc2.poll() is None:
                    rc2, _ = _stop_serve(proc2)
                    self.assertEqual(rc2, 0)

            self.assertEqual(list(rt2.iterdir()), [])
            final_reg = json.loads(registry_file.read_text(encoding="utf-8"))
            self.assertEqual(final_reg, {"version": 1, "instances": []})

    def test_serve_registry_symlink_refused_and_host_conflict_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "rt_tmp"
            rt_tmp.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html>\n", encoding="utf-8")

            state_dir = home / ".local" / "state" / "kha-atlas"
            CLI.ensure_private_dir(state_dir)
            target = tmp_path / "victim.txt"
            target.write_text("ORIGINAL_SENTINEL", encoding="utf-8")
            registry_link = state_dir / CLI.SERVE_REGISTRY_FILENAME
            os.symlink(target, registry_link)

            env = _base_env(home, rt_tmp)

            # Conflict read ignores symlink at serve_instances.json gracefully without touching target
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
                blocker.bind(("127.0.0.1", 0))
                blocker.listen(1)
                busy_port = blocker.getsockname()[1]
                proc_sym_conflict = _run_cli(
                    [
                        "serve",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(busy_port),
                        "--web-dir",
                        str(web_dir),
                    ],
                    env=env,
                    check=False,
                )
            self.assertEqual(proc_sym_conflict.returncode, 1)
            self.assertNotIn("Traceback", proc_sym_conflict.stderr)
            self.assertIn("address already in use by another service", proc_sym_conflict.stderr)
            self.assertEqual(target.read_text(encoding="utf-8"), "ORIGINAL_SENTINEL")
            self.assertEqual(list(rt_tmp.iterdir()), [])

            # Startup refuses symlink at serve_instances.json, leaves target untouched, cleans rt_dir
            proc_sym = _run_cli(
                ["serve", "--host", "127.0.0.1", "--port", "0", "--web-dir", str(web_dir)],
                env=env,
                check=False,
            )
            self.assertEqual(proc_sym.returncode, 1)
            self.assertNotIn("Traceback", proc_sym.stderr)
            self.assertIn("ERROR:", proc_sym.stderr)
            self.assertEqual(target.read_text(encoding="utf-8"), "ORIGINAL_SENTINEL")
            self.assertEqual(list(rt_tmp.iterdir()), [])

        # Unit checks on host normalization & conflict formatting helpers
        self.assertTrue(CLI._hosts_conflict("127.0.0.1", "localhost"))
        self.assertTrue(CLI._hosts_conflict("localhost", "::1"))
        self.assertTrue(CLI._hosts_conflict("0.0.0.0", "127.0.0.1"))
        self.assertTrue(CLI._hosts_conflict("::", "::1"))
        self.assertTrue(CLI._hosts_conflict("::", "127.0.0.1"))
        self.assertFalse(CLI._hosts_conflict("127.0.0.1", "127.0.0.2"))
        self.assertFalse(CLI._hosts_conflict("127.0.0.1", "::1"))

        multi_msgs = CLI._format_port_conflict_messages(
            "0.0.0.0",
            8080,
            [
                {"pid": 1001, "host": "127.0.0.1", "port": 8080, "url": "http://127.0.0.1:8080/"},
                {"pid": 1002, "host": "127.0.0.2", "port": 8080, "url": "http://127.0.0.2:8080/"},
            ],
        )
        self.assertEqual(len(multi_msgs), 1)
        self.assertIn("http://127.0.0.1:8080/ (pid 1001)", multi_msgs[0])
        self.assertIn("http://127.0.0.2:8080/ (pid 1002)", multi_msgs[0])
        self.assertIn("Open one of the hosted URLs above", multi_msgs[0])

    def test_serve_web_root_autodiscovery_and_non_eaddrinuse_bind_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "rt_tmp"
            rt_tmp.mkdir()
            env = _base_env(home, rt_tmp)

            # 1. --data-dir with neither web/dist nor web/index.html -> exit 1 + clear error
            empty_root = _make_asset_root(tmp_path / "no_web_root", _make_valid_corpus())
            proc_no_web = _run_cli(
                ["--data-dir", str(empty_root), "serve", "--port", "0"],
                env=env,
                check=False,
            )
            self.assertEqual(proc_no_web.returncode, 1)
            self.assertNotIn("Traceback", proc_no_web.stderr)
            self.assertIn("built web directory not found", proc_no_web.stderr)
            self.assertEqual(list(rt_tmp.iterdir()), [])

            # 2. --data-dir with unbuilt web/index.html (no data/corpus.json) -> serves with warning
            unbuilt_root = _make_asset_root(tmp_path / "unbuilt_web_root", _make_valid_corpus())
            (unbuilt_root / "web").mkdir()
            (unbuilt_root / "web" / "index.html").write_text("<!doctype html>\n", encoding="utf-8")
            proc_unbuilt, _, _, banner = _start_serve(
                ["--host", "127.0.0.1", "--port", "0"],
                env=_base_env(home, rt_tmp, KHA_ATLAS_DATA_DIR=str(unbuilt_root)),
            )
            try:
                self.assertIn(str(unbuilt_root / "web"), banner)
            finally:
                rc_unbuilt, err_unbuilt = _stop_serve(proc_unbuilt)
            self.assertEqual(rc_unbuilt, 0)
            self.assertIn("WARNING: serving unbuilt", err_unbuilt)
            self.assertEqual(list(rt_tmp.iterdir()), [])

            # 3. Non-EADDRINUSE bind error (unassignable host IP / invalid address) -> exit 1, no traceback
            valid_web = tmp_path / "valid_web"
            valid_web.mkdir()
            (valid_web / "index.html").write_text("<!doctype html>\n", encoding="utf-8")
            proc_bad_host = _run_cli(
                [
                    "serve",
                    "--host",
                    "invalid..host.example",
                    "--port",
                    "0",
                    "--web-dir",
                    str(valid_web),
                ],
                env=env,
                check=False,
            )
            self.assertEqual(proc_bad_host.returncode, 1)
            self.assertNotIn("Traceback", proc_bad_host.stderr)
            self.assertIn("ERROR: cannot bind http://invalid..host.example:0/:", proc_bad_host.stderr)
            self.assertEqual(list(rt_tmp.iterdir()), [])

    def test_serve_symlinked_state_dir_untouched_on_conflict_and_refused_on_start(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "rt_tmp"
            rt_tmp.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html>\n", encoding="utf-8")

            victim_dir = tmp_path / "victim_state_dir"
            victim_dir.mkdir(mode=0o700)
            dead_pid = _find_dead_pid()
            sentinel_payload = json.dumps(
                {
                    "version": 1,
                    "instances": [
                        {
                            "pid": dead_pid,
                            "host": "127.0.0.1",
                            "port": 8080,
                            "url": "http://127.0.0.1:8080/",
                            "web_root": str(web_dir),
                            "started_at": "2026-01-01T00:00:00Z",
                        }
                    ],
                }
            )
            victim_registry = victim_dir / CLI.SERVE_REGISTRY_FILENAME
            victim_registry.write_text(sentinel_payload, encoding="utf-8")

            state_parent = home / ".local" / "state"
            state_parent.mkdir(parents=True)
            state_symlink = state_parent / "kha-atlas"
            os.symlink(victim_dir, state_symlink)

            env = _base_env(home, rt_tmp)

            # 1. Foreign port conflict must NOT follow state_dir symlink or prune victim_registry
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
                blocker.bind(("127.0.0.1", 0))
                blocker.listen(1)
                busy_port = blocker.getsockname()[1]

                proc_conflict = _run_cli(
                    [
                        "serve",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(busy_port),
                        "--web-dir",
                        str(web_dir),
                    ],
                    env=env,
                    check=False,
                )

            self.assertEqual(proc_conflict.returncode, 1)
            self.assertNotIn("Traceback", proc_conflict.stderr)
            self.assertIn("address already in use by another service", proc_conflict.stderr)
            self.assertEqual(victim_registry.read_text(encoding="utf-8"), sentinel_payload)
            self.assertEqual(list(rt_tmp.iterdir()), [])

            # 2. Startup must refuse symlinked state_dir cleanly (exit 1, no traceback, target untouched)
            proc_start = _run_cli(
                ["serve", "--host", "127.0.0.1", "--port", "0", "--web-dir", str(web_dir)],
                env=env,
                check=False,
            )
            self.assertEqual(proc_start.returncode, 1)
            self.assertNotIn("Traceback", proc_start.stderr)
            self.assertIn("ERROR:", proc_start.stderr)
            self.assertEqual(victim_registry.read_text(encoding="utf-8"), sentinel_payload)
            self.assertFalse((victim_dir / "serve.log").exists())
            self.assertEqual(list(rt_tmp.iterdir()), [])

            # 3. Direct unregister_serve_instance also refuses symlinked state_dir
            CLI.unregister_serve_instance(state_symlink, dead_pid, 8080)
            self.assertEqual(victim_registry.read_text(encoding="utf-8"), sentinel_payload)

    def test_non_directory_xdg_app_dir_fails_cleanly_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "rt_tmp"
            rt_tmp.mkdir()
            web_dir = tmp_path / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text("<!doctype html>\n", encoding="utf-8")

            # Place a regular file where state_dir and config_dir expect directories
            state_parent = home / ".local" / "state"
            state_parent.mkdir(parents=True)
            state_file = state_parent / "kha-atlas"
            state_file.write_text("STATE_FILE_SENTINEL", encoding="utf-8")

            cfg_parent = home / ".config"
            cfg_parent.mkdir(parents=True)
            cfg_file = cfg_parent / "kha-atlas"
            cfg_file.write_text("CONFIG_FILE_SENTINEL", encoding="utf-8")

            env = _base_env(home, rt_tmp)

            # 1. `paths --ensure-dirs` exits 1 with clean ERROR and zero traceback
            proc_paths = _run_cli(["paths", "--ensure-dirs"], env=env, check=False)
            self.assertEqual(proc_paths.returncode, 1)
            self.assertNotIn("Traceback", proc_paths.stderr)
            self.assertIn("ERROR:", proc_paths.stderr)
            self.assertEqual(cfg_file.read_text(encoding="utf-8"), "CONFIG_FILE_SENTINEL")

            # 2. `serve` exits 1 with clean ERROR, zero traceback, zero leaked runtime dirs
            proc_serve = _run_cli(
                ["serve", "--host", "127.0.0.1", "--port", "0", "--web-dir", str(web_dir)],
                env=env,
                check=False,
            )
            self.assertEqual(proc_serve.returncode, 1)
            self.assertNotIn("Traceback", proc_serve.stderr)
            self.assertIn("ERROR:", proc_serve.stderr)
            self.assertEqual(state_file.read_text(encoding="utf-8"), "STATE_FILE_SENTINEL")
            self.assertEqual(list(rt_tmp.iterdir()), [])

            # 3. Direct unit checks on ensure_private_dir error types (NotADirectoryError & ELOOP)
            with self.assertRaises(NotADirectoryError):
                CLI.ensure_private_dir(state_file)
            dangling = tmp_path / "dangling_link"
            os.symlink(tmp_path / "nonexistent_target", dangling)
            with self.assertRaises(OSError) as ctx:
                CLI.ensure_private_dir(dangling / "child")
            self.assertEqual(ctx.exception.errno, errno.ELOOP)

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

            env = _base_env(home, tmp_path)

            for bad_port in ("-1", "70000"):
                proc = _run_cli(
                    ["serve", "--port", bad_port, "--web-dir", str(valid_web)],
                    env=env,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertIn("Port must be between 0 and 65535", proc.stderr)

            proc_missing = _run_cli(
                ["serve", "--port", "0", "--web-dir", str(empty_web)],
                env=env,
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

            env = _base_env(home, rt_tmp)
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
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

            env = _base_env(home, tmp_path, XDG_RUNTIME_DIR=str(rt_root))
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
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

    def test_serve_http_assets_via_handler_in_process(self) -> None:
        """Verify SimpleHTTPRequestHandler serves HTML, CSS, JS, and JSON with accurate MIME types."""
        with tempfile.TemporaryDirectory() as tmp:
            web_dir = Path(tmp) / "web"
            (web_dir / "styles").mkdir(parents=True)
            (web_dir / "src").mkdir(parents=True)
            (web_dir / "data").mkdir(parents=True)

            html_bytes = b"<!doctype html><title>Kernel Hardening Atlas</title>\n"
            css_bytes = b":root { --bg: #0e1116; }\n"
            js_bytes = b"export const ATLAS_READY = true;\n"
            json_bytes = json.dumps({"ok": True, "nodes": 2}).encode("utf-8")

            (web_dir / "index.html").write_bytes(html_bytes)
            (web_dir / "styles" / "tokens.css").write_bytes(css_bytes)
            (web_dir / "src" / "main.js").write_bytes(js_bytes)
            (web_dir / "data" / "corpus.json").write_bytes(json_bytes)

            checks = [
                ("/", "text/html", html_bytes),
                ("/index.html", "text/html", html_bytes),
                ("/styles/tokens.css", "text/css", css_bytes),
                ("/src/main.js", "javascript", js_bytes),
                ("/data/corpus.json", "application/json", json_bytes),
            ]
            for req_path, expected_mime, expected_body in checks:
                status, headers, body = _http_get_via_handler(web_dir, req_path)
                self.assertEqual(status, 200, f"GET {req_path} failed with {status}")
                self.assertIn(expected_mime, headers.get("content-type", "").lower())
                self.assertEqual(body, expected_body)

            status_404, _, _ = _http_get_via_handler(web_dir, "/does-not-exist.txt")
            self.assertEqual(status_404, 404)

        # Also exercise the built repository web/dist bundle when present
        if (REAL_WEB_DIST / "index.html").is_file():
            dist_checks = [
                ("/", "text/html", REAL_WEB_DIST / "index.html"),
                ("/styles/tokens.css", "text/css", REAL_WEB_DIST / "styles" / "tokens.css"),
                ("/src/main.js", "javascript", REAL_WEB_DIST / "src" / "main.js"),
                ("/data/corpus.json", "application/json", REAL_WEB_DIST / "data" / "corpus.json"),
            ]
            for req_path, expected_mime, disk_path in dist_checks:
                if not disk_path.is_file():
                    continue
                status, headers, body = _http_get_via_handler(REAL_WEB_DIST, req_path)
                self.assertEqual(status, 200, f"GET {req_path} on web/dist failed with {status}")
                self.assertIn(expected_mime, headers.get("content-type", "").lower())
                self.assertEqual(body, disk_path.read_bytes())

    def test_serve_http_assets_live_loopback(self) -> None:
        """Fetch assets over live TCP loopback from `kha-atlas serve`; skip only on sandbox PermissionError."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "tmpdir"
            rt_tmp.mkdir()
            web_dir = REAL_WEB_DIST if (REAL_WEB_DIST / "index.html").is_file() else (tmp_path / "web")
            if web_dir != REAL_WEB_DIST:
                (web_dir / "styles").mkdir(parents=True)
                (web_dir / "src").mkdir(parents=True)
                (web_dir / "data").mkdir(parents=True)
                (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")
                (web_dir / "styles" / "tokens.css").write_text("body { color: #fff; }\n", encoding="utf-8")
                (web_dir / "src" / "main.js").write_text("console.log('kha');\n", encoding="utf-8")
                (web_dir / "data" / "corpus.json").write_text('{"ok": true}\n', encoding="utf-8")

            env = _base_env(home, rt_tmp)
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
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
                banner = proc.stdout.readline().strip()
                m = re.search(r"(http://127\.0\.0\.1:\d+/)", banner)
                self.assertIsNotNone(m, f"Unexpected banner: {banner!r}")
                assert m is not None
                base_url = m.group(1)

                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    for rel_path, expected_mime, disk_path in (
                        ("", "text/html", web_dir / "index.html"),
                        ("styles/tokens.css", "text/css", web_dir / "styles" / "tokens.css"),
                        ("src/main.js", "javascript", web_dir / "src" / "main.js"),
                        ("data/corpus.json", "application/json", web_dir / "data" / "corpus.json"),
                    ):
                        if not disk_path.is_file():
                            continue
                        with opener.open(f"{base_url}{rel_path}", timeout=5) as resp:
                            self.assertEqual(resp.status, 200)
                            self.assertIn(expected_mime, resp.headers.get("Content-Type", "").lower())
                            self.assertEqual(resp.read(), disk_path.read_bytes())
                except urllib.error.URLError as exc:
                    if isinstance(exc.reason, PermissionError):
                        self.skipTest(f"Loopback TCP connect blocked by sandbox: {exc.reason}")
                    raise
                except PermissionError as exc:
                    self.skipTest(f"Loopback TCP connect blocked by sandbox: {exc}")
            finally:
                proc.terminate()
                proc.communicate(timeout=5)

    def test_serve_base_path_simulates_github_pages_subpath(self) -> None:
        """Verify --base-path mounts assets under /<repo>/, redirects root/bare path, and 404s outside."""
        self.assertEqual(CLI.normalize_base_path("/"), "/")
        self.assertEqual(CLI.normalize_base_path(""), "/")
        self.assertEqual(CLI.normalize_base_path("kernel-hardening-atlas"), "/kernel-hardening-atlas/")
        self.assertEqual(CLI.normalize_base_path("/kernel-hardening-atlas/"), "/kernel-hardening-atlas/")
        for bad in ("../escape", "/bad?query", "/bad#frag", "/with space", "\\backslash"):
            with self.assertRaises(ValueError):
                CLI.normalize_base_path(bad)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "home"
            home.mkdir()
            rt_tmp = tmp_path / "tmpdir"
            rt_tmp.mkdir()
            web_dir = REAL_WEB_DIST if (REAL_WEB_DIST / "index.html").is_file() else (tmp_path / "web")
            if web_dir != REAL_WEB_DIST:
                (web_dir / "data").mkdir(parents=True)
                (web_dir / "index.html").write_text("<!doctype html><title>KHA</title>\n", encoding="utf-8")
                (web_dir / "data" / "corpus.json").write_text('{"ok": true}\n', encoding="utf-8")

            base = "/kernel-hardening-atlas/"
            st_root, hdr_root, _ = _http_get_via_handler(web_dir, "/", base_path=base)
            self.assertEqual(st_root, 302)
            self.assertEqual(hdr_root.get("location"), base)

            st_bare, hdr_bare, _ = _http_get_via_handler(web_dir, "/kernel-hardening-atlas", base_path=base)
            self.assertEqual(st_bare, 302)
            self.assertEqual(hdr_bare.get("location"), base)

            st_idx, hdr_idx, body_idx = _http_get_via_handler(web_dir, base, base_path=base)
            self.assertEqual(st_idx, 200)
            self.assertIn("text/html", hdr_idx.get("content-type", "").lower())
            self.assertEqual(body_idx, (web_dir / "index.html").read_bytes())

            st_data, hdr_data, body_data = _http_get_via_handler(
                web_dir, f"{base}data/corpus.json", base_path=base
            )
            self.assertEqual(st_data, 200)
            self.assertIn("application/json", hdr_data.get("content-type", "").lower())
            self.assertEqual(body_data, (web_dir / "data" / "corpus.json").read_bytes())

            # Root-relative requests outside base path MUST 404 (matching github.io project sites)
            st_outside, _, _ = _http_get_via_handler(web_dir, "/data/corpus.json", base_path=base)
            self.assertEqual(st_outside, 404)

            # End-to-end CLI startup & registry URL with --base-path
            env = _base_env(home, rt_tmp)
            proc, url, port, _ = _start_serve(
                [
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--web-dir",
                    str(web_dir),
                    "--base-path",
                    "/kernel-hardening-atlas",
                ],
                env,
            )
            try:
                self.assertEqual(url, f"http://127.0.0.1:{port}/kernel-hardening-atlas/")
                reg_path = home / ".local" / "state" / "kha-atlas" / CLI.SERVE_REGISTRY_FILENAME
                reg_data = json.loads(reg_path.read_text(encoding="utf-8"))
                self.assertEqual(reg_data["instances"][0]["url"], url)
            finally:
                rc, _ = _stop_serve(proc)
                self.assertEqual(rc, 0)

            bad_proc = _run_cli(
                ["serve", "--port", "0", "--web-dir", str(web_dir), "--base-path", "../bad"],
                env,
                check=False,
            )
            self.assertEqual(bad_proc.returncode, 2)
            self.assertIn("Invalid --base-path", bad_proc.stderr)


if __name__ == "__main__":
    unittest.main()
