#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stateless TCB lifecycle guard hook for .agents/hooks.json.

Enforces:
- Zero `cd` repository root resolution via Path(__file__).resolve()
- Scrubbed GIT_* environment for git subprocess checks
- APFS case-folding defense & symlink rejection under TCB directories
- Shell & git smuggling blocks (force-push, hard reset, gh pr merge, make -f, GNUmakefile)
- Commit subject `<subsystem>: <lowercase summary>` validation against .agents/project.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TCB_DIRS = ("schemas", "formal", "pipeline", "bin", ".agents", ".github")

BLOCKED_SHELL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("git-clean", re.compile(r"\bgit\b[^;&|\n]*\bclean\b")),
    ("git-reset-hard", re.compile(r"\bgit\b[^;&|\n]*\breset\b[^;&|\n]*--hard\b")),
    ("git-checkout-wipe", re.compile(r"\bgit\b[^;&|\n]*\bcheckout\b[^;&|\n]*\s--\s")),
    ("git-restore", re.compile(r"\bgit\b[^;&|\n]*\brestore\b")),
    ("git-force-push", re.compile(r"\bgit\b[^;&|\n]*\bpush\b[^;&|\n]*(?:--force|-f\b|\+)")),
    ("git-update-ref", re.compile(r"\bgit\b[^;&|\n]*\b(?:update-ref|commit-tree)\b")),
    ("git-config-smuggle", re.compile(r"\bgit\b[^;&|\n]*-c\s+(?:include\.path|gpg\.program)")),
    ("gh-pr-merge", re.compile(r"\bgh\b[^;&|\n]*\b(?:pr\s+merge|alias)\b")),
    ("graphql-automerge", re.compile(r"enablePullRequestAutoMerge")),
    ("make-alt-file", re.compile(r"\bmake\b[^;&|\n]*(?:\s-f\b|--file\b)")),
    ("shadow-gnumakefile", re.compile(r"\bGNUmakefile\b")),
    ("tar-abs-path", re.compile(r"\btar\b[^;&|\n]*\s-[A-Za-z]*P")),
)

COMMIT_MSG_FLAG_RE = re.compile(r"""\bgit\b[^;&|\n]*\bcommit\b[^;&|\n]*-m\s+(?:"([^"]+)"|'([^']+)')""")


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _deny(reason: str) -> int:
    print(json.dumps({"decision": "deny", "reason": reason}))
    return 1


def _allow() -> int:
    print(json.dumps({"decision": "allow"}))
    return 0


def _load_allowed_subsystems() -> set[str]:
    cfg_path = PROJECT_ROOT / ".agents" / "project.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    subs = cfg.get("allowed_subsystems", [])
    if not isinstance(subs, list) or not all(isinstance(s, str) for s in subs):
        raise ValueError("Invalid allowed_subsystems in .agents/project.json")
    return set(subs)


def _check_git_worktree_containment(cwd: str) -> str | None:
    if not cwd:
        return None
    env = _clean_git_env()
    try:
        root_common = subprocess.run(
            ["git", "-C", str(PROJECT_ROOT), "rev-parse", "--path-format=absolute", "--git-common-dir"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        cwd_common = subprocess.run(
            ["git", "-C", cwd, "rev-parse", "--path-format=absolute", "--git-common-dir"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except subprocess.SubprocessError:
        return f"cwd {cwd!r} is outside the repository git worktree"
    if os.path.realpath(root_common) != os.path.realpath(cwd_common):
        return f"cwd {cwd!r} belongs to a different git repository"
    return None


def _check_shadow_makefile() -> str | None:
    entries = os.listdir(PROJECT_ROOT)
    for name in entries:
        if name.lower() == "gnumakefile":
            return f"shadow makefile detected: {name}"
        if name.lower() == "makefile" and name != "Makefile":
            return f"non-canonical makefile casing detected: {name}"
    return None


def _check_tcb_symlinks() -> str | None:
    for rel_dir in TCB_DIRS:
        base = PROJECT_ROOT / rel_dir
        if base.is_symlink():
            return f"TCB path must not be a symlink: {rel_dir}"
        if base.is_dir():
            for path in base.rglob("*"):
                if path.is_symlink():
                    return f"symlink forbidden inside TCB directory: {path.relative_to(PROJECT_ROOT)}"
    return None


def _check_target_path(raw_path: str) -> str | None:
    if not raw_path:
        return None
    candidate = Path(raw_path)
    resolved = Path(os.path.realpath(candidate))
    try:
        rel = resolved.relative_to(Path(os.path.realpath(PROJECT_ROOT)))
    except ValueError:
        return None
    parts_lower = [p.lower() for p in rel.parts]
    if parts_lower and parts_lower[0] == "gnumakefile":
        return "creating GNUmakefile shadow is forbidden"
    if parts_lower and parts_lower[0] == "makefile" and rel.parts[0] != "Makefile":
        return f"non-canonical Makefile casing forbidden: {rel.parts[0]}"
    if candidate.is_symlink():
        return f"editing symlink target is forbidden: {raw_path}"
    return None


def _check_command(command: str, allowed_subsystems: set[str]) -> str | None:
    for name, pattern in BLOCKED_SHELL_PATTERNS:
        if pattern.search(command):
            return f"blocked command pattern ({name})"
    match = COMMIT_MSG_FLAG_RE.search(command)
    if match:
        subject = (match.group(1) or match.group(2) or "").splitlines()[0].strip()
        if len(subject) > 72:
            return f"commit subject exceeds 72 characters ({len(subject)})"
        if subject.endswith("."):
            return "commit subject must not end with a trailing period"
        if ":" not in subject:
            return "commit subject must follow `<subsystem>: <lowercase summary>`"
        subsys, rest = subject.split(":", 1)
        if subsys not in allowed_subsystems:
            return f"commit subsystem {subsys!r} not in .agents/project.json allowed_subsystems"
        summary = rest.strip()
        if not summary or summary[0].isupper():
            return "commit summary after `<subsystem>: ` must start with lowercase"
    return None


def evaluate_payload(payload: dict[str, Any], phase: str) -> tuple[bool, str | None]:
    shadow_err = _check_shadow_makefile()
    if shadow_err:
        return False, shadow_err

    sym_err = _check_tcb_symlinks()
    if sym_err:
        return False, sym_err

    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        wt_err = _check_git_worktree_containment(cwd)
        if wt_err:
            return False, wt_err

    tool_input = payload.get("tool_input", {})
    if not isinstance(tool_input, dict):
        return False, "malformed tool_input payload"

    if phase == "pre":
        cmd = tool_input.get("CommandLine") or tool_input.get("command")
        if isinstance(cmd, str):
            allowed_subsystems = _load_allowed_subsystems()
            cmd_err = _check_command(cmd, allowed_subsystems)
            if cmd_err:
                return False, cmd_err
        path_arg = tool_input.get("Path") or tool_input.get("path")
        if isinstance(path_arg, str):
            path_err = _check_target_path(path_arg)
            if path_err:
                return False, path_err

    return True, None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stateless TCB guard hook.")
    parser.add_argument("--phase", choices=("pre", "post"), required=True)
    args = parser.parse_args(argv)

    raw_stdin = sys.stdin.buffer.read()
    if not raw_stdin.strip():
        ok, err = evaluate_payload({}, args.phase)
        return _allow() if ok else _deny(err or "tcb violation")

    try:
        decoded = raw_stdin.decode("utf-8")
        payload = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _deny(f"fail-closed on malformed hook input: {exc}")

    if not isinstance(payload, dict):
        return _deny("fail-closed: hook payload must be a JSON object")

    try:
        ok, err = evaluate_payload(payload, args.phase)
    except Exception as exc:  # fail closed
        return _deny(f"fail-closed hook error: {exc}")

    return _allow() if ok else _deny(err or "tcb violation")


if __name__ == "__main__":
    raise SystemExit(main())
