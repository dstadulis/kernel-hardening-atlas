#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Comment-stripping anti-cheat auditor for Lean 4 and OCaml LCF HOL proof sources."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

LEAN_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sorry", re.compile(r"\bsorry\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("sorryAx", re.compile(r"\bsorryAx\b")),
    ("axiom", re.compile(r"\baxiom\b")),
    ("unsafe", re.compile(r"\bunsafe\b")),
    ("partial", re.compile(r"\bpartial\b")),
    ("extern", re.compile(r"@\[[^\]]*\bextern\b")),
    ("implemented_by", re.compile(r"\bimplemented_by\b")),
    ("#eval", re.compile(r"#eval\b")),
    ("elab", re.compile(r"\belab(?:_rules)?\b")),
    ("macro", re.compile(r"\bmacro(?:_rules)?\b")),
    ("skipKernelTC", re.compile(r"\bskipKernelTC\b")),
    ("byAsSorry", re.compile(r"\bbyAsSorry\b")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("ofReduceBool", re.compile(r"\bofReduceBool\b")),
)

OCAML_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Obj.magic", re.compile(r"\bObj\.magic\b")),
    ("Obj.repr", re.compile(r"\bObj\.repr\b")),
    ("Obj.obj", re.compile(r"\bObj\.obj\b")),
    ("Marshal.from_", re.compile(r"\bMarshal\.from_")),
    ("external", re.compile(r"^\s*external\b", re.MULTILINE)),
)


def strip_lean_comments_and_strings(src: str) -> str:
    """Strip nested Lean block comments /- ... -/, line comments -- ..., and string text.

    Preserves newline positions so reported line numbers match original source lines.
    Tracks Lean interpolated strings (`s!"..."`, `m!"..."`, `f!"..."`) so embedded
    `{...}` code expressions remain visible to the forbidden-construct scanner.
    """
    out: list[str] = []
    i = 0
    n = len(src)
    comment_depth = 0
    in_line_comment = False
    # Stack frames: ("plain_str", 0) | ("interp_str", 0) | ("interp_code", brace_depth)
    stack: list[tuple[str, int]] = []

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if comment_depth > 0:
            if ch == "/" and nxt == "-":
                comment_depth += 1
                out.append("  ")
                i += 2
            elif ch == "-" and nxt == "/":
                comment_depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        top_mode = stack[-1][0] if stack else "code"

        if top_mode == "plain_str":
            if ch == "\\" and i + 1 < n:
                out.append("\n" if nxt == "\n" else "  ")
                i += 2
            elif ch == '"':
                stack.pop()
                out.append(" ")
                i += 1
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if top_mode == "interp_str":
            if ch == "\\" and i + 1 < n:
                out.append("\n" if nxt == "\n" else "  ")
                i += 2
            elif ch == "{":
                stack.append(("interp_code", 1))
                out.append("{")
                i += 1
            elif ch == '"':
                stack.pop()
                out.append(" ")
                i += 1
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        # Code mode (top-level "code" or inside "{...}" of an interpolated string)
        if ch == "/" and nxt == "-":
            comment_depth = 1
            out.append("  ")
            i += 2
            continue
        if ch == "-" and nxt == "-":
            in_line_comment = True
            out.append("  ")
            i += 2
            continue
        if ch == "!" and nxt == '"' and i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_"):
            stack.append(("interp_str", 0))
            out.append("  ")
            i += 2
            continue
        if ch == '"':
            stack.append(("plain_str", 0))
            out.append(" ")
            i += 1
            continue
        if top_mode == "interp_code":
            if ch == "{":
                stack[-1] = ("interp_code", stack[-1][1] + 1)
                out.append(ch)
                i += 1
                continue
            if ch == "}":
                depth = stack[-1][1] - 1
                if depth == 0:
                    stack.pop()
                else:
                    stack[-1] = ("interp_code", depth)
                out.append(ch)
                i += 1
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def strip_ocaml_comments_and_strings(src: str) -> str:
    """Strip nested OCaml comments (* ... *) and string literals preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(src)
    depth = 0
    in_string = False

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if depth > 0:
            if ch == "(" and nxt == "*":
                depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == ")":
                depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append("\n" if nxt == "\n" else "  ")
                i += 2
            elif ch == '"':
                in_string = False
                out.append(" ")
                i += 1
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if ch == "(" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
        elif ch == '"':
            in_string = True
            out.append(" ")
            i += 1
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def audit_lean_dir(lean_dir: Path) -> list[str]:
    """Scan all .lean files under lean_dir (excluding .lake/build) for forbidden constructs."""
    errors: list[str] = []
    lean_files = sorted(
        p
        for p in lean_dir.rglob("*.lean")
        if ".lake" not in p.parts and "build" not in p.parts
    )
    if not lean_files:
        return [f"no .lean files found under {lean_dir}"]

    for lf in lean_files:
        cleaned = strip_lean_comments_and_strings(lf.read_text(encoding="utf-8"))
        for label, pattern in LEAN_FORBIDDEN:
            for match in pattern.finditer(cleaned):
                line_no = cleaned.count("\n", 0, match.start()) + 1
                errors.append(f"{lf}:{line_no}: forbidden Lean construct {label!r}")
    return errors


def audit_hol_dir(hol_dir: Path) -> list[str]:
    """Scan all OCaml HOL files for unsafe backdoors and verify opaque thm encapsulation."""
    errors: list[str] = []
    ml_files = sorted(list(hol_dir.glob("*.ml")) + list(hol_dir.glob("*.mli")))
    if not ml_files:
        return [f"no OCaml HOL files found under {hol_dir}"]

    mli_path = hol_dir / "hol_kernel.mli"
    if not mli_path.is_file():
        errors.append(f"{mli_path}: missing LCF kernel interface file hiding thm constructor")
    else:
        mli_clean = strip_ocaml_comments_and_strings(mli_path.read_text(encoding="utf-8"))
        if not re.search(r"^\s*type\s+thm\s*$", mli_clean, re.MULTILINE):
            errors.append(
                f"{mli_path}: expected abstract `type thm` declaration for LCF encapsulation"
            )
        if re.search(r"^\s*type\s+thm\s*=", mli_clean, re.MULTILINE):
            errors.append(f"{mli_path}: `type thm` must be opaque, not exposed with `=`")

    for mf in ml_files:
        cleaned = strip_ocaml_comments_and_strings(mf.read_text(encoding="utf-8"))
        for label, pattern in OCAML_FORBIDDEN:
            for match in pattern.finditer(cleaned):
                line_no = cleaned.count("\n", 0, match.start()) + 1
                errors.append(f"{mf}:{line_no}: forbidden OCaml construct {label!r}")

    return errors


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Audit Lean 4 and OCaml HOL files for cheats.")
    parser.add_argument(
        "--target",
        choices=("lean", "hol", "all"),
        default="all",
        help="Which formal subsystem to audit",
    )
    parser.add_argument("--lean-dir", type=Path, default=repo_root / "formal" / "lean")
    parser.add_argument("--hol-dir", type=Path, default=repo_root / "formal" / "hol")
    args = parser.parse_args(argv)

    errors: list[str] = []
    if args.target in ("lean", "all"):
        errors.extend(audit_lean_dir(args.lean_dir))
    if args.target in ("hol", "all"):
        errors.extend(audit_hol_dir(args.hol_dir))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"[PASS] formal anti-cheat audit ({args.target})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
