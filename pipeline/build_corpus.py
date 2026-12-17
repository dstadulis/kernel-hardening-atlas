#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic shard merger: data/shards/*.json -> data/corpus.json."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pipeline.audit_corpus import audit_document, audit_file

COLLECTIONS = (
    "eras",
    "hardware_primitives",
    "exploit_classes",
    "nodes",
    "edges",
    "cross_links",
    "claims",
    "sources",
)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def merge_shards(shard_docs: list[dict[str, Any]]) -> tuple[dict[str, Any], list[str]]:
    """Deterministically merge validated shard documents, rejecting conflicting duplicate IDs."""
    errors: list[str] = []
    merged_maps: dict[str, dict[str, dict[str, Any]]] = {c: {} for c in COLLECTIONS}
    shard_ids: list[str] = []

    for doc in sorted(shard_docs, key=lambda d: d["shard_id"]):
        sid = doc["shard_id"]
        if sid in shard_ids:
            errors.append(f"duplicate shard_id {sid!r}")
            continue
        shard_ids.append(sid)

        for coll in COLLECTIONS:
            for item in doc[coll]:
                item_id = item["id"]
                if item_id in merged_maps[coll]:
                    if _canonical_json(merged_maps[coll][item_id]) != _canonical_json(item):
                        errors.append(
                            f"conflicting duplicate {coll} id {item_id!r} in shard {sid!r}"
                        )
                else:
                    merged_maps[coll][item_id] = item

    eras = sorted(merged_maps["eras"].values(), key=lambda x: (x["start_year"], x["end_year"], x["id"]))
    hw = sorted(
        merged_maps["hardware_primitives"].values(),
        key=lambda x: (x["introduced_year"], x["id"]),
    )
    exploit_classes = sorted(
        merged_maps["exploit_classes"].values(),
        key=lambda x: (x["category"], x["id"]),
    )
    nodes = sorted(
        merged_maps["nodes"].values(),
        key=lambda x: (x["year"], x["os_lineage"], x["id"]),
    )
    edges = sorted(
        merged_maps["edges"].values(),
        key=lambda x: (x["from_node"], x["to_node"], x["id"]),
    )
    cross_links = sorted(
        merged_maps["cross_links"].values(),
        key=lambda x: (x["year"], x["from_node"], x["to_node"], x["id"]),
    )
    claims = sorted(
        merged_maps["claims"].values(),
        key=lambda x: (x["node_id"], x["id"]),
    )
    sources = sorted(
        merged_maps["sources"].values(),
        key=lambda x: (x["year"], x["id"]),
    )
    leaf_nodes = sum(1 for n in nodes if n["is_leaf"])

    corpus = {
        "shard_id": "merged_corpus",
        "schema_version": "1.0.0",
        "corpus_metadata": {
            "merged_shards": shard_ids,
            "counts": {
                "eras": len(eras),
                "hardware_primitives": len(hw),
                "exploit_classes": len(exploit_classes),
                "nodes": len(nodes),
                "leaf_nodes": leaf_nodes,
                "edges": len(edges),
                "cross_links": len(cross_links),
                "claims": len(claims),
                "sources": len(sources),
            },
            "formal_verification_engines": [
                "lean4",
                "hol_ocaml",
                "z3_smt",
                "tla_plus",
                "python_audit",
            ],
        },
        "eras": eras,
        "hardware_primitives": hw,
        "exploit_classes": exploit_classes,
        "nodes": nodes,
        "edges": edges,
        "cross_links": cross_links,
        "claims": claims,
        "sources": sources,
    }
    return corpus, errors


def build_corpus_from_dir(
    shards_dir: Path,
    output_path: Path,
    schema_path: Path,
    *,
    check_only: bool = False,
) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Validate all shards in shards_dir, merge, strictly audit, and write or check output_path."""
    shard_files = sorted(shards_dir.glob("*.json"))
    if not shard_files:
        return False, [f"no shard JSON files found in {shards_dir}"], None

    shard_docs: list[dict[str, Any]] = []
    all_errors: list[str] = []

    for sf in shard_files:
        rep = audit_file(sf, schema_path=schema_path, allow_external_refs=True)
        if not rep["ok"]:
            for err in rep["errors"]:
                all_errors.append(f"{sf.name}: {err}")
        else:
            shard_docs.append(json.loads(sf.read_text(encoding="utf-8")))

    if all_errors:
        return False, all_errors, None

    corpus, merge_errors = merge_shards(shard_docs)
    if merge_errors:
        return False, merge_errors, None

    strict_report = audit_document(corpus, allow_external_refs=False)
    if not strict_report["ok"]:
        return False, strict_report["errors"], None

    rendered = json.dumps(corpus, indent=2, ensure_ascii=False) + "\n"

    if check_only:
        if not output_path.is_file():
            return False, [f"{output_path} does not exist"], corpus
        existing = output_path.read_text(encoding="utf-8")
        if existing != rendered:
            return False, [f"{output_path} is out of date with {shards_dir}"], corpus
        return True, [], corpus

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".corpus-", suffix=".json", dir=str(output_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        os.replace(tmp_name, output_path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise

    # Re-validate written artifact against external JSON schema tool if available
    post_report = audit_file(output_path, schema_path=schema_path, allow_external_refs=False)
    if not post_report["ok"]:
        return False, post_report["errors"], corpus

    return True, [], corpus


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Merge data/shards/*.json into data/corpus.json.")
    parser.add_argument(
        "--shards-dir",
        type=Path,
        default=repo_root / "data" / "shards",
        help="Directory containing shard JSON files",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=repo_root / "data" / "corpus.json",
        help="Output merged corpus JSON path",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=repo_root / "schemas" / "knowledge_graph.schema.json",
        help="Path to knowledge_graph.schema.json",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify output matches fresh merge without writing",
    )
    args = parser.parse_args(argv)

    ok, errors, corpus = build_corpus_from_dir(
        args.shards_dir, args.output, args.schema, check_only=args.check
    )
    if not ok:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    assert corpus is not None
    c = corpus["corpus_metadata"]["counts"]
    mode = "CHECK OK" if args.check else "BUILT"
    print(
        f"[{mode}] {args.output}: shards={corpus['corpus_metadata']['merged_shards']} "
        f"nodes={c['nodes']} (leaves={c['leaf_nodes']}) edges={c['edges']} "
        f"cross_links={c['cross_links']} claims={c['claims']} sources={c['sources']} "
        f"hw={c['hardware_primitives']} eras={c['eras']} exploit_classes={c['exploit_classes']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
