#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Journalistic, referential, DAG, reconstruction, and OPSEC auditor for the atlas corpus."""

from __future__ import annotations

import argparse
import heapq
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pipeline.schema_check import validate_document_pure, validate_file_against_schema

PLACEHOLDER_HOSTS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "todo",
        "tbd",
    }
)
PLACEHOLDER_TEXT_RE = re.compile(
    r"\b(?:TODO|FIXME|TBD|LOREM\s+IPSUM|PLACEHOLDER)\b",
    re.IGNORECASE,
)
LEGACY_TERM_RE = re.compile(
    r"\b(?:" + r"al" + r"ien|" + r"post-" + r"apocalyptic)\b",
    re.IGNORECASE,
)
SYNTHETIC_USERS = frozenset(
    {
        "user",
        "username",
        "tester",
        "example",
        "alice",
        "bob",
        "root",
        "runner",
        "ci",
        "dev",
        "ubuntu",
        "macos",
    }
)
HOME_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/([A-Za-z0-9._-]+)")
GEMINI_PII_RE = re.compile(
    r"(?:\.gem"
    r"ini/anti"
    r"gravity|(?<![A-Za-z0-9_])/br"
    r"ain/[0-9a-fA-F-]{8,}|(?<![A-Za-z0-9_])\.gem"
    r"ini/[^\s'\"`]+/br"
    r"ain/)"
)
LOCAL_HOST_RE = re.compile(
    r"(?<![\w.-])([A-Za-z0-9][A-Za-z0-9-]{1,62})\.local\b"
    r"(?!\.(?:json|ya?ml|toml|ini|conf|cfg|sh|zsh|bash|py|js|ts|md|txt|env|lock|bak|tmp))"
)
LOCAL_HOST_ALLOW = frozenset(
    {"localhost", "example", "test", "dev", "prod", "staging", "server", "host", "workstation", "mac"}
)
HARDWARE_REQUIRED_TIERS = frozenset(
    {"commodity_isa", "custom_silicon_tcb", "hardware_capability"}
)


def compute_topological_ranks(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
) -> tuple[dict[str, int], list[str]]:
    """Compute canonical Kahn topological ranks for parent->child edges.

    Returns (rank_by_node_id, cycle_node_ids). When cycle_node_ids is empty,
    every edge (u -> v) satisfies rank[u] < rank[v].
    """
    node_meta = {n["id"]: (n["year"], n["id"]) for n in nodes}
    indegree: dict[str, int] = {nid: 0 for nid in node_meta}
    adj: dict[str, list[str]] = {nid: [] for nid in node_meta}

    for edge in edges:
        u = edge["from_node"]
        v = edge["to_node"]
        if u in node_meta and v in node_meta:
            adj[u].append(v)
            indegree[v] += 1

    heap: list[tuple[int, str]] = [
        (node_meta[nid][0], nid) for nid, deg in indegree.items() if deg == 0
    ]
    heapq.heapify(heap)

    ranks: dict[str, int] = {}
    next_rank = 0
    while heap:
        _, u = heapq.heappop(heap)
        ranks[u] = next_rank
        next_rank += 1
        for v in sorted(adj[u]):
            indegree[v] -= 1
            if indegree[v] == 0:
                heapq.heappush(heap, (node_meta[v][0], v))

    cycle_nodes = sorted(nid for nid in node_meta if nid not in ranks)
    return ranks, cycle_nodes


def _scan_strings_for_opsec(obj: Any, path: str, errors: list[str]) -> None:
    if isinstance(obj, str):
        for match in HOME_PATH_RE.finditer(obj):
            user = match.group(1).lower()
            if user not in SYNTHETIC_USERS:
                errors.append(f"{path}: workstation home-directory path detected ({match.group(0)})")
        if GEMINI_PII_RE.search(obj):
            errors.append(f"{path}: internal agent scratch path detected")
        for match in LOCAL_HOST_RE.finditer(obj):
            prefix = match.group(1).lower()
            if prefix not in LOCAL_HOST_ALLOW:
                errors.append(f"{path}: workstation .local hostname detected ({match.group(0)})")
        if LEGACY_TERM_RE.search(obj):
            errors.append(
                f"{path}: legacy terminology detected; use Clean-Room Specification/Dossier"
            )
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _scan_strings_for_opsec(v, f"{path}.{k}", errors)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_strings_for_opsec(item, f"{path}[{idx}]", errors)


def audit_document(
    doc: dict[str, Any],
    *,
    allow_external_refs: bool = False,
) -> dict[str, Any]:
    """Run full schema, referential, DAG, journalistic, reconstruction, and OPSEC audits."""
    errors = validate_document_pure(doc)
    warnings: list[str] = []

    if errors:
        return {
            "ok": False,
            "shard_id": doc.get("shard_id", "<unknown>") if isinstance(doc, dict) else "<invalid>",
            "errors": errors,
            "warnings": warnings,
            "stats": {},
        }

    # 1. Index entities and check ID uniqueness per collection
    def index_collection(name: str) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for idx, item in enumerate(doc[name]):
            item_id = item["id"]
            if item_id in out:
                errors.append(f"{name}[{idx}]: duplicate id {item_id!r}")
            else:
                out[item_id] = item
        return out

    eras = index_collection("eras")
    hw_primitives = index_collection("hardware_primitives")
    exploit_classes = index_collection("exploit_classes")
    nodes = index_collection("nodes")
    edges = index_collection("edges")
    cross_links = index_collection("cross_links")
    claims = index_collection("claims")
    sources = index_collection("sources")

    # 2. Era chronology sanity
    for eid, era in eras.items():
        if era["end_year"] < era["start_year"]:
            errors.append(
                f"era {eid!r}: end_year {era['end_year']} < start_year {era['start_year']}"
            )

    # 3. Primary-source URL and citation quality
    for sid, src in sources.items():
        parsed = urlparse(src["url"])
        host = (parsed.hostname or "").lower()
        if not host or host in PLACEHOLDER_HOSTS or host.endswith(".invalid"):
            errors.append(f"source {sid!r}: invalid or placeholder URL host {src['url']!r}")
        if PLACEHOLDER_TEXT_RE.search(src["title"]) or PLACEHOLDER_TEXT_RE.search(src["locator"]):
            errors.append(f"source {sid!r}: placeholder token detected in title or locator")

    # 4. Hardware primitive checks
    for hid, hw in hw_primitives.items():
        if hw["coupling_tier"] != "software_only" and len(hw["registers_and_instructions"]) < 1:
            errors.append(
                f"hardware_primitive {hid!r}: non-software primitive must list >=1 register/instruction"
            )
        for sid in hw["source_ids"]:
            if sid not in sources and not allow_external_refs:
                errors.append(f"hardware_primitive {hid!r}: dangling source_id {sid!r}")

    # 5. Node referential, reconstruction, and coupling checks
    leaf_count = 0
    reconstructed_count = 0
    for nid, node in nodes.items():
        if node["is_leaf"]:
            leaf_count += 1
        if node["end_year"] is not None and node["end_year"] < node["year"]:
            errors.append(f"node {nid!r}: end_year {node['end_year']} < year {node['year']}")

        era_id = node["era_id"]
        if era_id in eras:
            era = eras[era_id]
            if not (era["start_year"] <= node["year"] <= era["end_year"]):
                errors.append(
                    f"node {nid!r}: year {node['year']} outside era {era_id!r} "
                    f"[{era['start_year']}..{era['end_year']}]"
                )
        elif not allow_external_refs:
            errors.append(f"node {nid!r}: dangling era_id {era_id!r}")

        if node["hardware_coupling_tier"] in HARDWARE_REQUIRED_TIERS and not node["hardware_deps"]:
            errors.append(
                f"node {nid!r}: hardware_coupling_tier={node['hardware_coupling_tier']!r} "
                "requires >=1 hardware_deps reference"
            )

        for hid in node["hardware_deps"]:
            if hid not in hw_primitives and not allow_external_refs:
                errors.append(f"node {nid!r}: dangling hardware_dep {hid!r}")

        for ecid in node["mitigated_exploit_class_ids"]:
            if ecid not in exploit_classes and not allow_external_refs:
                errors.append(f"node {nid!r}: dangling mitigated_exploit_class_id {ecid!r}")

        for cid in node["claim_ids"]:
            if cid not in claims:
                if not allow_external_refs:
                    errors.append(f"node {nid!r}: dangling claim_id {cid!r}")
            elif claims[cid]["node_id"] != nid:
                errors.append(
                    f"node {nid!r}: references claim {cid!r} whose node_id is {claims[cid]['node_id']!r}"
                )

        for sid in node["source_ids"]:
            if sid not in sources and not allow_external_refs:
                errors.append(f"node {nid!r}: dangling source_id {sid!r}")

        for text_field in ("summary", "divergence_note"):
            if PLACEHOLDER_TEXT_RE.search(node[text_field]):
                errors.append(f"node {nid!r}: placeholder text in {text_field}")

        spec = node["reconstruction_spec"]
        if spec is not None:
            reconstructed_count += 1
            for field in (
                "mechanism_algorithm",
                "data_structures_and_invariants",
                "hardware_isa_contract",
                "verification_criteria",
            ):
                if PLACEHOLDER_TEXT_RE.search(spec[field]):
                    errors.append(f"node {nid!r}: placeholder text in reconstruction_spec.{field}")
        elif node["is_leaf"]:
            errors.append(f"node {nid!r}: leaf node missing reconstruction_spec")

    # 6. Claim bidirectional & citation checks
    for cid, claim in claims.items():
        nid = claim["node_id"]
        if nid not in nodes:
            if not allow_external_refs:
                errors.append(f"claim {cid!r}: dangling node_id {nid!r}")
        elif cid not in nodes[nid]["claim_ids"]:
            errors.append(f"claim {cid!r}: not listed in node {nid!r}.claim_ids")
        if PLACEHOLDER_TEXT_RE.search(claim["statement"]):
            errors.append(f"claim {cid!r}: placeholder text in statement")
        if claim["verification_status"] == "corroborated_multi_source" and len(claim["source_ids"]) < 2:
            errors.append(
                f"claim {cid!r}: corroborated_multi_source requires >=2 distinct source_ids"
            )
        for sid in claim["source_ids"]:
            if sid not in sources and not allow_external_refs:
                errors.append(f"claim {cid!r}: dangling source_id {sid!r}")

    # 7. Edge referential + DAG acyclicity + chronology checks
    for eid, edge in edges.items():
        u, v = edge["from_node"], edge["to_node"]
        if u == v:
            errors.append(f"edge {eid!r}: self-loop on {u!r}")
        if u not in nodes and not allow_external_refs:
            errors.append(f"edge {eid!r}: dangling from_node {u!r}")
        if v not in nodes and not allow_external_refs:
            errors.append(f"edge {eid!r}: dangling to_node {v!r}")
        if u in nodes and v in nodes:
            if nodes[u]["year"] > nodes[v]["year"] + 5 and edge["relation"] != "hardware_enabled_by":
                warnings.append(
                    f"edge {eid!r}: reverse chronological jump {u} ({nodes[u]['year']}) -> "
                    f"{v} ({nodes[v]['year']})"
                )
        for sid in edge["source_ids"]:
            if sid not in sources and not allow_external_refs:
                errors.append(f"edge {eid!r}: dangling source_id {sid!r}")

    ranks, cycle_nodes = compute_topological_ranks(doc["nodes"], doc["edges"])
    if cycle_nodes:
        errors.append(f"edges: cycle detected involving nodes: {', '.join(cycle_nodes)}")

    # 8. Cross-link checks
    for lid, link in cross_links.items():
        u, v = link["from_node"], link["to_node"]
        if u == v:
            errors.append(f"cross_link {lid!r}: self-loop on {u!r}")
        if u not in nodes and not allow_external_refs:
            errors.append(f"cross_link {lid!r}: dangling from_node {u!r}")
        if v not in nodes and not allow_external_refs:
            errors.append(f"cross_link {lid!r}: dangling to_node {v!r}")
        for sid in link["source_ids"]:
            if sid not in sources and not allow_external_refs:
                errors.append(f"cross_link {lid!r}: dangling source_id {sid!r}")

    # 9. Corpus metadata consistency if present
    if "corpus_metadata" in doc:
        counts = doc["corpus_metadata"]["counts"]
        actual = {
            "eras": len(eras),
            "hardware_primitives": len(hw_primitives),
            "exploit_classes": len(exploit_classes),
            "nodes": len(nodes),
            "leaf_nodes": leaf_count,
            "edges": len(edges),
            "cross_links": len(cross_links),
            "claims": len(claims),
            "sources": len(sources),
        }
        for key, expected in actual.items():
            if counts.get(key) != expected:
                errors.append(
                    f"corpus_metadata.counts.{key}: declared {counts.get(key)} != actual {expected}"
                )

    # 10. OPSEC / PII check
    _scan_strings_for_opsec(doc, "$", errors)

    return {
        "ok": len(errors) == 0,
        "shard_id": doc["shard_id"],
        "errors": errors,
        "warnings": warnings,
        "stats": {
            "eras": len(eras),
            "hardware_primitives": len(hw_primitives),
            "exploit_classes": len(exploit_classes),
            "nodes": len(nodes),
            "leaf_nodes": leaf_count,
            "reconstructed_nodes": reconstructed_count,
            "edges": len(edges),
            "cross_links": len(cross_links),
            "claims": len(claims),
            "sources": len(sources),
            "dag_acyclic": len(cycle_nodes) == 0,
            "topo_ranked_nodes": len(ranks),
        },
    }


def audit_file(
    json_path: Path,
    *,
    schema_path: Path | None = None,
    allow_external_refs: bool = False,
) -> dict[str, Any]:
    """Validate and audit a JSON shard or merged corpus file on disk."""
    doc, schema_errors = validate_file_against_schema(json_path, schema_path=schema_path)
    if doc is None:
        return {
            "ok": False,
            "file": str(json_path),
            "errors": schema_errors,
            "warnings": [],
            "stats": {},
        }
    report = audit_document(doc, allow_external_refs=allow_external_refs)
    # Merge any external check-jsonschema errors without duplicating pure-Python ones
    existing = set(report["errors"])
    for err in schema_errors:
        if err not in existing:
            report["errors"].append(err)
            report["ok"] = False
    report["file"] = str(json_path)
    return report


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Audit Kernel Hardening Atlas shards or corpus.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--shard", type=Path, help="Path to a single shard JSON file")
    group.add_argument("--corpus", type=Path, help="Path to merged corpus JSON file")
    parser.add_argument(
        "--schema",
        type=Path,
        default=repo_root / "schemas" / "knowledge_graph.schema.json",
        help="Path to knowledge_graph.schema.json",
    )
    parser.add_argument(
        "--strict-refs",
        action="store_true",
        help="Disallow dangling external references even when auditing a single shard",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    target = args.shard if args.shard is not None else args.corpus
    allow_ext = (args.shard is not None) and (not args.strict_refs)
    report = audit_file(target, schema_path=args.schema, allow_external_refs=allow_ext)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(f"[{status}] {target} (shard_id={report.get('shard_id', '?')})")
        if report["stats"]:
            s = report["stats"]
            print(
                f"  nodes={s['nodes']} (leaves={s['leaf_nodes']}, reconstructed={s['reconstructed_nodes']}) "
                f"edges={s['edges']} cross_links={s['cross_links']} "
                f"claims={s['claims']} sources={s['sources']} "
                f"hw={s['hardware_primitives']} eras={s['eras']} exploit_classes={s['exploit_classes']}"
            )
        for warn in report["warnings"]:
            print(f"  WARN: {warn}")
        for err in report["errors"]:
            print(f"  ERROR: {err}")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
