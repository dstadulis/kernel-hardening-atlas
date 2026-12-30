#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Strict Draft 2020-12 schema validator for Kernel Hardening Atlas JSON files.

Provides both a zero-dependency pure-Python structural validator aligned 1:1
with schemas/knowledge_graph.schema.json and optional delegation to the
external `check-jsonschema` binary when available on PATH.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
URL_RE = re.compile(r"^https?://\S+$")

ARCH_FAMILIES = frozenset(
    {
        "apple_silicon",
        "arm64",
        "x86_64",
        "cheri",
        "riscv",
        "sparc",
        "historical_hw",
        "software_only",
    }
)
COUPLING_TIERS = frozenset(
    {
        "software_only",
        "commodity_isa",
        "custom_silicon_tcb",
        "hardware_capability",
        "formal_proof",
    }
)
EXPLOIT_CATEGORIES = frozenset(
    {
        "spatial_memory",
        "temporal_uaf",
        "control_flow",
        "kernel_immutability",
        "privilege_sandboxing",
        "info_leak",
        "code_signing_supply_chain",
        "side_channel_speculative",
    }
)
SEVERITIES = frozenset({"critical", "high", "medium", "low"})
OS_LINEAGES = frozenset(
    {
        "xnu_darwin",
        "linux",
        "openbsd",
        "freebsd",
        "netbsd",
        "cheri",
        "microkernel_formal",
        "xous",
        "windows_nt",
        "ancestral_unix_hw",
    }
)
STACK_LAYERS = frozenset(
    {
        "silicon_isa",
        "el3_gl2_hypervisor",
        "kernel_core_mm",
        "syscall_ipc_boundary",
        "userspace_abi",
    }
)
ADOPTION_STATUSES = frozenset(
    {
        "mandatory_default",
        "default_configurable",
        "opt_in",
        "out_of_tree",
        "research_production",
        "historical_superseded",
    }
)
EDGE_RELATIONS = frozenset(
    {
        "evolved_into",
        "replaced_by",
        "hardened_by",
        "forked_from",
        "hardware_enabled_by",
    }
)
CROSS_LINK_RELATIONS = frozenset(
    {
        "inspired",
        "ported_from",
        "architectural_parallel",
        "competitive_response",
        "contrasts_with",
    }
)
PROVENANCE_TIERS = frozenset(
    {
        "PRIMARY_SOURCE_CODE",
        "PRIMARY_ISA_SPEC",
        "PEER_REVIEWED_PAPER",
        "VENDOR_SECURITY_GUIDE",
        "EXPLOIT_DISCLOSURE",
    }
)
VERIFICATION_STATUSES = frozenset({"verified_primary", "corroborated_multi_source"})
SOURCE_TYPES = frozenset(
    {
        "kernel_source",
        "isa_manual",
        "academic_paper",
        "vendor_doc",
        "cve_advisory",
        "conference_talk",
        "rfc_spec",
    }
)
FORMAL_ENGINES = frozenset({"lean4", "hol_ocaml", "z3_smt", "tla_plus", "python_audit"})


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _check_keys(
    obj: Any,
    path: str,
    required: set[str],
    optional: set[str],
    errors: list[str],
) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{path}: expected object, got {type(obj).__name__}")
        return False
    keys = set(obj.keys())
    missing = sorted(required - keys)
    extra = sorted(keys - (required | optional))
    if missing:
        errors.append(f"{path}: missing required keys: {', '.join(missing)}")
    if extra:
        errors.append(f"{path}: unexpected additionalProperties: {', '.join(extra)}")
    return not missing


def _check_id(val: Any, path: str, errors: list[str]) -> None:
    if not isinstance(val, str) or not (2 <= len(val) <= 96) or not ID_RE.match(val):
        errors.append(
            f"{path}: invalid identifier {val!r} (must match ^[a-z0-9][a-z0-9_-]*$, len 2..96)"
        )


def _check_str(
    val: Any,
    path: str,
    errors: list[str],
    min_len: int = 1,
    max_len: int | None = None,
) -> None:
    if not isinstance(val, str):
        errors.append(f"{path}: expected string, got {type(val).__name__}")
        return
    if len(val) < min_len:
        errors.append(f"{path}: string length {len(val)} < minLength {min_len}")
    if max_len is not None and len(val) > max_len:
        errors.append(f"{path}: string length {len(val)} > maxLength {max_len}")


def _check_year(val: Any, path: str, errors: list[str]) -> None:
    if not _is_int(val) or not (1960 <= val <= 2030):
        errors.append(f"{path}: invalid year {val!r} (expected int 1960..2030)")


def _check_enum(val: Any, path: str, allowed: frozenset[str], errors: list[str]) -> None:
    if not isinstance(val, str) or val not in allowed:
        errors.append(f"{path}: invalid enum value {val!r}; allowed={sorted(allowed)}")


def _check_id_array(
    val: Any,
    path: str,
    errors: list[str],
    min_items: int = 0,
) -> None:
    if not isinstance(val, list):
        errors.append(f"{path}: expected array, got {type(val).__name__}")
        return
    if len(val) < min_items:
        errors.append(f"{path}: array length {len(val)} < minItems {min_items}")
    seen: set[str] = set()
    for idx, item in enumerate(val):
        _check_id(item, f"{path}[{idx}]", errors)
        if isinstance(item, str):
            if item in seen:
                errors.append(f"{path}[{idx}]: duplicate item {item!r}")
            seen.add(item)


def _check_str_array(
    val: Any,
    path: str,
    errors: list[str],
    min_items: int = 0,
    max_items: int | None = None,
    min_len: int = 1,
    max_len: int | None = None,
) -> None:
    if not isinstance(val, list):
        errors.append(f"{path}: expected array, got {type(val).__name__}")
        return
    if len(val) < min_items:
        errors.append(f"{path}: array length {len(val)} < minItems {min_items}")
    if max_items is not None and len(val) > max_items:
        errors.append(f"{path}: array length {len(val)} > maxItems {max_items}")
    seen: set[str] = set()
    for idx, item in enumerate(val):
        _check_str(item, f"{path}[{idx}]", errors, min_len=min_len, max_len=max_len)
        if isinstance(item, str):
            if item in seen:
                errors.append(f"{path}[{idx}]: duplicate item {item!r}")
            seen.add(item)


def _validate_reconstruction_spec(spec: Any, path: str, errors: list[str]) -> None:
    req = {
        "mechanism_algorithm",
        "data_structures_and_invariants",
        "hardware_isa_contract",
        "source_code_anchors",
        "known_bypasses_and_limits",
        "verification_criteria",
    }
    if not _check_keys(spec, path, req, set(), errors):
        return
    _check_str(spec["mechanism_algorithm"], f"{path}.mechanism_algorithm", errors, min_len=80)
    _check_str(
        spec["data_structures_and_invariants"],
        f"{path}.data_structures_and_invariants",
        errors,
        min_len=60,
    )
    _check_str(spec["hardware_isa_contract"], f"{path}.hardware_isa_contract", errors, min_len=30)
    _check_str_array(
        spec["source_code_anchors"], f"{path}.source_code_anchors", errors, min_items=1, min_len=3
    )
    _check_str_array(
        spec["known_bypasses_and_limits"],
        f"{path}.known_bypasses_and_limits",
        errors,
        min_items=1,
        min_len=10,
    )
    _check_str(spec["verification_criteria"], f"{path}.verification_criteria", errors, min_len=40)


def validate_document_pure(doc: Any) -> list[str]:
    """Validate a parsed shard or merged corpus dictionary strictly against schema 1.0.0."""
    errors: list[str] = []
    top_req = {
        "shard_id",
        "schema_version",
        "eras",
        "hardware_primitives",
        "exploit_classes",
        "nodes",
        "edges",
        "cross_links",
        "claims",
        "sources",
    }
    if not _check_keys(doc, "$", top_req, {"corpus_metadata"}, errors):
        return errors

    _check_id(doc["shard_id"], "$.shard_id", errors)
    if doc["schema_version"] != "1.0.0":
        errors.append(f"$.schema_version: expected '1.0.0', got {doc['schema_version']!r}")

    if "corpus_metadata" in doc:
        meta = doc["corpus_metadata"]
        if _check_keys(
            meta,
            "$.corpus_metadata",
            {"merged_shards", "counts"},
            {"formal_verification_engines"},
            errors,
        ):
            _check_id_array(meta["merged_shards"], "$.corpus_metadata.merged_shards", errors, 1)
            cnt_req = {
                "eras",
                "hardware_primitives",
                "exploit_classes",
                "nodes",
                "leaf_nodes",
                "edges",
                "cross_links",
                "claims",
                "sources",
            }
            if _check_keys(meta["counts"], "$.corpus_metadata.counts", cnt_req, set(), errors):
                for k in sorted(cnt_req):
                    v = meta["counts"][k]
                    if not _is_int(v) or v < 0:
                        errors.append(f"$.corpus_metadata.counts.{k}: expected int >= 0")
            if "formal_verification_engines" in meta:
                engines = meta["formal_verification_engines"]
                if not isinstance(engines, list):
                    errors.append("$.corpus_metadata.formal_verification_engines: expected array")
                else:
                    seen_e: set[str] = set()
                    for idx, item in enumerate(engines):
                        _check_enum(
                            item,
                            f"$.corpus_metadata.formal_verification_engines[{idx}]",
                            FORMAL_ENGINES,
                            errors,
                        )
                        if isinstance(item, str):
                            if item in seen_e:
                                errors.append(
                                    f"$.corpus_metadata.formal_verification_engines[{idx}]: duplicate {item!r}"
                                )
                            seen_e.add(item)

    # eras
    if not isinstance(doc["eras"], list):
        errors.append("$.eras: expected array")
    else:
        for i, era in enumerate(doc["eras"]):
            p = f"$.eras[{i}]"
            if _check_keys(
                era, p, {"id", "name", "start_year", "end_year", "summary", "defining_shift"}, set(), errors
            ):
                _check_id(era["id"], f"{p}.id", errors)
                _check_str(era["name"], f"{p}.name", errors, min_len=3, max_len=120)
                _check_year(era["start_year"], f"{p}.start_year", errors)
                _check_year(era["end_year"], f"{p}.end_year", errors)
                _check_str(era["summary"], f"{p}.summary", errors, min_len=20)
                _check_str(era["defining_shift"], f"{p}.defining_shift", errors, min_len=10)

    # hardware_primitives
    if not isinstance(doc["hardware_primitives"], list):
        errors.append("$.hardware_primitives: expected array")
    else:
        req = {
            "id",
            "name",
            "architecture_family",
            "introduced_year",
            "coupling_tier",
            "isa_contract",
            "registers_and_instructions",
            "description",
            "source_ids",
        }
        for i, hw in enumerate(doc["hardware_primitives"]):
            p = f"$.hardware_primitives[{i}]"
            if _check_keys(hw, p, req, set(), errors):
                _check_id(hw["id"], f"{p}.id", errors)
                _check_str(hw["name"], f"{p}.name", errors, min_len=2, max_len=120)
                _check_enum(hw["architecture_family"], f"{p}.architecture_family", ARCH_FAMILIES, errors)
                _check_year(hw["introduced_year"], f"{p}.introduced_year", errors)
                _check_enum(hw["coupling_tier"], f"{p}.coupling_tier", COUPLING_TIERS, errors)
                _check_str(hw["isa_contract"], f"{p}.isa_contract", errors, min_len=15)
                _check_str_array(
                    hw["registers_and_instructions"],
                    f"{p}.registers_and_instructions",
                    errors,
                    min_items=0,
                    min_len=1,
                )
                _check_str(hw["description"], f"{p}.description", errors, min_len=20)
                _check_id_array(hw["source_ids"], f"{p}.source_ids", errors, min_items=1)

    # exploit_classes
    if not isinstance(doc["exploit_classes"], list):
        errors.append("$.exploit_classes: expected array")
    else:
        req = {"id", "name", "category", "severity", "description", "historical_exemplar_cves"}
        for i, ec in enumerate(doc["exploit_classes"]):
            p = f"$.exploit_classes[{i}]"
            if _check_keys(ec, p, req, set(), errors):
                _check_id(ec["id"], f"{p}.id", errors)
                _check_str(ec["name"], f"{p}.name", errors, min_len=3, max_len=120)
                _check_enum(ec["category"], f"{p}.category", EXPLOIT_CATEGORIES, errors)
                _check_enum(ec["severity"], f"{p}.severity", SEVERITIES, errors)
                _check_str(ec["description"], f"{p}.description", errors, min_len=20)
                _check_str_array(
                    ec["historical_exemplar_cves"],
                    f"{p}.historical_exemplar_cves",
                    errors,
                    min_items=1,
                    min_len=3,
                )

    # nodes
    if not isinstance(doc["nodes"], list):
        errors.append("$.nodes: expected array")
    else:
        req = {
            "id",
            "name",
            "short_label",
            "scent_tags",
            "os_lineage",
            "era_id",
            "year",
            "end_year",
            "is_leaf",
            "stack_layer",
            "categories",
            "mitigated_exploit_class_ids",
            "hardware_coupling_tier",
            "hardware_deps",
            "adoption_status",
            "maturity_score",
            "blast_radius_reduction",
            "summary",
            "divergence_note",
            "reconstruction_spec",
            "claim_ids",
            "source_ids",
        }
        for i, node in enumerate(doc["nodes"]):
            p = f"$.nodes[{i}]"
            if not _check_keys(node, p, req, {"formal_theorem_refs"}, errors):
                continue
            _check_id(node["id"], f"{p}.id", errors)
            _check_str(node["name"], f"{p}.name", errors, min_len=2, max_len=140)
            _check_str(node["short_label"], f"{p}.short_label", errors, min_len=2, max_len=32)
            _check_str_array(
                node["scent_tags"], f"{p}.scent_tags", errors, min_items=2, max_items=6, min_len=2, max_len=32
            )
            _check_enum(node["os_lineage"], f"{p}.os_lineage", OS_LINEAGES, errors)
            _check_id(node["era_id"], f"{p}.era_id", errors)
            _check_year(node["year"], f"{p}.year", errors)
            if node["end_year"] is not None:
                _check_year(node["end_year"], f"{p}.end_year", errors)
            if not isinstance(node["is_leaf"], bool):
                errors.append(f"{p}.is_leaf: expected boolean")
            _check_enum(node["stack_layer"], f"{p}.stack_layer", STACK_LAYERS, errors)
            cats = node["categories"]
            if not isinstance(cats, list) or len(cats) < 1:
                errors.append(f"{p}.categories: expected non-empty array")
            else:
                seen_c: set[str] = set()
                for ci, cat in enumerate(cats):
                    _check_enum(cat, f"{p}.categories[{ci}]", EXPLOIT_CATEGORIES, errors)
                    if isinstance(cat, str):
                        if cat in seen_c:
                            errors.append(f"{p}.categories[{ci}]: duplicate {cat!r}")
                        seen_c.add(cat)
            _check_id_array(
                node["mitigated_exploit_class_ids"], f"{p}.mitigated_exploit_class_ids", errors, 0
            )
            _check_enum(
                node["hardware_coupling_tier"], f"{p}.hardware_coupling_tier", COUPLING_TIERS, errors
            )
            _check_id_array(node["hardware_deps"], f"{p}.hardware_deps", errors, 0)
            _check_enum(node["adoption_status"], f"{p}.adoption_status", ADOPTION_STATUSES, errors)
            if not _is_int(node["maturity_score"]) or not (1 <= node["maturity_score"] <= 5):
                errors.append(f"{p}.maturity_score: expected int 1..5")
            if not _is_int(node["blast_radius_reduction"]) or not (
                1 <= node["blast_radius_reduction"] <= 5
            ):
                errors.append(f"{p}.blast_radius_reduction: expected int 1..5")
            _check_str(node["summary"], f"{p}.summary", errors, min_len=40)
            _check_str(node["divergence_note"], f"{p}.divergence_note", errors, min_len=30)
            if "formal_theorem_refs" in node:
                _check_str_array(
                    node["formal_theorem_refs"], f"{p}.formal_theorem_refs", errors, min_items=0, min_len=3
                )
            spec = node["reconstruction_spec"]
            if spec is None:
                if node["is_leaf"] is True:
                    errors.append(f"{p}.reconstruction_spec: required full object when is_leaf=true")
            else:
                _validate_reconstruction_spec(spec, f"{p}.reconstruction_spec", errors)
            _check_id_array(node["claim_ids"], f"{p}.claim_ids", errors, min_items=1)
            _check_id_array(node["source_ids"], f"{p}.source_ids", errors, min_items=1)

    # edges
    if not isinstance(doc["edges"], list):
        errors.append("$.edges: expected array")
    else:
        req = {"id", "from_node", "to_node", "relation", "rationale", "source_ids"}
        for i, edge in enumerate(doc["edges"]):
            p = f"$.edges[{i}]"
            if _check_keys(edge, p, req, set(), errors):
                _check_id(edge["id"], f"{p}.id", errors)
                _check_id(edge["from_node"], f"{p}.from_node", errors)
                _check_id(edge["to_node"], f"{p}.to_node", errors)
                _check_enum(edge["relation"], f"{p}.relation", EDGE_RELATIONS, errors)
                _check_str(edge["rationale"], f"{p}.rationale", errors, min_len=20)
                _check_id_array(edge["source_ids"], f"{p}.source_ids", errors, min_items=1)

    # cross_links
    if not isinstance(doc["cross_links"], list):
        errors.append("$.cross_links: expected array")
    else:
        req = {"id", "from_node", "to_node", "relation", "year", "rationale", "source_ids"}
        for i, link in enumerate(doc["cross_links"]):
            p = f"$.cross_links[{i}]"
            if _check_keys(link, p, req, set(), errors):
                _check_id(link["id"], f"{p}.id", errors)
                _check_id(link["from_node"], f"{p}.from_node", errors)
                _check_id(link["to_node"], f"{p}.to_node", errors)
                _check_enum(link["relation"], f"{p}.relation", CROSS_LINK_RELATIONS, errors)
                _check_year(link["year"], f"{p}.year", errors)
                _check_str(link["rationale"], f"{p}.rationale", errors, min_len=20)
                _check_id_array(link["source_ids"], f"{p}.source_ids", errors, min_items=1)

    # claims
    if not isinstance(doc["claims"], list):
        errors.append("$.claims: expected array")
    else:
        req = {"id", "node_id", "statement", "provenance_tier", "verification_status", "source_ids"}
        for i, claim in enumerate(doc["claims"]):
            p = f"$.claims[{i}]"
            if _check_keys(claim, p, req, set(), errors):
                _check_id(claim["id"], f"{p}.id", errors)
                _check_id(claim["node_id"], f"{p}.node_id", errors)
                _check_str(claim["statement"], f"{p}.statement", errors, min_len=25)
                _check_enum(claim["provenance_tier"], f"{p}.provenance_tier", PROVENANCE_TIERS, errors)
                _check_enum(
                    claim["verification_status"], f"{p}.verification_status", VERIFICATION_STATUSES, errors
                )
                min_src = 2 if claim["verification_status"] == "corroborated_multi_source" else 1
                _check_id_array(claim["source_ids"], f"{p}.source_ids", errors, min_items=min_src)

    # sources
    if not isinstance(doc["sources"], list):
        errors.append("$.sources: expected array")
    else:
        req = {
            "id",
            "title",
            "authors_or_org",
            "year",
            "source_type",
            "url",
            "locator",
            "accessed_note",
        }
        for i, src in enumerate(doc["sources"]):
            p = f"$.sources[{i}]"
            if _check_keys(src, p, req, set(), errors):
                _check_id(src["id"], f"{p}.id", errors)
                _check_str(src["title"], f"{p}.title", errors, min_len=5)
                _check_str(src["authors_or_org"], f"{p}.authors_or_org", errors, min_len=2)
                _check_year(src["year"], f"{p}.year", errors)
                _check_enum(src["source_type"], f"{p}.source_type", SOURCE_TYPES, errors)
                url = src["url"]
                if not isinstance(url, str) or not URL_RE.match(url):
                    errors.append(f"{p}.url: invalid URI {url!r} (must start with http:// or https://)")
                _check_str(src["locator"], f"{p}.locator", errors, min_len=3)
                _check_str(src["accessed_note"], f"{p}.accessed_note", errors, min_len=4)

    return errors


def validate_file_against_schema(
    json_path: Path,
    schema_path: Path | None = None,
    use_external: bool = True,
) -> tuple[Any, list[str]]:
    """Load JSON file and validate with pure-Python validator + optional check-jsonschema."""
    try:
        doc = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, [f"{json_path}: failed to load JSON: {exc}"]

    errors = validate_document_pure(doc)
    if use_external and schema_path is not None:
        checker = shutil.which("check-jsonschema")
        if checker is not None:
            proc = subprocess.run(
                [checker, "--schemafile", str(schema_path), str(json_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(
                    f"check-jsonschema failed for {json_path.name}: {proc.stdout.strip()}"
                )
    return doc, errors
