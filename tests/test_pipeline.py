#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for schema validation, journalistic audit, corpus merge, and formal export."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from pipeline.audit_corpus import audit_document, compute_topological_ranks
from pipeline.audit_formal import (
    audit_hol_dir,
    audit_lean_dir,
    strip_lean_comments_and_strings,
    strip_ocaml_comments_and_strings,
)
from pipeline.build_corpus import build_corpus_from_dir
from pipeline.export_formal import export_formal_modules
from pipeline.schema_check import validate_document_pure

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "schemas" / "knowledge_graph.schema.json"


def _sample_spec() -> dict[str, object]:
    return {
        "mechanism_algorithm": (
            "Enforce strict page-table retyping transitions inside an isolated hardware execution "
            "level so writable kernel pages can never transition to executable code pages."
        ),
        "data_structures_and_invariants": (
            "Frame metadata table mapping each physical page frame to an immutable type tag "
            "satisfying type(p) = EXEC => not writable(p)."
        ),
        "hardware_isa_contract": "Guarded execution level trap vector and hardware RO MMU lock.",
        "source_code_anchors": ["osfmk/arm64/pmap/pmap.c:pmap_enter_options_internal"],
        "known_bypasses_and_limits": [
            "Data-only attacks within writable kernel heap objects remain outside code-integrity scope."
        ],
        "verification_criteria": (
            "Attempt to map a writable physical page with EL1 execute permissions and verify trap."
        ),
    }


def _make_valid_corpus() -> dict[str, object]:
    return {
        "shard_id": "test_shard",
        "schema_version": "1.0.0",
        "eras": [
            {
                "id": "era_modern",
                "name": "Below-Kernel TCB and Capability Era",
                "start_year": 2018,
                "end_year": 2026,
                "summary": "Hardware-enforced monitors and capability architectures reshape kernel TCBs.",
                "defining_shift": "Privilege separation below the kernel image.",
            }
        ],
        "hardware_primitives": [
            {
                "id": "hw_gl2",
                "name": "Guarded Execution Level 2",
                "architecture_family": "apple_silicon",
                "introduced_year": 2020,
                "coupling_tier": "custom_silicon_tcb",
                "isa_contract": "Dedicated silicon execution mode isolating page-table monitor state.",
                "registers_and_instructions": ["GENTER", "GEXIT", "SPRR_PERM_EL1"],
                "description": "Apple Silicon hardware privilege layer isolating the page monitor from XNU.",
                "source_ids": ["src_primary_1"],
            }
        ],
        "exploit_classes": [
            {
                "id": "ec_ro_tamper",
                "name": "Kernel Text and Page-Table Tampering",
                "category": "kernel_immutability",
                "severity": "critical",
                "description": "Modification of kernel code or translation tables via arbitrary kernel write.",
                "historical_exemplar_cves": ["CVE-2016-4656"],
            }
        ],
        "nodes": [
            {
                "id": "node_parent",
                "name": "Page Protection Layer",
                "short_label": "XNU PPL",
                "scent_tags": ["GL1 Monitor", "RO Page Tables"],
                "os_lineage": "xnu_darwin",
                "era_id": "era_modern",
                "year": 2018,
                "end_year": 2023,
                "is_leaf": False,
                "stack_layer": "el3_gl2_hypervisor",
                "categories": ["kernel_immutability"],
                "mitigated_exploit_class_ids": ["ec_ro_tamper"],
                "hardware_coupling_tier": "custom_silicon_tcb",
                "hardware_deps": ["hw_gl2"],
                "adoption_status": "historical_superseded",
                "maturity_score": 4,
                "blast_radius_reduction": 4,
                "summary": "Page Protection Layer isolated page-table updates using APRR/SPRR before SPTM.",
                "divergence_note": "Demonstrates XNU pushing security invariants below the kernel via custom silicon.",
                "reconstruction_spec": None,
                "claim_ids": ["clm_parent_1"],
                "source_ids": ["src_primary_1"],
            },
            {
                "id": "node_leaf",
                "name": "Secure Page Table Monitor",
                "short_label": "XNU SPTM",
                "scent_tags": ["GL2 Monitor", "2026 Leaf"],
                "os_lineage": "xnu_darwin",
                "era_id": "era_modern",
                "year": 2023,
                "end_year": None,
                "is_leaf": True,
                "stack_layer": "el3_gl2_hypervisor",
                "categories": ["kernel_immutability", "code_signing_supply_chain"],
                "mitigated_exploit_class_ids": ["ec_ro_tamper"],
                "hardware_coupling_tier": "custom_silicon_tcb",
                "hardware_deps": ["hw_gl2"],
                "adoption_status": "mandatory_default",
                "maturity_score": 5,
                "blast_radius_reduction": 5,
                "summary": "Secure Page Table Monitor enforces frame typing in GL2 below the XNU kernel.",
                "divergence_note": "Contrasts directly with Linux in-kernel self-protection on commodity MMUs.",
                "formal_theorem_refs": ["Lean:KernelHardening.XNU_SPTM.sptm_wx_invariant"],
                "reconstruction_spec": _sample_spec(),
                "claim_ids": ["clm_leaf_1"],
                "source_ids": ["src_primary_1", "src_primary_2"],
            },
        ],
        "edges": [
            {
                "id": "edge_ppl_sptm",
                "from_node": "node_parent",
                "to_node": "node_leaf",
                "relation": "replaced_by",
                "rationale": "SPTM replaced PPL by moving the monitor into an isolated GL2 binary.",
                "source_ids": ["src_primary_1"],
            }
        ],
        "cross_links": [],
        "claims": [
            {
                "id": "clm_parent_1",
                "node_id": "node_parent",
                "statement": "PPL restricted direct page-table writes from general XNU kernel code.",
                "provenance_tier": "PRIMARY_SOURCE_CODE",
                "verification_status": "verified_primary",
                "source_ids": ["src_primary_1"],
            },
            {
                "id": "clm_leaf_1",
                "node_id": "node_leaf",
                "statement": "SPTM enforces page-frame type invariants inside GL2 separated from XNU.",
                "provenance_tier": "VENDOR_SECURITY_GUIDE",
                "verification_status": "corroborated_multi_source",
                "source_ids": ["src_primary_1", "src_primary_2"],
            },
        ],
        "sources": [
            {
                "id": "src_primary_1",
                "title": "XNU Open Source Kernel Repository",
                "authors_or_org": "Apple Inc.",
                "year": 2024,
                "source_type": "kernel_source",
                "url": "https://github.com/apple-oss-distributions/xnu",
                "locator": "osfmk/arm64/sptm/pmap/pmap.c",
                "accessed_note": "Verified against xnu-10063 release tree",
            },
            {
                "id": "src_primary_2",
                "title": "Apple Platform Security Guide",
                "authors_or_org": "Apple Inc.",
                "year": 2024,
                "source_type": "vendor_doc",
                "url": "https://support.apple.com/guide/security/welcome/web",
                "locator": "Operating System Integrity",
                "accessed_note": "Verified primary vendor documentation",
            },
        ],
    }


class TestPipelineValidation(unittest.TestCase):
    def test_valid_document_passes(self) -> None:
        doc = _make_valid_corpus()
        self.assertEqual(validate_document_pure(doc), [])
        report = audit_document(doc, allow_external_refs=False)
        self.assertTrue(report["ok"], report["errors"])
        self.assertTrue(report["stats"]["dag_acyclic"])

    def test_leaf_without_reconstruction_spec_fails(self) -> None:
        doc = _make_valid_corpus()
        doc["nodes"][1]["reconstruction_spec"] = None  # type: ignore[index]
        errors = validate_document_pure(doc)
        self.assertTrue(any("reconstruction_spec" in e for e in errors))

    def test_corroborated_claim_requires_two_sources(self) -> None:
        doc = _make_valid_corpus()
        doc["claims"][1]["source_ids"] = ["src_primary_1"]  # type: ignore[index]
        errors = validate_document_pure(doc)
        self.assertTrue(any("minItems 2" in e for e in errors))

    def test_cycle_detection_in_edges(self) -> None:
        doc = _make_valid_corpus()
        doc["edges"].append(  # type: ignore[union-attr]
            {
                "id": "edge_cycle_back",
                "from_node": "node_leaf",
                "to_node": "node_parent",
                "relation": "evolved_into",
                "rationale": "Synthetic back-edge creating an illegal parent-child cycle.",
                "source_ids": ["src_primary_1"],
            }
        )
        report = audit_document(doc, allow_external_refs=False)
        self.assertFalse(report["ok"])
        self.assertTrue(any("cycle detected" in e for e in report["errors"]))

    def test_opsec_workstation_pii_rejected(self) -> None:
        doc = _make_valid_corpus()
        leaked_home = "/".join(["", "Users", "privateacct", "notes.md"])
        doc["nodes"][0]["summary"] = (  # type: ignore[index]
            f"Page Protection Layer notes copied from {leaked_home} accidentally."
        )
        report = audit_document(doc, allow_external_refs=False)
        self.assertFalse(report["ok"])
        self.assertTrue(any("workstation home-directory path" in e for e in report["errors"]))

    def test_legacy_terminology_rejected_and_absent_from_forge_files(self) -> None:
        forbidden_a = "".join(["al", "ien"])
        forbidden_b = "".join(["post", "-apocalyptic"])
        doc = _make_valid_corpus()
        doc["nodes"][0]["summary"] = (  # type: ignore[index]
            f"Page Protection Layer notes using deprecated {forbidden_a} phrasing."
        )
        report = audit_document(doc, allow_external_refs=False)
        self.assertFalse(report["ok"])
        self.assertTrue(any("legacy terminology" in e for e in report["errors"]))

        forge_files = [
            REPO_ROOT / "README.md",
            REPO_ROOT / "CONTRIBUTING.md",
            REPO_ROOT / "CHANGELOG.md",
            REPO_ROOT / "schemas" / "knowledge_graph.schema.json",
            REPO_ROOT / "bin" / "kha-atlas",
            *sorted((REPO_ROOT / "pipeline").glob("*.py")),
            *sorted((REPO_ROOT / "tests").glob("*.py")),
        ]
        for path in forge_files:
            text = path.read_text(encoding="utf-8").lower()
            self.assertNotIn(forbidden_a, text, f"legacy term found in {path}")
            self.assertNotIn(forbidden_b, text, f"legacy term found in {path}")

    def test_build_and_export_formal_roundtrip(self) -> None:
        doc = _make_valid_corpus()
        shard_a = copy.deepcopy(doc)
        shard_a["shard_id"] = "shard_a"
        shard_a["nodes"] = [doc["nodes"][0]]  # type: ignore[index]
        shard_a["edges"] = []
        shard_a["claims"] = [doc["claims"][0]]  # type: ignore[index]

        shard_b = copy.deepcopy(doc)
        shard_b["shard_id"] = "shard_b"
        shard_b["eras"] = []
        shard_b["hardware_primitives"] = []
        shard_b["exploit_classes"] = []
        shard_b["nodes"] = [doc["nodes"][1]]  # type: ignore[index]
        shard_b["claims"] = [doc["claims"][1]]  # type: ignore[index]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            shards_dir = tmp_path / "shards"
            shards_dir.mkdir()
            (shards_dir / "a.json").write_text(json.dumps(shard_a), encoding="utf-8")
            (shards_dir / "b.json").write_text(json.dumps(shard_b), encoding="utf-8")
            corpus_out = tmp_path / "corpus.json"

            ok, errors, corpus = build_corpus_from_dir(shards_dir, corpus_out, SCHEMA_PATH)
            self.assertTrue(ok, errors)
            assert corpus is not None
            self.assertEqual(corpus["corpus_metadata"]["counts"]["nodes"], 2)
            self.assertEqual(corpus["corpus_metadata"]["counts"]["leaf_nodes"], 1)

            ok_check, check_errors, _ = build_corpus_from_dir(
                shards_dir, corpus_out, SCHEMA_PATH, check_only=True
            )
            self.assertTrue(ok_check, check_errors)

            lean_out = tmp_path / "GeneratedData.lean"
            hol_out = tmp_path / "generated_corpus.ml"
            ok_exp, exp_errors, indexed = export_formal_modules(corpus_out, lean_out, hol_out)
            self.assertTrue(ok_exp, exp_errors)
            self.assertEqual(len(indexed["nodes"]), 2)
            self.assertIn("def liveCorpus : CorpusSnapshot", lean_out.read_text(encoding="utf-8"))
            self.assertIn("let schema_version : string =", hol_out.read_text(encoding="utf-8"))

            ranks, cycles = compute_topological_ranks(corpus["nodes"], corpus["edges"])
            self.assertEqual(cycles, [])
            self.assertLess(ranks["node_parent"], ranks["node_leaf"])

            ok_exp_chk, chk_errs, _ = export_formal_modules(
                corpus_out, lean_out, hol_out, check_only=True
            )
            self.assertTrue(ok_exp_chk, chk_errs)


class TestFormalAntiCheatScanner(unittest.TestCase):
    def test_lean_nested_comments_stripped_without_false_positive(self) -> None:
        src = (
            "-- sorry in line comment\n"
            "/- outer /- nested sorry axiom unsafe -/ still comment -/\n"
            'def label := "sorry native_decide"\n'
            "theorem real_thm : True := trivial\n"
        )
        cleaned = strip_lean_comments_and_strings(src)
        self.assertNotIn("sorry", cleaned)
        self.assertNotIn("axiom", cleaned)
        self.assertIn("theorem real_thm", cleaned)

    def test_lean_scanner_catches_real_sorry_and_axiom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Bad.lean"
            p.write_text("theorem cheat : False := by sorry\naxiom bad : False\n", encoding="utf-8")
            errs = audit_lean_dir(Path(tmp))
            self.assertTrue(any("sorry" in e for e in errs))
            self.assertTrue(any("axiom" in e for e in errs))

    def test_lean_scanner_catches_interpolated_string_sorry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "InterpCheat.lean"
            p.write_text(
                'def msg : String := s!"literal sorry is fine, but {sorry} is caught"\n'
                'def msg2 : String := m!"nested {s!"deep {admit}"}"\n',
                encoding="utf-8",
            )
            errs = audit_lean_dir(Path(tmp))
            self.assertTrue(any("sorry" in e for e in errs), errs)
            self.assertTrue(any("admit" in e for e in errs), errs)
            # Plain literal inside interpolated string outside {} must not false-positive
            p2 = Path(tmp) / "InterpClean.lean"
            p2.write_text(
                'def ok : String := s!"literal sorry outside braces {1 + 1}"\n',
                encoding="utf-8",
            )
            p.unlink()
            self.assertEqual(audit_lean_dir(Path(tmp)), [])

    def test_ocaml_nested_comments_and_opaque_thm(self) -> None:
        src = "(* (* Obj.magic *) *)\ntype thm\n"
        cleaned = strip_ocaml_comments_and_strings(src)
        self.assertNotIn("Obj.magic", cleaned)

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "hol_kernel.mli").write_text("type thm = Exposed of int\n", encoding="utf-8")
            (d / "hol_kernel.ml").write_text("let x = Obj.magic 1\n", encoding="utf-8")
            errs = audit_hol_dir(d)
            self.assertTrue(any("opaque" in e for e in errs))
            self.assertTrue(any("Obj.magic" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
