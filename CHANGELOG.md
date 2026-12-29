# Changelog

All notable changes to Kernel Hardening Atlas are documented in this file.

The format follows Keep a Changelog and Semantic Versioning.

## [Unreleased]

### Added

- First-class greenfield `os_lineage: "xous"` across
  `schemas/knowledge_graph.schema.json`, `pipeline/schema_check.py`,
  `CorpusTypes.lean`, `verify_corpus.ml`, and the web exhibition — explicitly
  separating greenfield pure-Rust Xous (zero `seL4`/L4/LK/C ancestry) from
  `microkernel_formal`.
- Clean-Room Research Dossier (`docs/research/xous_hardening.md`) and dedicated
  knowledge-graph shard (`data/shards/xous_microkernel.json`) for the **Xous**
  pure-Rust microkernel OS (`betrusted-io/xous-core`, Precursor FPGA, and
  **Baochip-1x** 22nm IRIS-inspectable ASIC): 5 new 2026 leaves
  (`xous_sv32_lending_ipc`, `xous_pure_rust_std`, `xous_sid_names_confinement`,
  `xous_secboot_pddb`, `xous_baochip_1x_silicon`), 2 RISC-V hardware primitives
  (`hw_precursor_vexriscv_fpga`, `hw_baochip_1x_soc`), 4 acyclic edges, 7
  cross-lineage links contrasting Xous against CHERIoT, seL4/KataOS,
  Rust-for-Linux, Fuchsia/Zircon, OpenTitan, and Apple SPTM, 11 corroborated
  claims (including explicit greenfield provenance), and 13 primary sources
  (bringing the merged corpus to 131 nodes, 76 leaves, 144 edges, 86
  cross-links, 243 claims, 185 sources, and 37 hardware primitives across 10
  top-level OS lineages).
- Full 4-engine formal verification coverage for Xous & greenfield lineage
  provenance:
  - **Lean 4** (`formal/lean/KernelHardening/Xous_IPC.lean` &
    `CorpusInvariants.lean`): 9 zero-`sorry` Sv32 IPC / `xous-names` theorems
    plus inductive transitive-closure provenance proofs
    (`reachable_closed_in_greenfield_lineage`, `greenfield_no_external_ancestor`,
    `live_corpus_xous_greenfield_disjoint`, `live_corpus_xous_not_sel4_descendant`,
    and `live_corpus_xous_not_conflated_formal_tier`).
  - **OCaml LCF HOL** (`formal/hol/security_theorems.ml` & `verify_corpus.ml`):
    derived closed theorems `xous_exclusive_lending_safety` and
    `greenfield_lineage_disjointness` + 662 live-corpus certificates (166,413
    primitive inferences, zero axioms).
  - **Z3 SMT** (`formal/z3/xous_sv32_lending.smt2`, transitive
    `xous_greenfield_provenance` UNSAT proof in `verify_corpus_z3.py`,
    `xous_2026` Explorable Lab preset under `os_lineage: "xous"`, and 7 new
    `FORMAL_CATALOG` entries bringing cataloged proofs to 33).
  - **TLA+ TLC** (`formal/tla/Xous_Sv32_IPC.{tla,cfg}`): 25,473 states
    generated, 4,608 distinct states, 5 invariants, 0 errors/deadlocks.
- Museum Web Exhibition integration for Xous: WCAG AA-verified `--hue-xous` /
  `--hue-xous-soft` mineral jade lineage palette, dedicated top-level `Xous`
  Time DAG swimlane, dedicated `Xous (Greenfield Rust)` Location Stack column,
  Treemap/Radial Tree sector, 10th Edward Tufte Small Multiple profile &
  exploit-matrix column, Dossier Drawer Z3 wiring, and **Curatorial Essay VII**.

### Fixed

- Canonicalized under-constrained SAT witness variables in
  `formal/z3/solve_exploit_matrix.py` after satisfiability confirmation so
  `make verify-z3` (`--check`) is byte-for-byte deterministic across macOS
  arm64 and Linux x86_64 CI builds.

## [1.2.0] - 2026-12-18

### Added

- Open-source silicon Root of Trust coverage (`cf_opentitan_open_rot` leaf and
  `hw_opentitan_rot` hardware primitive) documenting **OpenTitan** (Earl Grey,
  Darjeeling, Peppermint, Earl Grey 2 CHERIoT/PQC, lockstep Ibex RV32IMCB +
  ePMP, OTBN, Keymgr/DICE, Alert Handler, OTP/Life Cycle) and **OCP Caliptra**
  (TCG DICE/DPE, SPDM, Caliptra 2.x MCU subsystem, OCP L.O.C.K., ML-DSA/ML-KEM),
  bringing the merged corpus to 126 nodes (71 leaves, 114 Clean-Room Specs),
  140 acyclic edges, 79 cross-links, 232 claims, 172 primary sources, and 35
  hardware primitives.
- Four explicit cross-lineage links connecting open-silicon Roots of Trust to
  Apple SEP/DART (`xnu_sep_dart_isolation`), Windows DRTM/TPM/Pluton
  (`win_dma_secure_launch`), CHERIoT (`cheri_cheriot_rtos`), and Google KataOS /
  Project Sparrow (`cf_google_kataos`).
- Curatorial Essay I callout in the web exhibition analyzing how open-silicon
  Roots of Trust counter proprietary vertical-silicon enclaves.

## [1.1.0] - 2026-12-18

### Added

- Substantially expanded 2026 Clean-Room Specification leaves across **seL4**
  (MCS, Microkit/LionsOS, Google KataOS), **Windows NT Kernel** (PatchGuard,
  VBS/HVCI, KDP SLAT, kCFG/kXFG, kCET Shadow Stack, Segment Heap/Pool,
  Rust-in-NT, Kernel DMA Protection/DRTM), **Fuchsia / Zircon** (CFv2, DFv2,
  Starnix, Verified Execution/CFI), **CHERIoT** (Compartmentalizer/Switcher,
  Hardware Temporal Revoker, Sail/`cheriot-audit`), and **Google Linux/Android/Cloud
  Hardening** (`pKVM`/AVF, `SLAB_VIRTUAL`/`kernelCTF`, `gVisor`, Android GKI/Safe
  Coding/`syzkaller`).
- Additional Z3 exploit-matrix presets (`windows_2026`, `android_pkvm_2026`,
  `cheriot_2026`) in `data/z3_exploit_matrix.json`.
- Minimal single-element header verification seal with accessible hover/focus
  4-engine formal verification popover in the web exhibition.

### Changed

- Standardized documentation, schema, CLI, formal comments, audit reports, and
  exhibition terminology on **Clean-Room Specification**, **Clean-Room Dossier**,
  and **Clean-Room Lexicon**.

## [1.0.0] - 2026-12-17

### Added

- Strict Draft 2020-12 knowledge graph schema (`schemas/knowledge_graph.schema.json`)
  covering eras, hardware primitives, exploit classes, evolutionary DAG nodes,
  Manuel Lima cross-links, corroborated claims, and primary sources.
- Exhaustive 1965-2026 historical corpus spanning XNU/Darwin/Apple Silicon,
  Linux (PaX/grsecurity/KSPP/Rust), BSD (OpenBSD/FreeBSD/NetBSD), CHERI
  (Morello/CHERI-RISC-V/CheriBSD/CHERIoT), and counterfactuals (seL4, Windows VBS,
  Fuchsia/Zircon) at Clean-Room Specification depth.
- Five-layer formal and journalistic verification pipeline: Python journalistic
  audit, Lean 4 kernel proofs, OCaml LCF HOL kernel proofs, Z3 SMT proofs and
  1024-state exploit survivability matrix, and TLA+ TLC concurrent state machines.
- Museum-grade static interactive web exhibition implementing all 12 masters of
  information design with offline archival typography and Bret Victor Z3 simulator.
- XDG Base Directory Specification v0.8 compliant `kha-atlas` CLI and hermetic
  `make install` / `make uninstall` support with `PREFIX` and `DESTDIR`.
- Hardened CI/CD workflows, Dependabot v2 configuration, and stateless `.agents/`
  TCB governance hooks.
