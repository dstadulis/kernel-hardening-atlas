# Changelog

All notable changes to Kernel Hardening Atlas are documented in this file.

The format follows Keep a Changelog and Semantic Versioning.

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
