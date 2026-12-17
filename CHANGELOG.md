# Changelog

All notable changes to Kernel Hardening Atlas are documented in this file.

The format follows Keep a Changelog and Semantic Versioning.

## [1.0.0] - 2026-12-17

### Added

- Strict Draft 2020-12 knowledge graph schema (`schemas/knowledge_graph.schema.json`)
  covering eras, hardware primitives, exploit classes, evolutionary DAG nodes,
  Manuel Lima cross-links, corroborated claims, and primary sources.
- Exhaustive 1965-2026 historical corpus spanning XNU/Darwin/Apple Silicon,
  Linux (PaX/grsecurity/KSPP/Rust), BSD (OpenBSD/FreeBSD/NetBSD), CHERI
  (Morello/CHERI-RISC-V/CheriBSD/CHERIoT), and counterfactuals (seL4, Windows VBS,
  Fuchsia/Zircon) at Alien Reconstruction depth.
- Five-layer formal and journalistic verification pipeline: Python journalistic
  audit, Lean 4 kernel proofs, OCaml LCF HOL kernel proofs, Z3 SMT proofs and
  1024-state exploit survivability matrix, and TLA+ TLC concurrent state machines.
- Museum-grade static interactive web exhibition implementing all 12 masters of
  information design with offline archival typography and Bret Victor Z3 simulator.
- XDG Base Directory Specification v0.8 compliant `kha-atlas` CLI and hermetic
  `make install` / `make uninstall` support with `PREFIX` and `DESTDIR`.
- Hardened CI/CD workflows, Dependabot v2 configuration, and stateless `.agents/`
  TCB governance hooks.
