# Kernel Hardening Atlas (1965–2026)

A Clean-Room Specification historical knowledge graph, 5-layer formal
verification suite, and museum-grade interactive exhibition charting the
structural divergence of operating system kernel hardening across
**XNU/Darwin/Apple Silicon**, **Linux (PaX/grsecurity/KSPP/Rust & Google
pKVM/SLAB_VIRTUAL/gVisor/Android GKI)**, **BSD (OpenBSD/FreeBSD/NetBSD)**,
**CHERI (Morello/CHERI-RISC-V/CheriBSD/CHERIoT)**, open-silicon Roots of Trust
(**OpenTitan** & **OCP Caliptra**), and comparative counterfactuals (**seL4 /
KataOS**, **Xous Pure-Rust Microkernel / Baochip-1x**, **Windows NT Kernel /
VBS / HVCI**, **Fuchsia / Zircon**).

## Architecture Overview

- **Knowledge Graph Schema**: [schemas/knowledge_graph.schema.json](schemas/knowledge_graph.schema.json)
  (Draft 2020-12 strict schema enforcing primary-source provenance, multi-source
  corroboration, evolutionary DAG lineage, Manuel Lima cross-links, and complete
  6-part Clean-Room Specifications on every 2026 leaf).
- **Historical Corpus & Pipeline**: `data/shards/*.json` merged deterministically
  into `data/corpus.json` by [pipeline/build_corpus.py](pipeline/build_corpus.py),
  audited by [pipeline/audit_corpus.py](pipeline/audit_corpus.py), and exported to
  formal proof engines by [pipeline/export_formal.py](pipeline/export_formal.py).
- **Five-Layer Formal & Journalistic Verification**:
  1. **Python Journalistic & OPSEC CI** (`make verify-python`)
  2. **Lean 4 Mechanized Proofs** (`make verify-lean`) — zero `sorry`/`axiom`
  3. **OCaml LCF HOL Kernel** (`make verify-hol`) — opaque `thm` encapsulation
  4. **Z3 SMT Proofs & 1024-State Exploit Matrix** (`make verify-z3`)
  5. **TLA+ TLC Concurrent State Machines** (`make verify-tla`)
- **Museum-Grade Interactive Exhibition**: Offline-capable static web interface
  under `web/` implementing all 12 masters of information design (Tufte, Bertin,
  Wurman LATCH, Otto & Marie Neurath ISOTYPE, Shneiderman, Lima, Alexander, Bret
  Victor Z3 lab, Card, Mackinlay, and Cooper).
- **XDG-Compliant CLI**: [bin/kha-atlas](bin/kha-atlas) strictly implements XDG
  Base Directory Specification v0.8 (validating non-empty absolute `XDG_*` paths,
  strict `0700` `XDG_RUNTIME_DIR` checks without `$HOME` fallback, and zero
  home-directory dotfiles).

## Quickstart

```sh
# Build the merged corpus and export formal proof data modules
make build-corpus
make export-formal

# Run individual or full 5-layer + web verification gates
make verify-python
make verify-lean
make verify-hol
make verify-z3
make verify-tla
make verify-web
make verify-all
```

### CLI & User-Space Installation

```sh
# Install to $HOME/.local (supports custom PREFIX and DESTDIR staging)
make install

# Inspect corpus summary, filter mechanisms, inspect dossiers, or launch exhibition
kha-atlas stats
kha-atlas query --lineage cheri --leaf-only
kha-atlas show xnu_sptm
kha-atlas audit
kha-atlas serve --port 8080

# Preview locally under a GitHub Pages project subpath (https://<owner>.github.io/kernel-hardening-atlas/)
kha-atlas serve --port 8081 --base-path /kernel-hardening-atlas

# Safely uninstall exact installed files
make uninstall
```

### Hosting on GitHub Pages (`github.io`)

The offline exhibition bundle (`web/dist/`, ~1.8 MB including `corpus.json`,
`z3_exploit_matrix.json`, `.nojekyll`, and normalized `0644` static file
permissions) is built and deployed automatically by
[.github/workflows/pages.yml](.github/workflows/pages.yml) on every push to
`main` (or via manual `workflow_dispatch`):

1. Push the repository to GitHub (public visibility enables free GitHub Pages).
2. In **Settings → Pages → Build and deployment**, set **Source** to **GitHub Actions**.
3. The site will publish at `https://<owner>.github.io/kernel-hardening-atlas/`
   defaulting to Archival Obsidian dark mode with an interactive Light Paper toggle (`T`).

## Research Dossiers & Formal Documentation

- [XNU / Darwin / Apple Silicon Hardening (1985–2026)](docs/research/xnu_darwin_hardening.md)
- [Linux, PaX/grsecurity, KSPP & Rust-for-Linux (1991–2026)](docs/research/linux_hardening.md)
- [Ancestral Foundations, BSD Family, CHERI & Counterfactuals (1965–2026)](docs/research/bsd_cheri_foundations.md)
- [Xous Pure-Rust Microkernel & Inspectable Silicon Lineage (2020–2026)](docs/research/xous_hardening.md)
- [Five-Layer Formal Verification Report (Lean 4, HOL, Z3, TLA+)](docs/formal_verification.md)
- [Independent Final Verification & FOSS Release Audit Report](docs/audits/final_verification_report.md)

## Governance & Licensing

Licensed under the [Apache License 2.0](LICENSE) (`SPDX-License-Identifier: Apache-2.0`).
See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [CHANGELOG.md](CHANGELOG.md).
