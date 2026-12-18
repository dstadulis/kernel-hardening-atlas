# Contributing to Kernel Hardening Atlas

Contributions that improve historical accuracy, primary-source provenance, formal
proofs, pipeline tooling, or exhibition clarity are welcome.

## Standards

1. **Primary-Source Provenance**: Every historical mechanism, date, CVE, ISA
   register, and kernel source anchor in `data/shards/*.json` must cite a primary
   source (`kernel_source`, `isa_manual`, `academic_paper`, `vendor_doc`,
   `cve_advisory`, `conference_talk`, or `rfc_spec`). Multi-source claims
   (`corroborated_multi_source`) require at least two distinct primary sources.
2. **Clean-Room Specification Bar**: Every 2026 state-of-the-art leaf (`is_leaf: true`)
   must include a complete `reconstruction_spec` detailing algorithm, data
   structures and invariants, hardware ISA contract, source anchors, known bypasses,
   and verification criteria.
3. **Zero-Cheat Formal Verification**: Lean 4 modules must build with zero `sorry`,
   `admit`, `axiom`, `unsafe`, `partial`, `extern`, `implemented_by`, `#eval`,
   `skipKernelTC`, or `native_decide`. OCaml HOL proofs must pass through the opaque
   `thm` type in `formal/hol/hol_kernel.mli` with zero `Obj.magic`.
4. **SPDX & Licensing**: All source and build files carry
   `SPDX-License-Identifier: Apache-2.0`. Contributions are accepted under the
   Apache-2.0 license and should include a Developer Certificate of Origin
   (`Signed-off-by:`) trailer.
5. **XDG Base Directory Spec v0.8**: All CLI tooling must honor validated absolute
   `XDG_*` variables and never create home-directory dotfiles.

## Local Verification Workflow

```sh
make build-corpus
make export-formal
make verify-all
```

## Commit Hygiene

Use imperative `<subsystem>: <lowercase summary>` subjects (<= 72 characters, no
trailing period), a blank line, and a concise explanatory body wrapped at 72
columns. Allowed subsystems are declared in `.agents/project.json`.
