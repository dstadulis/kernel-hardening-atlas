<!-- SPDX-License-Identifier: Apache-2.0 -->

# Independent Adversarial Verification & Release Audit Report

**Project:** Kernel Hardening Atlas (`1965–2026`)  
**Release Target:** `v1.0.0`  
**Audit Scope:** All 4 Verification Pillars (Journalistic Fact-Checking & Alien Reconstruction, 5-Layer Formal & Pipeline Audit, 12-Master Interactive Museum Web Visual QA, and FOSS Release Guard / XDG / `make install` / Per-Commit `git archive` Bisect Replay)  
**Verdict:** **PASS — ZERO OPEN CRITICAL OR MODERATE DEFECTS**

---

## Executive Summary

An independent, adversarial verification pass was conducted across every shard, formal proof engine, build/CLI surface, interactive visualization, and git commit in the Kernel Hardening Atlas repository. All concrete defects surfaced during progressive red-teaming—including primary-source URL inaccuracies, AArch64 system register notation omissions, Lean 4 interpolated-string anti-cheat scanner coverage, `make uninstall` POSIX `rmdir` residue, and read-only `PREFIX` bytecode hygiene—were fixed by their owning authors and independently re-verified to 100% pass.

| Pillar | Scope | Gate Result | Key Verified Metrics |
| :--- | :--- | :---: | :--- |
| **1. Journalistic & Reconstruction** | 3 shards (`xnu_darwin`, `linux_kspp`, `bsd_cheri_foundations`) + research dossiers | **PASS** | `104` nodes, `50` 2026 leaves (`92` full 6-field reconstruction specs), `116` acyclic edges, `57` cross-links, `184` claims, `138` primary sources, `31` hardware primitives, `0` dangling refs |
| **2. 5-Layer Formal & Pipeline** | Python CI + Lean 4 + OCaml LCF HOL + Z3 SMT + TLA+ TLC | **PASS** | `20/20` Python/XDG/install/hook tests; `19/19` Lean jobs (`0` `sorry`/`axiom`/`ofReduceBool`); `404` HOL certs (`99,962` inferences); `8,192` Z3 matrix queries + `.smt2` + corpus; `992,583` distinct TLC states (`0` errors) |
| **3. Museum Web & Visual QA** | Static `web/dist/` audited live in headless Chrome (`1440×900`, 2× DPR) | **PASS** | `0` console errors, `0` uncaught exceptions, `0` failed requests, `0` external CDNs, single-row Semiotic Key (no overflow), all 5 LATCH views + 12 Masters visually inspected |
| **4. FOSS Guard, XDG & Bisect** | OPSEC/PII, SPDX, `pinact`, Dependabot, `make install`/`uninstall`, `git archive` replay | **PASS** | `0` blockers (`audit-foss-repo.py --strict`), `0` PII in tree or `git log -p`, `0` missing SPDX headers, `pinact --check` exit `0`, `10/10` pre-audit commits pass isolated `git archive` bisect replay |

---

## Defects Surfaced During Adversarial Audit & Verified Resolved

Every finding below was discovered independently during auditing, reported back to the owning author, remediated, and verified clean on re-test:

| ID | Pillar | Component | Severity | Defect Found | Verified Fix |
| :--- | :---: | :--- | :---: | :--- | :--- |
| **DEF-01** | 1 | `data/shards/xnu_darwin.json`, `docs/research/xnu_darwin_hardening.md` | Critical | 9 Apple Platform Security Guide `support.apple.com/guide/security/` URLs/locators used non-existent `sec*` anchor hashes (`secb5fa1a5e1`, `sec634f19f9f`, `sec61f9bc086`, `sec0fcdde7f9`, `sec59b0b81ff`, `secb5f884bf0`, `sec7c427b820`, `sec85ca705e4`, `secf567b43ba`, plus unverified locators). | Replaced all 10 Apple Platform Security Guide URLs/locators with live verified slugs (`secIosSecOverview`, `sec0612444df`, `sec634bec9af`, `sec6f9f1b953`, `sec7c444dc92`, `sec59b027bde`, `secde4bbf9cb`, `secb7484df41`, `secbb75f928f`, `sec2384aeecc`). |
| **DEF-02** | 1 | `data/shards/xnu_darwin.json`, `docs/research/xnu_darwin_hardening.md` | Moderate | `hw_apple_aprr_sprr_gxf` omitted the required AArch64 `C` prefix on `CRm` (`S3_6_C15_1_2`, `S3_6_C15_8_1`, `S3_6_C15_10_2`, `S3_6_C15_10_4`, `S3_6_C15_10_6`). | Corrected to canonical AArch64 `S<op0>_<op1>_C<CRn>_C<CRm>_<op2>` syntax (`S3_6_C15_C1_2`, `S3_6_C15_C8_1`, `S3_6_C15_C10_2`, `S3_6_C15_C10_4`, `S3_6_C15_C10_6`). |
| **DEF-03** | 1 | `data/shards/linux_kspp.json`, `docs/research/linux_hardening.md` | Critical | Two broken primary URLs: `src_lin_lwn_fineibt_hole` cited non-existent `lwn.net/Articles/1010186/` and `src_lin_usenix25_miller` used wrong slug `.../presentation/miller-jennifer`. | Corrected to verified `https://lwn.net/Articles/1011585/` (*A hole in FineIBT protection*, Feb 27, 2025) and `https://www.usenix.org/conference/usenixsecurity25/presentation/miller` across JSON claims, sources, and Markdown. |
| **DEF-04** | 1 | `data/shards/linux_kspp.json` | Moderate | Zero Linux nodes linked `formal_theorem_refs`, creating Dossier asymmetry relative to XNU and BSD/CHERI shards. | Wired verified `formal_theorem_refs` across 22 Linux nodes covering 13 live `formal_catalog` theorems. |
| **DEF-05** | 1 | `data/shards/bsd_cheri_foundations.json` | Critical | `src_zec_vnet_2003` used wrong USENIX slug and singular `stack` (`usenix-annual-technical-conference/implementing-clonable-network-stack-freebsd-kernel`); `src_accetta_mach_1986` used generic proceedings root. | Corrected to verified `https://www.usenix.org/conference/usenix-03/implementing-clonable-network-stacks-freebsd-kernel` and exact USENIX 1986 paper URL. |
| **DEF-06** | 2 | `pipeline/audit_formal.py` | Moderate | `strip_lean_comments_and_strings()` blanked entire `"..."` spans, missing Lean interpolated strings such as `s!"{sorry}"`. | Updated scanner to preserve `{...}` code regions inside `s!"`/`m!"`/`f!"` interpolated strings and added unit test `test_lean_scanner_catches_interpolated_string_sorry`. |
| **DEF-07** | 4 | `Makefile` (`uninstall`) | Moderate | `find . -type d \| sort -r` emitted `.`, invoking `rmdir ".../web/dist/."` (POSIX `EINVAL`) and leaving empty `web/dist`, `web`, and `share/kha-atlas` directories behind. | Filtered `.` via `find . -mindepth 1 -type d \| sort -r`, added explicit `rmdir "$(DESTDIR)$(SHAREDIR)/web/dist"`, and asserted full removal in `tests/test_install.py`. |
| **DEF-08** | 4 | `bin/kha-atlas` | Moderate | Running `kha-atlas audit` from an installed `$PREFIX` could write `__pycache__/*.pyc` into a read-only `$PREFIX/share/kha-atlas/pipeline/`. | Added `sys.dont_write_bytecode = True` before pipeline imports and verified zero `__pycache__` residue in hermetic install tests. |

---

## Pillar 1: Journalistic Fact-Checking & Alien Reconstruction Audit

- **Primary-Source Spot Verification:** Cross-checked primary academic DOIs, ISA specifications, release notes, kernel paths, and security disclosures live via web search:
  - **XNU / Darwin / Apple Silicon:** Steffin & Classen *Modern iOS Security Features — A Deep Dive into SPTM, TXM, and Exclaves* (`arXiv:2510.09272`), Apple Security Research *Memory Integrity Enforcement* (EMTE + Tag Confidentiality Enforcement on A19/A19 Pro & M5+), Apple *kalloc_type* (2022), Sven Peter & Asahi Linux SPRR/GXF (`genter` `0x00201420`, `gexit` `0x00201400`, `S3_6_C15_C1_2`), LLVM `-fbounds-safety` RFC `#70882`, Brandon Azad Project Zero (`voucher_swap` `CVE-2019-6225`, PAC `iPhone XS` 2019, *The core of Apple is PPL* July 2020), Ian Beer & Samuel Groß `FORCEDENTRY` (`CVE-2021-30860`), Kaspersky *Operation Triangulation* (`CVE-2023-38606`), and all 10 Apple Platform Security Guide live URLs.
  - **Linux / PaX / KSPP / Rust-for-Linux:** Landlock ABI evolution through v8 (`LANDLOCK_RESTRICT_SELF_TSYNC`, Linux 7.0) and v9 (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`, Linux 7.1), RISC-V `Zicfilp`/`Zicfiss` (`CONFIG_RISCV_USER_CFI`, Linux 7.0), Intel FRED Specification (`678938`), LWN `944647` (`SLAB_VIRTUAL`), LWN `986174` (`SLAB_BUCKETS`), LWN `1011585` (*A hole in FineIBT protection*), Jennifer Miller et al. *System Register Hijacking* (USENIX Security 2025), VUSec *Indirect Target Selection* (`CVE-2024-28956`), and mainline Rust `drivers/gpu/nova-core` & `drivers/android/binder`.
  - **Ancestral / BSD / CHERI / Counterfactuals:** Seminal DOIs (`10.1145/357980.357993`, `10.1145/361268.361275`, `10.1145/361011.361061`, `10.1109/PROC.1975.9939`, `10.1145/1067625.806541`), seL4 (`10.1145/1629575.1629596`, `10.1109/SP.2013.35`, `10.1145/2560537`), CHERI (`10.1145/2678373.2665740`, `10.1109/SP.2015.9`, `10.1109/TC.2019.2914037`, `10.1145/3297858.3304042`, `10.1109/SP40000.2020.00098`, `10.1145/3620665.3640416`, `UCAM-CL-TR-987`, `MSR-TR-2023-6`, CheriBSD 24.05 `GENERIC-MORELLO-PURECAP`), OpenBSD `6.7` (`msyscall`), `7.3` (`mimmutable`/`XONLY`), `7.4` (`IBT`/`BTI`), `7.5` (`pinsyscalls`), Thunderclap (`10.14722/ndss.2019.23194`), SPARC M7 ADI, and Microsoft VBS/HVCI.
- **Alien Reconstruction Bar:** All `50/50` 2026 leaves (`12` XNU, `13` Linux, `10` OpenBSD, `4` FreeBSD, `2` NetBSD, `6` CHERI, `2` seL4/Fuchsia, `1` Windows VBS) plus `42` historical milestones (`92/104` total) supply concrete algorithms, data structures & invariants, hardware ISA contracts, source anchors, known bypasses, and verification criteria.
- **Cross-Shard Integrity:** `pipeline/audit_corpus.py --corpus data/corpus.json` reports `[PASS]` with `0` errors and `0` warnings across all `6` eras, `12` exploit classes, `31` hardware primitives, `104` nodes, `116` edges, `57` cross-links, `184` claims, and `138` sources.

---

## Pillar 2: 5-Layer Formal & Pipeline Audit

### Layer 1 — Python Journalistic CI, CLI & XDG Base Directory Compliance
- `make verify-python` passes cleanly (`check-jsonschema` metaschema & Dependabot validation, `py_compile` across all scripts, `20/20` unit tests covering XDG unset/empty/relative/absolute edge cases, `XDG_RUNTIME_DIR` symlink/ownership/`0700` validation without `$HOME` fallback, `0700` private dir creation without mutating existing parent permissions, fail-closed `.agents/hooks/tcb_guard.py`, corpus merge sync, and formal export sync).

### Layer 2 — Lean 4 Mechanized Proofs (`leanprover/lean4:v4.37.0`)
- `make verify-lean` passes `[PASS] formal anti-cheat audit (lean)` and `lake build` (`19/19` jobs).
- Independent `#print axioms` audit executed via `lake env lean --stdin` across all `21` architectural and live-corpus theorems (`cheri_bounds_monotonicity`, `cheri_perm_monotonicity`, `cheri_tag_unforgeability`, `cheri_spatial_safety`, `cheri_compartment_isolation`, `cornucopia_sweep_prevents_uaf`, `sptm_wx_invariant`, `sptm_kernel_compromise_cannot_retype_locked_page`, `kalloc_type_prevents_cross_type_uaf`, `pac_prevents_unauthenticated_branch`, `below_kernel_tcb_strictly_dominates_in_kernel_self_protection`, `pledge_landlock_capsicum_monotonic`, `pinsyscalls_origin_enforced`, `rust_ownership_disjoint_aliasing_safety`, `userns_surface_expansion_model`, `live_corpus_acyclic`, `live_corpus_indices_aligned`, `live_corpus_leaves_complete`, `live_corpus_claims_substantiated`, `live_corpus_hardware_and_sources_valid`, `live_corpus_nonempty`):
  - **ZERO `sorryAx`**, **ZERO `Lean.ofReduceBool` / `native_decide`**, **ZERO custom `axiom`s** (only standard core axioms `propext`, `Classical.choice`, `Quot.sound`, with `cheri_tag_unforgeability` and `rust_ownership_disjoint_aliasing_safety` depending on zero axioms).
  - Live `GeneratedData.lean` (`104` nodes, `116` edges, `184` claims) is verified by pure kernel reduction (`by decide`) over proved `Bool -> Prop` soundness lemmas in `CorpusInvariants.lean`.

### Layer 3 — OCaml LCF Higher-Order Logic Kernel (`OCaml 5.5.2`)
- Audited `formal/hol/hol_kernel.mli` and `formal/hol/hol_kernel.ml`: both `type term` and `type thm` are strictly opaque in `.mli`, admitting theorem construction solely via the 10 Milner/Harrison HOL Light primitive inference rules (`refl`, `trans`, `mk_comb_rule`, `abs_rule`, `beta`, `assume`, `eq_mp`, `deduct_antisym_rule`, `inst_type`, `inst`) and closed, type-variable-checked conservative `new_basic_definition`. Zero `Obj.magic`, zero `Marshal`, zero `external`, zero arbitrary axioms.
- `make verify-hol` passes `[PASS] formal anti-cheat audit (hol)` and proves `12` closed security theorems plus `404` closed live-corpus certificates (`104` nodes, `116` edges, `184` claims) across `99,962` primitive HOL inferences.

### Layer 4 — Z3 SMT Solver (`Z3 5.5.0`)
- `make verify-z3` passes all three verification scripts:
  - `wx_sptm_reachability.smt2`: verified `['unsat', 'sat']` (UNSAT under GL2 SPTM vs. concrete SAT W+X witness without GL2).
  - `cheri_vs_pac_mte.smt2`: verified `['unsat', 'sat', 'sat', 'unsat']` (CHERI spatial UNSAT, PAC-only residual data-only SAT witness, 4-bit MTE tag-collision SAT witness, CHERI + Cornucopia temporal UAF UNSAT).
  - `verify_corpus_z3.py`: verified live `104`-node corpus invariants UNSAT-violation free.
  - `solve_exploit_matrix.py --check`: verified `data/z3_exploit_matrix.json` matches a fresh `8,192`-query Z3 solve (`1,024` primitive bitmasks × `8` exploit classes: `UNSAT=3,200`, `PROB=1,536`, `SAT=3,456`, `30` unique witness templates with concrete Z3 models and attack traces, `11` historical OS presets, `26` cataloged theorems).

### Layer 5 — TLA+ Concurrent Model Checking (`TLC 2026.12.06`, OpenJDK 21)
- `make verify-tla` passes all three multi-core concurrent specifications with zero invariant violations and zero deadlocks:
  - `XNU_SPTM_TXM.tla`: `65,073` generated states, `7,203` distinct states, diameter `19` (`TypeOK`, `NoWritableExecutable`, `LockedPageImmutable`, `CodeSignedBeforeExec`).
  - `CHERI_CapabilityMachine.tla`: `8,908,035` generated states, `935,204` distinct states, diameter `24` (`TypeOK`, `MonotonicBounds`, `ValidTagProvenance`, `NoUseAfterRevocation`).
  - `Linux_KSPP_Boundaries.tla`: `394,241` generated states, `50,176` distinct states, diameter `17` (`TypeOK`, `MonotonicConfinement`, `NoPrivilegeEscalationOnHostNS`, `BucketTypeSeparation`).

---

## Pillar 3: Museum-Grade Interactive Web & Visual QA (`1440×900`)

Audited `web/dist/` live over HTTP via headless Google Chrome (`1440×900`, `deviceScaleFactor: 2`) using automated Chrome DevTools Protocol instrumentation and full-window PNG inspection:

- **Runtime & Asset Hygiene:** `0` console errors, `0` uncaught exceptions, `0` failed network requests (`0` 404s, inline SVG favicon), `0` external CDN dependencies, `bodyOverflowX: false`, `make verify-web` `7/7` smoke tests pass.
- **Semiotic Bar & Visual Encoding (Bertin + Otto Neurath):** All 9 OS lineage pigment pills, all 5 hardware tier silhouettes (including double-bordered cobalt-violet diamond with validity-tag pip for CHERI `128+1`), and `CHERI` / `Apple Si` / `2026 Leaves` spotlight filters fit cleanly in one `31px`-tall row at `1440px` (`barScrollWidth: 1440`, `clippedOffRight: false`).
- **All 5 LATCH Views Verified Live:**
  1. **Time (`1`):** `104` DAG nodes, `116` edges, `57` cross-links toggleable (`57 -> 0 -> 57`), crisp `#F6F3EC` alabaster text halos preventing edge strikethrough, Mackinlay Focus+Context Fisheye with collision-free year ticks, Cooper continuous semantic zoom (`1.0×` -> `1.4× STRUCT` -> `2.2× MICRO`), and Bret Victor 1965–2026 timeline scrubber.
  2. **Location (`2`):** Full 7-column architectural stack cross-section (`Userspace & ABI` through `Silicon / ISA`) with proportional Tufte stratum sparkbars.
  3. **Category (`3`):** 8 identically scaled Edward Tufte Small Multiples cards (`XNU/Darwin`, `Linux Mainline/KSPP`, `Linux PaX/grsec`, `OpenBSD`, `FreeBSD`, `CheriBSD (CHERI)`, `seL4/Microkernels`, `Windows NT/VBS`) + ISOTYPE exploit coverage matrix.
  4. **Hierarchy (`4`):** Ben Shneiderman Squarified Treemap (`142` SVG rects, clean cell text margins with zero glyph collisions) and Manuel Lima Radial Evolutionary Tree (`182` paths, full 360° perimeter fitting cleanly above the fold at `1440×900`).
  5. **Alphabet (`5`):** `173`-entry A–Z Reconstruction Lexicon & Formal Concordance with instant `/` quick-search (`"CHERI"` -> `28` live matches).
- **Reactive Z3 Lab, Essays & Dossier (Victor + Marie Neurath + Shneiderman + Alexander):**
  - Toggling `unix_1995` baseline (`UNSAT=0, PROB=0, SAT=8` with concrete SAT counterexample witness) to CHERI `128+1` + Revocation + SPTM-GL2 + MIE-EMTE + PAC immediately flipped live outcomes to `UNSAT=6, PROB=1, SAT=1` displaying real Z3 UNSAT proof rationales and linked Lean 4 / Z3 theorems.
  - Marie Neurath Curatorial Essays highlighted `34` live canvas nodes; clicking `xnu_sptm` illuminated Alexander's Semi-Lattice Ribbon and opened the full Alien Reconstruction Dossier with ISOTYPE counts, divergence note, 6-part reconstruction spec, formal theorem links, claims, and primary sources.

---

## Pillar 4: FOSS Release Guard, XDG, `make install` & Git Bisect Audit

- **Legal & Licensing:** Root `LICENSE` contains full Apache-2.0 text with explicit holder `Copyright (c) 2026 Kernel Hardening Atlas Maintainers`; `0` missing `SPDX-License-Identifier` headers across all code, proof, web, CI, and build files.
- **Supply-Chain CI/CD:** `.github/workflows/ci.yml` pins all external Actions to 40-char SHAs with verified comments (`pinact run -u --verify-comment --min-age 3 --check` exited `0`), declares least-privilege `permissions: { contents: read }`, `persist-credentials: false`, job `timeout-minutes`, `concurrency`, and zero `${{ }}` interpolation inside `run:` blocks. `.github/dependabot.yml` passes `check-jsonschema --builtin-schema vendor.dependabot` offline.
- **Build & Hooks TCB:** Static zero-eval `Makefile` (zero `GNUmakefile` shadow), stateless fail-closed `.agents/hooks/tcb_guard.py` + `.agents/hooks.json` verified by unit tests.
- **OPSEC / PII Hygiene:** Zero workstation home paths, zero `.gemini/` or `/brain/` paths, zero personal emails, and zero private hostnames in either the working tree or full `git log -p` history (`0` hits).
- **Hermetic `make install` & `make uninstall`:** Verified against an isolated temp `DESTDIR`/`PREFIX` and fake `$HOME` — installed `kha-atlas` executes `paths` (honoring XDG v0.8 fallbacks on relative/empty overrides), `stats`, `audit` (leaving zero `__pycache__` in `PREFIX`), and `show`; `make uninstall` cleanly removes every installed file and directory including `share/kha-atlas`.
- **Isolated Per-Commit `git archive` Bisect Replay (`bisect-verify.sh`):** Verified `10/10 passed, 0 failed` across the entire pre-audit commit history (`78076fd` through `4af5565`) with `git fsck --full --strict` clean:
  1. `78076fd` — `forge: initialize schema, pipeline, xdg cli, build, and governance` (**PASS**)
  2. `f8a2431` — `bsd: add ancestral, bsd, cheri, and counterfactuals shard and research` (**PASS**)
  3. `a8f8860` — `xnu: add xnu/darwin/apple silicon hardening shard and research` (**PASS**)
  4. `686af65` — `linux: add linux pax/grsecurity/kspp/rust shard and research` (**PASS**)
  5. `83de3b9` — `corpus: merge verified historical shards into live knowledge graph` (**PASS**)
  6. `3c1ccc2` — `lean: add mechanized lean 4 kernel hardening and live corpus proofs` (**PASS**)
  7. `f5fc855` — `hol: add ocaml lcf hol kernel, security theorems, and corpus verifier` (**PASS**)
  8. `1e7a3b7` — `z3: add smt-lib2 proofs, corpus verifier, and 1024-state exploit matrix` (**PASS**)
  9. `ac0ba91` — `tla: add concurrent tla+ state-machine specs and formal verification report` (**PASS**)
  10. `4af5565` — `web: add museum-grade interactive exhibition for all 12 design masters` (**PASS**)

---

## Final Release Sign-Off

All 4 verification pillars satisfy every journalistic, formal-methods, visual-design, XDG, `make install`, and FOSS pre-publication gate with zero open critical or moderate defects. Cleared for final audit commit and annotated `v1.0.0` local release tag.
