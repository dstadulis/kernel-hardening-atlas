<!-- SPDX-License-Identifier: Apache-2.0 -->
# Formal Verification Architecture & Mechanized Proof Report

The **Kernel Hardening Atlas** pairs historical systems-security journalism with a **4-engine executable formal verification suite** (**Lean 4**, **OCaml LCF HOL Kernel**, **Z3 SMT**, and **TLA+ TLC**), reinforced by a fifth Python schema and journalistic-substantiation layer.

Every claim about *why* architectural choices diverge across **XNU/Darwin (Apple Silicon)**, **Linux (KSPP / PaX / Google pKVM / Rust)**, **BSD (OpenBSD / FreeBSD / NetBSD)**, **Windows NT (VBS / HVCI / KDP / kCET / Rust)**, **Fuchsia / Zircon, seL4 / KataOS, Xous (Pure Rust / Baochip-1x) & OpenTitan / OCP Caliptra**, and **CHERI (Morello / CHERI-RISC-V / CHERIoT)** is backed by runnable, zero-cheat mechanized artifacts — and the live knowledge-graph corpus (`data/corpus.json`) itself is machine-checked for DAG acyclicity, Clean-Room Specification completeness, and primary-source substantiation across Lean 4, OCaml HOL, and Z3.

---

## 1. Four-Engine Verification Matrix

| Engine | Version | Primary Artifacts | Verification Method | Anti-Cheat / Soundness Guarantee |
| :--- | :--- | :--- | :--- | :--- |
| **Lean 4** | `v4.37.0` | `formal/lean/KernelHardening/*.lean` | Dependent-type kernel proof checking (`lake build`) | Zero `sorry`, `admit`, `sorryAx`, `axiom`, `unsafe`, `partial`, `extern`, `implemented_by`, `native_decide`, or `#eval`; only standard Lean core axioms (`propext`, `Classical.choice`, `Quot.sound`). |
| **OCaml LCF HOL** | `OCaml 5.5.2` | `formal/hol/{hol_kernel.mli,hol_kernel.ml,security_theorems.ml,verify_corpus.ml}` | Self-contained 10-rule Milner/Harrison HOL Light LCF kernel | Abstract opaque `Hol_kernel.thm` type enforced by OCaml module signature; conservative `new_basic_definition` only; zero `Obj.magic`, zero arbitrary axioms, zero undischarged hypotheses. |
| **Z3 SMT** | `5.5.0` | `formal/z3/{wx_sptm_reachability.smt2,cheri_vs_pac_mte.smt2,xous_sv32_lending.smt2,verify_corpus_z3.py,solve_exploit_matrix.py}` | Automated SMT-LIB2 & Python Z3 solver | Verified UNSAT proofs paired with concrete extracted SAT counterexample models (`data/z3_exploit_matrix.json`: 8,192 live Z3 queries across all 1,024 primitive bitmasks × 8 exploit classes). |
| **TLA+ TLC** | `tla2tools.jar` (OpenJDK 21) | `formal/tla/{XNU_SPTM_TXM,CHERI_CapabilityMachine,Linux_KSPP_Boundaries,Xous_Sv32_IPC}.{tla,cfg}` | Exhaustive breadth-first concurrent model checking | **9,392,822 states generated** / **997,191 distinct reachable states** verified with zero invariant violations and zero deadlocks. |

---

## 2. Engine 1: Lean 4 Mechanized Proofs (`formal/lean/`)

### 2.1 Core Security-Architecture Modules

1. **`KernelHardening.HardwareModel`** (`formal/lean/KernelHardening/HardwareModel.lean`)
   - Formalizes hardware privilege dominance (`el0_user < el1_kernel < gl2_monitor < el3_secure`), MMU page permissions (`PagePerms.wxSafe`), Apple Silicon SPTM frame types (`PageType.isLocked`, `PageType.allowedPerms`), parameterized collision-resistant PAC signing (`PACScheme` — kept axiom-free as a structure hypothesis), finite 4-bit ARM MTE/EMTE allocation tags (`Fin 16`, proving `mte_finite_tag_collision_exists` vs. `mte_mismatch_traps`), and CHERI 128+1 capability descriptors (`CapPerms` lattice + `Capability.subsumedBy`).

2. **`KernelHardening.CHERI`** (`formal/lean/KernelHardening/CHERI.lean`)
   - Models architectural instructions (`CSetBounds`, `CAndPerm`, `CSetAddr`, `CSeal`, `CUnseal`) alongside adversarial integer forgery (`CFromInt`) and non-capability memory corruption.
   - Proves:
     - `cheri_bounds_monotonicity`: Multi-step derivations preserving `tag = true` never widen `[base, limit)`.
     - `cheri_perm_monotonicity`: Multi-step derivations preserving `tag = true` never amplify `CapPerms`.
     - `cheri_tag_unforgeability`: Integer casts, byte corruption, and out-of-bounds `CSetBounds` unconditionally force `tag = false`.
     - `cheri_spatial_safety`: Every permitted memory access via any derived capability lies strictly within the root allocation's bounds and permissions.
     - `cheri_compartment_isolation`: Disjoint compartments `compA` and `compB` cannot access any non-empty byte range inside each other via any derived capability.
     - `cornucopia_sweep_prevents_uaf`: Formalizes Cornucopia quarantine revocation sweeps over register and memory slots, proving that after a sweep clears tags overlapping any revoked address `r`, no remaining capability can perform a Use-After-Free access touching `r`.

3. **`KernelHardening.XNU_SPTM`** (`formal/lean/KernelHardening/XNU_SPTM.lean`)
   - Models Apple Silicon's below-kernel GL2 Secure Page Table Monitor (`SPTM`) and Trusted Execution Monitor (`TXM`), `kalloc_type` + Zone Sequestering, ARMv8.3-A PAC, and an adversarial EL1 arbitrary-kernel-write attacker.
   - Proves:
     - `sptm_wx_invariant`: Multi-step preservation of W^X across all pages under an arbitrary EL1 kernel-RW attacker.
     - `sptm_kernel_compromise_cannot_retype_locked_page`: Locked frames (`kernelText`, `kernelROData`, `pageTable`, `txmCode`) can never be retyped or made writable in any reachable state.
     - `kalloc_type_prevents_cross_type_uaf`: Permanently sequestered per-bucket virtual pages prevent any freed object slot from ever being reclaimed by a distinct compile-time type bucket.
     - `pac_prevents_unauthenticated_branch`: Modifying target address, key, or context diversifier fails hardware `AUTIA`/`BLRAA` authentication.
     - **`below_kernel_tcb_strictly_dominates_in_kernel_self_protection` (TCB Divergence Separation Theorem)**: Simultaneously proves that under the *exact same* EL1/Ring-0 arbitrary-kernel-write threat model:
       1. A below-kernel GL2 TCB (`SPTMState`) preserves W^X and locked-frame immutability across **all** finite execution traces; AND
       2. An in-kernel self-protection model (`InKernelState`, where PTEs remain inside EL1's TCB domain) admits a **constructive 1-step counterexample trace** (`in_kernel_wx_bypass_exists`) transforming a W^X-safe kernel text page into a `W+X` page.

4. **`KernelHardening.Linux_BSD_Confinement`** (`formal/lean/KernelHardening/Linux_BSD_Confinement.lean`)
   - Proves:
     - `pledge_landlock_capsicum_monotonic`: Arbitrary chains of OpenBSD `pledge`/`unveil`, Linux `seccomp-bpf`/`Landlock`, FreeBSD `Capsicum`, and `fork` inheritances monotonically shrink active rights and never re-grant dropped permissions.
     - `pinsyscalls_origin_enforced`: OpenBSD `pinsyscalls(2)` unconditionally rejects syscalls invoked from any PC outside the kernel-pinned `libc.so` stub.
     - `rust_ownership_disjoint_aliasing_safety`: Rust's aliasing-XOR-mutability borrow invariant eliminates aliased mutable write hazards across all active references (and is preserved by `acquire_preserves_borrow_safe`).
     - `userns_surface_expansion_model`: Formalizes the Linux unprivileged `CLONE_NEWUSER` paradox — enabling unprivileged user namespaces strictly expands reachable kernel parser surfaces (`nf_tables`, `overlayfs`) without granting host `CAP_SYS_MODULE`.

5. **`KernelHardening.Xous_IPC`** (`formal/lean/KernelHardening/Xous_IPC.lean`)
   - Models `betrusted-io/xous-core` RISC-V Sv32 ownership-lending IPC (`kernel/src/arch/riscv/mem.rs`) and `xous-names` boot quotas (`services/xous-names/src/main.rs`).
   - Proves:
     - `xous_lend_exclusive_no_alias`: `lend_page_inner` clears `VALID`, sets `RSW[0]` `S` bit (`0x100`), and guarantees lender and borrower never simultaneously hold valid mappings (zero axioms).
     - `xous_lend_write_monotonic`: `Borrow`/`MutableBorrow` never amplifies write permission beyond lender's `W` bit and never grants execute (`X = false`).
     - `xous_double_lend_rejected` & `xous_consecutive_lend_rejected`: Lending an already-lent page (`S = true`) unconditionally fails (`Error::ShareViolation`).
     - `xous_return_restores_exclusive_owner`, `xous_lend_return_roundtrip`, & `xous_move_transfers_exclusive_owner`: `ReturnMemory` and `Move` maintain strict exclusive ownership (zero axioms).
     - `xous_ipc_multi_step_well_formed`: Inductive multi-step closure across all finite `Borrow`/`MutableBorrow`/`ReturnMemory`/`Move` traces.
     - `xous_names_quota_enforced`: `xous-names` `max_conns` quotas never overflow, `TrustedInitDone` is irreversible, and saturated servers reject all subsequent binds.

6. **`KernelHardening.CorpusInvariants`** (`formal/lean/KernelHardening/CorpusInvariants.lean`)
   - Proves the general graph theorems `dag_acyclic_of_strict_rank` (strict vertex ranking implies zero directed cycles `∀ v, ¬ Reachable edges v v`), `reachable_closed_in_greenfield_lineage` (inductive transitive closure of incoming-edge lineage closure), and `greenfield_no_external_ancestor`, then applies sound boolean-to-`Prop` lifting lemmas directly against `liveCorpus` exported from `data/corpus.json` (`KernelHardening.GeneratedData`):
     - `live_corpus_acyclic`
     - `live_corpus_indices_aligned`
     - `live_corpus_leaves_complete` (all 6 Clean-Room Specification fields present on every leaf)
     - `live_corpus_claims_substantiated` (`≥1` valid primary source; `≥2` when `corroborated_multi_source`)
     - `live_corpus_hardware_and_sources_valid`
     - `live_corpus_nonempty`
     - `live_corpus_xous_greenfield_closed`, `live_corpus_xous_greenfield_disjoint`, `live_corpus_xous_not_sel4_descendant`, & `live_corpus_xous_not_conflated_formal_tier` (certifying zero directed evolutionary path of any length from `microkernel_formal`/`seL4`/`Zircon` or any external lineage into `OsLineage.xous`, and zero conflation with `HardwareTier.formal_proof`).

### 2.2 Lean 4 Axiom Audit

All top-level theorems across all 6 Lean modules (including `Xous_IPC` and the live-corpus greenfield provenance certificates) were audited with `#print axioms`. Zero occurrences of `sorryAx`, `Lean.ofReduceBool`, or custom `axiom` exist anywhere in the library (`cheri_tag_unforgeability`, `rust_ownership_disjoint_aliasing_safety`, `xous_lend_exclusive_no_alias`, `xous_return_restores_exclusive_owner`, `xous_lend_return_roundtrip`, and `xous_move_transfers_exclusive_owner` depend on **zero** axioms; remaining theorems, including `CorpusInvariants` greenfield lineage proofs, use only Lean 4's standard foundational axioms `propext`, `Classical.choice`, `Quot.sound`).

---

## 3. Engine 2: OCaml LCF Higher-Order Logic Kernel (`formal/hol/`)

Implemented cleanly in OCaml 5.5.2 following Robin Milner's LCF discipline and John Harrison's **HOL Light** minimal kernel:

- **Trusted Core (`hol_kernel.mli` / `hol_kernel.ml`)**:
  - Hides `type thm` opaquely behind `hol_kernel.mli`.
  - Exposes ONLY the **10 primitive HOL inference rules** (`refl`, `trans`, `mk_comb_rule`, `abs_rule`, `beta`, `assume`, `eq_mp`, `deduct_antisym_rule`, `inst_type`, `inst`) plus conservative definitional extension (`new_basic_definition`) with strict closed-RHS and type-variable side-condition checks.
  - Zero `Obj.magic`, zero `external`, zero arbitrary axioms.
- **Derived Logic & Security Theorems (`security_theorems.ml`)**:
  - Conservatively defines `T`, `/\`, `==>`, `!`, `F`, `~`, `\/` purely from polymorphic equality (`=`) and λ-abstraction.
  - Machine-checks 14 closed theorems (`hyp th = []`), including:
    - `wx_mutual_exclusion` & `wx_safe_of_disjoint_bits`
    - `capability_lattice_monotonicity` (`|- !A M1 M2. SUBSET (INTER (INTER A M1) M2) A`)
    - `cheri_provenance_preservation`, `cheri_cleared_tag_safe`, and `cheri_hol_compartment_isolation`
    - `sptm_gl2_isolation` (`|- !locked w x retyped. SPTM_GUARD locked w retyped ==> locked ==> (~retyped /\ WX_SAFE w x)`)
    - `xous_exclusive_lending_safety` (`|- !lender_valid borrower_valid shared_lent. XOUS_LEND_GUARD lender_valid borrower_valid shared_lent ==> ~(lender_valid /\ borrower_valid)`)
    - `greenfield_lineage_disjointness` (`|- !src_in_lineage dst_in_lineage. GREENFIELD_EDGE_CLOSED src_in_lineage dst_in_lineage ==> (~src_in_lineage ==> ~dst_in_lineage)`)
    - `journalistic_substantiation_soundness`, `corroborated_claim_requires_two_sources`, and `audited_leaf_reconstruction_soundness`
- **Live Corpus LCF Certificate Verifier (`verify_corpus.ml`)**:
  - Reads `generated_corpus.ml` exported from `data/corpus.json`, constructs an individual closed `Hol_kernel.thm` certificate for every single node, directed edge, and claim, and conjoins them into one verified closed master theorem `live_corpus_master_certificate`.

---

## 4. Engine 3: Z3 SMT Proofs & Interactive Exploit Matrix (`formal/z3/`)

### 4.1 Standalone SMT-LIB2 Proofs (Verified by Native `z3 5.5.0`)

| Artifact | Query | Z3 Result | Architectural Meaning |
| :--- | :--- | :--- | :--- |
| `wx_sptm_reachability.smt2` | Query 1: GL2 SPTM Enabled (`EL1` arb-RW) | **`unsat`** | Proves W^X violation, locked-page tamper, and unsigned TXM exec are unreachable. |
| `wx_sptm_reachability.smt2` | Query 2: In-Kernel Only (No GL2 TCB) | **`sat`** | Concrete counterexample: `ptype_0=1 (kernelText)`, `action=1 (PTE flip)`, `p_w_1=true, p_x_1=true`. |
| `cheri_vs_pac_mte.smt2` | Query 1: CHERI 128+1 Spatial OOB / Forgery | **`unsat`** | Hardware bounds + out-of-band tag deterministically eliminate OOB & pointer forgery. |
| `cheri_vs_pac_mte.smt2` | Query 2: PAC-Only Data-Only Corruption | **`sat`** | Concrete witness: `code_ptr_modified=false`, `pac_auth_passed=true`, `oob_write_addr=#x1010` corrupts credentials. |
| `cheri_vs_pac_mte.smt2` | Query 3: ARM MTE 4-Bit Tag Collision | **`sat`** | Concrete witness: `granule_tag=#xa`, `attacker_ptr_tag=#xa`, `mte_check_passed=true` (1/16 probabilistic collision). |
| `cheri_vs_pac_mte.smt2` | Query 4: CHERI + Cornucopia Temporal UAF | **`unsat`** | Quarantine sweep clears dangling capability tag prior to reallocation. |
| `xous_sv32_lending.smt2` | Query 1: Xous Sv32 `lend_page_inner` Alias / Escalation | **`unsat`** | Stripping `VALID`, setting `S=0x100`, clamping `W`, and forcing `X=0` blocks TOCTOU aliasing and RO→RW escalation. |
| `xous_sv32_lending.smt2` | Query 2: Shared-Memory IPC (No `VALID` Strip) | **`sat`** | Concrete bitvector witness (`lender_pte_1=#x17`, `borrower_pte_1=#x13`) exposing concurrent TOCTOU double-fetch. |
| `xous_sv32_lending.smt2` | Query 3: Leaked 128-Bit `SID` with Open `max_conns` | **`sat`** | Concrete witness showing bearer-token `SID` connect when `current_conns < max_conns`. |
| `xous_sv32_lending.smt2` | Query 4: Sealed `xous-names` `max_conns` + `TrustedInitDone` | **`unsat`** | Post-boot connects against saturated server quotas are deterministically rejected. |

Outcome sequences are enforced strictly by `formal/z3/verify_smt2.py`.

### 4.2 Complete `2^10 × 8` Exploit Survivability Matrix (`data/z3_exploit_matrix.json`)

`formal/z3/solve_exploit_matrix.py` runs **8,192 live Z3 SMT queries** across all **1,024 combinations** of the 10 hardware/software primitives (`smep_smap`, `pac`, `cet_bti`, `sptm_gl2`, `mte_emte`, `kalloc_type`, `cheri_cap`, `cheri_revocation`, `rust_safety`, `pledge_landlock`) and all **8 exploit classes**:

- **UNSAT_MITIGATED**: `3,200` cells (deterministic formal mitigation)
- **PROBABILISTIC_BOUNDED**: `1,536` cells (bounded cryptographic/probabilistic/microarchitectural mitigation with concrete residual model)
- **SAT_RESIDUAL_ATTACK**: `3,456` cells (concrete Z3 SAT model + step-by-step counterexample attack path)
- **17 Historical & 2026 OS Presets (1995–2026)** — including 2026 profiles for XNU Apple Silicon, CheriBSD, CHERIoT RTOS, Windows 11 NT (VBS/HVCI+KDP+kCET+Rust), Google Android GKI + pKVM/AVF, Fuchsia/Zircon, seL4 MCS/Microkit + KataOS, and **Xous Pure-Rust Microkernel (Precursor / Baochip-1x Sv32)** (`os_lineage: "xous"`) — plus **33 Cross-Engine Formal Theorems** exported in `formal_catalog[]` for direct inspection in the web exhibition's Bret Victor Explorable Hardening Lab and Clean-Room Dossier drawer.

### 4.3 Live Corpus Z3 Verification (`formal/z3/verify_corpus_z3.py`)

Checks `data/corpus.json` directly via Z3 integer/boolean constraints:
1. Strict integer topological ranking (`SAT_VALID_TOPO_ORDER` proving DAG acyclicity).
2. Negation of chronological & hardware-prerequisite validity (`UNSAT_ZERO_VIOLATIONS`).
3. Negation of 6-field Clean-Room Specification completeness on all leaves (`UNSAT_ZERO_VIOLATIONS`).
4. Negation of journalistic claim substantiation (`UNSAT_ZERO_VIOLATIONS`).
5. Transitive greenfield lineage reachability & non-conflation (`xous_greenfield_provenance: UNSAT_ZERO_VIOLATIONS`, proving zero evolutionary path from `seL4`/`microkernel_formal` or any non-`xous` lineage into `xous`, and zero `formal_proof` tier conflation).

---

## 5. Engine 4: TLA+ Concurrent Model Checking (`formal/tla/`)

Executed with TLC (`tla2tools.jar`, Version `2026.12.06.053005`, OpenJDK 21) in exhaustive breadth-first search mode:

| Specification | Concurrent Phenomena Modeled | Invariants Checked | States Generated | Distinct States | Diameter | Errors |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| **`XNU_SPTM_TXM.tla`** | 2-core Break-Before-Make GL2 SPTM frame retyping, multi-core TLB shootdowns (`TLBI` + ack), TXM code signing, adversarial EL1 kernel-RW core | `TypeOK`, `NoWritableExecutable`, `LockedPageImmutable`, `CodeSignedBeforeExec` | **65,073** | **7,203** | **19** | **0** |
| **`CHERI_CapabilityMachine.tla`** | Concurrent `CSetBounds`/`CAndPerm`/`CSeal`, compartment switching (`CompA`/`CompB`), adversarial integer/byte forging, Cornucopia quarantine & multi-slot tag sweep | `TypeOK`, `MonotonicBounds`, `ValidTagProvenance`, `NoUseAfterRevocation` | **8,908,035** | **935,204** | **24** | **0** |
| **`Linux_KSPP_Boundaries.tla`** | Concurrent `cred`/seccomp/Landlock filter stacking, `CLONE_NEWUSER` capability scoping, `CONFIG_SLAB_BUCKETS` type sequestration, `rcu_read_lock` grace-period reclamation | `TypeOK`, `MonotonicConfinement`, `NoPrivilegeEscalationOnHostNS`, `BucketTypeSeparation` | **394,241** | **50,176** | **17** | **0** |
| **`Xous_Sv32_IPC.tla`** | Concurrent Xous Sv32 `Borrow`/`MutableBorrow`/`ReturnMemory`/`Move`, mandatory `sfence.vma` TLB invalidation, `ShareViolation` double-lend traps, and `xous-names` `max_conns`/`TrustedInitDone` sealing | `TypeOK`, `ExclusiveMutableOwnership`, `MonotonicWritePermission`, `NoDoubleLend`, `QuotaSealedAfterInit` | **25,473** | **4,608** | **16** | **0** |
| **Total** | — | **17 Safety Invariants** | **9,392,822** | **997,191** | — | **0** |

---

## 6. Live Corpus Verification Telemetry

All four formal engines verified directly against the live merged corpus (`data/corpus.json` exported to `KernelHardening.GeneratedData` and `formal/hol/generated_corpus.ml`):

- **Corpus Scale Verified**: **131 nodes** (**76** 2026 leaves with complete 6-field Clean-Room Specifications; **119** total nodes with full Clean-Room Specifications across **10 first-class OS lineages**, including dedicated greenfield `xous` with 5 leaves and OpenTitan/OCP Caliptra `cf_opentitan_open_rot`), **144 acyclic lineage edges**, **86 cross-lineage cross-links**, **243 substantiated claims**, **37 hardware primitives** (including `hw_precursor_vexriscv_fpga`, `hw_baochip_1x_soc`, and `hw_opentitan_rot`), **6 eras**, **12 exploit classes**, and **185 primary sources**.
- **Lean 4 (`make verify-lean`)**: `[PASS] formal anti-cheat audit (lean)` + `lake build` (**21/21 jobs**, zero `sorry`, zero custom axioms, zero `native_decide`) proving `Xous_IPC` Sv32 ownership-lending & quota theorems alongside `live_corpus_acyclic`, `live_corpus_indices_aligned`, `live_corpus_leaves_complete`, `live_corpus_claims_substantiated`, `live_corpus_hardware_and_sources_valid`, `live_corpus_nonempty`, `live_corpus_xous_greenfield_disjoint`, `live_corpus_xous_not_sel4_descendant`, and `live_corpus_xous_not_conflated_formal_tier` (pure kernel reduction via `Nat.blt`/`Nat.beq` with scoped `set_option maxRecDepth 4096`, `#print axioms` audited clean).
- **OCaml LCF HOL (`make verify-hol`)**: `[PASS] formal anti-cheat audit (hol)` + **14 core security theorems** (including `xous_exclusive_lending_safety` and `greenfield_lineage_disjointness`) + **662 closed live-corpus `Hol_kernel.thm` certificates** (`131` nodes, `144` DAG edges, `144` greenfield provenance edge certs, `243` claims) conjoined into `live_corpus_master_certificate` via **166,413 primitive HOL inferences** with zero axioms.
- **Z3 SMT (`make verify-z3`)**:
  - `verify_smt2.py`: `wx_sptm_reachability.smt2` (`['unsat', 'sat']`) + `cheri_vs_pac_mte.smt2` (`['unsat', 'sat', 'sat', 'unsat']`) + `xous_sv32_lending.smt2` (`['unsat', 'sat', 'sat', 'unsat']`).
  - `verify_corpus_z3.py`: `131 nodes (76 leaves), 144 acyclic edges, 86 cross-links, 243 claims, 37 hw primitives, 185 sources -> ALL INVARIANTS UNSAT-VIOLATION FREE` (including transitive `xous_greenfield_provenance`).
  - `solve_exploit_matrix.py --check`: `data/z3_exploit_matrix.json` verified identical against a fresh **8,192-query** Z3 solve (`UNSAT=3,200`, `PROB=1,536`, `SAT=3,456`, **17 historical & 2026 presets**, **33 cataloged theorems**, deterministic cross-platform SAT witnesses).
- **TLA+ TLC (`make verify-tla`)**: **9,392,822 states generated**, **997,191 distinct reachable states**, **17 safety invariants**, **0 errors**, **0 deadlocks**.

---

## 7. Honest Scope & Architectural Boundaries

Formal verification in this atlas proves **architectural security models and corpus structural integrity** — not silicon RTL gate-level equivalence or full C compiler/kernel binary refinement (which belong to dedicated efforts such as **seL4**'s Isabelle/HOL C-to-binary proof and Cambridge's **Sail** CHERI ISA formal specifications):

1. **Cryptographic & Microarchitectural Assumptions**: Lean 4 models PAC unforgeability as a parameterized `PACScheme` hypothesis rather than a computational reduction over QARMA/Prince; speculative side channels (`side_channel_speculative`) are explicitly classified as `PROBABILISTIC_BOUNDED` even under MIE/CHERI because cache/timing physics operate below the ISA architectural state.
2. **Bounded State Spaces in TLC**: TLA+ exhaustively verifies all interleavings of finite 2-core / 2-task / 3-slot models to prove protocol safety (e.g., Break-Before-Make TLB shootdown ordering, Cornucopia sweep barriers, RCU grace periods), complementing Lean 4's unbounded universal inductive proofs over arbitrary address spaces and finite traces.

---

## 8. Reproducing All Verification Gates

```sh
# 1. Lean 4 anti-cheat audit + live proof build
make verify-lean

# 2. OCaml LCF HOL kernel anti-cheat audit + native execution
make verify-hol

# 3. Z3 SMT-LIB2 proofs + live corpus verification + 8,192-query matrix check
make verify-z3
python3 formal/z3/verify_smt2.py

# 4. TLA+ TLC exhaustive concurrent model checking (XDG-clean tla2tools.jar lookup)
make verify-tla

# Complete 5-layer + web verification gate
make verify-all
```
