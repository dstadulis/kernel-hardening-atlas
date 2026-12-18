# Linux Kernel Hardening Architecture & Historical Lineage (1991–2026)

This Clean-Room Dossier documents the engineering evolution of Linux kernel hardening from the 1991 monolithic C baseline through the 2026 state-of-the-art leaves—spanning the out-of-tree **PaX / grsecurity** catalytic lineage, the mainline **Kernel Self Protection Project (KSPP)**, **LSM / seccomp / eBPF** isolation boundaries, multi-ISA commodity hardware defenses (x86-64, ARM64, RISC-V), **Rust-for-Linux**, and **Google's ecosystem-scale Linux/Android/Cloud hardening initiatives**. Every node, Kconfig flag, kernel version, source anchor, Clean-Room Specification, and primary source aligns 1:1 with `data/shards/linux_kspp.json`.

---

## 1. Structural Divergence: Why Linux Hardens Differently

Linux's hardening trajectory reflects four structural invariants absent in vertically integrated or single-tree OSes:

| Structural Axis | Linux (PaX / KSPP / Rust) | XNU / Darwin (Apple Silicon) | OpenBSD | CHERI / CheriBSD / CHERIoT |
| :--- | :--- | :--- | :--- | :--- |
| **Hardware Coupling** | Horizontal commodity ISA consensus (x86-64, ARM64, RISC-V); lowest-common-denominator portability | Vertical silicon co-design (KTRR, APRR/SPRR, GL2/SPTM, custom PAC, synchronous MIE) | Commodity CPUs; software-first mitigations (`KARL`, `pledge`, `pinsyscalls`) | ISA-level tagged capabilities (128+1 / 64+1 bits) in hardware registers/caches/DRAM |
| **Governance & Defaults** | Federated upstream + distros (RHEL, Ubuntu, Android GKI, Azure Linux); heavily opt-in Kconfig/sysctl | Single-vendor mandatory enforcement with sealed signed root volume (SSV) | Single-tree mandatory defaults; aggressive feature removal | Research-to-production ABI transition (`CheriABI`, `CHERIoT`) |
| **Kernel Immutability** | Ring-0 self-enforced W^X (`STRICT_KERNEL_RWX`, `__ro_after_init`, `Lockdown LSM`) | Below-kernel GL2 TCB (`SPTM` + `TXM` + `zalloc_ro`) | Ring-0 immutable mappings (`mimmutable(2)`) + per-boot `KARL` relink | Hardware monotonic capability permissions & sealed `otype` |
| **Memory-Safety Endgame** | Compile-time language safety (**Rust-for-Linux**) + incremental C bounds (`__counted_by`, `SLAB_BUCKETS`) | Always-on hardware tagging (`MIE`/EMTE) + compiler-typed C heap (`kalloc_type`, Zone Sequestering) | Hardened allocator (`malloc` guard pages/quarantine) + radical surface reduction | Deterministic spatial bounds + hardware-assisted temporal revocation (`Cornucopia Reloaded`) |

---

## 2. Out-of-Tree Catalyst: PaX, grsecurity & KSPP (2000–2026)

Mainline Linux initially prioritized throughput and portability over proactive exploit mitigation. Two out-of-tree pioneers—**PaX** (led by Pipacs) and **grsecurity** (led by Brad Spengler)—defined modern memory-corruption defense years before silicon or upstream consensus caught up:

- **`PAGEEXEC` (2000) & `SEGMEXEC` (2002) + `MPROTECT`:** Emulated non-executable user memory on IA-32 without hardware NX via ITLB/DTLB split-fault handling (`PAGEEXEC`) or CS/DS half-space VMA mirroring (`SEGMEXEC`), paired with strict W^X monotonicity (`MPROTECT`).
- **`ASLR` (July 2001):** Coined and implemented by PaX immediately after non-executable pages pushed attackers toward code reuse (`ret2libc`). Randomized PIE text, `mmap`, `brk`, and stack regions; mainline Linux merged partial ASLR in 2.6.12 (2005).
- **`KERNEXEC` (2003) & `UDEREF` (2006):** Enforced kernel text immutability and blocked ring-0 user-code execution and implicit userland pointer dereferencing roughly a decade before Intel SMEP/SMAP and ARM PXN/PAN.
- **KSPP Founding (November 2015):** Kees Cook launched the **Kernel Self Protection Project** under Openwall and the Linux Foundation Core Infrastructure Initiative to systematically eliminate bug classes upstream and bridge PaX/grsecurity concepts into mainline Linux (`Documentation/security/self-protection.rst`).
- **Out-of-Tree Divergence Leaf (`pax_rap_autoslab`):** After grsecurity halted public patches in April 2017, its commercial tree advanced compiler-plugin defenses including **`RAP`** (Reuse Attack Protector, 2015—type-hash forward CFI and encrypted return addresses), **`CONSTIFY`** (automatic read-only function-pointer structs), and **`AUTOSLAB`** (2020—compiler type-segregated slab caches).

---

## 3. Memory, Heap & Allocator Hardening Arc (2004–2026)

### 3.1 Foundational Kernel Memory Invariants
- **Hardware NX/XD (`2.6.8`, 2004):** PTE bit 63 (`IA32_EFER.NXE`) replaced software IA-32 NX emulation.
- **Supervisor Isolation (`3.0`–`4.3`):** Intel `SMEP` (`3.0`), `SMAP` with `STAC`/`CLAC` uaccess brackets (`3.7`), ARM `PXN` (`3.7`), and ARMv8.1 `PAN` (`4.3`) closed `ret2usr` and direct user-dereference paths in silicon.
- **KASLR (`3.14` / `4.7`) & Unmerged `FG-KASLR`:** `CONFIG_RANDOMIZE_BASE` (`3.14`) and `CONFIG_RANDOMIZE_MEMORY` (`4.7`) randomize coarse kernel bases at boot. Per-function `FG-KASLR` (2020–2022) stalled unmerged because instruction-cache misses, kernel livepatching incompatibility, measured-boot conflicts, and microarchitectural timing probes (e.g., prefetch/TLB channels) undercut its security-to-complexity ratio.
- **Kernel W^X & Immutability (`4.6` / `4.11`):** `__ro_after_init` (`4.6`) transitions boot-initialized tables (such as LSM hook arrays) read-only; `CONFIG_STRICT_KERNEL_RWX` and `CONFIG_STRICT_MODULE_RWX` (`4.11`) standardize kernel/module W^X inside ring-0 page tables.
- **Stack & Usercopy Bounds (`4.8` / `4.9`):** `CONFIG_HARDENED_USERCOPY` (`4.8`, `mm/usercopy.c`) validates slab whitelists and stack frames on `copy_to_user`/`copy_from_user`; `CONFIG_VMAP_STACK` (`4.9` x86-64, `4.14` ARM64) brackets virtually mapped kernel stacks with unmapped guard pages.
- **Compiler Zeroing & Layout Hardening (`4.13`–`5.15`):** `RANDSTRUCT` (`4.13`), `STACKLEAK` (`4.20`), `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` / `INIT_ON_FREE` (`5.3`), `CONFIG_INIT_STACK_ALL_ZERO` (`5.9`–`5.15`), and `CONFIG_ZERO_CALL_USED_REGS` (`5.15`) systematically eliminate uninitialized heap/stack/register leaks.
- **Protection Keys (`PKU` vs. `PKS`) & `memfd_secret`:** Userspace x86 `PKU` (`4.9`) provides fast `PKRU` domain switching, whereas supervisor `PKS` stalled unmerged in 2022 over invasive kernel API ergonomics—contrasting sharply with Apple's core `APRR`/`SPRR` usage. `memfd_secret()` (`5.14`, `mm/secretmem.c`) removes secret userspace pages from the kernel direct map.

### 3.2 2026 Current Leaves: Bounds, SLUB Isolation & Production Detectors

#### Leaf A: `CONFIG_FORTIFY_SOURCE` & `__counted_by` (`lin_fortify_counted_by`)
- **Algorithm & Invariants:** Extending `CONFIG_FORTIFY_SOURCE` (`4.13`, `include/linux/fortify-string.h`), Linux `6.5` (2023) added `__counted_by(member)` annotations for C flexible array members alongside `-fstrict-flex-arrays=3`. Backed by **Clang 18+** and **GCC 15+**, `__builtin_dynamic_object_size()` and `CONFIG_UBSAN_BOUNDS` enforce runtime bounds tied to sibling length fields before string/memory copies execute.
- **Limits & Verification:** Requires incremental struct annotation across legacy C code and does not mitigate temporal UAF. Verified via KUnit `fortify` and `ubsan` test suites.

#### Leaf B: SLUB Isolation — `RANDOM_KMALLOC_CACHES`, `SLAB_BUCKETS` & Why `SLAB_VIRTUAL` Stalled (`lin_slab_buckets_random_kmalloc`)
- **Evolution:** `CONFIG_SLAB_FREELIST_RANDOM` (`4.8`, Fisher-Yates shuffle) and `CONFIG_SLAB_FREELIST_HARDENED` (`4.14`, `ptr ^ s->random ^ swab(ptr_addr)`) hardened SLUB metadata but left cross-object and cross-cache UAF intact.
- **Algorithm & Invariants:**
  - `CONFIG_RANDOM_KMALLOC_CACHES` (`6.6`, `mm/slub.c`) replicates normal `kmalloc` size classes into 16 parallel caches indexed by `hash(boot_seed, _RET_IP_)`—a probabilistic barrier against heap spraying.
  - `CONFIG_SLAB_BUCKETS` (`6.11`, `include/linux/slab.h`, `kmem_buckets`) isolates user-controlled variable-size allocations (e.g., `memdup_user`, `msg_msg`) into dedicated non-mergeable bucket arrays separated from generic `kmalloc` pools.
- **Why `SLAB_VIRTUAL` Stalled Upstream:** Google's 2023 `SLAB_VIRTUAL` RFC (LWN 944647) proposed locking virtual address ranges permanently to individual slab caches to block buddy-allocator cross-cache page reuse (matching XNU Zone Sequestering). Mainline MM maintainers resisted its architecture-specific virtual-memory plumbing, page-table/TLB overhead, and fast-path complexity, favoring lightweight `SLAB_BUCKETS` despite residual buddy-level page recycling risk.
- **Verification:** Confirm `kmalloc-rnd-*` and dedicated bucket caches in `/proc/slabinfo`.

#### Leaf C: `KASAN` (SW & MTE HW-Tags) and `KFENCE` (`lin_kasan_kfence`)
- **Algorithm & Invariants:** `CONFIG_KASAN_HW_TAGS` (`5.11`, `mm/kasan/hw_tags.c`, `arch/arm64/kernel/mte.c`) assigns randomized 4-bit ARMv8.5-A MTE tags (`IRG`/`STG`) per 16-byte granule in sync, async, or asymmetric modes. `CONFIG_KFENCE` (`5.12`, `mm/kfence/core.c`) routes timer-sampled allocations into a guard-paged pool to detect OOB/UAF in production fleets at negligible cost.
- **Divergence & Limits:** Unlike Apple's always-on synchronous `MIE` with Tag Confidentiality Enforcement, Linux MTE remains opt-in (primarily Android/ARM64) with 4-bit probabilistic tags, while `KFENCE` is sampling-only.

---

## 4. Control-Flow, Speculative Execution & Multi-ISA Hardware Arc (2018–2026)

### 4.1 Speculative Execution Defense Leaf (`lin_speculative_mitigations`)
- **KPTI (`4.15`):** Derived from KAISER (Gruss et al., ESSoS 2017), `CONFIG_PAGE_TABLE_ISOLATION` (standardized as `CONFIG_MITIGATION_PAGE_TABLE_ISOLATION` in `6.9`) splits kernel and user PGDs (`arch/x86/mm/pti.c`) to block Meltdown (`CVE-2017-5754`).
- **Branch, Buffer & Return Mitigations (`2018`–`2026`):** Linux's runtime CPU-bug dispatch (`arch/x86/kernel/cpu/bugs.c`) manages Retpoline (`2018`), `IBRS`/`eIBRS`, `IBPB`, `STIBP`, `L1TF` L1D flushing, `MDS`/`TAA` `VERW` clearing, `BHI` (`BHI_DIS_S` / BHB loops), AMD `SRSO`, Intel `RFDS`, and Intel **Indirect Target Selection (`ITS`, `CVE-2024-28956`)** across heterogeneous fleets.

### 4.2 Software & Hybrid CFI Leaves (`lin_kcfi` & `lin_fineibt_bhi`)
- **Clang `KCFI` (`lin_kcfi`, `5.13` -> `6.1`):** Replaced LTO-heavy `CONFIG_CFI_CLANG` (`5.13`) with non-LTO `-fsanitize=kcfi` (`6.1`, `kernel/cfi.c`). Emits immutable 32-bit prototype type hashes before address-taken functions and checks them inline prior to indirect calls across x86-64, ARM64, and RISC-V.
- **Intel `IBT` -> `FineIBT` -> `FineIBT-BHI` (`lin_fineibt_bhi`, `5.18` -> `6.2` -> `6.15`):**
  - `CONFIG_X86_KERNEL_IBT` (`5.18`) enables hardware `ENDBR64` landing pads (`#CP` fault on invalid indirect targets) and seals unused sites at boot.
  - `FineIBT` (`6.2`, `arch/x86/kernel/alternative.c`) moves KCFI type-hash verification into callee preambles right after `ENDBR64`, avoiding pre-call memory loads and reducing speculation windows.
  - **`FineIBT-BHI` (`6.15`, `CONFIG_FINEIBT_BHI`, `cfi=fineibt+bhi`):** Following 2025 disclosures of FineIBT assembly-entry (`entry_SYSCALL_64`) and system-register weaknesses (Miller et al., USENIX Security 2025; LWN 1011585), Peter Zijlstra integrated Clang `-fsanitize-kcfi-arity` metadata so callee preambles run branchless `CMOV` argument-poisoning stubs (`__bhi_args`) on hash mismatch.

### 4.3 2025–2026 Multi-Arch Hardware Boundary Leaf (`lin_hw_cfi_lass_fred`)
Linux unified hardware shadow-stack user ABIs (`map_shadow_stack()`, `PR_SET_SHADOW_STACK_STATUS`, `VM_SHADOW_STACK`) and entry isolation across three architectures:
- **x86-64:** User CET Shadow Stack (`CONFIG_X86_USER_SHADOW_STACK`, `6.6`, `arch/x86/kernel/shstk.c`); **FRED** (`CONFIG_X86_FRED`, `6.9`, `arch/x86/kernel/fred.c`) replacing fragile `IDT`/`SWAPGS`/`IRET` transitions with atomic `ERETU`/`ERETS`/`LKGS`; **LASS** (`CONFIG_X86_LASS`, `6.19`) enforcing `LA[63]` user/kernel separation before page-table walks.
- **ARM64:** Building on `PAC` (`5.0`), `BTI` (`5.8`), and software `CONFIG_SHADOW_CALL_STACK` (`5.8`, reserved `x18`), Linux `6.13` merged **Guarded Control Stack (`CONFIG_ARM64_GCS`, `arch/arm64/mm/gcs.c`)** for Armv9.4 hardware shadow stacks.
- **RISC-V:** Linux `7.0` (2026) merged ratified **`Zicfilp`** (`lpad` forward landing pads) and **`Zicfiss`** (`sspush`/`sspopchk` hardware shadow stacks) under `arch/riscv/kernel/usercfi.c`.

---

## 5. Access Control, Sandboxing & Attack-Surface Arc (1999–2026)

- **POSIX Capabilities (`2.2` / `2.6.24` / `5.8`):** Split UID 0 into capability bitmasks, later isolating eBPF/tracing via `CAP_BPF` and `CAP_PERFMON` (`5.8`).
- **LSM Framework & Stacking (`2.6.0` / `5.1` / `5.7`):** Neutral hook architecture (`security/security.c`) hosting `SELinux` (`2.6.0`), `Smack` (`2.6.25`), `AppArmor` (`2.6.36`), `Yama` (`3.4`), `Lockdown` (`5.4`, separating root from ring-0 integrity/confidentiality), ordered `CONFIG_LSM` stacking (`5.1`), and `BPF LSM` (`5.7`).
- **`seccomp-bpf` Leaf (`lin_seccomp_bpf`, `3.5`):** Programmable cBPF syscall filter stacks requiring `PR_SET_NO_NEW_PRIVS` (`kernel/seccomp.c`); monotonic across `fork`/`exec`, immune to filter-time pointer TOCTOU because it cannot dereference user pointers, and universally deployed in browsers and containers.
- **The User-Namespace & `io_uring` Paradox (`lin_userns_paradox`, `3.8` / `6.6`):** `CLONE_NEWUSER` (`3.8`) enabled rootless containers while exposing privileged ring-0 subsystems (notably `nf_tables` and mount/netfilter paths) to unprivileged local users. Combined with `io_uring`'s extensive async ring surface, this drove Linux `6.6`'s `kernel.io_uring_disabled` sysctl (`0`/`1`/`2`) and distribution-level AppArmor userns capability mediation (which itself faced policy-profile bypasses).
- **`eBPF` Verifier Hardening Leaf (`lin_ebpf_verifier_hardening`, `4.15`–`5.13`):** Static abstract interpretation (`kernel/bpf/verifier.c`, `tnum` known-bit + min/max range domains) proves safety and injects Spectre-v1 pointer masking and JIT constant blinding. Because verifier soundness flaws and speculative BHI gadgets turned unprivileged eBPF into a premier escalation vector, Linux `5.13` added `CONFIG_BPF_UNPRIV_DEFAULT_OFF` (`kernel.unprivileged_bpf_disabled=2`).
- **`Landlock` Unprivileged Sandboxing Leaf (`lin_landlock_lsm`, `5.13`–`7.1`):** Stackable monotonic LSM (`security/landlock/`) letting unprivileged tasks confine semantic kernel objects without root policies. Progressed steadily: ABI v1 FS (`5.13`), v2 `FS_REFER` (`5.19`), v3 `FS_TRUNCATE` (`6.2`), v4 TCP bind/connect (`6.7`), v5 `FS_IOCTL_DEV` (`6.10`), v6 abstract Unix socket & signal scoping (`6.12`), v7 audit logging controls (`6.15`), v8 `TSYNC` thread sync (`7.0`), and v9 pathname Unix socket scoping (`7.1`).
- **Integrity Policy Enforcement (`IPE`) Leaf (`lin_ipe_lsm`, `6.12`):** `CONFIG_SECURITY_IPE` (`security/ipe/`) enforces PKCS#7-signed execution policies anchored to immutable storage properties (`dm-verity`, `fs-verity`, verified initramfs) for immutable cloud/appliance Linux systems.

---

## 6. The 2026 Memory-Safety Divergence Leaf: Rust-for-Linux (`lin_rust_for_linux`)

Because Linux cannot dictate custom silicon (like Apple's GL2/SPTM/MIE) or assume near-term capability-ISA ubiquity (like CHERI), its primary long-term defense against spatial OOB and temporal UAF is **compile-time language memory safety** across existing commodity CPUs:

- **Mainline Progression (`2022`–`2026`):** Initial `CONFIG_RUST` scaffolding landed in Linux `6.1` (Dec 2022). Across `6.2`–`7.1` (2023–2026), `rust/kernel/` matured safe abstractions for pin-initialized `SpinLock`/`Mutex`, `Arc`/`ARef`, `Folio`, workqueues, coherent DMA, and DRM GEM helpers, achieving permanent mainline status with production drivers:
  - **Network PHY (`6.8`):** `drivers/net/phy/ax88796b_rust.rs` and `qt2025.rs`.
  - **NVIDIA GPU Core (`6.15`–`7.1`):** `drivers/gpu/nova-core/` (GSP-based Turing+ successor to Nouveau) alongside DRM panic QR helper and Tyr Arm Mali progress.
  - **Android IPC (`6.18`):** `drivers/android/binder/` (~7,700+ LOC rewrite of one of Android's highest-risk IPC drivers).
  - **Block Prototyping:** In-tree `rnull` null-block test driver and out-of-tree `rnvme` PCI NVMe driver validating async/sync storage abstractions.
- **Invariants, Limits & Verification:** Safe Rust driver modules statically enforce aliasing, lifetime, and bounds invariants at zero runtime tag cost, confining audit scope to explicit `unsafe` FFI wrappers in `rust/kernel/`. Residual risk remains in `unsafe` C-interop seams and the legacy ~30M-line C kernel core. Verified via `CONFIG_RUST=y` kernel builds, Rust KUnit doctests, and subsystem regression suites.

---

## 7. Google Ecosystem-Scale Hardening Leaves (pKVM/AVF, SLAB_VIRTUAL, gVisor, Android GKI)

Operating Linux across billions of Android handsets and multi-tenant cloud fleets pushed Google to pioneer four production leaves that address Linux's deepest structural gaps—below-kernel isolation, buddy-level cross-cache UAF, container syscall containment, and ecosystem-wide memory safety:

- **Google `pKVM` & Android Virtualization Framework (`lin_google_pkvm_avf`):** Built atop upstream ARM64 nVHE KVM (`arch/arm64/kvm/hyp/nvhe/`, `kvm-arm.mode=protected`), early boot installs a decoupled EL2 hypervisor, constructs an EL2-owned Stage-2 identity map over the host Linux kernel, and drops the host to EL1. Paired with Android AVF (`pvmfw`) and SMMU Stage-2 DMA fencing, `mem_protect.c` enforces page-ownership transitions (`OWNED`, `SHARED_OWNED`, `SHARED_BORROWED`) so protected VMs (`KVM_VM_TYPE_ARM_PROTECTED`) remain isolated even if the EL1 host Android kernel is compromised—mirroring Apple `SPTM` (GL2) and Windows `VBS/HVCI` (VTL1) on commodity ARMv8.0+ SoCs.
- **Google `SLAB_VIRTUAL` & `kernelCTF` Hardened Baseline (`lin_google_slab_virtual_kernelctf`):** Authored by Matteo Rizzo and Jann Horn (2023, LWN `944647`) and deployed out-of-tree in Google's adversarial `kernelCTF` mitigation target (`CONFIG_SLAB_VIRTUAL=y`), `SLAB_VIRTUAL` allocates SLUB slabs from a dedicated virtual-address arena decoupled from the physmap so freed virtual addresses remain permanently pinned to a single `kmem_cache` even after physical frames return to the buddy allocator—closing the cross-cache UAF gap left by upstream `SLAB_BUCKETS` and paralleling XNU Zone Sequestering.
- **Google `gVisor` Application Kernel (`lin_google_gvisor`):** Open-sourced in 2018 (`runsc` / GKE Sandbox) and defaulting to the `SECCOMP_RET_TRAP`-based `systrap` platform in mid-2023 (alongside an optional KVM platform), `gVisor` intercepts container syscalls inside a memory-safe Go userspace kernel (`Sentry`) confined by `seccomp-bpf` and separated from the host filesystem by the `Gofer` (9P/LISAFS) proxy—insulating multi-tenant clouds from monolithic host-kernel bugs in an architectural parallel to Fuchsia `Starnix`.
- **Google Android `GKI`, Safe Coding & `syzkaller` (`lin_google_android_gki_safe_coding`):** Android Generic Kernel Image (`GKI`) decouples a hardened Google-maintained core kernel (mandating Clang `KCFI`, `SHADOW_CALL_STACK`, `PAC`/`BTI`, `FORTIFY_SOURCE`, `INIT_ON_ALLOC`, and opt-in ARM64 `MTE`) from vendor SoC modules via a stable KMI. Paired with continuous coverage-guided `syzkaller` fuzzing, vendor/GPU ioctl surface reduction, and the **Safe Coding** policy shifting new code to memory-safe languages (including mainline Rust Binder in `6.18`), Google's September 2024 analysis documented Android's memory-safety vulnerability share falling from **76% down to 24%** over six years.

---

## 8. Primary Source Index

All technical claims, release versions, Kconfig symbols, Clean-Room Specifications, and hardware contracts trace directly to verified primary sources encoded in `data/shards/linux_kspp.json`:
- **Mainline Linux Documentation & Tree:** `docs.kernel.org/security/{self-protection,landlock,ipe,SELinux,apparmor}.html`, `docs.kernel.org/admin-guide/LSM/{index,Yama}.html`, `docs.kernel.org/userspace-api/seccomp_filter.html`, `docs.kernel.org/bpf/verifier.html`, `docs.kernel.org/dev-tools/{kasan,kfence}.html`, `docs.kernel.org/arch/{x86/pti,x86/shstk,arm64/pointer-authentication,arm64/memory-tagging-extension,arm64/gcs,riscv/zicfilp}.html`, `docs.kernel.org/admin-guide/hw-vuln/{spectre,l1tf,mds,srso,reg-file-data-sampling,indirect-target-selection}.html`, `docs.kernel.org/rust/index.html`, and Torvalds tree anchors (`mm/slub.c`, `mm/usercopy.c`, `include/linux/fortify-string.h`, `arch/x86/kernel/alternative.c`, `arch/arm64/kvm/hyp/nvhe`, `security/lockdown/lockdown.c`, `rust/kernel/lib.rs`).
- **Google Android / Cloud Hardening Primary Sources:** `source.android.com/docs/core/virtualization` (AVF/pKVM), `source.android.com/docs/core/architecture/kernel/generic-kernel-image` (GKI), `security.googleblog.com/2024/09/eliminating-memory-safety-vulnerabilities-Android.html` (Safe Coding 76% -> 24%), `google.github.io/security-research/kernelctf`, `github.com/google/security-research`, `gvisor.dev/docs/architecture_guide/platforms/`, `github.com/google/gvisor`, and `github.com/google/syzkaller`.
- **PaX / grsecurity & KSPP:** `pax.grsecurity.net/docs/{pageexec,segmexec,aslr,kernexec,uderef}.txt`, `PaXTeam-H2HC15-RAP-RIP-ROP.pdf`, `grsecurity.net/how_autoslab_changes_the_memory_unsafety_game`, `kernsec.org/wiki/index.php/Kernel_Self_Protection_Project`, `rust-for-linux.com`.
- **Peer-Reviewed Papers, Advisories & ISA Specs:** Wright et al. (USENIX Security 2002), Gruss et al. KAISER (ESSoS 2017, DOI `10.1007/978-3-319-62105-0_11`), Paul Turner Retpoline (LKML 2018), Miller et al. (USENIX Security 2025, `usenix.org/conference/usenixsecurity25/presentation/miller`), LWN Articles `944647`, `986174`, `1011585`, Intel SDM & FRED Spec (`678938`), Arm Architecture Reference Manual (`DDI 0487`), and RISC-V Ratified CFI Specification (`github.com/riscv/riscv-cfi`).
