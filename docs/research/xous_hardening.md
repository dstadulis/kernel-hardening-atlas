<!-- SPDX-License-Identifier: Apache-2.0 -->
# Xous Pure-Rust Microkernel & Inspectable Silicon Lineage (2020–2026)

> Clean-Room Dossier for `data/shards/xous_microkernel.json` (`os_lineage: "xous"`, 5 nodes, 5 current 2026 leaves, 5/5 full Clean-Room Specifications, 2 hardware primitives, 4 acyclic DAG edges, 7 cross-lineage links, 11 verified claims, 13 primary sources).

---

## 1. Architectural Thesis — Rust Ownership Mapped onto Sv32 Virtual Memory & Inspectable Silicon

Among modern operating systems, **Xous** (`betrusted-io/xous-core`, initiated by Sean "xobs" Cross and Andrew "bunnie" Huang for the Betrusted / Precursor project and carried forward onto Baochip-1x 22nm silicon) occupies a structurally unique point in the kernel hardening design space. Whereas **XNU/Darwin** pushes a proprietary security monitor below a monolithic C kernel (`GL2 SPTM`/`TXM`), **Linux** hardens a massive multi-vendor C core incrementally with `KSPP` and opt-in `Rust-for-Linux` drivers, **seL4 / KataOS** pairs a formally verified C microkernel with Rust userspace, and **CHERI / CHERIoT** modifies the CPU ISA to tag every pointer in hardware, **Xous explores a fifth path**:

1. **Pure-Rust Microkernel + Zero-`libc` Userspace:** Both the supervisor-mode microkernel (`kernel/`) and every system server and application (`services/`, upstream Rust `std` target `riscv32imac-unknown-xous-elf`) are written in Rust with zero C runtime (`libc`) and zero dynamic kernel heap allocation for page ownership.
2. **MMU-Enforced Ownership-Lending IPC (`Sv32`):** Xous lifts Rust's **aliasing-XOR-mutability** ownership discipline across hardware address spaces. On `Move`, `Borrow`, and `MutableBorrow` IPC calls, the kernel atomically clears the `VALID` bit (`0x001`) and sets the RISC-V Sv32 software-reserved `S` bit (`0x100`, `RSW[0]`) in the lender's page-table entry (PTE), flushes the TLB (`sfence.vma`), and maps the physical frame into the borrower—enforcing exclusive memory access and monotonic write permissions without double-fetch TOCTOU races or payload copying.
3. **Cryptographic `SID` Discovery & Boot-Sealed Quotas (`xous-names`):** Processes carry zero ambient POSIX authority. Servers register under 128-bit TRNG-generated `SID`s (`[u32; 4]`), clients receive per-process `CID`s (`u32`), and `xous-names` enforces per-server `max_conns` connection caps plus an irreversible `Opcode::TrustedInitDone` transition so trusted boot services seal their IPC slots before untrusted applications launch.
4. **End-to-End Cryptographic Boot & Plausibly Deniable Storage (`secboot.rs` + `PDDB`):** The stage-1/2 loader verifies Ed25519ph (`Sha512`) kernel signatures, triggers hardware key-ROM lockout on failure, drives a hardware `DEVBOOT` LCD indicator for developer keys, and underpins the userspace Plausibly Deniable Database (`PDDB`) using AES-GCM-SIV multi-overlay **Bases** indistinguishable from free-space randomness when locked.
5. **Trustable, Inspectable Silicon (`Precursor` FPGA → `Baochip-1x` 22nm ASIC):** Rather than accepting opaque black-box silicon (such as proprietary enclaves or closed hypervisors), Xous targets hardware designed for owner verification—first on a user-synthesizable Xilinx XC7S50 FPGA (`Precursor`), and in 2025–2026 on **Baochip-1x** (`TSMC 22ULL`), a dedicated-mask RV32IMAC Sv32 SoC with quad 700 MHz PicoRV32 `BIO` I/O coprocessors, 2 MiB ECC SRAM, 4 MiB on-die RRAM, active tamper mesh, glitch sensors, and a polished WLCSP backside engineered for non-destructive **IRIS** (InfraRed, In-Situ) optical silicon verification.

### 1.1 Source-Code Lineage & Ontological Provenance Interrogation (Greenfield vs. `seL4` / `Zircon`)

A strict source-provenance audit establishes why Xous is modeled as its own first-class **`os_lineage: "xous"`** rather than grouped under `microkernel_formal` alongside `seL4`:

- **100% Greenfield Pure-Rust Origin (`betrusted-io/xous-core`, 2020):** Xous was written from scratch in pure Rust by Sean "xobs" Cross and Andrew "bunnie" Huang. It shares **zero source code, zero syscall ABI, zero CSpace/capability-list data structures, and zero proof infrastructure** with `seL4` (`L3` → `L4` → `NICTA L4-embedded` → `seL4`, C99), `Fuchsia/Zircon` (C++ descended from Travis Geiselbrecht's `LK`), CMU `Mach`, `BSD`, or `Linux`.
- **Conceptual Inspiration (QNX Message-Passing + Rust Ownership):** Architecturally, Xous's authors explicitly cite **QNX-style** single-purpose userspace servers communicating via explicit message opcodes—paired with Rust's affine ownership discipline enforced across Sv32 page tables—rather than `seL4`'s CSpace / Untyped Memory / `CAmkES` static allocation model. Betrusted rejected adopting `seL4` or Linux to preserve a tiny, line-by-line human-auditable pure-Rust SBOM with native Rust `std` ergonomics tailored to custom open-RTL VexRiscv hardware.
- **No Conflation with Upstream Kernel Formal Verification:** Unlike `seL4` (whose C99 implementation and binary carry machine-checked Isabelle/HOL refinement proofs), upstream `betrusted-io/xous-core` does **not** ship a formal binary correctness proof. Accordingly, no Xous node in this Atlas uses `hardware_coupling_tier: "formal_proof"`; our Lean 4, OCaml LCF HOL, Z3, and TLA+ proofs verify **architectural protocol models** of Xous Sv32 lending, `xous-names` quotas, and **corpus greenfield lineage disjointness** (`live_corpus_xous_greenfield_disjoint`, `greenfield_lineage_disjointness`, and Z3 `xous_greenfield_provenance` proving zero directed evolutionary paths from `seL4`/`microkernel_formal` or any non-`xous` lineage into any `xous` node).

---

## 2. Hardware Substrate Evolution: Precursor FPGA → Baochip-1x 22nm ASIC

| Dimension | Betrusted Precursor FPGA (`hw_precursor_vexriscv_fpga`, 2020) | Baochip-1x SoC (`hw_baochip_1x_soc`, 2025–2026) |
| :--- | :--- | :--- |
| **Silicon Process & Package** | Xilinx XC7S50-L1CSGA324I FPGA (commodity reconfigurable fabric; user-synthesizable LiteX bitstream) | TSMC 22nm (`22ULL`) dedicated-mask ASIC in WLCSP with polished silicon backside for **IRIS** optical inspection |
| **Primary CPU & MMU** | 100 MHz VexRiscv (`RV32IMAC`) softcore with **Sv32** two-level 4 KiB MMU (`satp`, 9-bit ASID, `sfence.vma`) | 350 MHz VexRiscv (`RV32IMAC`) hard macro with **Sv32** MMU (`satp` mode 1, 9-bit ASID, `sfence.vma`) |
| **I/O Isolation Engine** | FPGA soft peripherals + isolated embedded controller (EC) over SPI | Quad-core **700 MHz PicoRV32 `BIO`** programmable I/O engine decoupling bit-banged/serial I/O from main OS |
| **Memory & Storage** | 16 MiB external SRAM + 128 MiB external SPINOR flash (encrypted swap & PDDB) | **2 MiB on-die ECC SRAM** + **4 MiB on-die RRAM** (XIP code + non-volatile storage, zero external SPI snooping) |
| **Root of Trust & Entropy** | Dual avalanche-noise + ring-oscillator TRNG, FPGA BBRAM/eFuse AES-256 bitstream key, hardware Key ROM, `DEVBOOT` LCD pin | Integrated SCE crypto accelerators (AES/SHA/ECC/RSA), hardware TRNG, protected key slots, monotonic counters, active metal shield mesh, voltage/clock glitch sensors |
| **Verification Guarantee** | Inspectable open-source RTL (`betrusted-io/betrusted-soc`) compiled locally from source into FPGA bitstream | Open RTL (`baochip/baochip-1x`) + physical backside **IRIS** infrared microscopy comparing die transistor layout against GDSII/RTL |

---

## 3. Clean-Room Specification Summary of the 5 Xous 2026 Leaves

| Node ID | Year | Stack Layer | Hardware Coupling Tier | Core Enforcement Invariant | Formal Verification Engines |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `xous_sv32_lending_ipc` | 2020 | `kernel_core_mm` | `commodity_isa` | Sv32 PTE `S` bit (`0x100`) + `VALID` (`0x001`) clearing + `sfence.vma` enforces exclusive lender/borrower page access, no double-lending, and monotonic write permissions; static `MEMORY_ALLOCATIONS: [Option<PID>]` page table | Lean 4 (`Xous_IPC`), OCaml HOL (`xous_exclusive_lending_safety`), Z3 (`xous_sv32_lending.smt2`), TLA+ (`Xous_Sv32_IPC`) |
| `xous_pure_rust_std` | 2021 | `userspace_abi` | `software_only` | Upstream Rust `std` PAL (`riscv32imac-unknown-xous-elf`, `library/std/src/sys/pal/xous/`) eliminates C/POSIX `libc` from the OS TCB and maps thread/sync/alloc directly onto Xous IPC & `MapMemory` syscalls | Lean 4 (`rust_ownership_disjoint_aliasing_safety`), Z3 Matrix (`xous_2026`) |
| `xous_sid_names_confinement` | 2021 | `syscall_ipc_boundary` | `software_only` | 128-bit TRNG `SID`s (`[u32; 4]`) paired with per-process `CID` tables and `xous-names` `CheckedHashMap` `max_conns` + `TrustedInitDone` sealing prevent unauthorized post-boot service binding | Lean 4 (`xous_names_quota_enforced`), Z3 (`xous_sv32_lending.smt2`), TLA+ (`Xous_Sv32_IPC`) |
| `xous_secboot_pddb` | 2021 | `userspace_abi` | `custom_silicon_tcb` | Loader `secboot.rs` verifies Ed25519ph (`Sha512`) kernel signatures with key-ROM lockout + hardware `DEVBOOT` indicator; `PDDB` isolates secrets in AES-GCM-SIV multi-overlay Bases indistinguishable from random free space | Z3 Matrix (`xous_2026`) |
| `xous_baochip_1x_silicon` | 2025 | `silicon_isa` | `custom_silicon_tcb` | Dedicated 22nm Sv32 SoC combines on-die ECC SRAM + RRAM, active mesh/glitch sensors, quad PicoRV32 BIO I/O isolation, and WLCSP backside IRIS physical inspectability | Z3 Matrix (`xous_2026`) |

---

## 4. Bit-Level Mechanics of Xous Sv32 Ownership-Lending IPC

In `betrusted-io/xous-core` (`kernel/src/arch/riscv/mem.rs` and `kernel/src/mem.rs`), every process holds a RISC-V Sv32 root page table referenced by `MemoryMapping { satp: usize }`:

- **`satp` bit layout (RV32 Sv32):** `mode = satp >> 31` (`1` = Sv32), 9-bit `ASID = (satp >> 22) & 0x1FF` (process ID), 22-bit `PPN = satp & 0x3FFFFF`.
- **Sv32 PTE flags (`MMUFlags`):**
  - `VALID` (`0x001`), `R` (`0x002`), `W` (`0x004`), `X` (`0x008`), `USER` (`0x010`), `GLOBAL` (`0x020`), `A` (`0x040`), `D` (`0x080`).
  - **`S` (`0x100`, RISC-V RSW bit 8 = Shared/Lent):** Marks a page currently lent out via `Borrow` or `MutableBorrow` so the original owner retains reclaiming authority once returned while losing active MMU access.
  - **`P` (`0x200`, RISC-V RSW bit 9 = swaP):** Marks pages swapped to encrypted external storage when the `swap` feature is enabled.

### State Transitions (`lend_page_inner`, `return_page_inner`, `move_page_inner`)

1. **`lend_page_inner` (`Borrow` / `MutableBorrow`):**
   - Verifies lender's leaf PTE has `VALID` set **and** `S` clear; otherwise returns `Error::ShareViolation` (deterministically preventing double-lending or lending an unmapped page).
   - Writes `(current_entry & !VALID) | S` to the lender's PTE and executes `flush_mmu()` (`sfence.vma`). Even for read-only `Borrow`, Xous unmaps the lender's PTE during the borrow window so the lender cannot mutate or race the page while the server parses it.
   - Switches to `dest_space` and installs a borrower PTE pointing to the identical physical page frame with `R | W` **only if** both `mutable == true` and `(lender_entry & W) != 0` (monotonic write permission—lending a read-only page as `MutableBorrow` silently clamps to read-only), plus `VALID | USER | A | D` (never `X`).
2. **`return_page_inner` (`ReturnMemory`):**
   - Verifies borrower's PTE has `VALID` set (else `Error::ShareViolation`), writes `0` (unmapped), and executes `flush_mmu()` (`sfence.vma`).
   - Switches back to `dest_space` (the original lender), asserts the `S` bit is set on the lender's saved PTE, clears `S`, restores `VALID`, and flushes the TLB.
3. **`move_page_inner` (`Move`):**
   - Verifies `VALID`, zeroes the sender's PTE, calls `flush_mmu()`, updates the static `MEMORY_ALLOCATIONS[ppn]` owner PID array (`kernel/src/mem.rs`), and maps the frame permanently into `dest_space`.

**Security Consequence:** Cross-process IPC achieves zero-copy page granularity while eliminating the classic POSIX/Mach/Linux **TOCTOU double-fetch** vulnerability (where a malicious client mutates a shared buffer mid-validation by a privileged server), without requiring pointer-tagged capability silicon.

---

## 5. `xous-names` Service Confinement, `secboot.rs`, and `PDDB`

### 5.1 Cryptographic `SID`s and Boot-Sealed `max_conns` Quotas (`services/xous-names/src/main.rs`)

- **No Ambient Namespaces:** Xous has no global POSIX filesystem root, no `setuid`, no `ptrace` of arbitrary PIDs, and no integer-enumerable global IPC ports.
- **`SID` vs `CID` Split:** `SysCall::CreateServer` (or `CreateServerWithAddress`) registers a server under a 128-bit `SID` (`[u32; 4]`) seeded from the hardware TRNG. Clients obtain a per-process `CID` (`u32`) via `SysCall::Connect(SID)`.
- **Boot-Time Quota Locking:** `xous-names` mediates human-readable string lookups (`XousServerName` inside `CheckedHashMap { map: HashMap<XousServerName, Connection> }`). Each registered server declares an optional `max_conns: Option<u32>`. Once `current_conns` reaches `max_conns` (for instance, `max_conns = Some(1)` for an exclusive crypto or key-manager interface), `xous-names` rejects all subsequent connection requests. When trusted boot completes, `Opcode::TrustedInitDone` seals privileged registration paths before untrusted applications execute.

### 5.2 Verified Boot (`loader/src/secboot.rs`) & Plausibly Deniable Storage (`services/pddb/`)

- **`loader/src/secboot.rs`:** Parses `SignatureInFlash { version: u32, signed_len: u32, signature: [u8; 64] }` and verifies `xous.img` using pre-hashed **Ed25519ph** (`ed25519_dalek_loader` + `Sha512`) against compiled-in/key-ROM public keys. On signature failure, `die()` locks out the hardware Key ROM and halts; when booted with developer keys, the loader asserts hardware `utra::memlcd::DEVBOOT_DEVBOOT` to render a tamper-evident indicator bar directly on the LCD.
- **`PDDB` (`services/pddb/src/backend/`):** Organizes persistent key-value dictionaries into independent encrypted **Bases** (`basis.rs`, `key.rs`, `pagetable.rs`). Each Basis is encrypted with **AES-256-GCM-SIV** (`Aes256GcmSiv`, nonce-misuse resistant and `IND$-CPA` indistinguishable from random noise) with separated page-table keys and TRNG-filled free space (`trngpool.rs`), allowing coerced users to unlock decoy Bases without revealing whether additional hidden Bases exist.

---

## 6. Cross-Lineage Architectural Divergence Matrix (2026)

| Axis | Xous (`Precursor` / `Baochip-1x`) | CHERIoT RTOS (`RV32E` 64+1) | seL4 / KataOS (`Microkit`) | Fuchsia / Zircon | Apple XNU (`SPTM` / `MIE`) | Linux (`KSPP` / `Rust`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Kernel Language & Memory Safety** | **Pure Rust** microkernel + zero-`libc` Rust `std` userspace | C/C++ protected by **64+1 hardware capabilities** | Formally verified C (~10k LOC) + Rust userspace (`KataOS`) | C++ microkernel + Rust platform services | Monolithic C + `kalloc_type` + `MIE` (probabilistic) | Monolithic C + opt-in `Rust-for-Linux` drivers |
| **Hardware Isolation Mechanism** | Standard **RV32 Sv32** 4 KiB MMU (`satp` + `RSW` `S` bit + `sfence.vma`) | Custom **64+1 tagged capability ISA** + inline SRAM load filter (MMU-less) | Commodity ARM64/RISC-V/x86 MMU + Isabelle/HOL CSpace | Commodity ARM64/x86/RISC-V MMU + kernel `zx_handle_t` | Custom **GL2 `SPTM`/`TXM`** + `PAC` + `EMTE` | Commodity SMEP/SMAP/CET/BTI/MTE (opt-in `pKVM`) |
| **Cross-Domain IPC / Switching** | Zero-copy 4 KiB page lending (`Move`/`Borrow`/`MutableBorrow`) with exclusive unmapping | ~Dozen-cycle intra-address-space switcher (`entry.S`) on single SRAM | Fast synchronous IPC + static `Microkit` Channels / Shared Regions | Typed `FIDL` over kernel `zx_channel` handles + CFv2 `.cml` | Mach IPC + `Exclaves` hardware compartments | Syscalls / `io_uring` / Binder (Rust Binder on Android) |
| **Capability Forgery / Revocation** | 128-bit TRNG `SID`s (probabilistic secrecy if leaked) + `xous-names` `max_conns` caps | Unforgeable 1-bit out-of-band hardware tag + shadow-bit load-filter revoker | Unforgeable kernel CNode slots with explicit CDT revocation tree | Unforgeable per-process kernel handle table (`zx_rights_t`) | Kernel-mediated Mach port rights + GL2 `zalloc_ro` | File descriptors / LSM labels (ambient POSIX default) |
| **Silicon Trust & Inspectability** | **User-synthesizable FPGA (`Precursor`) → 22nm IRIS optical inspection (`Baochip-1x`)** | Open RTL (`CHERIoT-Ibex`, Sonata FPGA, OpenTitan Earl Grey 2) | Targets commodity CPUs or OpenTitan RoT (`Project Sparrow`) | Commodity consumer/mobile SoCs | Closed proprietary Apple Silicon (`SEP`/`SPTM`) | Multi-vendor commodity x86/ARM64/RISC-V + OCP Caliptra |

---

## 7. Honest Architectural Limits & Residual Attack Surface

A rigorous Clean-Room assessment documents where Xous's design boundaries stop:

1. **4 KiB Page Granularity & TLB Flush Overhead:** Unlike CHERIoT's byte-granularity 64+1 hardware capabilities and ~dozen-cycle switcher, Xous IPC memory lending operates strictly on 4 KiB Sv32 pages and executes `sfence.vma` on every lend/return/move—imposing higher cross-process IPC latency and requiring 4 KiB alignment for zero-copy buffers.
2. **Cryptographic `SID` Secrecy vs. Unforgeable Kernel Handles:** Because a Xous `SID` is a 128-bit value (`[u32; 4]`) rather than an unforgeable kernel-mediated CNode/handle (as in seL4 or Zircon) or hardware-tagged pointer (as in CHERI), any bug that leaks a server's `SID` allows an untrusted process to call `SysCall::Connect(sid)` *unless* the server has exhausted/capped its `max_conns` quota via `xous-names` or explicitly verifies caller identity. (Modeled explicitly as SAT vs. UNSAT queries in `formal/z3/xous_sv32_lending.smt2`.)
3. **`unsafe` Rust Kernel Assembly & MMU Core:** While Xous eliminates C/C++ across the entire OS, its low-level trap handlers (`kernel/src/arch/riscv/asm.S`), raw PTE writes (`kernel/src/arch/riscv/mem.rs`), and `unsafe` hardware peripheral access remain inside the Trusted Computing Base without seL4's end-to-end Isabelle/HOL binary functional-correctness proof.
4. **32-Bit RV32 Address Space & Embedded Scale:** Targeting RV32IMAC + Sv32 (4 GiB virtual / 34-bit physical space, 2 MiB SRAM on Baochip-1x) makes Xous ideal for personal cryptographic computers, hardware wallets, and high-assurance edge controllers rather than multi-terabyte cloud hyperscalers.
5. **No Below-Kernel Hypervisor (GL2/VTL1) Layer:** Xous runs its microkernel directly in RISC-V Supervisor (`S`) mode atop minimal Machine (`M`) mode/loader firmware; a memory-corruption bug inside `unsafe` kernel PTE code could still modify page tables (unlike Apple GL2 `SPTM` or CHERI hardware bounds), which Xous mitigates instead by shrinking the `S`-mode kernel to a minimal pure-Rust microkernel and isolating drivers in userspace.

---

## 8. Primary Sources & Verification Anchors

- **Xous Core Repository (`betrusted-io/xous-core`)**:
  - `kernel/src/arch/riscv/mem.rs` — `MemoryMapping` (`satp`), `MMUFlags` (`VALID`, `R`, `W`, `X`, `USER`, `S = 0x100`, `P = 0x200`), `lend_page_inner`, `return_page_inner`, `move_page_inner`, `flush_mmu`.
  - `kernel/src/mem.rs` — `MemoryManager`, static `MEMORY_ALLOCATIONS: &mut [Option<PID>]` frame ownership tracker.
  - `xous-rs/src/syscall.rs` — `SysCall` enum (`MapMemory`, `UnmapMemory`, `UpdateMemoryFlags`, `SendMessage`, `ReturnMemory`, `CreateServer`, `Connect`).
  - `services/xous-names/src/main.rs` — `CheckedHashMap`, `Connection { sid, max_conns, current_conns, token }`, `Opcode::TrustedInitDone`.
  - `loader/src/secboot.rs` — `SignatureInFlash`, Ed25519ph (`ed25519_dalek_loader` + `Sha512`) verification, `die()` key-ROM lockout, `DEVBOOT` LCD indicator.
  - `services/pddb/src/backend.rs`, `basis.rs`, `key.rs`, `pagetable.rs` — PDDB multi-overlay Bases and `Aes256GcmSiv` authenticated encryption.
- **Xous Architecture Book (`betrusted-io/xous-book`)**: `https://betrusted.io/xous-book/` & `https://github.com/betrusted-io/xous-book` — memory lending, process isolation, IPC, and security model.
- **Upstream Rust `std` PAL (`rust-lang/rust`)**: `library/std/src/sys/pal/xous/` (`https://github.com/rust-lang/rust/tree/master/library/std/src/sys/pal/xous`) and *The rustc book* (`https://doc.rust-lang.org/rustc/platform-support/riscv32imac-unknown-xous-elf.html`).
- **Precursor Hardware SoC (`betrusted-io/betrusted-soc`)**: `https://github.com/betrusted-io/betrusted-soc` — Xilinx XC7S50 LiteX SoC, VexRiscv RV32IMAC Sv32 configuration, dual TRNG, key ROM, and `memlcd` `DEVBOOT`.
- **Baochip-1x 22nm Silicon (`baochip/baochip-1x`)**: `https://github.com/baochip/baochip-1x` — TSMC 22ULL SoC RTL, 350 MHz VexRiscv Sv32, quad 700 MHz PicoRV32 BIO I/O engine, 2 MiB ECC SRAM, 4 MiB RRAM, tamper mesh, and WLCSP IRIS optical inspection compatibility.
- **RISC-V Privileged Architecture Specification**: Volume II (`https://github.com/riscv/riscv-isa-manual`), Sv32 Page-Based 32-bit Virtual-Memory System (`satp`, PTE `V/R/W/X/U/G/A/D/RSW[9:8]`, `sfence.vma`).
