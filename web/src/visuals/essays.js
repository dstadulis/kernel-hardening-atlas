// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Marie Neurath Curatorial Exhibition Essays
 *
 * Marie Neurath's "Transformer" principle:
 *  Distill complex multi-decade systems architecture into lucid guided narratives
 *  that actively illuminate nodes, evolutionary trunks, and cross-links on the live
 *  canvas using the exact same Bertin + ISOTYPE visual grammar.
 */

export const EXHIBITION_ESSAYS = [
  {
    id: 'great_divergence',
    kicker: 'Essay I · Macro Architecture',
    title: 'The Great Divergence: Vertical Silicon vs. Horizontal Consensus',
    recommendedView: 'time',
    showCrossLinks: true,
    thesis:
      'Why XNU/Darwin, Linux, OpenBSD, and CHERI solved the same C-kernel memory corruption crisis through four incompatible structural philosophies.',
    body:
      'Between 2015 and 2026, kernel security split along economic and hardware-control fault lines. Apple, owning silicon, boot ROM, compiler, and XNU simultaneously, pushed its Trusted Computing Base beneath the kernel into GL2 (SPTM/TXM), hardware memory tagging (MIE), and compile-time type-isolated heaps (kalloc_type). Linux, maintaining ABI compatibility across dozens of silicon vendors and thousands of out-of-tree drivers, hardened from within via KSPP, FineIBT/KCFI, SLAB_BUCKETS, LSM/Landlock, and incremental memory safety through Rust-for-Linux. OpenBSD rejected complexity altogether via default-on W^X, KARL, pledge/unveil, and pinsyscalls—while CHERI questioned the flat 64-bit pointer model itself. Most recently, open-silicon Roots of Trust—lowRISC OpenTitan (Earl Grey / Earl Grey 2) and OCP Caliptra—attempt to neutralize Apple’s proprietary vertical-silicon moat (SEP/SPTM) by delivering transparent, formally auditable RoT hardware for Linux, cloud hyperscalers, seL4/KataOS, and CHERIoT.',
    matchers: [
      /sptm|ktrr|kalloc_type|mie|emte|exclave|sep_dart/,
      /kspp|rust|slab_buckets|slab_virtual|pkvm|gvisor|fineibt|kcfi|pax/,
      /pledge|pinsyscalls|karl|wx/,
      /cheri_isa|cheriabi|morello|cornucopia|cheriot/,
      /vbs|kdp|kcet|sel4|kataos|fuchsia|opentitan|caliptra|xous|baochip/,
    ],
    spotlightIds: [
      'xnu_sptm',
      'xnu_mie_emte',
      'lin_rust_for_linux',
      'lin_google_pkvm_avf',
      'obsd_pinsyscalls',
      'cheri_morello_silicon',
      'cf_windows_vbs_hvci',
      'cf_opentitan_open_rot',
    ],
    keyTakeaways: [
      'XNU assumes full kernel RW compromise and defends page tables & code signing from GL2.',
      'Linux defends commodity hardware via opt-in/distro KSPP flags and language-level Rust ownership.',
      'CHERI replaces probabilistic secrets (KASLR/PAC) with deterministic 128+1 hardware tags.',
      'OpenTitan & OCP Caliptra counter Apple’s proprietary vertical-silicon moat with auditable open-silicon Roots of Trust.',
    ],
  },
  {
    id: 'below_xnu',
    kicker: 'Essay II · Vertical Silicon TCB',
    title: 'Below XNU: KPP → KTRR → PPL → SPTM → Exclaves',
    recommendedView: 'location',
    showCrossLinks: true,
    thesis:
      'How Apple systematically stripped privileges away from EL1 kernel memory until even arbitrary kernel read/write cannot retype executable pages.',
    body:
      'Early iOS jailbreaks proved that software-periodic integrity checks (KPP in EL3) suffer TOCTOU races. Apple responded with immutable silicon locks (KTRR/CTRR) and custom guarded execution modes (APRR/SPRR/GXF). First came PPL (Page Protection Layer), gating page-table mutations inside a privileged EL1-adjacent domain; then came SPTM (Secure Page Table Monitor) and TXM (Trusted Execution Monitor) running in dedicated GL2 silicon privilege below XNU, coupled with Exclaves isolating high-risk audio, media, and sensor drivers into hardware-enforced compartments.',
    matchers: [
      /kpp|ktrr|ctrr|aprr|sprr|gxf|ppl|sptm|txm|exclave|conclave|zalloc_ro|kalloc_type|pac|mie/,
    ],
    keyTakeaways: [
      'Formal Lean 4 & Z3 models prove a below-kernel TCB strictly dominates in-kernel self-protection under arbitrary kernel RW.',
      'Windows VBS/HVCI (Hyper-V VTL1) is the closest architectural cousin to Apple GL2 SPTM.',
      'kalloc_type + Zone Sequestering + MIE close the remaining data-only UAF attack chains.',
    ],
  },
  {
    id: 'cheri_hardware_tag',
    kicker: 'Essay III · Capability Silicon',
    title: 'CHERI: One Hardware Validity Tag vs. Six Probabilistic Mitigations',
    recommendedView: 'time',
    showCrossLinks: true,
    thesis:
      'What CHERI demands from silicon (128+1 tagged DRAM, Concentrate bounds, pure-capability ABI) — and why one unforgeable tag eliminates entire exploit classes deterministically.',
    body:
      'Every traditional OS stacks six or more separate defenses—ASLR, stack canaries, CFI/IBT, PAC, heap freelist hardening, and bounds annotations—to probabilistically frustrate forged or out-of-bounds pointers. CHERI resurrects Dennis & Van Horn (1966) and the Cambridge CAP computer at modern silicon density: every pointer becomes a 128-bit architectural capability plus an out-of-band 1-bit hardware validity tag propagated through registers, caches, and DRAM. Any integer-to-pointer forgery or bounds widening strips the tag atomically in hardware. Paired with Cornucopia Reloaded / CheriRevoke temporal sweeps and c18n intra-address-space compartments, CHERI collapses spatial corruption, pointer forging, and ROP/JOP in a single ISA contract.',
    matchers: [
      /dennis_van_horn|cambridge_cap|cheri|morello|cornucopia|c18n|cheriot|cheriabi|opentitan/,
    ],
    spotlightIds: [
      'anc_dennis_van_horn_caps',
      'cheri_isa_concentrate',
      'cheri_cheriabi_purecap',
      'cheri_morello_silicon',
      'cheri_cornucopia_reloaded',
      'cheri_cheriot_rtos',
      'cheri_cheriot_compartments',
      'cf_opentitan_open_rot',
    ],
    keyTakeaways: [
      'Zero secret entropy required for spatial bounds or pointer provenance — immune to info-leak defeats.',
      'Spatial-only CHERI still permits temporal UAF until paired with Cornucopia / CheriRevoke sweeps (verified in Z3 & TLA+).',
      'Trade-off: requires tagged memory controllers, doubled pointer width, and purecap ABI migration (CHERIoT proves immediate viability in embedded silicon).',
    ],
  },
  {
    id: 'linux_federated_paradox',
    kicker: 'Essay IV · Horizontal Federation',
    title: 'Linux’s Federated Paradox: PaX, KSPP, Namespaces & Rust',
    recommendedView: 'category',
    showCrossLinks: true,
    thesis:
      'How an out-of-tree patchset (PaX/grsecurity) catalyzed mainline KSPP, why unprivileged namespaces amplified attack surface, and why Rust became Linux’s structural escape hatch.',
    body:
      'Linux’s hardening arc begins outside mainline: PaX coined ASLR (2001) and pioneered PAGEEXEC, KERNEXEC, UDEREF, RANDSTRUCT, and RAP. Kees Cook’s Kernel Self Protection Project (2015) systematically upstreamed hardening onto commodity x86-64 and ARM64 CPUs—CULMINATING in KCFI, FineIBT-BHI, RANDOM_KMALLOC_CACHES, SLAB_BUCKETS, and Landlock. Yet Linux faces an inherent paradox: container isolation via unprivileged user namespaces exposed vast legacy kernel subsystems (netfilter/nf_tables, io_uring) to unprivileged callers. Without vertical control over every CPU vendor, Linux turned to compile-time ownership via Rust-for-Linux to eliminate spatial/temporal memory bugs before code ever ships.',
    matchers: [
      /pax|grsec|kspp|slub|slab_buckets|slab_virtual|random_kmalloc|fineibt|kcfi|userns|namespace|landlock|seccomp|ebpf|rust|pkvm|gvisor|gki/,
    ],
    keyTakeaways: [
      'Linux balances multi-vendor performance, backward ABI stability, and distro-configurable Kconfig trade-offs.',
      'Unprivileged user namespaces simultaneously isolate containers and expose privileged kernel parsers.',
      'Rust-for-Linux targets memory safety at the language boundary rather than custom silicon.',
    ],
  },
  {
    id: 'bsd_minimalism_vs_caps',
    kicker: 'Essay V · BSD Twin Traditions',
    title: 'OpenBSD & FreeBSD: Minimalist Discipline vs. Object Capabilities',
    recommendedView: 'time',
    showCrossLinks: true,
    thesis:
      'Two distinct BSD philosophies that quietly seeded modern OS security across macOS, Linux, and CHERI.',
    body:
      'FreeBSD pioneered composable policy frameworks: Jails (2000), the TrustedBSD MAC Framework (directly adopted by Apple to build XNU Seatbelt/Sandbox!), and Capsicum (2010), which brought capability-mode file descriptor confinement to mainstream UNIX and directly incubated CHERI/CheriBSD at Cambridge. OpenBSD forged an uncompromising minimalism: W^X (2003), privilege separation, randomized relinking on every boot (KARL), pledge(2)/unveil(2) self-confinement, mimmutable(2) irreversible VMA locks, and pinsyscalls(2) binding every system call number to its exact libc instruction address.',
    matchers: [
      /obsd_|fbsd_|nbsd_|mac_framework|seatbelt|capsicum|pledge|unveil|pinsyscalls|mimmutable|karl|jails/,
    ],
    keyTakeaways: [
      'FreeBSD MACF → XNU Seatbelt is one of the highest-impact cross-OS security transfers in history.',
      'OpenBSD proves dramatic exploit-chain friction is achievable purely on commodity hardware with zero bloat.',
      'Capsicum → CheriBSD bridges software file-descriptor capabilities directly into hardware capabilities.',
    ],
  },
  {
    id: 'clean_room_protocol',
    kicker: 'Essay VI · Exhibition Methodology',
    title: 'The Clean-Room Specification Protocol & 4-Engine Formal Proof Bar',
    recommendedView: 'alphabet',
    showCrossLinks: false,
    thesis:
      'Every 2026 leaf in this atlas specifies exact algorithms, data structures, ISA contracts, source anchors, and bypass limits — verified by Lean 4, LCF HOL, Z3 SMT, and TLA+.',
    body:
      'High-level summaries can never substitute for implementable engineering specifications. This exhibition enforces a Clean-Room Specification Bar: click any node—especially any [2026 LEAF]—to open its Clean-Room Dossier containing concrete kernel data structures, hardware register contracts, upstream source-code anchors, documented bypass histories, and primary-source provenance. Open the Z3 Hardening Lab below to toggle hardware primitives live and inspect exact Z3 UNSAT proofs or SAT counterexample exploit chains.',
    matchers: [
      /sptm|kalloc_type|mie|rust|fineibt|slab_buckets|slab_virtual|pkvm|pinsyscalls|cheri_cornucopia|cheriot|sel4|kataos|vbs|kdp|fuchsia|opentitan|xous|baochip/,
    ],
    keyTakeaways: [
      'Lean 4 proves architectural invariants & live corpus DAG acyclicity with zero sorry axioms.',
      'OCaml LCF HOL kernel independently verifies core theorems & corpus integrity.',
      'Z3 SMT & TLA+ TLC verify state-machine concurrency and power the live Explorable Lab.',
    ],
  },
  {
    id: 'xous_pure_rust_silicon',
    kicker: 'Essay VII · Greenfield Rust & Inspectable Silicon',
    title: 'Xous & Baochip-1x: Greenfield Pure Rust vs. seL4, CHERIoT & Zircon',
    recommendedView: 'time',
    showCrossLinks: true,
    thesis:
      'Why Xous is an independent greenfield kernel (zero seL4/L4/LK/C code ancestry), how it maps Rust ownership onto commodity RV32 Sv32 page tables, and how Baochip-1x brings optical silicon verification to a primary OS CPU.',
    body:
      'Written from scratch in pure Rust (betrusted-io/xous-core, 2020) rather than descending from seL4/L4, LK/Zircon, Mach, or UNIX, Xous draws conceptually from QNX-style single-purpose message-passing servers while eliminating C and libc across both microkernel and upstream Rust std (riscv32imac-unknown-xous-elf). On Borrow and MutableBorrow IPC, lend_page_inner atomically clears the Sv32 VALID bit, sets RSW bit 8 (S), flushes the TLB (sfence.vma), and enforces monotonic write clamping—preventing cross-process TOCTOU double-fetch races on commodity RV32 hardware. Ambient POSIX authority disappears behind 128-bit TRNG Server IDs and xous-names max_conns / TrustedInitDone boot quotas, anchored by Ed25519ph secboot, AES-GCM-SIV plausibly deniable PDDB Bases, and Baochip-1x’s TSMC 22nm WLCSP die engineered for backside IRIS optical silicon verification.',
    matchers: [
      /xous|baochip|pddb|cheriot|kataos|cf_fuchsia_zircon|cf_opentitan_open_rot|lin_rust_for_linux|xnu_sptm/,
    ],
    spotlightIds: [
      'xous_sv32_lending_ipc',
      'xous_pure_rust_std',
      'xous_sid_names_confinement',
      'xous_secboot_pddb',
      'xous_baochip_1x_silicon',
      'cheri_cheriot_rtos',
      'cf_google_kataos',
      'cf_fuchsia_zircon',
      'cf_opentitan_open_rot',
    ],
    keyTakeaways: [
      'Machine-checked Lean 4, LCF HOL, and Z3 provenance proofs certify Xous is a strictly disjoint greenfield lineage with zero evolutionary edges from seL4/microkernel_formal or any non-Xous kernel.',
      'Sv32 PTE VALID-stripping + RSW S-bit lending enforces exclusive cross-process ownership without custom capability silicon (verified across Lean 4, HOL, Z3 & TLA+).',
      'Precursor FPGA → Baochip-1x 22nm IRIS extends OpenTitan’s open-silicon ethos to an optically inspectable primary OS chip with on-die RRAM and quad BIO cores.',
    ],
  },
];

/**
 * Resolves which nodes in the live corpus belong to a given curatorial essay.
 */
export function resolveEssayNodes(essay, graph) {
  const matched = [];
  const seen = new Set();
  for (const node of graph.nodes) {
    const hay = `${node.id} ${node.name} ${node.short_label} ${(node.scent_tags || []).join(' ')}`.toLowerCase();
    const hit = essay.matchers.some((rx) => rx.test(hay));
    if (hit && !seen.has(node.id)) {
      seen.add(node.id);
      matched.push(node);
    }
  }
  matched.sort((a, b) => a.year - b.year || a.id.localeCompare(b.id));
  return matched;
}
