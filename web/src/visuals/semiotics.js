// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Jacques Bertin Visual Semiotics Registry
 *
 * Strict Bertin visual-variable discipline:
 *  - Hue (categorical ONLY): OS Lineage
 *  - Shape / Silhouette (categorical ONLY): Hardware Coupling Tier
 *  - Size & Core Luminance (quantitative ONLY): Blast-Radius Reduction & Maturity Score
 */

export const OS_LINEAGES = [
  {
    id: 'ancestral_unix_hw',
    label: 'Ancestral Foundations',
    shortLabel: 'Ancestral',
    hue: 'var(--hue-ancestral)',
    softBg: 'var(--hue-ancestral-soft)',
    darkHue: '#C79E76',
    lightHue: '#785A40',
    order: 0,
    thesis: 'Hardware rings, capability machines (CAP/Multics), and flat-memory UNIX origins.',
  },
  {
    id: 'xnu_darwin',
    label: 'XNU / Darwin / Apple Silicon',
    shortLabel: 'XNU / Darwin',
    hue: 'var(--hue-xnu)',
    softBg: 'var(--hue-xnu-soft)',
    darkHue: '#E86B50',
    lightHue: '#B33A22',
    order: 1,
    thesis: 'Vertical silicon-to-OS co-design pushing the TCB below the kernel (KTRR → PPL → GL2 SPTM → MIE/Exclaves).',
  },
  {
    id: 'linux',
    label: 'Linux (PaX / KSPP / Rust)',
    shortLabel: 'Linux',
    hue: 'var(--hue-linux)',
    softBg: 'var(--hue-linux-soft)',
    darkHue: '#5BA3CC',
    lightHue: '#1B4965',
    order: 2,
    thesis: 'Horizontally federated multi-arch consensus: PaX catalyst → KSPP, LSM/BPF sandboxing, FineIBT/KCFI & Rust-for-Linux.',
  },
  {
    id: 'openbsd',
    label: 'OpenBSD',
    shortLabel: 'OpenBSD',
    hue: 'var(--hue-openbsd)',
    softBg: 'var(--hue-openbsd-soft)',
    darkHue: '#E0A63A',
    lightHue: '#99650B',
    order: 3,
    thesis: 'Radical default-on simplicity, W^X, KARL, privilege separation, pledge/unveil, mimmutable & pinsyscalls.',
  },
  {
    id: 'freebsd',
    label: 'FreeBSD',
    shortLabel: 'FreeBSD',
    hue: 'var(--hue-freebsd)',
    softBg: 'var(--hue-freebsd-soft)',
    darkHue: '#56B288',
    lightHue: '#286349',
    order: 4,
    thesis: 'Composable confinement & policy architecture: Jails, MAC Framework (adopted by XNU), and Capsicum object capabilities.',
  },
  {
    id: 'netbsd',
    label: 'NetBSD',
    shortLabel: 'NetBSD',
    hue: 'var(--hue-netbsd)',
    softBg: 'var(--hue-netbsd-soft)',
    darkHue: '#84B39D',
    lightHue: '#4C6B5C',
    order: 5,
    thesis: 'Portable mainline adoption of Veriexec cryptographic integrity and PaX MPROTECT/ASLR/Segvguard.',
  },
  {
    id: 'cheri',
    label: 'CHERI / CheriBSD / CHERIoT',
    shortLabel: 'CHERI',
    hue: 'var(--hue-cheri)',
    softBg: 'var(--hue-cheri-soft)',
    darkHue: '#9A86FA',
    lightHue: '#4A2CC4',
    order: 6,
    thesis: '128+1 / 64+1 hardware-tagged capabilities delivering deterministic spatial safety, compartmentalization & revocation.',
  },
  {
    id: 'microkernel_formal',
    label: 'Microkernels & Formal Proofs',
    shortLabel: 'seL4 / Zircon',
    hue: 'var(--hue-microkernel)',
    softBg: 'var(--hue-microkernel-soft)',
    darkHue: '#47B8BE',
    lightHue: '#0F6C72',
    order: 7,
    thesis: 'Machine-checked Isabelle/HOL proofs (seL4 / KataOS), object-capability Fuchsia/Zircon, and OpenTitan open-silicon RoT.',
  },
  {
    id: 'xous',
    label: 'Xous (Pure Rust / Baochip-1x)',
    shortLabel: 'Xous',
    hue: 'var(--hue-xous)',
    softBg: 'var(--hue-xous-soft)',
    darkHue: '#4CC9A4',
    lightHue: '#0E6F57',
    order: 8,
    thesis: 'Greenfield pure-Rust microkernel (zero seL4/C ancestry; QNX-inspired servers): Sv32 ownership-lending IPC, zero-libc std, PDDB & 22nm IRIS Baochip-1x.',
  },
  {
    id: 'windows_nt',
    label: 'Windows NT / VBS',
    shortLabel: 'Windows VBS',
    hue: 'var(--hue-windows)',
    softBg: 'var(--hue-windows-soft)',
    darkHue: '#B78FD0',
    lightHue: '#6A497A',
    order: 9,
    thesis: 'Hypervisor-isolated VTL1 Secure Kernel (VBS / HVCI / KMCI) — architectural cousin to Apple GL2 SPTM.',
  },
];

export const LINEAGE_MAP = new Map(OS_LINEAGES.map((l) => [l.id, l]));

export const HARDWARE_TIERS = [
  {
    id: 'software_only',
    label: 'Software-Only',
    shortLabel: 'SW-Only',
    symbolLabel: 'Open Circle',
    description: 'Pure compiler, kernel, or OS policy invariant requiring no dedicated security silicon.',
  },
  {
    id: 'commodity_isa',
    label: 'Commodity ISA Assist',
    shortLabel: 'Commodity ISA',
    symbolLabel: 'Chevron Triangle',
    description: 'Uses standard cross-vendor CPU features (NX/XD, SMEP/SMAP, CET/IBT, ARM PAC/BTI/MTE, PKU).',
  },
  {
    id: 'custom_silicon_tcb',
    label: 'Custom Silicon / Below-Kernel TCB',
    shortLabel: 'Below-Kernel / Si',
    symbolLabel: 'Nested Hexagon',
    description: 'Hardware-enforced privilege stratum below EL1/Ring-0 (Apple KTRR/GXF/GL2 SPTM/MIE/SEP, Hyper-V VTL1).',
  },
  {
    id: 'hardware_capability',
    label: 'CHERI 128+1 Capability HW',
    shortLabel: 'CHERI 128+1 Cap',
    symbolLabel: 'Tagged Diamond + Pip',
    description: 'Out-of-band hardware validity-tag bit & architectural bounds/permissions enforced on every pointer dereference.',
  },
  {
    id: 'formal_proof',
    label: 'Formal Proof / Verified Kernel',
    shortLabel: 'Formal Seal',
    symbolLabel: 'Square Seal',
    description: 'Machine-checked mathematical proof of functional correctness, isolation, or language-level soundness.',
  },
];

export const TIER_MAP = new Map(HARDWARE_TIERS.map((t) => [t.id, t]));

export const STACK_LAYERS = [
  {
    id: 'userspace_abi',
    index: 'L4',
    label: 'Userspace & ABI',
    shortLabel: 'Userspace / ABI',
    description: 'Process sandboxes, pure-capability ABIs (CheriABI), dynamic linkers, allocator & runtime bounds.',
  },
  {
    id: 'syscall_ipc_boundary',
    index: 'L3',
    label: 'Syscall, IPC & Policy Boundary',
    shortLabel: 'Syscall / IPC',
    description: 'System call origin pinning, Mach IPC guards, LSM/MAC hooks, seccomp, pledge/unveil, Capsicum.',
  },
  {
    id: 'kernel_core_mm',
    index: 'L2',
    label: 'Kernel Core, Allocator & MM',
    shortLabel: 'Kernel Core / MM',
    description: 'Heap type isolation (kalloc_type/SLAB_BUCKETS), CFI/KCFI/FineIBT, KASLR, KARL, Rust memory safety.',
  },
  {
    id: 'el3_gl2_hypervisor',
    index: 'L1',
    label: 'EL3 / GL2 / Hypervisor TCB',
    shortLabel: 'GL2 / VTL1 / EL3',
    description: 'Below-kernel trusted computing base isolating page tables & code signing even under full kernel RW compromise.',
  },
  {
    id: 'silicon_isa',
    index: 'L0',
    label: 'Silicon & Hardware ISA',
    shortLabel: 'Silicon / ISA',
    description: 'CPU privilege rings, MMU locks (KTRR), PAC, MTE/MIE tag hardware, CHERI 128+1 tagged DRAM & capability ISA.',
  },
];

export const STACK_LAYER_MAP = new Map(STACK_LAYERS.map((s) => [s.id, s]));

export const EXPLOIT_CATEGORIES = [
  { id: 'spatial_memory', label: 'Spatial Memory (OOB)', shortLabel: 'Spatial' },
  { id: 'temporal_uaf', label: 'Temporal Memory (UAF)', shortLabel: 'Temporal' },
  { id: 'control_flow', label: 'Control-Flow & Pointers', shortLabel: 'Control Flow' },
  { id: 'kernel_immutability', label: 'Kernel Text & RO Immutability', shortLabel: 'Immutability' },
  { id: 'privilege_sandboxing', label: 'Privilege & Sandboxing', shortLabel: 'Confinement' },
  { id: 'info_leak', label: 'Information Disclosure', shortLabel: 'Info Leak' },
  { id: 'code_signing_supply_chain', label: 'Code Signing & Supply Chain', shortLabel: 'Code Signing' },
  { id: 'side_channel_speculative', label: 'Speculative & Side-Channel', shortLabel: 'Speculative' },
];

export const CATEGORY_MAP = new Map(EXPLOIT_CATEGORIES.map((c) => [c.id, c]));

export const ADOPTION_LABELS = {
  mandatory_default: 'Mandatory Default',
  default_configurable: 'Default (Configurable)',
  opt_in: 'Opt-In',
  out_of_tree: 'Out-of-Tree',
  research_production: 'Research / Production Pilot',
  historical_superseded: 'Historical / Superseded',
};

export const EDGE_RELATION_LABELS = {
  evolved_into: 'evolved into',
  replaced_by: 'replaced by',
  hardened_by: 'hardened by',
  forked_from: 'forked from',
  hardware_enabled_by: 'hardware-enabled by',
};

export const CROSS_LINK_LABELS = {
  inspired: 'inspired',
  ported_from: 'ported from',
  architectural_parallel: 'architectural parallel',
  competitive_response: 'competitive response',
  contrasts_with: 'contrasts with',
};

export const Z3_STATUS_META = {
  UNSAT_MITIGATED: {
    cssClass: 'status-unsat',
    badge: '■ UNSAT',
    short: 'UNSAT (Mitigated)',
    color: 'var(--status-unsat)',
  },
  PROBABILISTIC_BOUNDED: {
    cssClass: 'status-prob',
    badge: '◐ PROB',
    short: 'Probabilistic',
    color: 'var(--status-prob)',
  },
  SAT_RESIDUAL_ATTACK: {
    cssClass: 'status-sat',
    badge: '▲ SAT',
    short: 'SAT (Attack Witness)',
    color: 'var(--status-sat)',
  },
};

export function getLineage(id) {
  return LINEAGE_MAP.get(id) || {
    id,
    label: id,
    shortLabel: id,
    hue: 'var(--ink-secondary)',
    softBg: 'var(--paper-band)',
    order: 99,
    thesis: '',
  };
}

export function getTier(id) {
  return TIER_MAP.get(id) || HARDWARE_TIERS[0];
}

export function getCategoryLabel(id) {
  return CATEGORY_MAP.get(id)?.label || id;
}

export function getCategoryShort(id) {
  return CATEGORY_MAP.get(id)?.shortLabel || id;
}

/**
 * Bertin Quantitative Size & Fill Luminance from blast_radius_reduction & maturity_score.
 */
export function glyphMetrics(node) {
  const blast = Math.max(1, Math.min(5, Number(node?.blast_radius_reduction || 3)));
  const maturity = Math.max(1, Math.min(5, Number(node?.maturity_score || 3)));
  const radius = 6.2 + (blast - 1) * 1.05; // 6.2px .. 10.4px
  const coreAlpha = 0.12 + (maturity - 1) * 0.19; // 0.12 .. 0.88
  return { radius, coreAlpha, blast, maturity };
}

/**
 * Renders the canonical Jacques Bertin Hardware Coupling Tier SVG silhouette
 * centered at (cx, cy) with radius r, colored strictly by OS Lineage hue.
 */
export function renderTierGlyphSvg(tierId, {
  cx = 0,
  cy = 0,
  r = 7.5,
  hue = 'var(--ink-primary)',
  surface = 'var(--paper-surface)',
  coreAlpha = 0.25,
  isLeaf = false,
  isSelected = false,
} = {}) {
  const strokeW = isSelected ? 2.1 : 1.45;
  const alphaStr = Number(coreAlpha).toFixed(2);
  const parts = [];

  // Optional 2026 Leaf subtle museum terminal halo
  if (isLeaf) {
    parts.push(
      `<circle class="node-halo" cx="${cx}" cy="${cy}" r="${(r + 3.6).toFixed(2)}" fill="none" stroke="${hue}" stroke-width="0.9" stroke-dasharray="2.2 1.8" stroke-opacity="0.72" />`
    );
  }

  switch (tierId) {
    case 'software_only': {
      // Open Circle
      parts.push(
        `<circle cx="${cx}" cy="${cy}" r="${r.toFixed(2)}" fill="${surface}" stroke="${hue}" stroke-width="${strokeW}" />`,
        `<circle cx="${cx}" cy="${cy}" r="${(r * 0.56).toFixed(2)}" fill="${hue}" fill-opacity="${alphaStr}" stroke="none" />`
      );
      break;
    }
    case 'commodity_isa': {
      // Upward Architectural Chevron / Triangle
      const h = r * 1.15;
      const w = r * 1.18;
      const pts = [
        `${cx},${(cy - h).toFixed(2)}`,
        `${(cx + w).toFixed(2)},${(cy + h * 0.78).toFixed(2)}`,
        `${(cx - w).toFixed(2)},${(cy + h * 0.78).toFixed(2)}`,
      ].join(' ');
      parts.push(
        `<polygon points="${pts}" fill="${surface}" stroke="${hue}" stroke-width="${strokeW}" stroke-linejoin="miter" />`,
        `<polygon points="${cx},${(cy - h * 0.5).toFixed(2)} ${(cx + w * 0.58).toFixed(2)},${(cy + h * 0.52).toFixed(2)} ${(cx - w * 0.58).toFixed(2)},${(cy + h * 0.52).toFixed(2)}" fill="${hue}" fill-opacity="${alphaStr}" />`
      );
      break;
    }
    case 'custom_silicon_tcb': {
      // Nested Double Hexagon (Below-Kernel TCB / Custom Silicon)
      const outer = hexPoints(cx, cy, r * 1.12);
      const inner = hexPoints(cx, cy, r * 0.62);
      parts.push(
        `<polygon points="${outer}" fill="${surface}" stroke="${hue}" stroke-width="${strokeW}" />`,
        `<polygon points="${inner}" fill="${hue}" fill-opacity="${alphaStr}" stroke="${hue}" stroke-width="0.95" />`
      );
      break;
    }
    case 'hardware_capability': {
      // Unmistakable CHERI 128+1 Double-Bordered Tagged Diamond + Detached Out-of-Band Validity-Tag Pip
      const o = r * 1.2;
      const i = r * 0.72;
      const outer = `${cx},${(cy - o).toFixed(2)} ${(cx + o).toFixed(2)},${cy} ${cx},${(cy + o).toFixed(2)} ${(cx - o).toFixed(2)},${cy}`;
      const inner = `${cx},${(cy - i).toFixed(2)} ${(cx + i).toFixed(2)},${cy} ${cx},${(cy + i).toFixed(2)} ${(cx - i).toFixed(2)},${cy}`;
      const pipSize = Math.max(2.7, r * 0.36);
      const pipX = (cx + o * 0.66).toFixed(2);
      const pipY = (cy - o * 0.96).toFixed(2);
      parts.push(
        `<polygon points="${outer}" fill="${surface}" stroke="${hue}" stroke-width="${strokeW}" />`,
        `<polygon points="${inner}" fill="${hue}" fill-opacity="${alphaStr}" stroke="${hue}" stroke-width="0.95" />`,
        `<rect x="${pipX}" y="${pipY}" width="${pipSize.toFixed(2)}" height="${pipSize.toFixed(2)}" fill="${hue}" stroke="${surface}" stroke-width="0.7" />`
      );
      break;
    }
    case 'formal_proof': {
      // Square Archival Seal
      const s = r * 1.85;
      const half = s / 2;
      const innerS = s * 0.58;
      const innerHalf = innerS / 2;
      parts.push(
        `<rect x="${(cx - half).toFixed(2)}" y="${(cy - half).toFixed(2)}" width="${s.toFixed(2)}" height="${s.toFixed(2)}" fill="${surface}" stroke="${hue}" stroke-width="${strokeW}" />`,
        `<rect x="${(cx - innerHalf).toFixed(2)}" y="${(cy - innerHalf).toFixed(2)}" width="${innerS.toFixed(2)}" height="${innerS.toFixed(2)}" fill="${hue}" fill-opacity="${alphaStr}" stroke="${hue}" stroke-width="0.85" />`
      );
      break;
    }
    default: {
      parts.push(
        `<circle cx="${cx}" cy="${cy}" r="${r.toFixed(2)}" fill="${hue}" fill-opacity="${alphaStr}" stroke="${hue}" stroke-width="${strokeW}" />`
      );
    }
  }

  return parts.join('');
}

/**
 * Standalone inline SVG badge for HTML headers, legend pills, cards & tables.
 */
export function renderTierBadgeSvg(tierId, {
  size = 16,
  hue = 'var(--ink-primary)',
  surface = 'var(--paper-surface)',
  coreAlpha = 0.25,
} = {}) {
  const half = size / 2;
  const r = size * 0.32;
  return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" aria-hidden="true">${renderTierGlyphSvg(tierId, { cx: half, cy: half, r, hue, surface, coreAlpha })}</svg>`;
}

function hexPoints(cx, cy, r) {
  const pts = [];
  for (let k = 0; k < 6; k += 1) {
    const a = (Math.PI / 180) * (60 * k - 30);
    pts.push(`${(cx + r * Math.cos(a)).toFixed(2)},${(cy + r * Math.sin(a)).toFixed(2)}`);
  }
  return pts.join(' ');
}

export function hexToRgba(hex, alpha) {
  const clean = String(hex || '#141412').replace('#', '');
  if (clean.length !== 6) return `rgba(20, 20, 18, ${alpha})`;
  const r = parseInt(clean.slice(0, 2), 16);
  const g = parseInt(clean.slice(2, 4), 16);
  const b = parseInt(clean.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha.toFixed(2)})`;
}
