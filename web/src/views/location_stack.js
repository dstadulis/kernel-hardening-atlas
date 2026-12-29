// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — LATCH 2: Location (Architectural Stack Cross-Section)
 *
 * Reveals the structural divergence across the 5 hardware-to-userspace privilege strata:
 *   L4 Userspace/ABI -> L3 Syscall/IPC -> L2 Kernel Core/MM -> L1 EL3/GL2/Hypervisor -> L0 Silicon/ISA
 */

import {
  STACK_LAYERS,
  getLineage,
  renderTierBadgeSvg,
  glyphMetrics,
} from '../visuals/semiotics.js';
import { escapeHtml, escapeAttr } from '../visuals/isotype.js';
import { isLinuxPaxNode } from '../data/graph.js';

const STACK_COLUMNS = [
  {
    id: 'xnu_darwin',
    label: 'XNU / Darwin',
    sub: 'Apple Silicon · Vertical TCB',
    hue: getLineage('xnu_darwin').hue,
    match: (n) => n.os_lineage === 'xnu_darwin',
  },
  {
    id: 'linux_mainline',
    label: 'Linux Mainline',
    sub: 'KSPP · Google · Rust',
    hue: getLineage('linux').hue,
    match: (n) => n.os_lineage === 'linux' && !isLinuxPaxNode(n),
  },
  {
    id: 'linux_pax',
    label: 'Linux PaX/grsec',
    sub: 'Out-of-Tree Catalyst',
    hue: 'var(--hue-linux-pax)',
    match: (n) => isLinuxPaxNode(n),
  },
  {
    id: 'openbsd',
    label: 'OpenBSD',
    sub: 'Minimalist Default-On',
    hue: getLineage('openbsd').hue,
    match: (n) => n.os_lineage === 'openbsd',
  },
  {
    id: 'bsd_other',
    label: 'FreeBSD & NetBSD',
    sub: 'MACF · Capsicum · Veriexec',
    hue: getLineage('freebsd').hue,
    match: (n) => n.os_lineage === 'freebsd' || n.os_lineage === 'netbsd',
  },
  {
    id: 'cheri',
    label: 'CHERI / CHERIoT',
    sub: '128+1 & 64+1 Capability HW',
    hue: getLineage('cheri').hue,
    match: (n) => n.os_lineage === 'cheri',
  },
  {
    id: 'microkernels',
    label: 'seL4 / OpenTitan / Fuchsia',
    sub: 'KataOS · Open RoT · Zircon · Roots',
    hue: getLineage('microkernel_formal').hue,
    match: (n) => n.os_lineage === 'microkernel_formal' || n.os_lineage === 'ancestral_unix_hw',
  },
  {
    id: 'xous',
    label: 'Xous (Greenfield Rust)',
    sub: 'Sv32 · Zero-libc · Baochip-1x',
    hue: getLineage('xous').hue,
    match: (n) => n.os_lineage === 'xous',
  },
  {
    id: 'windows_nt',
    label: 'Windows NT / VBS',
    sub: 'VTL1 · KDP · kCET · Rust',
    hue: getLineage('windows_nt').hue,
    match: (n) => n.os_lineage === 'windows_nt',
  },
];

export function renderLocationStackView(container, graph, state, callbacks) {
  const visibleIds = graph.filterNodes(state.filters);
  const activeNodes = graph.nodes.filter((n) => visibleIds.has(n.id));
  const essaySet = state.activeEssayNodeIds && state.activeEssayNodeIds.size > 0
    ? state.activeEssayNodeIds
    : null;

  // Compute Tufte layer distribution sparkbar for each column
  const colHeadersHtml = STACK_COLUMNS.map((col) => {
    const colNodes = activeNodes.filter(col.match);
    const belowKernelCount = colNodes.filter((n) => n.stack_layer === 'silicon_isa' || n.stack_layer === 'el3_gl2_hypervisor').length;
    const kernelCount = colNodes.filter((n) => n.stack_layer === 'kernel_core_mm').length;
    const upperCount = colNodes.filter((n) => n.stack_layer === 'syscall_ipc_boundary' || n.stack_layer === 'userspace_abi').length;
    const total = Math.max(1, colNodes.length);

    const pBelow = Math.round((belowKernelCount / total) * 100);
    const pKernel = Math.round((kernelCount / total) * 100);
    const pUpper = Math.max(0, 100 - pBelow - pKernel);

    return `
      <th>
        <div style="display:flex;align-items:center;gap:6px;">
          <span class="lineage-swatch" style="background:${col.hue}"></span>
          <span>${escapeHtml(col.label)}</span>
        </div>
        <div style="font-family:var(--font-mono);font-size:9.5px;font-weight:400;color:var(--ink-muted);margin-top:2px;">${escapeHtml(col.sub)} · ${colNodes.length}</div>
        <div class="stack-col-spark" title="Below-Kernel/Silicon ${pBelow}% · Kernel Core ${pKernel}% · Syscall/Userspace ${pUpper}%">
          <span style="width:${pBelow}%;background:${col.hue};opacity:0.95;" title="L0–L1 Silicon/GL2: ${pBelow}%"></span>
          <span style="width:${pKernel}%;background:${col.hue};opacity:0.52;" title="L2 Kernel Core: ${pKernel}%"></span>
          <span style="width:${pUpper}%;background:${col.hue};opacity:0.24;" title="L3–L4 Syscall/Userspace: ${pUpper}%"></span>
        </div>
      </th>
    `;
  }).join('');

  const rowsHtml = STACK_LAYERS.map((layer) => {
    const cellsHtml = STACK_COLUMNS.map((col) => {
      const cellNodes = activeNodes
        .filter((n) => n.stack_layer === layer.id && col.match(n))
        .sort((a, b) => (b.is_leaf ? 1 : 0) - (a.is_leaf ? 1 : 0) || b.year - a.year);

      if (cellNodes.length === 0) {
        return `<td><span class="stack-empty">—</span></td>`;
      }

      const cards = cellNodes.map((node) => {
        const lineage = getLineage(node.os_lineage);
        const hue = isLinuxPaxNode(node) ? 'var(--hue-linux-pax)' : lineage.hue;
        const m = glyphMetrics(node);
        const isSelected = state.selectedNodeId === node.id;
        const dimmed = essaySet && !essaySet.has(node.id);
        const badge = renderTierBadgeSvg(node.hardware_coupling_tier, { size: 15, hue, coreAlpha: m.coreAlpha });
        const topScent = (node.scent_tags || []).slice(0, 2).join(' · ');

        return `
          <button type="button" class="stack-node-card${isSelected ? ' is-selected' : ''}${node.is_leaf ? ' is-leaf' : ''}" data-node-id="${escapeAttr(node.id)}" style="${dimmed ? 'opacity:0.24;' : ''}${isSelected ? `border-left-color:${hue};` : ''}">
            <span style="margin-top:1px;">${badge}</span>
            <span style="min-width:0;flex:1;">
              <span class="stack-node-title">${escapeHtml(node.short_label)}${node.is_leaf ? ` <span class="mono" style="font-size:9px;color:${hue};">[LEAF]</span>` : ''}</span>
              <span class="stack-node-meta">${node.year}${topScent ? ` · ${escapeHtml(topScent)}` : ''}</span>
            </span>
          </button>
        `;
      }).join('');

      return `<td><div class="stack-node-list">${cards}</div></td>`;
    }).join('');

    return `
      <tr>
        <td class="stack-layer-cell">
          <div class="stack-layer-index">${layer.index} · STRATUM</div>
          <div class="stack-layer-name">${escapeHtml(layer.label)}</div>
          <div class="stack-layer-desc">${escapeHtml(layer.description)}</div>
        </td>
        ${cellsHtml}
      </tr>
    `;
  }).join('');

  container.innerHTML = `
    <div class="view-padded">
      <div class="view-intro-bar">
        <div>
          <h2 class="view-title">Architectural Stack Cross-Section (Userspace ABI → Bedrock Silicon)</h2>
          <p class="view-lead">
            Compare where each operating system locates its Trusted Computing Base. Notice how <strong>XNU/Darwin</strong> pushes immutability downward into <strong>L1 GL2/SPTM &amp; L0 Apple Silicon</strong>, <strong>Linux</strong> concentrates defenses in <strong>L2 Kernel Core/MM &amp; Rust</strong>, <strong>OpenBSD</strong> hardens <strong>L3 Syscall &amp; L4 ABI</strong>, and <strong>CHERI</strong> anchors security directly in <strong>L0 128+1 Capability Silicon + L4 PureCap ABI</strong>.
          </p>
        </div>
        <div class="mono" style="font-size:10.5px;color:var(--ink-muted);white-space:nowrap;">
          Sparkbar key: Solid = L0–L1 Silicon/GL2 · Mid = L2 Kernel · Soft = L3–L4 Syscall/ABI
        </div>
      </div>

      <div class="stack-table-wrap">
        <table class="stack-grid">
          <thead>
            <tr>
              <th class="stack-layer-cell">Privilege Stratum</th>
              ${colHeadersHtml}
            </tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
      </div>
    </div>
  `;

  container.addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-node-id]');
    if (btn) callbacks.onSelectNode(btn.getAttribute('data-node-id'));
  });

  container.addEventListener('mouseover', (ev) => {
    const btn = ev.target.closest('[data-node-id]');
    if (btn) callbacks.onHoverNode(btn.getAttribute('data-node-id'), ev);
  });

  container.addEventListener('mouseout', (ev) => {
    if (ev.target.closest('[data-node-id]')) callbacks.onHoverNode(null, ev);
  });
}
