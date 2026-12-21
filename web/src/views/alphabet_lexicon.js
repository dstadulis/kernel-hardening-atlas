// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — LATCH 5: Alphabet (Clean-Room A–Z Lexicon & Concordance) */

import {
  getLineage,
  getTier,
  renderTierBadgeSvg,
  glyphMetrics,
  getCategoryShort,
} from '../visuals/semiotics.js';
import { renderIsotypeStrip, escapeHtml, escapeAttr } from '../visuals/isotype.js';
import { isLinuxPaxNode } from '../data/graph.js';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');

export function renderAlphabetLexiconView(container, graph, state, callbacks) {
  const visibleIds = graph.filterNodes(state.filters);
  const scope = state.alphaScope || 'all';
  const letter = state.alphaLetter || '';
  const query = (state.alphaQuery || '').trim().toLowerCase();

  // Assemble unified A–Z concordance entries across mechanisms, hardware primitives, exploit classes, and formal theorems
  const entries = [];

  for (const n of graph.nodes) {
    if (!visibleIds.has(n.id)) continue;
    if (scope === 'leaves' && !n.is_leaf) continue;
    if (scope !== 'all' && scope !== 'leaves' && scope !== 'mechanisms') continue;
    const lineage = getLineage(n.os_lineage);
    entries.push({
      kind: n.is_leaf ? '2026 Leaf' : 'Mechanism',
      kindCode: 'node',
      id: n.id,
      title: n.name,
      sortKey: n.name.toUpperCase(),
      year: n.year,
      lineageLabel: lineage.shortLabel,
      hue: isLinuxPaxNode(n) ? 'var(--hue-linux-pax)' : lineage.hue,
      tier: n.hardware_coupling_tier,
      coreAlpha: glyphMetrics(n).coreAlpha,
      scent: (n.scent_tags || []).slice(0, 3),
      summary: n.summary,
      hwCount: (n.hardware_deps || []).length,
      srcCount: (n.source_ids || []).length,
      node: n,
    });
  }

  if (scope === 'all' || scope === 'hardware') {
    for (const hw of graph.hwPrimitives) {
      entries.push({
        kind: 'Hardware ISA',
        kindCode: 'hardware',
        id: hw.id,
        title: hw.name,
        sortKey: hw.name.toUpperCase(),
        year: hw.introduced_year,
        lineageLabel: hw.architecture_family,
        hue: hw.architecture_family === 'cheri' ? 'var(--hue-cheri)' : (hw.architecture_family === 'apple_silicon' ? 'var(--hue-xnu)' : 'var(--ink-secondary)'),
        tier: hw.coupling_tier,
        coreAlpha: 0.45,
        scent: (hw.registers_and_instructions || []).slice(0, 3),
        summary: hw.isa_contract,
        hwCount: (hw.registers_and_instructions || []).length,
        srcCount: (hw.source_ids || []).length,
        hw,
      });
    }
  }

  if (scope === 'all' || scope === 'exploits') {
    for (const ec of graph.exploitClasses) {
      entries.push({
        kind: 'Exploit Class',
        kindCode: 'exploit',
        id: ec.id,
        title: ec.name,
        sortKey: ec.name.toUpperCase(),
        year: '—',
        lineageLabel: getCategoryShort(ec.category),
        hue: 'var(--status-sat)',
        tier: null,
        scent: (ec.historical_exemplar_cves || []).slice(0, 3),
        summary: ec.description,
        hwCount: 0,
        srcCount: (ec.historical_exemplar_cves || []).length,
        ec,
      });
    }
  }

  if (scope === 'all' || scope === 'theorems') {
    const engineLabel = (eng) => ({
      lean4: 'Lean 4',
      hol_ocaml: 'OCaml HOL',
      z3_smt: 'Z3 SMT',
      tla_plus: 'TLA+ TLC',
    }[eng] || eng);

    for (const th of graph.formalCatalog) {
      const engLbl = engineLabel(th.engine);
      entries.push({
        kind: `${engLbl} Proof`,
        kindCode: 'theorem',
        id: `${th.engine}:${th.theorem}`,
        title: th.theorem,
        sortKey: th.theorem.toUpperCase(),
        year: '2026',
        lineageLabel: th.module || engLbl,
        hue: 'var(--status-unsat)',
        tier: 'formal_proof',
        coreAlpha: 0.55,
        scent: [engLbl, th.status || 'VERIFIED', ...(th.related_lineages || []).slice(0, 2)],
        summary: `${th.statement}${th.file_path ? ` [${th.file_path}]` : ''}`,
        hwCount: 0,
        srcCount: 1,
        th,
      });
    }
  }

  entries.sort((a, b) => a.sortKey.localeCompare(b.sortKey));

  const letterCounts = new Map();
  for (const e of entries) {
    const first = e.sortKey.replace(/^[^A-Z0-9]+/, '')[0] || '#';
    letterCounts.set(first, (letterCounts.get(first) || 0) + 1);
  }

  const filtered = entries.filter((e) => {
    if (letter) {
      const first = e.sortKey.replace(/^[^A-Z0-9]+/, '')[0] || '#';
      if (first !== letter) return false;
    }
    if (query) {
      const hay = `${e.title} ${e.lineageLabel} ${e.kind} ${e.scent.join(' ')} ${e.summary}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  const alphaBarHtml = [
    `<button type="button" class="alpha-btn${letter === '' ? ' is-active' : ''}" data-alpha-letter="">ALL</button>`,
    ...ALPHABET.map((ch) => {
      const count = letterCounts.get(ch) || 0;
      return `<button type="button" class="alpha-btn${letter === ch ? ' is-active' : ''}${count === 0 ? ' is-empty' : ''}" data-alpha-letter="${ch}" ${count === 0 ? 'disabled' : ''}>${ch}</button>`;
    }),
  ].join('');

  const scopes = [
    ['all', 'All Index Entries'],
    ['leaves', '2026 Leaves Only'],
    ['mechanisms', 'Mechanisms'],
    ['hardware', 'Hardware ISAs'],
    ['exploits', 'Exploit Classes'],
    ['theorems', 'Formal Theorems'],
  ];

  const rowsHtml = filtered.map((e) => {
    const icon = e.tier
      ? renderTierBadgeSvg(e.tier, { size: 15, hue: e.hue, coreAlpha: e.coreAlpha || 0.35 })
      : `<span class="lineage-swatch" style="background:${e.hue};"></span>`;

    const evidenceHtml = e.kindCode === 'node'
      ? `<div>${renderIsotypeStrip(e.tier === 'hardware_capability' ? 'cap_tag' : 'silicon', e.hwCount, { maxIcons: 4, size: 10, color: e.hue, emptyLabel: 'SW' })}</div>
         <div style="margin-top:2px;">${renderIsotypeStrip('source', e.srcCount, { maxIcons: 4, size: 10, color: 'var(--ink-secondary)' })}</div>`
      : `<span class="mono" style="font-size:10px;color:var(--ink-muted);">${escapeHtml(e.kindCode === 'hardware' ? `${e.hwCount} regs/inst` : e.kind)}</span>`;

    return `
      <tr class="lexicon-row" ${e.kindCode === 'node' ? `data-node-id="${escapeAttr(e.id)}"` : ''}>
        <td style="width:230px;">
          <div style="display:flex;align-items:flex-start;gap:7px;">
            <span style="margin-top:2px;">${icon}</span>
            <div>
              <div style="font-weight:700;line-height:1.25;">${escapeHtml(e.title)}</div>
              <div style="margin-top:3px;display:flex;align-items:center;gap:5px;flex-wrap:wrap;">
                <span class="lexicon-kind-tag" style="border-color:${e.hue};color:${e.hue};">${escapeHtml(e.kind)}</span>
                <span class="mono" style="font-size:10px;color:var(--ink-muted);">${escapeHtml(String(e.year))} · ${escapeHtml(e.lineageLabel)}</span>
              </div>
            </div>
          </div>
        </td>
        <td>
          <div style="font-size:12px;color:var(--ink-primary);line-height:1.42;">${escapeHtml(e.summary)}</div>
          ${e.scent.length > 0 ? `<div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:4px;">${e.scent.map((s) => `<span class="scent-chip">${escapeHtml(s)}</span>`).join('')}</div>` : ''}
        </td>
        <td style="width:128px;">${evidenceHtml}</td>
        <td style="width:118px;white-space:nowrap;">
          ${e.kindCode === 'node' ? `
            <button type="button" class="ctrl-chip" data-node-id="${escapeAttr(e.id)}">Dossier</button>
            <button type="button" class="ctrl-chip" data-jump-timeline="${escapeAttr(e.id)}" style="margin-top:4px;">Timeline →</button>
          ` : `<span class="mono" style="font-size:10px;color:var(--ink-muted);">${escapeHtml(e.tier ? getTier(e.tier).shortLabel : 'Catalog')}</span>`}
        </td>
      </tr>
    `;
  }).join('');

  container.innerHTML = `
    <div class="view-padded">
      <div class="view-intro-bar">
        <div>
          <h2 class="view-title">Clean-Room A–Z Archival Lexicon &amp; Formal Concordance</h2>
          <p class="view-lead">
            Complete alphabetical concordance of every kernel hardening mechanism, 2026 state-of-the-art leaf, hardware ISA contract, exploit class, and machine-checked theorem (Lean 4 · OCaml LCF HOL · Z3 · TLA+).
          </p>
        </div>
        <div class="mono" style="font-size:11px;color:var(--ink-muted);">${filtered.length} of ${entries.length} entries</div>
      </div>

      <div class="alpha-filter-row">
        <div class="mode-toggle-group" role="group" aria-label="Lexicon scope">
          ${scopes.map(([val, lbl]) => `<button type="button" class="mode-toggle-btn${scope === val ? ' is-active' : ''}" data-alpha-scope="${val}">${lbl}</button>`).join('')}
        </div>
        <input type="search" class="alpha-search-input" id="alpha-search-input" value="${escapeAttr(state.alphaQuery || '')}" placeholder="Filter lexicon by mechanism, ISA register, CVE, theorem…" aria-label="Filter lexicon" />
      </div>

      <div class="alpha-jump-bar" role="navigation" aria-label="Alphabet jump index">
        ${alphaBarHtml}
      </div>

      <table class="lexicon-table">
        <thead>
          <tr>
            <th>Entry / Provenance</th>
            <th>Specification Summary &amp; Information Scent</th>
            <th>ISOTYPE Evidence</th>
            <th>Inspect</th>
          </tr>
        </thead>
        <tbody>
          ${rowsHtml || '<tr><td colspan="4" style="padding:24px;text-align:center;color:var(--ink-muted);">No lexicon entries match this filter.</td></tr>'}
        </tbody>
      </table>
    </div>
  `;

  const input = container.querySelector('#alpha-search-input');
  if (input) {
    input.addEventListener('input', (ev) => {
      callbacks.onSetAlphaFilter({ query: ev.target.value });
    });
  }

  container.addEventListener('click', (ev) => {
    const scopeBtn = ev.target.closest('[data-alpha-scope]');
    if (scopeBtn) {
      callbacks.onSetAlphaFilter({ scope: scopeBtn.getAttribute('data-alpha-scope') });
      return;
    }
    const letterBtn = ev.target.closest('[data-alpha-letter]');
    if (letterBtn && !letterBtn.disabled) {
      callbacks.onSetAlphaFilter({ letter: letterBtn.getAttribute('data-alpha-letter') });
      return;
    }
    const jumpBtn = ev.target.closest('[data-jump-timeline]');
    if (jumpBtn) {
      ev.stopPropagation();
      callbacks.onJumpToTimeline(jumpBtn.getAttribute('data-jump-timeline'));
      return;
    }
    const nodeEl = ev.target.closest('[data-node-id]');
    if (nodeEl) {
      callbacks.onSelectNode(nodeEl.getAttribute('data-node-id'));
    }
  });
}
