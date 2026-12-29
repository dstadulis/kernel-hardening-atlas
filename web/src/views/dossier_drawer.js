// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Ben Shneiderman Details-on-Demand & Clean-Room Dossier
 *
 * Also integrates:
 *  - Christopher Alexander Semi-Lattice multi-parent membership card
 *  - Otto Neurath ISOTYPE quantitative repetition strips
 *  - Complete Clean-Room Specification (algorithm, data structures, ISA contract,
 *    source anchors, known bypasses, verification criteria)
 *  - Linked Lean 4 / HOL / Z3 / TLA+ formal theorems
 *  - Substantiated journalistic claims & primary-source citations
 */

import {
  getLineage,
  getTier,
  STACK_LAYER_MAP,
  ADOPTION_LABELS,
  EDGE_RELATION_LABELS,
  CROSS_LINK_LABELS,
  renderTierBadgeSvg,
  glyphMetrics,
} from '../visuals/semiotics.js';
import { renderIsotypeStrip, escapeHtml, escapeAttr } from '../visuals/isotype.js';
import { isLinuxPaxNode } from '../data/graph.js';

const Z3_PRIMITIVE_RULES = [
  { id: 'smep_smap', rx: /smep|smap|pan|pxn|uderef/i },
  { id: 'pac', rx: /\bpac\b|ptrauth|arm64e/i },
  { id: 'cet_bti', rx: /cet|ibt|bti|fineibt|kcfi|kcfg|kxfg|kcet|gcs|shstk/i },
  { id: 'sptm_gl2', rx: /sptm|txm|ppl|ktrr|ctrr|gxf|vbs|hvci|\bkdp\b|pkvm|avf|opentitan|caliptra/i },
  { id: 'mte_emte', rx: /\bmie\b|emte|\bmte\b|sparc_adi/i },
  { id: 'kalloc_type', rx: /kalloc_type|zone_sequestering|slab_buckets|slab_virtual|random_kmalloc|zalloc_ro|segment_heap/i },
  { id: 'cheri_cap', rx: /cheri_isa|cheriabi|morello|c18n|cheriot|cheri_riscv/i },
  { id: 'cheri_revocation', rx: /cornucopia|revok/i },
  { id: 'rust_safety', rx: /rust|kataos|gvisor|xous_sv32|xous_pure|xous_baochip|xous_secboot|baochip/i },
  { id: 'pledge_landlock', rx: /pledge|unveil|landlock|capsicum|seccomp|seatbelt|pinsyscalls|cfv2|starnix|xous_sid|xous-names/i },
];

function inferZ3PrimitiveId(node) {
  const hay = `${node.id} ${node.name} ${(node.hardware_deps || []).join(' ')}`;
  for (const rule of Z3_PRIMITIVE_RULES) {
    if (rule.rx.test(hay)) return rule.id;
  }
  return null;
}

export function renderDossierDrawer(container, graph, nodeId, callbacks) {
  if (!nodeId || !graph.nodeById.has(nodeId)) {
    container.classList.add('is-hidden');
    container.innerHTML = '';
    return;
  }

  container.classList.remove('is-hidden');
  const membership = graph.getSemiLatticeMembership(nodeId);
  const { node, lineage, era, categories, hardwarePrimitives, mitigatedClasses, crossLinkPeers, formalTheorems } = membership;
  const hue = isLinuxPaxNode(node) ? 'var(--hue-linux-pax)' : lineage.hue;
  const tier = getTier(node.hardware_coupling_tier);
  const layer = STACK_LAYER_MAP.get(node.stack_layer);
  const m = glyphMetrics(node);

  const inEdges = graph.inEdges.get(node.id) || [];
  const outEdges = graph.outEdges.get(node.id) || [];
  const claims = (node.claim_ids || []).map((id) => graph.claimById.get(id)).filter(Boolean);
  const sources = (node.source_ids || []).map((id) => graph.sourceById.get(id)).filter(Boolean);

  const tierBadge = renderTierBadgeSvg(node.hardware_coupling_tier, {
    size: 18,
    hue,
    coreAlpha: m.coreAlpha,
  });

  // Otto Neurath strict ISOTYPE repetition metrics
  const isotypeGridHtml = `
    <div class="dossier-isotype-grid">
      <div class="isotype-metric">
        <span class="isotype-metric-label">Blast-Radius Reduction (${node.blast_radius_reduction}/5)</span>
        ${renderIsotypeStrip('lock', node.blast_radius_reduction, { maxIcons: 5, size: 11, color: hue })}
      </div>
      <div class="isotype-metric">
        <span class="isotype-metric-label">Maturity Score (${node.maturity_score}/5)</span>
        ${renderIsotypeStrip('shield', node.maturity_score, { maxIcons: 5, size: 11, color: 'var(--ink-primary)' })}
      </div>
      <div class="isotype-metric">
        <span class="isotype-metric-label">Hardware Primitives</span>
        ${renderIsotypeStrip(node.hardware_coupling_tier === 'hardware_capability' ? 'cap_tag' : 'silicon', hardwarePrimitives.length, { maxIcons: 5, size: 11, color: hue, emptyLabel: 'Software-only' })}
      </div>
      <div class="isotype-metric">
        <span class="isotype-metric-label">Primary Sources &amp; Claims</span>
        ${renderIsotypeStrip('source', sources.length, { maxIcons: 5, size: 11, color: 'var(--ink-secondary)', unitLabel: `srcs · ${claims.length} claims` })}
      </div>
    </div>
  `;

  // Christopher Alexander Semi-Lattice Multi-Parent Membership Block
  const semiLatticeHtml = `
    <div class="dossier-section">
      <h4 class="dossier-section-title">Alexander Semi-Lattice Membership (Multi-Domain)</h4>
      <div style="display:flex;flex-wrap:wrap;gap:5px;">
        <span class="semilattice-tag">Stratum: ${escapeHtml(layer ? `${layer.index} ${layer.shortLabel}` : node.stack_layer)}</span>
        <span class="semilattice-tag">Tier: ${escapeHtml(tier.shortLabel)}</span>
        <span class="semilattice-tag">Adoption: ${escapeHtml(ADOPTION_LABELS[node.adoption_status] || node.adoption_status)}</span>
        ${categories.map((c) => `<span class="semilattice-tag">Domain: ${escapeHtml(c.label)}</span>`).join('')}
        ${hardwarePrimitives.map((h) => `<span class="semilattice-tag is-hw">HW: ${escapeHtml(h.name)}</span>`).join('')}
      </div>
      ${mitigatedClasses.length > 0 ? `
        <div style="margin-top:7px;font-size:11.5px;color:var(--ink-secondary);">
          <strong class="mono" style="font-size:10px;">MITIGATED EXPLOIT CLASSES:</strong>
          ${mitigatedClasses.map((ec) => escapeHtml(ec.name)).join(' · ')}
        </div>
      ` : ''}
    </div>
  `;

  // Hardware Primitive ISA Contracts (when hardware deps exist)
  const hwDetailsHtml = hardwarePrimitives.length > 0 ? `
    <div class="dossier-section">
      <h4 class="dossier-section-title">Hardware Architecture &amp; ISA Contracts (${hardwarePrimitives.length})</h4>
      ${hardwarePrimitives.map((hw) => `
        <div class="claim-item">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
            <strong>${escapeHtml(hw.name)}</strong>
            <span class="mono" style="font-size:9.5px;color:var(--ink-muted);">${escapeHtml(hw.architecture_family)} · ${hw.introduced_year}</span>
          </div>
          <div style="margin-top:4px;font-size:11.5px;color:var(--ink-secondary);">${escapeHtml(hw.isa_contract)}</div>
          ${(hw.registers_and_instructions || []).length > 0 ? `
            <div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:4px;">
              ${hw.registers_and_instructions.map((r) => `<code class="scent-chip">${escapeHtml(r)}</code>`).join('')}
            </div>
          ` : ''}
        </div>
      `).join('')}
    </div>
  ` : '';

  // Complete Clean-Room Specification
  const spec = node.reconstruction_spec;
  const specHtml = spec ? `
    <div class="dossier-section">
      <h4 class="dossier-section-title">Clean-Room Specification</h4>
      <div class="spec-block">
        <div class="spec-subhead">1. Mechanism Algorithm</div>
        <p class="spec-prose">${escapeHtml(spec.mechanism_algorithm)}</p>
      </div>
      <div class="spec-block">
        <div class="spec-subhead">2. Data Structures &amp; Invariants</div>
        <p class="spec-prose">${escapeHtml(spec.data_structures_and_invariants)}</p>
      </div>
      <div class="spec-block">
        <div class="spec-subhead">3. Hardware ISA / Privilege Contract</div>
        <p class="spec-prose">${escapeHtml(spec.hardware_isa_contract)}</p>
      </div>
      <div class="spec-block">
        <div class="spec-subhead">4. Upstream Source-Code Anchors</div>
        <ul class="spec-code-list">
          ${(spec.source_code_anchors || []).map((a) => `<li>${escapeHtml(a)}</li>`).join('')}
        </ul>
      </div>
      <div class="spec-block">
        <div class="spec-subhead">5. Known Bypasses &amp; Structural Limits</div>
        <ul class="bypass-list">
          ${(spec.known_bypasses_and_limits || []).map((b) => `<li>${escapeHtml(b)}</li>`).join('')}
        </ul>
      </div>
      <div class="spec-block">
        <div class="spec-subhead">6. Independent Verification Criteria</div>
        <p class="spec-prose">${escapeHtml(spec.verification_criteria)}</p>
      </div>
    </div>
  ` : `
    <div class="dossier-section">
      <h4 class="dossier-section-title">Historical Milestone Note</h4>
      <p class="spec-prose" style="color:var(--ink-secondary);">Intermediate historical node. Follow downstream evolutionary edges to inspect its 2026 leaf Clean-Room Specification.</p>
    </div>
  `;

  // Linked Formal Proofs (Lean 4 · HOL · Z3 · TLA+)
  const formatEngine = (eng) => ({
    lean4: 'Lean 4',
    hol_ocaml: 'OCaml HOL',
    z3_smt: 'Z3 SMT',
    tla_plus: 'TLA+ TLC',
  }[eng] || eng);

  const theoremsHtml = formalTheorems.length > 0 ? `
    <div class="dossier-section">
      <h4 class="dossier-section-title">Linked Formal Verification Proofs (${formalTheorems.length})</h4>
      <div class="theorem-pill-list">
        ${formalTheorems.map((th) => `
          <div class="theorem-card">
            <div class="theorem-card-head">
              <span>✓ ${escapeHtml(th.theorem)}</span>
              <span>${escapeHtml(formatEngine(th.engine))}${th.module ? ` · ${escapeHtml(th.module)}` : ''}</span>
            </div>
            <div style="margin-top:3px;font-size:11px;color:var(--ink-primary);">${escapeHtml(th.statement)}</div>
            ${th.file_path ? `<div class="mono" style="margin-top:3px;font-size:9.5px;color:var(--status-unsat);opacity:0.85;">${escapeHtml(th.file_path)}${th.status ? ` · ${escapeHtml(th.status)}` : ''}</div>` : ''}
          </div>
        `).join('')}
      </div>
    </div>
  ` : '';

  // Lineage Edges & Manuel Lima Cross-Links
  const relationsHtml = (inEdges.length > 0 || outEdges.length > 0 || crossLinkPeers.length > 0) ? `
    <div class="dossier-section">
      <h4 class="dossier-section-title">Evolutionary Lineage &amp; Cross-OS Links</h4>
      ${inEdges.length > 0 ? `
        <div class="spec-subhead">Predecessors</div>
        <div style="margin-bottom:6px;">
          ${inEdges.map((e) => {
            const p = graph.nodeById.get(e.from_node);
            return p ? `<button type="button" class="rel-link-btn" data-jump-node="${escapeAttr(p.id)}">← ${escapeHtml(p.short_label)} <span class="mono" style="font-size:9.5px;color:var(--ink-muted);">(${escapeHtml(EDGE_RELATION_LABELS[e.relation] || e.relation)})</span></button>` : '';
          }).join('')}
        </div>
      ` : ''}
      ${outEdges.length > 0 ? `
        <div class="spec-subhead">Successors</div>
        <div style="margin-bottom:6px;">
          ${outEdges.map((e) => {
            const c = graph.nodeById.get(e.to_node);
            return c ? `<button type="button" class="rel-link-btn" data-jump-node="${escapeAttr(c.id)}">→ ${escapeHtml(c.short_label)} <span class="mono" style="font-size:9.5px;color:var(--ink-muted);">(${escapeHtml(EDGE_RELATION_LABELS[e.relation] || e.relation)})</span></button>` : '';
          }).join('')}
        </div>
      ` : ''}
      ${crossLinkPeers.length > 0 ? `
        <div class="spec-subhead">Manuel Lima Cross-Lineage Pollination</div>
        <div>
          ${crossLinkPeers.map(({ crossLink, direction, peer }) => `
            <button type="button" class="rel-link-btn" data-jump-node="${escapeAttr(peer.id)}" title="${escapeAttr(crossLink.rationale)}">
              <span>${direction === 'out' ? '↗' : '↙'} ${escapeHtml(peer.short_label)}</span>
              <span class="mono" style="font-size:9.5px;color:${getLineage(peer.os_lineage).hue};">[${escapeHtml(CROSS_LINK_LABELS[crossLink.relation] || crossLink.relation)} · ${crossLink.year}]</span>
            </button>
          `).join('')}
        </div>
      ` : ''}
    </div>
  ` : '';

  // Journalistic Substantiated Claims & Primary Sources
  const claimsHtml = claims.length > 0 ? `
    <div class="dossier-section">
      <h4 class="dossier-section-title">Substantiated Claims (${claims.length})</h4>
      ${claims.map((c) => `
        <div class="claim-item">
          <div>${escapeHtml(c.statement)}</div>
          <div class="claim-meta">
            <span>${escapeHtml(c.provenance_tier)}</span>
            <span>${c.verification_status === 'corroborated_multi_source' ? '✓✓ Multi-Source Corroborated' : '✓ Primary Verified'} (${(c.source_ids || []).length} src)</span>
          </div>
        </div>
      `).join('')}
    </div>
  ` : '';

  const sourcesHtml = sources.length > 0 ? `
    <div class="dossier-section">
      <h4 class="dossier-section-title">Primary Archival Sources (${sources.length})</h4>
      ${sources.map((s) => `
        <div class="source-item">
          <a href="${escapeAttr(s.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.title)}</a>
          <span style="color:var(--ink-secondary);"> — ${escapeHtml(s.authors_or_org)} (${s.year})</span>
          <span class="source-locator">${escapeHtml(s.source_type)} · ${escapeHtml(s.locator)}</span>
        </div>
      `).join('')}
    </div>
  ` : '';

  const linkedZ3Prim = inferZ3PrimitiveId(node);

  container.innerHTML = `
    <div class="panel-header">
      <span class="mono" style="font-size:10px;text-transform:uppercase;letter-spacing:0.07em;color:var(--ink-secondary);">Clean-Room Dossier</span>
      <div style="display:flex;gap:5px;">
        ${linkedZ3Prim ? `<button type="button" class="panel-close" data-test-z3="${escapeAttr(linkedZ3Prim)}" title="Open Bret Victor Z3 Lab with this primitive toggled ON">Test in Z3 →</button>` : ''}
        <button type="button" class="panel-close" data-locate-node="${escapeAttr(node.id)}">Timeline</button>
        <button type="button" class="panel-close" data-close-dossier aria-label="Close dossier">×</button>
      </div>
    </div>

    <div class="dossier-scroll">
      <div class="dossier-header-meta">
        <span class="dossier-lineage-badge" style="color:${hue};">
          ${tierBadge}
          <span>${escapeHtml(lineage.label)}</span>
        </span>
        <span class="mono" style="font-size:11px;color:var(--ink-muted);">${node.year}${node.end_year ? `–${node.end_year}` : '–2026'}${era ? ` · ${escapeHtml(era.name)}` : ''}</span>
      </div>

      <h3 class="dossier-title">${escapeHtml(node.name)}</h3>

      <div class="dossier-scent-row">
        ${node.is_leaf ? '<span class="scent-chip is-leaf">2026 STATE-OF-THE-ART LEAF</span>' : ''}
        ${(node.scent_tags || []).map((t) => `<span class="scent-chip">${escapeHtml(t)}</span>`).join('')}
      </div>

      <p class="spec-prose" style="margin-bottom:10px;">${escapeHtml(node.summary)}</p>

      ${isotypeGridHtml}

      <div class="dossier-divergence" style="border-left-color:${hue};">
        <div class="mono" style="font-size:9.5px;font-weight:700;letter-spacing:0.06em;color:${hue};margin-bottom:3px;">ARCHITECTURAL DIVERGENCE NOTE</div>
        ${escapeHtml(node.divergence_note)}
      </div>

      ${semiLatticeHtml}
      ${specHtml}
      ${hwDetailsHtml}
      ${theoremsHtml}
      ${relationsHtml}
      ${claimsHtml}
      ${sourcesHtml}
    </div>
  `;

  container.querySelector('[data-close-dossier]')?.addEventListener('click', callbacks.onClose);
  container.querySelector('[data-locate-node]')?.addEventListener('click', () => callbacks.onJumpToTimeline(node.id));
  container.querySelector('[data-test-z3]')?.addEventListener('click', (ev) => {
    const primId = ev.currentTarget.getAttribute('data-test-z3');
    if (callbacks.onTestInZ3Lab) callbacks.onTestInZ3Lab(primId);
  });
  container.addEventListener('click', (ev) => {
    const jumpBtn = ev.target.closest('[data-jump-node]');
    if (jumpBtn) callbacks.onSelectNode(jumpBtn.getAttribute('data-jump-node'));
  });
}
