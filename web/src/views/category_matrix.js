// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — LATCH 3: Category (Tufte Small Multiples & Exploit-Class Matrix)
 *
 * Implements Edward Tufte's Small Multiples discipline:
 *  8 compact, identically scaled defense-profile glyphs comparing XNU/Darwin,
 *  Linux (Mainline/KSPP), Linux (PaX/grsec), OpenBSD, FreeBSD, CheriBSD (CHERI),
 *  seL4, and Windows VBS across all 8 exploit classes & chronological era curves!
 */

import {
  renderTierBadgeSvg,
  getCategoryShort,
} from '../visuals/semiotics.js';
import { renderIsotypeStrip, escapeHtml, escapeAttr } from '../visuals/isotype.js';

export function renderCategoryMatrixView(container, graph, state, callbacks) {
  const visibleIds = graph.filterNodes(state.filters);
  const profiles = graph.buildSmallMultiplesProfiles();

  // Compute global max cumulative node count across all 8 cohorts so sparklines share an IDENTICAL vertical scale!
  const globalSparkMax = Math.max(
    4,
    ...profiles.flatMap((p) => p.sparkline.map((pt) => pt.cumulative))
  );

  // ── Part 1: Edward Tufte Identically-Scaled Small Multiples Grid ──
  const multiplesHtml = profiles.map((prof) => {
    const barChartSvg = renderDefenseProfileSvg(prof.categoryScores, prof.hue);
    const sparkSvg = renderCumulativeSparklineSvg(prof.sparkline, globalSparkMax, prof.hue);
    const hwSummary = renderHardwareTierSummary(prof.hwCounts, prof.hue);
    return `
      <article class="multiple-card">
        <div class="multiple-head">
          <div class="multiple-title">
            <span class="lineage-swatch" style="background:${prof.hue}"></span>
            <span>${escapeHtml(prof.label)}</span>
          </div>
          <span class="multiple-stat">${prof.nodeCount} nodes · ${prof.leafCount} leaves</span>
        </div>
        <div class="multiple-thesis">${escapeHtml(prof.thesis)}</div>
        ${barChartSvg}
        <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;padding-top:4px;border-top:0.75px solid var(--rule-subtle);">
          <div style="display:flex;align-items:center;gap:4px;">${hwSummary}</div>
          ${sparkSvg}
        </div>
      </article>
    `;
  }).join('');

  // ── Part 2: Full Exploit-Class × OS Cohort Matrix with Otto Neurath ISOTYPE Repetition ──
  const matrixCohorts = profiles.filter((p) => p.id !== 'linux_pax'); // 8 primary architectures incl. Windows NT, seL4, Fuchsia, CHERI
  const cohortHeaders = matrixCohorts.map((c) => `
    <th>
      <div style="display:flex;align-items:center;gap:5px;">
        <span class="lineage-swatch" style="background:${c.hue}"></span>
        <span>${escapeHtml(c.label)}</span>
      </div>
    </th>
  `).join('');

  const exploitRowsHtml = graph.exploitClasses.map((ec) => {
    const cveList = (ec.historical_exemplar_cves || []).slice(0, 3).join(', ');
    const cells = matrixCohorts.map((cohort) => {
      const matching = cohort.nodes.filter((n) => {
        if (!visibleIds.has(n.id)) return false;
        const directHit = (n.mitigated_exploit_class_ids || []).includes(ec.id);
        const catHit = (n.mitigated_exploit_class_ids || []).length === 0 && (n.categories || []).includes(ec.category);
        return directHit || catHit;
      }).sort((a, b) => (b.is_leaf ? 1 : 0) - (a.is_leaf ? 1 : 0) || b.blast_radius_reduction - a.blast_radius_reduction);

      if (matching.length === 0) {
        return `<td><span class="mono" style="font-size:10px;color:var(--ink-faint);">—</span></td>`;
      }

      const isoStrip = renderIsotypeStrip('shield', matching.length, {
        maxIcons: 5,
        size: 10,
        color: cohort.hue,
        unitLabel: '',
      });

      const pills = matching.slice(0, 4).map((n) => `
        <button type="button" class="matrix-node-pill" data-node-id="${escapeAttr(n.id)}" title="${escapeAttr(n.name)} (${n.year})">
          ${renderTierBadgeSvg(n.hardware_coupling_tier, { size: 11, hue: cohort.hue, coreAlpha: 0.35 })}
          <span>${escapeHtml(n.short_label)}</span>
        </button>
      `).join('');

      const more = matching.length > 4 ? `<span class="mono" style="font-size:9.5px;color:var(--ink-muted);">+${matching.length - 4}</span>` : '';

      return `
        <td>
          <div>${isoStrip}</div>
          <div class="matrix-cell-pills">${pills}${more}</div>
        </td>
      `;
    }).join('');

    return `
      <tr>
        <td class="exploit-row-head">
          <span class="exploit-row-name">${escapeHtml(ec.name)}</span>
          <span class="mono" style="font-size:9.5px;color:var(--ink-secondary);">${escapeHtml(getCategoryShort(ec.category))} · ${escapeHtml(ec.severity.toUpperCase())}</span>
          ${cveList ? `<span class="exploit-row-cves">${escapeHtml(cveList)}</span>` : ''}
        </td>
        ${cells}
      </tr>
    `;
  }).join('');

  container.innerHTML = `
    <div class="view-padded">
      <div class="view-intro-bar">
        <div>
          <h2 class="view-title">Threat Taxonomy &amp; Edward Tufte Small Multiples</h2>
          <p class="view-lead">
            Identically scaled defense-profile glyphs across all 8 exploit classes (0–5 blast-radius reduction scale) and 1995–2026 cumulative trajectories — designed so architectural asymmetries between XNU, Linux/Google, PaX, OpenBSD, FreeBSD, CHERI/CHERIoT, seL4/KataOS/OpenTitan, Fuchsia/Zircon, Xous/Baochip-1x, and Windows NT jump out immediately.
          </p>
        </div>
        <div class="mono" style="font-size:10px;color:var(--ink-muted);white-space:nowrap;">
          Small Multiples Scale: 0–5 uniform axis · Sparkline max: ${globalSparkMax} mechanisms
        </div>
      </div>

      <section class="small-multiples-section">
        <div class="section-subhead">
          <h3>Defense Profile Small Multiples (${profiles.length} Architectures · Identical Scales)</h3>
          <span>Bar length = max blast-radius reduction (0–5) · Diamond/Hex mark = CHERI / Below-Kernel Silicon</span>
        </div>
        <div class="multiples-grid">
          ${multiplesHtml}
        </div>
      </section>

      <section>
        <div class="section-subhead">
          <h3>Exploit-Class Coverage Matrix (ISOTYPE Shield Repetition)</h3>
          <span>Each shield icon = 1 substantiated mitigation in corpus · Click any mechanism to open Clean-Room Dossier</span>
        </div>
        <div style="overflow-x:auto;">
          <table class="category-matrix-table">
            <thead>
              <tr>
                <th class="exploit-row-head">Exploit Class &amp; Exemplar CVEs</th>
                ${cohortHeaders}
              </tr>
            </thead>
            <tbody>
              ${exploitRowsHtml}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `;

  container.addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-node-id]');
    if (btn) callbacks.onSelectNode(btn.getAttribute('data-node-id'));
  });
}

/**
 * Renders an identically-scaled 8-category horizontal profile chart in crisp Tufte SVG.
 */
function renderDefenseProfileSvg(categoryScores, hue) {
  const width = 266;
  const rowH = 14.5;
  const labelW = 82;
  const barMaxW = 152;
  const height = categoryScores.length * rowH + 6;

  const gridLines = [1, 2, 3, 4, 5].map((tick) => {
    const gx = labelW + (tick / 5) * barMaxW;
    return `<line x1="${gx.toFixed(1)}" y1="0" x2="${gx.toFixed(1)}" y2="${height - 2}" stroke="var(--rule-subtle)" stroke-width="0.6" />`;
  }).join('');

  const rows = categoryScores.map((cat, idx) => {
    const y = idx * rowH + 2;
    const barW = (cat.score / 5) * barMaxW;
    const isStrongHw = cat.maxTier === 'hardware_capability' || cat.maxTier === 'custom_silicon_tcb' || cat.maxTier === 'formal_proof';
    const markerX = labelW + barW + 5;
    const marker = isStrongHw && cat.score > 0
      ? `<polygon points="${markerX.toFixed(1)},${(y + 2).toFixed(1)} ${(markerX + 3.2).toFixed(1)},${(y + 5.2).toFixed(1)} ${markerX.toFixed(1)},${(y + 8.4).toFixed(1)} ${(markerX - 3.2).toFixed(1)},${(y + 5.2).toFixed(1)}" fill="${hue}" />`
      : '';

    return `
      <g>
        <text x="${labelW - 5}" y="${(y + 8.5).toFixed(1)}" text-anchor="end" font-family="var(--font-mono)" font-size="8.8" fill="${cat.score > 0 ? 'var(--ink-secondary)' : 'var(--ink-faint)'}">${escapeHtml(cat.shortLabel)}</text>
        <rect x="${labelW}" y="${(y + 2).toFixed(1)}" width="${barMaxW}" height="6.8" fill="var(--paper-band)" />
        ${barW > 0 ? `<rect x="${labelW}" y="${(y + 2).toFixed(1)}" width="${barW.toFixed(1)}" height="6.8" fill="${hue}" fill-opacity="${isStrongHw ? '0.92' : '0.68'}" />` : ''}
        ${marker}
        <text x="${(width - 2).toFixed(1)}" y="${(y + 8.5).toFixed(1)}" text-anchor="end" font-family="var(--font-mono)" font-size="8.2" fill="var(--ink-muted)">${cat.count > 0 ? cat.count : '·'}</text>
      </g>
    `;
  }).join('');

  return `<svg width="100%" viewBox="0 0 ${width} ${height}" role="img" aria-label="Exploit class defense profile">${gridLines}${rows}</svg>`;
}

/**
 * Renders a crisp Tufte sparkline showing cumulative defenses 1995–2026 on a uniform Y scale.
 */
function renderHardwareTierSummary(hwCounts, hue) {
  const tiers = [
    ['hardware_capability', 'CAP'],
    ['custom_silicon_tcb', 'GL2/Si'],
    ['formal_proof', 'PROOF'],
    ['commodity_isa', 'ISA'],
    ['software_only', 'SW'],
  ];
  const parts = [];
  for (const [tid, lbl] of tiers) {
    const c = hwCounts[tid] || 0;
    if (c > 0) {
      parts.push(`<span class="mono" style="display:inline-flex;align-items:center;gap:2px;font-size:9px;color:var(--ink-secondary);" title="${c} ${lbl} mechanisms">${renderTierBadgeSvg(tid, { size: 11, hue, coreAlpha: 0.4 })}${c}</span>`);
    }
  }
  return parts.join('') || '<span class="mono" style="font-size:9px;color:var(--ink-faint);">—</span>';
}

function renderCumulativeSparklineSvg(points, globalMax, hue) {
  const w = 104;
  const h = 22;
  const padX = 3;
  const padY = 3;
  const coords = points.map((pt, i) => {
    const x = padX + (i / Math.max(1, points.length - 1)) * (w - padX * 2);
    const y = h - padY - (pt.cumulative / Math.max(1, globalMax)) * (h - padY * 2);
    return [x, y];
  });
  const poly = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const last = coords[coords.length - 1] || [w - padX, h - padY];
  return `
    <svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true">
      <line x1="${padX}" y1="${h - padY}" x2="${w - padX}" y2="${h - padY}" stroke="var(--rule-hairline)" stroke-width="0.6" />
      <polyline points="${poly}" fill="none" stroke="${hue}" stroke-width="1.35" />
      <circle cx="${last[0].toFixed(1)}" cy="${last[1].toFixed(1)}" r="2.2" fill="${hue}" />
    </svg>
  `;
}
