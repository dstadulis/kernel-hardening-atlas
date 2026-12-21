// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — LATCH 4: Hierarchy
 *
 * Interactive dual-topology master view:
 *  A) Ben Shneiderman Space-Filling Squarified Treemap (Bruls-Huizing-van Wijk)
 *  B) Manuel Lima Radial Evolutionary Tree (1965 center -> 2026 rim + cross-link chords)
 */

import {
  OS_LINEAGES,
  STACK_LAYERS,
  getLineage,
  glyphMetrics,
  renderTierGlyphSvg,
  CROSS_LINK_LABELS,
} from '../visuals/semiotics.js';
import { escapeHtml, escapeAttr } from '../visuals/isotype.js';
import { isLinuxPaxNode } from '../data/graph.js';

/**
 * Pure mathematical Bruls-Huizing-van Wijk Squarified Treemap algorithm.
 * Exported for automated geometry verification tests (area conservation & zero overlap).
 */
export function squarifyRects(items, bounds) {
  const valid = items
    .map((item) => ({ ...item, weight: Math.max(0.0001, Number(item.weight) || 1) }))
    .sort((a, b) => b.weight - a.weight);

  const totalWeight = valid.reduce((acc, it) => acc + it.weight, 0);
  if (valid.length === 0 || bounds.w <= 0 || bounds.h <= 0 || totalWeight <= 0) return [];

  const totalArea = bounds.w * bounds.h;
  const scaled = valid.map((it) => ({ ...it, area: (it.weight / totalWeight) * totalArea }));
  const output = [];

  let rx = bounds.x;
  let ry = bounds.y;
  let rw = bounds.w;
  let rh = bounds.h;

  let remaining = [...scaled];
  while (remaining.length > 0) {
    const shortSide = Math.min(rw, rh);
    const row = [remaining.shift()];
    let rowSum = row[0].area;

    while (remaining.length > 0) {
      const candidate = remaining[0];
      const nextSum = rowSum + candidate.area;
      if (worstAspect(row, rowSum, shortSide) >= worstAspect([...row, candidate], nextSum, shortSide)) {
        row.push(remaining.shift());
        rowSum = nextSum;
      } else {
        break;
      }
    }

    // Lay out row along the shorter edge
    if (rw >= rh) {
      const stripW = rowSum / Math.max(0.0001, rh);
      let cy = ry;
      for (const item of row) {
        const ch = item.area / Math.max(0.0001, stripW);
        output.push({ ...item, x: rx, y: cy, w: stripW, h: ch });
        cy += ch;
      }
      rx += stripW;
      rw = Math.max(0, rw - stripW);
    } else {
      const stripH = rowSum / Math.max(0.0001, rw);
      let cx = rx;
      for (const item of row) {
        const cw = item.area / Math.max(0.0001, stripH);
        output.push({ ...item, x: cx, y: ry, w: cw, h: stripH });
        cx += cw;
      }
      ry += stripH;
      rh = Math.max(0, rh - stripH);
    }
  }

  return output;
}

function worstAspect(row, rowSum, shortSide) {
  if (row.length === 0 || rowSum <= 0 || shortSide <= 0) return Infinity;
  let maxA = 0;
  let minA = Infinity;
  for (const item of row) {
    if (item.area > maxA) maxA = item.area;
    if (item.area < minA) minA = item.area;
  }
  const s2 = shortSide * shortSide;
  const sum2 = rowSum * rowSum;
  return Math.max((s2 * maxA) / sum2, sum2 / Math.max(1e-9, s2 * minA));
}

/**
 * Computes Manuel Lima Radial Evolutionary Tree coordinates (1965 core -> 2026 rim).
 */
export function computeRadialTreeLayout(graph, visibleIds, { width = 1280, height = 640 } = {}) {
  const cx = width / 2;
  const cy = height / 2;
  const minR = 44;
  const maxR = Math.min(width - 440, height - 120) * 0.48;

  const activeLineages = OS_LINEAGES.filter((l) =>
    graph.nodes.some((n) => n.os_lineage === l.id && visibleIds.has(n.id))
  );

  const grouped = activeLineages.map((l) => ({
    lineage: l,
    nodes: graph.nodes
      .filter((n) => n.os_lineage === l.id && visibleIds.has(n.id))
      .sort((a, b) => a.year - b.year || a.id.localeCompare(b.id)),
  }));

  const totalWeight = grouped.reduce((acc, g) => acc + Math.max(3, g.nodes.length), 0) || 1;
  const sectorGap = 0.055; // radians gap between OS sectors
  const usableAngle = Math.PI * 2 - sectorGap * grouped.length;

  const sectors = [];
  const positions = new Map();
  let curAngle = -Math.PI / 2;

  for (const g of grouped) {
    const span = (Math.max(3, g.nodes.length) / totalWeight) * usableAngle;
    const startA = curAngle;
    const endA = curAngle + span;
    const midA = (startA + endA) / 2;

    sectors.push({ lineage: g.lineage, startA, endA, midA, count: g.nodes.length });

    // Distribute nodes across angle inside sector while radius encodes year (1965 -> 2026)
    const nCount = g.nodes.length;
    g.nodes.forEach((node, idx) => {
      const tYear = Math.max(0, Math.min(1, (node.year - 1965) / (2026 - 1965)));
      // Gentle sqrt-like expansion for dense modern outer rings
      const rNorm = Math.pow(tYear, 0.85);
      const r = minR + rNorm * (maxR - minR);
      const anglePad = Math.min(0.05, span * 0.12);
      const frac = nCount === 1 ? 0.5 : idx / (nCount - 1);
      const a = startA + anglePad + frac * Math.max(0.01, span - anglePad * 2);
      positions.set(node.id, {
        node,
        angle: a,
        r,
        x: cx + r * Math.cos(a),
        y: cy + r * Math.sin(a),
      });
    });

    curAngle = endA + sectorGap;
  }

  return { cx, cy, minR, maxR, sectors, positions, width, height };
}

export function renderHierarchyView(container, graph, state, callbacks) {
  const visibleIds = graph.filterNodes(state.filters);
  const mode = state.hierarchyMode || 'treemap';
  const groupBy = state.treemapGroupBy || 'lineage';
  const canvasW = Math.max(960, Math.min(1480, (container.clientWidth || 1320) - 48));

  const bodySvg = mode === 'radial'
    ? renderRadialSvg(graph, visibleIds, state, canvasW)
    : renderTreemapSvg(graph, visibleIds, state, canvasW, groupBy);

  container.innerHTML = `
    <div class="view-padded">
      <div class="view-intro-bar">
        <div>
          <h2 class="view-title">${mode === 'radial' ? 'Manuel Lima Radial Evolutionary Tree &amp; Cross-Link Chords' : 'Ben Shneiderman Space-Filling Hardening Treemap'}</h2>
          <p class="view-lead">
            ${mode === 'radial'
              ? 'Concentric chronological rings radiate from 1965 foundations at the core to 2026 state-of-the-art leaves along the outer perimeter, revealing cross-lineage pollination chords across OS branches.'
              : 'Cell area encodes structural impact (blast-radius reduction × maturity score + leaf prominence); hue encodes OS lineage; stamped silhouettes encode hardware coupling tier.'}
          </p>
        </div>
        <div class="hierarchy-toolbar" style="margin-bottom:0;">
          <div class="mode-toggle-group" role="group" aria-label="Hierarchy topology mode">
            <button type="button" class="mode-toggle-btn${mode === 'treemap' ? ' is-active' : ''}" data-hier-mode="treemap">Shneiderman Treemap</button>
            <button type="button" class="mode-toggle-btn${mode === 'radial' ? ' is-active' : ''}" data-hier-mode="radial">Lima Radial Tree</button>
          </div>
          ${mode === 'treemap' ? `
            <div class="mode-toggle-group" role="group" aria-label="Treemap grouping">
              <button type="button" class="mode-toggle-btn${groupBy === 'lineage' ? ' is-active' : ''}" data-tm-group="lineage">By OS Lineage</button>
              <button type="button" class="mode-toggle-btn${groupBy === 'layer' ? ' is-active' : ''}" data-tm-group="layer">By Stack Layer</button>
            </div>
          ` : ''}
        </div>
      </div>

      <div class="hierarchy-canvas-box">
        ${bodySvg}
      </div>
    </div>
  `;

  container.addEventListener('click', (ev) => {
    const modeBtn = ev.target.closest('[data-hier-mode]');
    if (modeBtn) {
      callbacks.onSetHierarchyMode(modeBtn.getAttribute('data-hier-mode'));
      return;
    }
    const grpBtn = ev.target.closest('[data-tm-group]');
    if (grpBtn) {
      callbacks.onSetTreemapGroupBy(grpBtn.getAttribute('data-tm-group'));
      return;
    }
    const nodeEl = ev.target.closest('[data-node-id]');
    if (nodeEl) callbacks.onSelectNode(nodeEl.getAttribute('data-node-id'));
  });

  container.addEventListener('mouseover', (ev) => {
    const nodeEl = ev.target.closest('[data-node-id]');
    if (nodeEl) callbacks.onHoverNode(nodeEl.getAttribute('data-node-id'), ev);
  });

  container.addEventListener('mousemove', (ev) => {
    if (ev.target.closest('[data-node-id]')) callbacks.onMoveTooltip(ev);
  });

  container.addEventListener('mouseout', (ev) => {
    if (ev.target.closest('[data-node-id]')) callbacks.onHoverNode(null, ev);
  });
}

function renderTreemapSvg(graph, visibleIds, state, width, groupBy) {
  const height = 650;
  const activeNodes = graph.nodes.filter((n) => visibleIds.has(n.id));
  if (activeNodes.length === 0) {
    return `<div style="padding:40px;text-align:center;color:var(--ink-muted);">No mechanisms match the active filters.</div>`;
  }

  const groupsDef = groupBy === 'layer'
    ? STACK_LAYERS.map((s) => ({
        id: s.id,
        label: `${s.index} ${s.label}`,
        hue: 'var(--ink-secondary)',
        nodes: activeNodes.filter((n) => n.stack_layer === s.id),
      }))
    : OS_LINEAGES.map((l) => ({
        id: l.id,
        label: l.shortLabel,
        hue: l.hue,
        nodes: activeNodes.filter((n) => n.os_lineage === l.id),
      }));

  const nonEmptyGroups = groupsDef
    .filter((g) => g.nodes.length > 0)
    .map((g) => ({
      ...g,
      weight: g.nodes.reduce((sum, n) => sum + nodeWeight(n), 0),
    }));

  const groupRects = squarifyRects(nonEmptyGroups, { x: 8, y: 8, w: width - 16, h: height - 16 });
  const headerH = 22;

  const groupSvgs = groupRects.map((gr) => {
    const innerPad = 3;
    const childBounds = {
      x: gr.x + innerPad,
      y: gr.y + headerH,
      w: Math.max(0, gr.w - innerPad * 2),
      h: Math.max(0, gr.h - headerH - innerPad),
    };
    const childItems = gr.nodes.map((n) => ({ node: n, weight: nodeWeight(n) }));
    const childRects = squarifyRects(childItems, childBounds);

    const cellsSvg = childRects.map((cr) => {
      const n = cr.node;
      const lineage = getLineage(n.os_lineage);
      const hue = isLinuxPaxNode(n) ? 'var(--hue-linux-pax)' : lineage.hue;
      const m = glyphMetrics(n);
      const isSelected = state.selectedNodeId === n.id;
      const fillOpacity = (n.is_leaf ? 0.17 : 0.08 + (m.maturity - 1) * 0.02).toFixed(2);
      const showTitle = cr.w >= 56 && cr.h >= 28;
      const showMeta = cr.w >= 78 && cr.h >= 46;
      const showGlyph = cr.w >= 40 && cr.h >= 30;
      const maxChars = Math.max(3, Math.floor((cr.w - 32) / 6.8));

      return `
        <g class="treemap-cell" data-node-id="${escapeAttr(n.id)}">
          <rect class="cell-bg" x="${(cr.x + 1).toFixed(1)}" y="${(cr.y + 1).toFixed(1)}" width="${Math.max(0, cr.w - 2).toFixed(1)}" height="${Math.max(0, cr.h - 2).toFixed(1)}" fill="${hue}" fill-opacity="${fillOpacity}" stroke="${isSelected ? 'var(--ink-primary)' : hue}" stroke-width="${isSelected ? 2 : 0.75}" stroke-opacity="${isSelected ? 1 : 0.65}" />
          ${showGlyph ? renderTierGlyphSvg(n.hardware_coupling_tier, {
            cx: cr.x + cr.w - 12,
            cy: cr.y + 12,
            r: 5.4,
            hue,
            coreAlpha: m.coreAlpha,
            isLeaf: n.is_leaf,
            isSelected,
          }) : ''}
          ${showTitle ? `<text x="${(cr.x + 6).toFixed(1)}" y="${(cr.y + 15).toFixed(1)}" font-family="var(--font-sans)" font-size="10.5" font-weight="${n.is_leaf ? 700 : 600}" fill="var(--ink-primary)">${escapeHtml(trimLabel(n.short_label, maxChars))}</text>` : ''}
          ${showMeta ? `<text x="${(cr.x + 6).toFixed(1)}" y="${(cr.y + 28).toFixed(1)}" font-family="var(--font-mono)" font-size="8.8" fill="var(--ink-muted)">${n.year}${n.is_leaf ? ' · LEAF' : ''}</text>` : ''}
          ${cr.w >= 110 && cr.h >= 64 ? `<text x="${(cr.x + 6).toFixed(1)}" y="${(cr.y + 41).toFixed(1)}" font-family="var(--font-mono)" font-size="8.5" fill="${hue}">${escapeHtml(trimLabel((n.scent_tags || []).slice(0, 2).join(' · '), maxChars + 4))}</text>` : ''}
        </g>
      `;
    }).join('');

    return `
      <g>
        <rect x="${gr.x.toFixed(1)}" y="${gr.y.toFixed(1)}" width="${gr.w.toFixed(1)}" height="${gr.h.toFixed(1)}" fill="var(--paper-surface)" stroke="var(--ink-primary)" stroke-width="0.9" />
        <rect x="${gr.x.toFixed(1)}" y="${gr.y.toFixed(1)}" width="${gr.w.toFixed(1)}" height="${headerH}" fill="var(--paper-band)" stroke="var(--rule-hairline)" stroke-width="0.75" />
        <rect x="${gr.x.toFixed(1)}" y="${gr.y.toFixed(1)}" width="4" height="${headerH}" fill="${gr.hue}" />
        ${gr.w >= 65 ? `<text x="${(gr.x + 9).toFixed(1)}" y="${(gr.y + 14.5).toFixed(1)}" font-family="var(--font-serif)" font-size="11.5" font-weight="600" fill="var(--ink-primary)">${escapeHtml(trimLabel(gr.label, Math.floor((gr.w - 20) / 6.5)))} (${gr.nodes.length})</text>` : ''}
        ${cellsSvg}
      </g>
    `;
  }).join('');

  return `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="Shneiderman Space-Filling Hardening Treemap">${groupSvgs}</svg>`;
}

export function renderTreemapMarkup(graph, visibleIds, state, width = 1240, groupBy = 'lineage') {
  return renderTreemapSvg(graph, visibleIds, state, width, groupBy);
}

function renderRadialSvg(graph, visibleIds, state, width) {
  const height = 640;
  const layout = computeRadialTreeLayout(graph, visibleIds, { width, height });
  const ringYears = [1965, 1980, 1995, 2005, 2015, 2022, 2026];
  const activeNodeId = state.hoveredNodeId || state.selectedNodeId;
  const rel = activeNodeId ? graph.getAncestorsAndDescendants(activeNodeId) : null;

  // Place chronological ring tick labels along the clean inter-sector axis ray between the
  // first and second sectors (top-right ~1:00 open gap) so 2026 never collides with outer node labels!
  const axisAngle = layout.sectors.length >= 2
    ? layout.sectors[0].endA + 0.027
    : -Math.PI / 3;
  const axisCos = Math.cos(axisAngle);
  const axisSin = Math.sin(axisAngle);

  const ringsSvg = ringYears.map((yr) => {
    const t = Math.pow((yr - 1965) / (2026 - 1965), 0.85);
    const r = layout.minR + t * (layout.maxR - layout.minR);
    const tx = layout.cx + (r - (yr === 2026 ? 9 : 0)) * axisCos;
    const ty = layout.cy + (r - (yr === 2026 ? 9 : 0)) * axisSin;
    return `
      <circle cx="${layout.cx}" cy="${layout.cy}" r="${r.toFixed(1)}" fill="none" stroke="${yr === 2026 ? 'var(--ink-primary)' : 'var(--rule-hairline)'}" stroke-width="${yr === 2026 ? 0.9 : 0.7}" stroke-dasharray="${yr === 2026 ? 'none' : '3 3'}" />
      <text x="${tx.toFixed(1)}" y="${(ty + 3).toFixed(1)}" text-anchor="middle" font-family="var(--font-mono)" font-size="8.5" font-weight="${yr === 2026 ? '700' : '500'}" fill="${yr === 2026 ? 'var(--ink-primary)' : 'var(--ink-muted)'}" style="paint-order:stroke;stroke:var(--paper-surface);stroke-width:3.2px;stroke-linejoin:round;">${yr}</text>
    `;
  }).join('');

  // OS Lineage angular sector rays & subtle perimeter sector badges placed cleanly outside the leaf label ring
  const sectorsSvg = layout.sectors.map((sec) => {
    const x1 = layout.cx + layout.minR * Math.cos(sec.startA);
    const y1 = layout.cy + layout.minR * Math.sin(sec.startA);
    const x2 = layout.cx + (layout.maxR + 12) * Math.cos(sec.startA);
    const y2 = layout.cy + (layout.maxR + 12) * Math.sin(sec.startA);

    // Subtle colored arc on the outer rim indicating OS lineage sector cleanly without colliding with leaf text
    const arcR = layout.maxR + 6;
    const ax1 = layout.cx + arcR * Math.cos(sec.startA);
    const ay1 = layout.cy + arcR * Math.sin(sec.startA);
    const ax2 = layout.cx + arcR * Math.cos(sec.endA);
    const ay2 = layout.cy + arcR * Math.sin(sec.endA);
    const largeArc = (sec.endA - sec.startA) > Math.PI ? 1 : 0;

    const badgeR = layout.maxR + 126;
    const bx = Math.max(88, Math.min(width - 88, layout.cx + badgeR * Math.cos(sec.midA)));
    const by = Math.max(18, Math.min(height - 12, layout.cy + badgeR * Math.sin(sec.midA)));
    const anchor = Math.cos(sec.midA) > 0.25 ? 'start' : (Math.cos(sec.midA) < -0.25 ? 'end' : 'middle');

    return `
      <line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="var(--rule-hairline)" stroke-width="0.75" />
      <path d="M ${ax1.toFixed(1)} ${ay1.toFixed(1)} A ${arcR.toFixed(1)} ${arcR.toFixed(1)} 0 ${largeArc} 1 ${ax2.toFixed(1)} ${ay2.toFixed(1)}" fill="none" stroke="${sec.lineage.hue}" stroke-width="3" stroke-opacity="0.82" />
      <text x="${bx.toFixed(1)}" y="${by.toFixed(1)}" text-anchor="${anchor}" font-family="var(--font-serif)" font-size="11.5" font-weight="700" fill="${sec.lineage.hue}" style="paint-order:stroke;stroke:var(--paper-surface);stroke-width:3px;">${escapeHtml(sec.lineage.shortLabel)} (${sec.count})</text>
    `;
  }).join('');

  // Evolutionary parent-child radial arcs
  const edgesSvg = graph.edges.map((e) => {
    const p1 = layout.positions.get(e.from_node);
    const p2 = layout.positions.get(e.to_node);
    if (!p1 || !p2) return '';
    const hue = getLineage(p2.node.os_lineage).hue;
    const hi = Boolean(rel && rel.edgeIds.has(e.id));
    const dim = Boolean(activeNodeId && !hi);
    const midR = (p1.r + p2.r) / 2;
    const midA = (p1.angle + p2.angle) / 2;
    const mx = layout.cx + midR * Math.cos(midA);
    const my = layout.cy + midR * Math.sin(midA);
    return `<path d="M ${p1.x.toFixed(1)} ${p1.y.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}" fill="none" stroke="${hue}" stroke-width="${hi ? 2 : 1.05}" stroke-opacity="${dim ? 0.08 : (hi ? 0.95 : 0.45)}" />`;
  }).join('');

  // Manuel Lima internal chord cross-links pulling smoothly toward the center
  const crossLinksSvg = state.showCrossLinks ? graph.crossLinks.map((cl) => {
    const p1 = layout.positions.get(cl.from_node);
    const p2 = layout.positions.get(cl.to_node);
    if (!p1 || !p2) return '';
    const hi = Boolean(rel && rel.peerCrossLinkIds.has(cl.id));
    const dim = Boolean(activeNodeId && !hi);
    const hue = getLineage(p1.node.os_lineage).hue;
    // Pull control point toward center for clean Lima radial chord bundling
    const pull = 0.34;
    const qx = layout.cx * (1 - pull) + ((p1.x + p2.x) / 2) * pull;
    const qy = layout.cy * (1 - pull) + ((p1.y + p2.y) / 2) * pull;
    return `<path d="M ${p1.x.toFixed(1)} ${p1.y.toFixed(1)} Q ${qx.toFixed(1)} ${qy.toFixed(1)} ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}" fill="none" stroke="${hue}" stroke-width="${hi ? 1.9 : 0.95}" stroke-dasharray="${hi ? 'none' : '3 3'}" stroke-opacity="${dim ? 0.05 : (hi ? 0.92 : 0.32)}" title="${escapeAttr(CROSS_LINK_LABELS[cl.relation] || cl.relation)}" />`;
  }).join('') : '';

  // Nodes + collision-relaxed radial perimeter labels for leaves & selected nodes
  const labelCandidates = [];
  const nodeGlyphsSvg = [];
  for (const pos of layout.positions.values()) {
    const n = pos.node;
    const lineage = getLineage(n.os_lineage);
    const hue = isLinuxPaxNode(n) ? 'var(--hue-linux-pax)' : lineage.hue;
    const m = glyphMetrics(n);
    const isSel = state.selectedNodeId === n.id;
    const hi = !activeNodeId || n.id === activeNodeId || rel.ancestors.has(n.id) || rel.descendants.has(n.id) || rel.peerNodes.has(n.id);
    const glyph = renderTierGlyphSvg(n.hardware_coupling_tier, {
      cx: pos.x,
      cy: pos.y,
      r: m.radius * 0.86,
      hue,
      coreAlpha: m.coreAlpha,
      isLeaf: n.is_leaf,
      isSelected: isSel,
    });

    nodeGlyphsSvg.push(`<g data-node-id="${escapeAttr(n.id)}" style="cursor:pointer;opacity:${hi ? 1 : 0.16};">${glyph}</g>`);

    const showLbl = n.is_leaf || isSel || (activeNodeId && hi);
    if (showLbl) {
      const rightSide = Math.cos(pos.angle) >= 0;
      // Place ALL radial labels strictly outside maxR + 16 so no label ever sits on top of inner glyphs!
      const lblR = layout.maxR + 18;
      labelCandidates.push({
        node: n,
        pos,
        rightSide,
        hi,
        isSel,
        lx: layout.cx + lblR * Math.cos(pos.angle),
        ly: layout.cy + lblR * Math.sin(pos.angle),
      });
    }
  }

  // Relax vertical spacing separately on left & right semicircles with symmetric bounds clamping
  for (const side of [true, false]) {
    const group = labelCandidates.filter((c) => c.rightSide === side).sort((a, b) => a.ly - b.ly);
    const minGap = 11.2;
    for (let i = 1; i < group.length; i += 1) {
      if (group[i].ly - group[i - 1].ly < minGap) {
        group[i].ly = group[i - 1].ly + minGap;
      }
    }
    // Pull back upward if bottom overflows height - 12
    const maxY = height - 12;
    if (group.length > 0 && group[group.length - 1].ly > maxY) {
      group[group.length - 1].ly = maxY;
      for (let i = group.length - 2; i >= 0; i -= 1) {
        if (group[i + 1].ly - group[i].ly < minGap) {
          group[i].ly = group[i + 1].ly - minGap;
        }
      }
    }
    // Push label X outside circle horizontally based on relaxed ly so leader lines stay clean
    for (const c of group) {
      const dy = c.ly - layout.cy;
      const safeR = layout.maxR + 14;
      const minHorizontal = Math.sqrt(Math.max(0, safeR * safeR - dy * dy)) + 8;
      c.lx = c.rightSide
        ? Math.max(c.lx, layout.cx + minHorizontal)
        : Math.min(c.lx, layout.cx - minHorizontal);
    }
  }

  const radialLabelsSvg = labelCandidates.map((c) => {
    const anchor = c.rightSide ? 'start' : 'end';
    const clampedX = Math.max(12, Math.min(width - 12, c.lx));
    const clampedY = Math.max(14, Math.min(height - 10, c.ly));
    const elbowX = clampedX + (c.rightSide ? -4 : 4);
    return `
      <g data-node-id="${escapeAttr(c.node.id)}" style="cursor:pointer;opacity:${c.hi ? 1 : 0.16};">
        <line x1="${c.pos.x.toFixed(1)}" y1="${c.pos.y.toFixed(1)}" x2="${elbowX.toFixed(1)}" y2="${clampedY.toFixed(1)}" stroke="var(--ink-faint)" stroke-width="0.6" stroke-opacity="0.58" />
        <text x="${clampedX.toFixed(1)}" y="${(clampedY + 3).toFixed(1)}" text-anchor="${anchor}" font-family="var(--font-sans)" font-size="9.2" font-weight="${c.node.is_leaf || c.isSel ? 700 : 500}" fill="var(--ink-primary)" style="paint-order:stroke;stroke:var(--paper-surface);stroke-width:3px;">${escapeHtml(trimLabel(c.node.short_label, 21))}</text>
      </g>
    `;
  }).join('');

  return `
    <svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="Manuel Lima Radial Evolutionary Tree">
      <rect x="0" y="0" width="${width}" height="${height}" fill="var(--paper-surface)" />
      ${ringsSvg}
      ${sectorsSvg}
      ${edgesSvg}
      ${crossLinksSvg}
      ${nodeGlyphsSvg.join('')}
      ${radialLabelsSvg}
      <circle cx="${layout.cx}" cy="${layout.cy}" r="36" fill="var(--paper-bg)" stroke="var(--ink-primary)" stroke-width="0.9" />
      <text x="${layout.cx}" y="${layout.cy - 3}" text-anchor="middle" font-family="var(--font-serif)" font-size="11" font-weight="600" fill="var(--ink-primary)">1965</text>
      <text x="${layout.cx}" y="${layout.cy + 10}" text-anchor="middle" font-family="var(--font-mono)" font-size="8.5" fill="var(--ink-muted)">ROOTS</text>
    </svg>
  `;
}

function nodeWeight(n) {
  return (n.blast_radius_reduction || 2) * (n.maturity_score || 2) + (n.is_leaf ? 6 : 0);
}

function trimLabel(s, max) {
  const str = String(s || '');
  return str.length <= max ? str : `${str.slice(0, Math.max(2, max - 1))}…`;
}
