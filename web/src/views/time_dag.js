// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — LATCH 1: Time Chronological Evolutionary DAG (1965–2026)
 *
 * Synthesizes:
 *  - Eylenburg / Gnuclad chronological horizontal OS tracks + orthogonal branching
 *  - Edward Tufte high data-ink ratio & crisp archival hairlines
 *  - Jacques Bertin categorical OS hue, hardware coupling silhouettes & quantitative size/luminance
 *  - Otto Neurath ISOTYPE icon repetition (at Cooper micro-zoom layer)
 *  - Manuel Lima non-hierarchical Cross-Links translucent Bezier arcs
 *  - Christopher Alexander Semi-Lattice multi-parent hover illumination
 *  - Jock Mackinlay Focus+Context fisheye distortion (era X + lane Y)
 *  - Muriel Cooper continuous semantic Z-depth zoom (0.6x -> 1.2x -> 2.2x)
 *  - Stuart Card inline Information Scent micro-tags
 *  - Bret Victor integrated 1965–2026 Timeline Scrubber
 */

import {
  OS_LINEAGES,
  getLineage,
  getTier,
  glyphMetrics,
  renderTierGlyphSvg,
  CROSS_LINK_LABELS,
  EDGE_RELATION_LABELS,
  ADOPTION_LABELS,
} from '../visuals/semiotics.js';
import { renderSvgIsotypeRow, escapeHtml, escapeAttr } from '../visuals/isotype.js';
import { isLinuxPaxNode } from '../data/graph.js';

const MIN_YEAR = 1965;
const MAX_YEAR = 2026;

/**
 * Furnas / Sarkar-Brown 1D Graphical Fisheye Transform.
 * Strictly monotonic, continuous, preserves [0, span] exact endpoints.
 * Magnifies around `focusPos` by distortion factor `d` (> 0).
 */
export function applyFisheye1D(pos, focusPos, span, distortion = 2.4) {
  if (distortion <= 0 || span <= 0) return pos;
  const clamped = Math.max(0, Math.min(span, pos));
  const f = Math.max(0, Math.min(span, focusPos));
  const delta = clamped - f;
  if (Math.abs(delta) < 1e-6) return f;
  const maxDist = delta > 0 ? (span - f) : f;
  if (maxDist < 1e-6) return clamped;
  const norm = Math.abs(delta) / maxDist;
  const warped = ((distortion + 1) * norm) / (distortion * norm + 1);
  return f + Math.sign(delta) * warped * maxDist;
}

/**
 * Piecewise-monotonic archival chronological scale (1965–2026) calibrated to historical
 * era density so 1965–1995 roots stay compact while 2015–2026 leaves breathe cleanly.
 * Returns normalized position u in [0, 1].
 */
export function yearToNormalizedU(year) {
  const y = Math.max(MIN_YEAR, Math.min(MAX_YEAR, Number(year) || MIN_YEAR));
  // Piecewise breakpoints: [year, u] — strictly increasing, calibrated to archival era density
  const stops = [
    [1965, 0.00],
    [1980, 0.07],
    [1995, 0.16],
    [2005, 0.30],
    [2013, 0.46],
    [2018, 0.63],
    [2022, 0.81],
    [2026, 1.00],
  ];
  for (let i = 0; i < stops.length - 1; i += 1) {
    const [y0, u0] = stops[i];
    const [y1, u1] = stops[i + 1];
    if (y <= y1) {
      const t = (y - y0) / (y1 - y0);
      return u0 + t * (u1 - u0);
    }
  }
  return 1;
}

/**
 * Maps a year to exact SVG X coordinate, applying Mackinlay Focus+Context fisheye when enabled.
 */
export function computeTimeAxisX(year, {
  leftMargin = 156,
  plotWidth = 1280,
  fisheyeEnabled = false,
  focusYear = 2021,
  distortion = 2.3,
} = {}) {
  const rawX = yearToNormalizedU(year) * plotWidth;
  if (!fisheyeEnabled) return leftMargin + rawX;
  const focusX = yearToNormalizedU(focusYear) * plotWidth;
  return leftMargin + applyFisheye1D(rawX, focusX, plotWidth, distortion);
}

/**
 * Collision-free horizontal Gnuclad sub-track packing inside each OS lineage lane.
 * Ensures zero overlapping node labels across the entire 1965–2026 timeline!
 */
export function layoutChronologicalDag(graph, {
  visibleIds,
  zoom = 1.0,
  fisheyeEnabled = false,
  focusYear = 2021,
  focusLineage = null,
  viewportWidth = 1380,
} = {}) {
  const leftMargin = 148;
  const rightMargin = 224;
  const topHeaderHeight = 54;
  const bottomPad = 24;

  const basePlotWidth = Math.max(1040, viewportWidth - leftMargin - rightMargin - 16);
  const plotWidth = Math.round(basePlotWidth * Math.max(0.68, Math.min(2.35, zoom)));
  const totalWidth = leftMargin + plotWidth + rightMargin;

  const xOfYear = (yr) => computeTimeAxisX(yr, {
    leftMargin,
    plotWidth,
    fisheyeEnabled,
    focusYear,
    distortion: 2.3,
  });

  // Determine active lineages (keep canonical Bertin order)
  const activeLineages = OS_LINEAGES.filter((l) =>
    graph.nodes.some((n) => n.os_lineage === l.id && visibleIds.has(n.id))
  );

  // Estimate horizontal space required per node label at current zoom so tracks NEVER collide
  const isMicro = zoom >= 1.55;
  const isPanorama = zoom < 0.92;
  const baseRowPitch = isMicro ? 48 : (isPanorama ? 20 : 25);

  const laneLayouts = [];
  const nodePositions = new Map();

  // First pass: assign collision-free sub-tracks within each OS lane
  const laneTrackDrafts = activeLineages.map((lineage) => {
    const laneNodes = graph.nodes
      .filter((n) => n.os_lineage === lineage.id && visibleIds.has(n.id))
      .sort((a, b) => {
        // Put Linux PaX/grsec catalyst nodes together cleanly
        if (lineage.id === 'linux') {
          const pa = isLinuxPaxNode(a) ? 0 : 1;
          const pb = isLinuxPaxNode(b) ? 0 : 1;
          if (pa !== pb) return pa - pb;
        }
        return a.year - b.year || a.id.localeCompare(b.id);
      });

    // Separate PaX sub-tracks from mainline Linux tracks for crystal clarity
    const groups = lineage.id === 'linux'
      ? [
          { subLabel: 'PaX / grsec', nodes: laneNodes.filter((n) => isLinuxPaxNode(n)) },
          { subLabel: 'Mainline / KSPP', nodes: laneNodes.filter((n) => !isLinuxPaxNode(n)) },
        ].filter((g) => g.nodes.length > 0)
      : [{ subLabel: null, nodes: laneNodes }];

    const tracks = []; // Array of { subLabel, occupiedRightX, items[] }
    for (const grp of groups) {
      const groupStartTrackIdx = tracks.length;
      const sorted = [...grp.nodes].sort((a, b) => a.year - b.year || (b.is_leaf ? 1 : 0) - (a.is_leaf ? 1 : 0));

      for (const node of sorted) {
        const x = xOfYear(node.year);
        const displayLabel = isPanorama ? truncateText(node.short_label, 18) : truncateText(node.short_label, 22);
        const labelChars = displayLabel.length;
        const primaryScent = truncateText((node.scent_tags || [])[0] || '', 11);
        const hasInlineScent = !isPanorama && (node.is_leaf || node.hardware_coupling_tier === 'hardware_capability' || node.hardware_coupling_tier === 'custom_silicon_tcb');
        const scentExtra = hasInlineScent ? (node.is_leaf ? 44 : (primaryScent.length * 5.2 + 14)) : 0;
        const charPx = isMicro ? 6.9 : (isPanorama ? 5.6 : 6.1);
        const neededRight = x + 15 + labelChars * charPx + scentExtra;
        const neededLeft = x - 12;

        let placedTrack = null;
        for (let t = groupStartTrackIdx; t < tracks.length; t += 1) {
          if (tracks[t].occupiedRightX <= neededLeft) {
            placedTrack = tracks[t];
            break;
          }
        }
        if (!placedTrack) {
          placedTrack = {
            subLabel: tracks.length === groupStartTrackIdx ? grp.subLabel : null,
            occupiedRightX: -Infinity,
            items: [],
          };
          tracks.push(placedTrack);
        }
        placedTrack.occupiedRightX = neededRight;
        placedTrack.items.push({ node, x });
      }
    }

    const isFocusedLane = fisheyeEnabled && focusLineage === lineage.id;
    const lanePitch = fisheyeEnabled
      ? (isFocusedLane ? baseRowPitch * 1.42 : (focusLineage ? baseRowPitch * 0.78 : baseRowPitch))
      : baseRowPitch;

    const lanePadY = isFocusedLane ? 14 : 9;
    const height = Math.max(lanePitch + lanePadY * 2 + 12, tracks.length * lanePitch + lanePadY * 2);

    return {
      lineage,
      tracks,
      lanePitch,
      lanePadY,
      height,
      isFocusedLane,
    };
  });

  // Second pass: stack lanes vertically with crisp museum margins
  let cursorY = topHeaderHeight;
  for (const draft of laneTrackDrafts) {
    const yTop = cursorY;
    const yBottom = cursorY + draft.height;
    const trackCenters = [];

    draft.tracks.forEach((tr, ti) => {
      const cy = yTop + draft.lanePadY + (ti + 0.5) * draft.lanePitch;
      trackCenters.push({ cy, subLabel: tr.subLabel });
      for (const item of tr.items) {
        nodePositions.set(item.node.id, {
          node: item.node,
          x: item.x,
          y: cy,
          laneId: draft.lineage.id,
          trackIndex: ti,
          isPax: isLinuxPaxNode(item.node),
        });
      }
    });

    laneLayouts.push({
      lineage: draft.lineage,
      yTop,
      yBottom,
      height: draft.height,
      trackCount: draft.tracks.length,
      trackCenters,
      isFocusedLane: draft.isFocusedLane,
      nodeCount: draft.tracks.reduce((acc, t) => acc + t.items.length, 0),
    });

    cursorY = yBottom;
  }

  const totalHeight = Math.max(480, cursorY + bottomPad);

  // Era band coordinates
  const eraBands = graph.eras.map((era, idx) => {
    const x0 = xOfYear(Math.max(MIN_YEAR, era.start_year));
    const x1 = xOfYear(Math.min(MAX_YEAR, era.end_year));
    return {
      era,
      idx,
      x0,
      x1,
      width: Math.max(0, x1 - x0),
      midX: (x0 + x1) / 2,
    };
  });

  // Honest chronological tick marks along top axis
  const tickYears = [1965, 1975, 1985, 1995, 2000, 2005, 2010, 2014, 2018, 2020, 2022, 2024, 2026];
  const ticks = tickYears.map((yr) => ({ year: yr, x: xOfYear(yr) }));

  return {
    leftMargin,
    rightMargin,
    topHeaderHeight,
    plotWidth,
    totalWidth,
    totalHeight,
    laneLayouts,
    nodePositions,
    eraBands,
    ticks,
    xOfYear,
    zoomTier: isMicro ? 'micro' : (isPanorama ? 'panorama' : 'divergence'),
  };
}

/**
 * Renders LATCH 1: Chronological Evolutionary DAG into container.
 */
export function renderTimeDagView(container, graph, state, callbacks) {
  const visibleIds = graph.filterNodes(state.filters);
  const viewportWidth = Math.max(1080, container.clientWidth || 1380);

  const layout = layoutChronologicalDag(graph, {
    visibleIds,
    zoom: state.zoom,
    fisheyeEnabled: state.fisheyeEnabled,
    focusYear: state.focusYear,
    focusLineage: state.focusLineage,
    viewportWidth,
  });

  const activeNodeId = state.hoveredNodeId || state.selectedNodeId;
  const relFocus = activeNodeId ? graph.getAncestorsAndDescendants(activeNodeId) : null;
  const essaySet = state.activeEssayNodeIds && state.activeEssayNodeIds.size > 0
    ? state.activeEssayNodeIds
    : null;
  const scrubberYear = state.scrubberYear;

  const isNodeHighlighted = (nodeId) => {
    if (activeNodeId) {
      return nodeId === activeNodeId
        || relFocus.ancestors.has(nodeId)
        || relFocus.descendants.has(nodeId)
        || relFocus.peerNodes.has(nodeId);
    }
    if (essaySet) return essaySet.has(nodeId);
    return true;
  };

  const isDimMode = Boolean(activeNodeId || essaySet);

  // ── Build SVG Layers (strict archival painter's order) ──
  const eraBandsSvg = layout.eraBands.map((eb) => {
    const isFocusedEra = state.fisheyeEnabled
      && state.focusYear >= eb.era.start_year
      && state.focusYear <= eb.era.end_year;
    const altClass = eb.idx % 2 === 1 ? ' is-alt' : '';
    const focusClass = isFocusedEra ? ' is-focused' : '';
    const shortEraName = eb.width > 125 ? eb.era.name : `${eb.era.start_year}–${eb.era.end_year}`;
    return `
      <g class="dag-era-col" data-era-mid="${Math.round((eb.era.start_year + eb.era.end_year) / 2)}">
        <rect class="dag-era-band${altClass}${focusClass}" x="${eb.x0.toFixed(1)}" y="${layout.topHeaderHeight}" width="${eb.width.toFixed(1)}" height="${(layout.totalHeight - layout.topHeaderHeight).toFixed(1)}" />
        <line x1="${eb.x0.toFixed(1)}" y1="0" x2="${eb.x0.toFixed(1)}" y2="${layout.totalHeight}" stroke="var(--rule-hairline)" stroke-width="0.75" />
        <rect x="${eb.x0.toFixed(1)}" y="0" width="${eb.width.toFixed(1)}" height="32" fill="${isFocusedEra ? 'var(--hue-cheri-soft)' : 'var(--paper-band)'}" stroke="var(--rule-hairline)" stroke-width="0.75" style="cursor:pointer" data-focus-year="${Math.round((eb.era.start_year + eb.era.end_year) / 2)}" />
        ${eb.width >= 58 ? `
          <text x="${(eb.x0 + 6).toFixed(1)}" y="13" font-family="var(--font-mono)" font-size="9" fill="var(--ink-muted)" letter-spacing="0.04em" pointer-events="none">${eb.era.start_year}–${eb.era.end_year}</text>
          <text x="${(eb.x0 + 6).toFixed(1)}" y="25" font-family="var(--font-serif)" font-size="10.5" font-weight="600" fill="var(--ink-primary)" pointer-events="none">${escapeHtml(truncateText(shortEraName, Math.floor(eb.width / 6.3)))}</text>
        ` : ''}
      </g>
    `;
  }).join('');

  // Chronological year ruler ticks (suppress colliding tick labels under heavy fisheye compression)
  let lastTickLabelX = -Infinity;
  const ticksSvg = layout.ticks.map((tk) => {
    const showText = tk.year === 2026 || (tk.x - lastTickLabelX >= 34);
    if (showText) lastTickLabelX = tk.x;
    return `
      <g>
        <line x1="${tk.x.toFixed(1)}" y1="32" x2="${tk.x.toFixed(1)}" y2="${layout.totalHeight}" stroke="var(--rule-subtle)" stroke-width="0.6" stroke-dasharray="2 3" />
        <line x1="${tk.x.toFixed(1)}" y1="32" x2="${tk.x.toFixed(1)}" y2="38" stroke="var(--ink-primary)" stroke-width="0.9" />
        ${showText ? `<text x="${(tk.x + 3).toFixed(1)}" y="49" font-family="var(--font-mono)" font-size="10" font-weight="${tk.year === 2026 ? '700' : '500'}" fill="${tk.year === 2026 ? 'var(--ink-primary)' : 'var(--ink-muted)'}">${tk.year}</text>` : ''}
      </g>
    `;
  }).join('');

  // Bret Victor Timeline Scrubber vertical cursor line (when < 2026)
  const scrubberX = layout.xOfYear(scrubberYear);
  const scrubberLineSvg = scrubberYear < MAX_YEAR ? `
    <g pointer-events="none">
      <rect x="${scrubberX.toFixed(1)}" y="${layout.topHeaderHeight}" width="${Math.max(0, layout.totalWidth - scrubberX).toFixed(1)}" height="${(layout.totalHeight - layout.topHeaderHeight).toFixed(1)}" fill="var(--paper-bg)" fill-opacity="0.62" />
      <line x1="${scrubberX.toFixed(1)}" y1="32" x2="${scrubberX.toFixed(1)}" y2="${layout.totalHeight}" stroke="var(--hue-xnu)" stroke-width="1.4" stroke-dasharray="4 2" />
      <rect x="${(scrubberX - 20).toFixed(1)}" y="34" width="40" height="17" fill="var(--hue-xnu)" />
      <text x="${scrubberX.toFixed(1)}" y="46" text-anchor="middle" font-family="var(--font-mono)" font-size="10" font-weight="700" fill="var(--paper-bg)">${scrubberYear}</text>
    </g>
  ` : '';

  // OS Lineage Swimlanes (Left axis headers + horizontal guidelines)
  const lanesSvg = layout.laneLayouts.map((lane, i) => {
    const altClass = i % 2 === 1 ? ' is-alt' : '';
    const focusClass = lane.isFocusedLane ? ' is-focused' : '';
    const subLabelsSvg = lane.trackCenters
      .filter((tc) => tc.subLabel)
      .map((tc) => `<text x="${layout.leftMargin - 8}" y="${(tc.cy + 3).toFixed(1)}" text-anchor="end" font-family="var(--font-mono)" font-size="8.5" fill="var(--ink-muted)">${escapeHtml(tc.subLabel)}</text>`)
      .join('');

    return `
      <g class="dag-lane-group">
        <rect class="dag-lane-band${altClass}${focusClass}" x="${layout.leftMargin}" y="${lane.yTop.toFixed(1)}" width="${(layout.totalWidth - layout.leftMargin).toFixed(1)}" height="${lane.height.toFixed(1)}" />
        <line x1="0" y1="${lane.yBottom.toFixed(1)}" x2="${layout.totalWidth}" y2="${lane.yBottom.toFixed(1)}" stroke="var(--rule-hairline)" stroke-width="0.75" />
        <rect x="0" y="${lane.yTop.toFixed(1)}" width="${layout.leftMargin}" height="${lane.height.toFixed(1)}" fill="${lane.isFocusedLane ? lane.lineage.softBg : 'var(--paper-surface)'}" stroke="var(--rule-hairline)" stroke-width="0.75" style="cursor:pointer" data-focus-lineage="${lane.lineage.id}" />
        <rect x="0" y="${lane.yTop.toFixed(1)}" width="4" height="${lane.height.toFixed(1)}" fill="${lane.lineage.hue}" />
        <text x="12" y="${(lane.yTop + 18).toFixed(1)}" font-family="var(--font-serif)" font-size="12.5" font-weight="600" fill="var(--ink-primary)" pointer-events="none">${escapeHtml(lane.lineage.shortLabel)}</text>
        <text x="12" y="${(lane.yTop + 31).toFixed(1)}" font-family="var(--font-mono)" font-size="9.5" fill="var(--ink-muted)" pointer-events="none">${lane.nodeCount} nodes</text>
        ${subLabelsSvg}
      </g>
    `;
  }).join('');

  // Subtle Gnuclad Lifespan Rails (year -> end_year or 2026)
  const lifespanRailsSvg = [];
  for (const pos of layout.nodePositions.values()) {
    const n = pos.node;
    if (n.year > scrubberYear) continue;
    const endYr = n.end_year ? Math.min(n.end_year, scrubberYear) : (n.is_leaf ? Math.min(MAX_YEAR, scrubberYear) : null);
    if (!endYr || endYr <= n.year) continue;
    const x2 = layout.xOfYear(endYr);
    if (x2 - pos.x < 10) continue;
    const lineage = getLineage(n.os_lineage);
    const dimmed = isDimMode && !isNodeHighlighted(n.id);
    lifespanRailsSvg.push(`
      <g opacity="${dimmed ? '0.07' : '0.26'}" pointer-events="none">
        <line x1="${pos.x.toFixed(1)}" y1="${pos.y.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${pos.y.toFixed(1)}" stroke="${lineage.hue}" stroke-width="1" stroke-dasharray="${n.end_year ? '2 2' : 'none'}" />
        ${n.end_year ? `<line x1="${x2.toFixed(1)}" y1="${(pos.y - 3).toFixed(1)}" x2="${x2.toFixed(1)}" y2="${(pos.y + 3).toFixed(1)}" stroke="${lineage.hue}" stroke-width="1.2" />` : ''}
      </g>
    `);
  }

  // Parent-Child Evolutionary Edges (Gnuclad clean rounded elbows)
  const edgesSvg = graph.edges.map((edge) => {
    const p1 = layout.nodePositions.get(edge.from_node);
    const p2 = layout.nodePositions.get(edge.to_node);
    if (!p1 || !p2) return '';
    const futureEdge = p1.node.year > scrubberYear || p2.node.year > scrubberYear;
    const childLineage = getLineage(p2.node.os_lineage);
    const highlighted = Boolean(relFocus && relFocus.edgeIds.has(edge.id))
      || Boolean(essaySet && essaySet.has(edge.from_node) && essaySet.has(edge.to_node));
    const dimmed = futureEdge || (isDimMode && !highlighted);

    const pathD = buildStepPath(p1.x, p1.y, p2.x, p2.y);
    const cls = `dag-edge${dimmed ? ' is-dimmed' : ''}${highlighted ? ' is-highlighted' : ''}`;
    return `<path class="${cls}" d="${pathD}" stroke="${childLineage.hue}" stroke-width="${highlighted ? 2.1 : 1.15}" stroke-opacity="${dimmed ? 0.1 : 0.62}" />`;
  }).join('');

  // Manuel Lima Cross-Links (Translucent Cross-Lineage Network Arcs)
  const crossLinksSvg = state.showCrossLinks ? graph.crossLinks.map((cl) => {
    const p1 = layout.nodePositions.get(cl.from_node);
    const p2 = layout.nodePositions.get(cl.to_node);
    if (!p1 || !p2) return '';
    const futureLink = p1.node.year > scrubberYear || p2.node.year > scrubberYear;
    const highlighted = Boolean(relFocus && relFocus.peerCrossLinkIds.has(cl.id))
      || Boolean(essaySet && essaySet.has(cl.from_node) && essaySet.has(cl.to_node));
    const dimmed = futureLink || (isDimMode && !highlighted);

    const midX = (p1.x + p2.x) / 2;
    const dy = p2.y - p1.y;
    const arcBend = Math.sign(dy || 1) * Math.min(72, Math.max(26, Math.abs(dy) * 0.24));
    const c1x = p1.x + (midX - p1.x) * 0.55 + (Math.abs(p2.x - p1.x) < 40 ? 48 : 0);
    const c2x = p2.x - (p2.x - midX) * 0.55 + (Math.abs(p2.x - p1.x) < 40 ? 48 : 0);
    const d = `M ${p1.x.toFixed(1)} ${p1.y.toFixed(1)} C ${c1x.toFixed(1)} ${(p1.y + arcBend * 0.35).toFixed(1)}, ${c2x.toFixed(1)} ${(p2.y - arcBend * 0.35).toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
    const strokeColor = cl.relation === 'contrasts_with' ? 'var(--rule-accent)' : getLineage(p1.node.os_lineage).hue;
    const cls = `dag-crosslink${dimmed ? ' is-dimmed' : ''}${highlighted ? ' is-highlighted' : ''}`;

    const labelMidX = (p1.x + p2.x) / 2 + (Math.abs(p2.x - p1.x) < 40 ? 32 : 0);
    const labelMidY = (p1.y + p2.y) / 2;
    const labelTag = highlighted ? `
      <g pointer-events="none">
        <rect x="${(labelMidX - 46).toFixed(1)}" y="${(labelMidY - 8).toFixed(1)}" width="92" height="15" fill="var(--paper-surface)" stroke="${strokeColor}" stroke-width="0.75" />
        <text x="${labelMidX.toFixed(1)}" y="${(labelMidY + 2.5).toFixed(1)}" text-anchor="middle" font-family="var(--font-mono)" font-size="8.5" fill="var(--ink-primary)">${escapeHtml(CROSS_LINK_LABELS[cl.relation] || cl.relation)}</text>
      </g>
    ` : '';

    return `
      <g data-crosslink-id="${escapeAttr(cl.id)}">
        <path class="${cls}" d="${d}" stroke="${strokeColor}" stroke-width="${highlighted ? 1.85 : 1.0}" stroke-opacity="${dimmed ? 0.06 : 0.36}" marker-end="url(#crosslink-arrow)" />
        ${labelTag}
      </g>
    `;
  }).join('') : '';

  // Nodes (Jacques Bertin Silhouettes + Muriel Cooper Semantic Z-Depth Typography + Stuart Card Scent)
  const nodesSvg = [];
  for (const pos of layout.nodePositions.values()) {
    const node = pos.node;
    const lineage = getLineage(node.os_lineage);
    const metrics = glyphMetrics(node);
    const isSelected = state.selectedNodeId === node.id;
    const isHovered = state.hoveredNodeId === node.id;
    const isFuture = node.year > scrubberYear;
    const highlighted = isNodeHighlighted(node.id);
    const dimmed = !isFuture && isDimMode && !highlighted;
    const isEssayFocus = Boolean(essaySet && essaySet.has(node.id));

    const hue = pos.isPax ? 'var(--hue-linux-pax)' : lineage.hue;
    const r = metrics.radius * (layout.zoomTier === 'panorama' ? 0.78 : (layout.zoomTier === 'micro' ? 1.02 : 0.88));
    const glyphSvg = renderTierGlyphSvg(node.hardware_coupling_tier, {
      cx: 0,
      cy: 0,
      r,
      hue,
      coreAlpha: metrics.coreAlpha,
      isLeaf: node.is_leaf,
      isSelected: isSelected || isHovered,
    });

    const labelX = r + 5.5;
    const showLabel = layout.zoomTier !== 'panorama'
      || node.is_leaf
      || node.maturity_score >= 4
      || isSelected
      || isHovered
      || isEssayFocus;

    // Muriel Cooper Z-Depth Layers:
    //  Panorama: short_label for major/leaf nodes
    //  Divergence (default 1.0x): short_label + concise Stuart Card micro-scent tag on leaves/CHERI/GL2
    //  Micro (1.55x+): + ISA/HW dep annotation + Otto Neurath SVG ISOTYPE evidence strips!
    const displayLabel = layout.zoomTier === 'panorama'
      ? truncateText(node.short_label, 18)
      : (layout.zoomTier === 'micro' ? node.short_label : truncateText(node.short_label, 22));
    const primaryScent = truncateText((node.scent_tags || [])[0] || '', 11);
    const showScentInline = layout.zoomTier !== 'panorama' && (node.is_leaf || node.hardware_coupling_tier === 'hardware_capability' || node.hardware_coupling_tier === 'custom_silicon_tcb' || isSelected || isHovered);
    const scentBadgeText = node.is_leaf
      ? (layout.zoomTier === 'micro' ? `[${node.year}·LEAF]` : '[LEAF]')
      : `[${primaryScent}]`;

    let microLayerSvg = '';
    if (layout.zoomTier === 'micro') {
      const hwNames = (node.hardware_deps || []).slice(0, 2).map((id) => graph.hwById.get(id)?.name || id).join(' · ');
      const isoShields = renderSvgIsotypeRow('shield', (node.mitigated_exploit_class_ids || []).length || (node.categories || []).length, {
        x: labelX,
        y: 12,
        maxIcons: 4,
        size: 8.5,
        gap: 10,
        color: hue,
      });
      const isoSilicon = renderSvgIsotypeRow(
        node.hardware_coupling_tier === 'hardware_capability' ? 'cap_tag' : 'silicon',
        (node.hardware_deps || []).length,
        {
          x: labelX + 52,
          y: 12,
          maxIcons: 3,
          size: 8.5,
          gap: 10,
          color: 'var(--ink-secondary)',
        }
      );
      microLayerSvg = `
        <text x="${labelX.toFixed(1)}" y="10" font-family="var(--font-mono)" font-size="8.5" fill="var(--ink-muted)">${escapeHtml(truncateText(hwNames || ADOPTION_LABELS[node.adoption_status] || '', 34))}</text>
        ${isoShields}
        ${isoSilicon}
      `;
    }

    const cls = [
      'dag-node-group',
      dimmed ? 'is-dimmed' : '',
      isFuture ? 'is-future' : '',
      isEssayFocus ? 'is-essay-focus' : '',
    ].filter(Boolean).join(' ');

    nodesSvg.push(`
      <g class="${cls}" transform="translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})" data-node-id="${escapeAttr(node.id)}" tabindex="0" role="button" aria-label="${escapeAttr(node.name)} (${node.year})">
        ${(isSelected || isHovered) ? `<circle cx="0" cy="0" r="${(r + 6).toFixed(1)}" fill="${hue}" fill-opacity="0.14" stroke="${hue}" stroke-width="1" />` : ''}
        ${glyphSvg}
        ${showLabel ? `
          <text x="${labelX.toFixed(1)}" y="${layout.zoomTier === 'micro' ? -1.5 : 3.2}" font-family="var(--font-sans)" font-size="${layout.zoomTier === 'panorama' ? 9.5 : (layout.zoomTier === 'micro' ? 11 : 10.2)}" font-weight="${node.is_leaf || isSelected ? 700 : 500}" fill="var(--ink-primary)" style="paint-order:stroke;stroke:var(--paper-bg);stroke-width:3.6px;stroke-linejoin:round;">
            <tspan>${escapeHtml(displayLabel)}</tspan>${showScentInline ? `<tspan dx="4" font-family="var(--font-mono)" font-size="8" font-weight="600" fill="${node.is_leaf ? hue : 'var(--ink-muted)'}">${escapeHtml(scentBadgeText)}</tspan>` : ''}
          </text>
          ${microLayerSvg}
        ` : ''}
      </g>
    `);
  }

  const fisheyeBanner = state.fisheyeEnabled ? `
    <div class="fisheye-indicator">
      <span>MACKINLAY FOCUS+CONTEXT ACTIVE</span>
      <span>Era Focus: <strong>${state.focusYear}</strong>${state.focusLineage ? ` · Lane: <strong>${escapeHtml(getLineage(state.focusLineage).shortLabel)}</strong>` : ''}</span>
      <span style="color:var(--ink-muted)">Click any era header or OS lane to shift magnification</span>
    </div>
  ` : '';

  container.innerHTML = `
    <div class="time-dag-stage" id="time-dag-stage">
      ${fisheyeBanner}
      <svg class="time-dag-svg" width="${layout.totalWidth}" height="${layout.totalHeight}" viewBox="0 0 ${layout.totalWidth} ${layout.totalHeight}" role="img" aria-label="Chronological Evolutionary DAG of Kernel Hardening 1965 to 2026">
        <defs>
          <marker id="crosslink-arrow" viewBox="0 0 8 8" refX="6.5" refY="4" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
            <path d="M 0 1 L 7 4 L 0 7 z" fill="var(--ink-muted)" fill-opacity="0.7" />
          </marker>
        </defs>
        <rect x="0" y="0" width="${layout.totalWidth}" height="${layout.totalHeight}" fill="var(--paper-bg)" />
        <rect x="0" y="0" width="${layout.leftMargin}" height="${layout.topHeaderHeight}" fill="var(--paper-band)" stroke="var(--rule-hairline)" stroke-width="0.75" />
        <text x="12" y="21" font-family="var(--font-mono)" font-size="9.5" font-weight="700" fill="var(--ink-secondary)" letter-spacing="0.06em">OS LINEAGE</text>
        <text x="12" y="36" font-family="var(--font-mono)" font-size="8.5" fill="var(--ink-muted)">1965 ────────► 2026</text>
        <text x="12" y="49" font-family="var(--font-mono)" font-size="8.5" fill="var(--ink-muted)">Z-LAYER: ${layout.zoomTier.toUpperCase()}</text>
        ${eraBandsSvg}
        ${ticksSvg}
        ${lanesSvg}
        ${lifespanRailsSvg.join('')}
        ${edgesSvg}
        ${crossLinksSvg}
        ${scrubberLineSvg}
        ${nodesSvg.join('')}
      </svg>
    </div>
  `;

  // Wire pointer & keyboard interactions cleanly via delegation
  const svg = container.querySelector('.time-dag-svg');
  if (!svg) return;

  svg.addEventListener('click', (ev) => {
    const nodeEl = ev.target.closest('[data-node-id]');
    if (nodeEl) {
      callbacks.onSelectNode(nodeEl.getAttribute('data-node-id'));
      return;
    }
    const focusYearEl = ev.target.closest('[data-focus-year]');
    if (focusYearEl) {
      const yr = Number(focusYearEl.getAttribute('data-focus-year'));
      callbacks.onSetFisheyeFocus({ year: yr });
      return;
    }
    const focusLaneEl = ev.target.closest('[data-focus-lineage]');
    if (focusLaneEl) {
      const lid = focusLaneEl.getAttribute('data-focus-lineage');
      callbacks.onSetFisheyeFocus({ lineage: lid });
    }
  });

  svg.addEventListener('mouseover', (ev) => {
    const nodeEl = ev.target.closest('[data-node-id]');
    if (nodeEl) {
      const nid = nodeEl.getAttribute('data-node-id');
      callbacks.onHoverNode(nid, ev);
      return;
    }
    const clEl = ev.target.closest('[data-crosslink-id]');
    if (clEl) {
      const cid = clEl.getAttribute('data-crosslink-id');
      callbacks.onHoverCrossLink(cid, ev);
    }
  });

  svg.addEventListener('mousemove', (ev) => {
    if (ev.target.closest('[data-node-id]') || ev.target.closest('[data-crosslink-id]')) {
      callbacks.onMoveTooltip(ev);
    }
  });

  svg.addEventListener('mouseout', (ev) => {
    if (ev.target.closest('[data-node-id]') || ev.target.closest('[data-crosslink-id]')) {
      callbacks.onHoverNode(null, ev);
    }
  });

  svg.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' || ev.key === ' ') {
      const nodeEl = ev.target.closest('[data-node-id]');
      if (nodeEl) {
        ev.preventDefault();
        callbacks.onSelectNode(nodeEl.getAttribute('data-node-id'));
      }
    }
  });
}

function buildStepPath(x1, y1, x2, y2) {
  if (Math.abs(y1 - y2) < 1) {
    return `M ${x1.toFixed(1)} ${y1.toFixed(1)} L ${x2.toFixed(1)} ${y2.toFixed(1)}`;
  }
  const dx = x2 - x1;
  if (dx >= 18) {
    const midX = x1 + Math.min(dx * 0.48, 54);
    const r = Math.min(8, Math.abs(y2 - y1) / 2, Math.abs(midX - x1), Math.abs(x2 - midX));
    const sy = y2 > y1 ? 1 : -1;
    return [
      `M ${x1.toFixed(1)} ${y1.toFixed(1)}`,
      `H ${(midX - r).toFixed(1)}`,
      `Q ${midX.toFixed(1)} ${y1.toFixed(1)} ${midX.toFixed(1)} ${(y1 + sy * r).toFixed(1)}`,
      `V ${(y2 - sy * r).toFixed(1)}`,
      `Q ${midX.toFixed(1)} ${y2.toFixed(1)} ${(midX + r).toFixed(1)} ${y2.toFixed(1)}`,
      `H ${x2.toFixed(1)}`,
    ].join(' ');
  }
  // Smooth S-curve for tight same-year or cross-lane edges
  const cx1 = x1 + 26;
  const cx2 = x2 - 26;
  return `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${cx1.toFixed(1)} ${y1.toFixed(1)}, ${cx2.toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
}

function truncateText(str, maxLen) {
  const s = String(str || '');
  if (maxLen < 6) return '';
  return s.length <= maxLen ? s : `${s.slice(0, maxLen - 1)}…`;
}

export { EDGE_RELATION_LABELS, getTier };
