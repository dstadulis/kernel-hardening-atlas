// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Otto Neurath ISOTYPE Zero-Perspective Flat SVG Library
 *
 * Strict ISOTYPE rule:
 *  Represent quantities (hardware dependencies, mitigated exploit classes,
 *  corroborating primary sources, maturity score) ONLY by repeating identical
 *  small flat icons — NEVER by distorting icon scale!
 */

const ISOTYPE_PATHS = {
  // Silicon die with pins (hardware primitive dependency)
  silicon: `
    <rect x="3" y="3" width="6" height="6" fill="currentColor" />
    <path d="M4.5 1v1.6M7.5 1v1.6M4.5 9.4V11M7.5 9.4V11M1 4.5h1.6M1 7.5h1.6M9.4 4.5H11M9.4 7.5H11" stroke="currentColor" stroke-width="1.15" stroke-linecap="square" />
  `,
  // CHERI 128+1 Tagged capability diamond + detached tag pip
  cap_tag: `
    <polygon points="5.5,1.2 9.8,6 5.5,10.8 1.2,6" fill="none" stroke="currentColor" stroke-width="1.3" />
    <polygon points="5.5,3.5 7.5,6 5.5,8.5 3.5,6" fill="currentColor" />
    <rect x="8.8" y="1" width="2.4" height="2.4" fill="currentColor" />
  `,
  // Flat architectural shield (mitigated exploit class)
  shield: `
    <path d="M6 1.2L10.2 2.8V6.1C10.2 8.4 8.4 10.1 6 11C3.6 10.1 1.8 8.4 1.8 6.1V2.8L6 1.2Z" fill="currentColor" />
  `,
  // Flat TCB lock (immutability / blast-radius reduction unit)
  lock: `
    <path d="M3.6 5.2V3.8a2.4 2.4 0 0 1 4.8 0v1.4" fill="none" stroke="currentColor" stroke-width="1.25" />
    <rect x="2.4" y="5.2" width="7.2" height="5.4" fill="currentColor" />
  `,
  // Primary archival source document folio
  source: `
    <path d="M2.5 1.3H7.4L9.7 3.6V10.7H2.5V1.3Z" fill="none" stroke="currentColor" stroke-width="1.2" />
    <path d="M4.2 5.4H8M4.2 7.6H8" stroke="currentColor" stroke-width="1.1" />
  `,
  // Formal proof checkmark seal (Lean 4 / HOL / Z3 / TLA+)
  proof: `
    <rect x="1.5" y="1.5" width="9" height="9" fill="none" stroke="currentColor" stroke-width="1.2" />
    <path d="M3.6 6.1L5.3 7.8L8.6 4.2" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="square" />
  `,
  // Known bypass fracture mark
  bypass: `
    <path d="M6.4 1.2L2.8 6.3H6L5.2 10.8L9.2 5.5H6L6.4 1.2Z" fill="currentColor" />
  `,
  // 2026 active leaf terminal stem
  leaf: `
    <circle cx="6" cy="6" r="4.2" fill="none" stroke="currentColor" stroke-width="1.2" />
    <circle cx="6" cy="6" r="1.9" fill="currentColor" />
  `,
  // Nocturnal obsidian dark-mode crescent mark
  moon: `
    <path d="M8.9 7.8A4.2 4.2 0 0 1 4.2 3.1a4.2 4.2 0 1 0 4.7 4.7Z" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" />
  `,
  // Archival paper daylight solar mark
  sun: `
    <circle cx="6" cy="6" r="2.35" fill="none" stroke="currentColor" stroke-width="1.2" />
    <path d="M6 1.1v1.4M6 9.5v1.4M1.1 6h1.4M9.5 6h1.4M2.55 2.55l1 1M8.45 8.45l1 1M9.45 2.55l-1 1M3.55 8.45l-1 1" stroke="currentColor" stroke-width="1.15" stroke-linecap="square" />
  `,
};

export function renderIsotypeIcon(kind, { size = 11, color = 'currentColor', title = '' } = {}) {
  const inner = ISOTYPE_PATHS[kind] || ISOTYPE_PATHS.shield;
  const titleTag = title ? `<title>${escapeAttr(title)}</title>` : '';
  return `<svg class="iso-icon" width="${size}" height="${size}" viewBox="0 0 12 12" style="color:${color};display:inline-block;vertical-align:middle;flex-shrink:0;" aria-hidden="${title ? 'false' : 'true'}">${titleTag}${inner}</svg>`;
}

/**
 * Otto Neurath strict repetition strip: renders `count` identical small flat icons
 * up to `maxIcons` (with exact numeric count readout alongside for precision).
 */
export function renderIsotypeStrip(kind, count, {
  maxIcons = 6,
  size = 11,
  color = 'var(--ink-primary)',
  emptyLabel = '0',
  unitLabel = '',
} = {}) {
  const n = Math.max(0, Math.floor(Number(count) || 0));
  if (n === 0) {
    return `<span class="isotype-strip" title="0 ${escapeAttr(unitLabel)}"><span class="mono" style="font-size:10px;color:var(--ink-faint);">${escapeHtml(emptyLabel)}</span></span>`;
  }
  const visible = Math.min(n, maxIcons);
  const icons = [];
  for (let i = 0; i < visible; i += 1) {
    icons.push(renderIsotypeIcon(kind, { size, color }));
  }
  const overflow = n > maxIcons ? `<span class="mono" style="font-size:9.5px;color:var(--ink-muted);margin-left:2px;">+${n - maxIcons}</span>` : '';
  const suffix = unitLabel ? `<span class="mono" style="font-size:9.5px;color:var(--ink-muted);margin-left:4px;">${n} ${escapeHtml(unitLabel)}</span>` : `<span class="mono" style="font-size:9.5px;color:var(--ink-muted);margin-left:3px;">${n}</span>`;
  return `<span class="isotype-strip" title="${n} ${escapeAttr(unitLabel || kind)}">${icons.join('')}${overflow}${suffix}</span>`;
}

/**
 * Pure SVG group version of an ISOTYPE repetition strip for Cooper micro-zoom layer on SVG canvases.
 */
export function renderSvgIsotypeRow(kind, count, {
  x = 0,
  y = 0,
  maxIcons = 5,
  size = 9,
  gap = 11,
  color = 'var(--ink-secondary)',
} = {}) {
  const n = Math.max(0, Math.min(Math.floor(Number(count) || 0), maxIcons));
  if (n === 0) return '';
  const inner = ISOTYPE_PATHS[kind] || ISOTYPE_PATHS.shield;
  const scale = size / 12;
  const items = [];
  for (let i = 0; i < n; i += 1) {
    items.push(`<g transform="translate(${(x + i * gap).toFixed(1)}, ${y.toFixed(1)}) scale(${scale.toFixed(3)})" style="color:${color}">${inner}</g>`);
  }
  return items.join('');
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function escapeAttr(str) {
  return escapeHtml(str);
}
