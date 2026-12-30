// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Archival Theme Controller (Dark Obsidian Default + Light Paper)
 *
 * Single source of truth for default theme presentation, URL hash / localStorage resolution,
 * dynamic favicon & theme-color synchronization, and WCAG 2.1 contrast auditing.
 */

export const DEFAULT_THEME = 'dark';
export const THEMES = Object.freeze(['dark', 'light']);
export const THEME_STORAGE_KEY = 'kha-atlas-theme';

/**
 * Canonical archival palettes matching web/styles/tokens.css exactly.
 * Verified in web/test/smoke.test.mjs for parity with CSS custom properties
 * and WCAG AA contrast ratios across all OS lineages and formal status marks.
 */
export const THEME_PALETTES = Object.freeze({
  dark: Object.freeze({
    '--paper-bg': '#161513',
    '--paper-surface': '#1E1C19',
    '--paper-recessed': '#2B2823',
    '--paper-band': '#25231F',
    '--paper-hover': '#332F29',
    '--ink-primary': '#EFECE4',
    '--ink-secondary': '#C5BFB3',
    '--ink-muted': '#9A9386',
    '--ink-faint': '#756F64',
    '--rule-hairline': '#34302A',
    '--rule-subtle': '#2A2722',
    '--rule-strong': '#C9C3B7',
    '--rule-accent': '#686258',
    '--hue-xnu': '#E86B50',
    '--hue-xnu-soft': '#311F1B',
    '--hue-linux': '#5BA3CC',
    '--hue-linux-soft': '#1B2932',
    '--hue-linux-pax': '#5EB5C9',
    '--hue-linux-pax-soft': '#1A2B30',
    '--hue-openbsd': '#E0A63A',
    '--hue-openbsd-soft': '#2E2618',
    '--hue-freebsd': '#56B288',
    '--hue-freebsd-soft': '#1A2C24',
    '--hue-netbsd': '#84B39D',
    '--hue-netbsd-soft': '#202B26',
    '--hue-cheri': '#9A86FA',
    '--hue-cheri-soft': '#26223A',
    '--hue-cheri-on-fill': '#161513',
    '--hue-microkernel': '#47B8BE',
    '--hue-microkernel-soft': '#182C2E',
    '--hue-fuchsia': '#52C2B6',
    '--hue-xous': '#4CC9A4',
    '--hue-xous-soft': '#172E27',
    '--hue-windows': '#B78FD0',
    '--hue-windows-soft': '#2B2231',
    '--hue-ancestral': '#C79E76',
    '--hue-ancestral-soft': '#2D251E',
    '--status-unsat': '#52C289',
    '--status-unsat-bg': '#182D22',
    '--status-prob': '#E4A842',
    '--status-prob-bg': '#2F2617',
    '--status-sat': '#EB6E68',
    '--status-sat-bg': '#321C1C',
  }),
  light: Object.freeze({
    '--paper-bg': '#F6F3EC',
    '--paper-surface': '#FBF9F4',
    '--paper-recessed': '#EDE8DC',
    '--paper-band': '#F0EBE0',
    '--paper-hover': '#E7E1D3',
    '--ink-primary': '#141412',
    '--ink-secondary': '#423F38',
    '--ink-muted': '#6A655A',
    '--ink-faint': '#989286',
    '--rule-hairline': '#D4CEC1',
    '--rule-subtle': '#E2DDD1',
    '--rule-strong': '#141412',
    '--rule-accent': '#8B8477',
    '--hue-xnu': '#B33A22',
    '--hue-xnu-soft': '#F5E1DC',
    '--hue-linux': '#1B4965',
    '--hue-linux-soft': '#DCE7EE',
    '--hue-linux-pax': '#296275',
    '--hue-linux-pax-soft': '#DCE8EC',
    '--hue-openbsd': '#99650B',
    '--hue-openbsd-soft': '#F3EAD7',
    '--hue-freebsd': '#286349',
    '--hue-freebsd-soft': '#DCECE4',
    '--hue-netbsd': '#4C6B5C',
    '--hue-netbsd-soft': '#E2EAE6',
    '--hue-cheri': '#4A2CC4',
    '--hue-cheri-soft': '#E5E0F8',
    '--hue-cheri-on-fill': '#FFFFFF',
    '--hue-microkernel': '#0F6C72',
    '--hue-microkernel-soft': '#DAECEE',
    '--hue-fuchsia': '#1B7A72',
    '--hue-xous': '#0E6F57',
    '--hue-xous-soft': '#D8EFE7',
    '--hue-windows': '#6A497A',
    '--hue-windows-soft': '#EAE2EF',
    '--hue-ancestral': '#785A40',
    '--hue-ancestral-soft': '#ECE5DC',
    '--status-unsat': '#1A6945',
    '--status-unsat-bg': '#E0F0E7',
    '--status-prob': '#9E5E0B',
    '--status-prob-bg': '#F6EBD8',
    '--status-sat': '#A52525',
    '--status-sat-bg': '#F7E1E1',
  }),
});

export function normalizeTheme(value) {
  if (typeof value !== 'string') return null;
  const clean = value.trim().toLowerCase();
  return clean === 'dark' || clean === 'light' ? clean : null;
}

export function parseThemeFromHash(hash) {
  const raw = String(hash || '').replace(/^#/, '');
  if (!raw) return null;
  const params = new URLSearchParams(raw);
  return normalizeTheme(params.get('theme'));
}

export function readStoredTheme(storage) {
  if (!storage || typeof storage.getItem !== 'function') return null;
  try {
    return normalizeTheme(storage.getItem(THEME_STORAGE_KEY));
  } catch {
    return null;
  }
}

export function persistTheme(theme, storage) {
  const valid = normalizeTheme(theme);
  if (!valid || !storage || typeof storage.setItem !== 'function') return false;
  try {
    storage.setItem(THEME_STORAGE_KEY, valid);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves the active theme with strict precedence:
 *   1. Explicit URL hash (`#theme=light` / `#theme=dark`)
 *   2. Stored user preference in localStorage
 *   3. Default museum presentation (`dark`)
 */
export function resolveInitialTheme({ hash = '', storage = null } = {}) {
  return parseThemeFromHash(hash) || readStoredTheme(storage) || DEFAULT_THEME;
}

export function buildFaviconDataUri(theme) {
  const pal = THEME_PALETTES[normalizeTheme(theme) || DEFAULT_THEME];
  const bg = encodeURIComponent(pal['--paper-bg']);
  const cheri = encodeURIComponent(pal['--hue-cheri']);
  return `data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect width='24' height='24' fill='${bg}'/%3E%3Cpolygon points='11,3 19,12 11,21 3,12' fill='none' stroke='${cheri}' stroke-width='2'/%3E%3Cpolygon points='11,7 15,12 11,17 7,12' fill='${cheri}'/%3E%3Crect x='17' y='3' width='4' height='4' fill='${cheri}'/%3E%3C/svg%3E`;
}

export function applyThemeToDocument(theme, doc = typeof document !== 'undefined' ? document : null) {
  const valid = normalizeTheme(theme) || DEFAULT_THEME;
  if (!doc) return valid;
  if (doc.documentElement) {
    doc.documentElement.dataset.theme = valid;
  }
  const pal = THEME_PALETTES[valid];
  const metaTheme = doc.getElementById('meta-theme-color');
  if (metaTheme) {
    metaTheme.setAttribute('content', pal['--paper-bg']);
  }
  const favicon = doc.getElementById('atlas-favicon');
  if (favicon) {
    favicon.setAttribute('href', buildFaviconDataUri(valid));
  }
  return valid;
}

/**
 * WCAG 2.1 relative luminance and contrast ratio utilities for automated palette verification.
 */
export function relativeLuminance(hex) {
  const clean = String(hex || '').replace('#', '');
  if (!/^[0-9A-Fa-f]{6}$/.test(clean)) {
    throw new Error(`Invalid 6-digit hex color: ${hex}`);
  }
  const [r, g, b] = [0, 2, 4].map((offset) => {
    const channel = parseInt(clean.slice(offset, offset + 2), 16) / 255;
    return channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrastRatio(hexA, hexB) {
  const lA = relativeLuminance(hexA);
  const lB = relativeLuminance(hexB);
  return (Math.max(lA, lB) + 0.05) / (Math.min(lA, lB) + 0.05);
}
