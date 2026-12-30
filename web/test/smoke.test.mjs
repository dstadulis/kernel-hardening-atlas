// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Automated Web Architecture, Geometry & Corpus Smoke Tests */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  OS_LINEAGES,
  HARDWARE_TIERS,
  renderTierGlyphSvg,
  renderTierBadgeSvg,
} from '../src/visuals/semiotics.js';
import { renderIsotypeIcon, renderIsotypeStrip } from '../src/visuals/isotype.js';
import {
  DEFAULT_THEME,
  THEME_STORAGE_KEY,
  THEME_PALETTES,
  normalizeTheme,
  parseThemeFromHash,
  resolveInitialTheme,
  applyThemeToDocument,
  persistTheme,
  buildFaviconDataUri,
  contrastRatio,
} from '../src/visuals/theme.js';
import {
  applyFisheye1D,
  yearToNormalizedU,
  layoutChronologicalDag,
} from '../src/views/time_dag.js';
import {
  squarifyRects,
  computeRadialTreeLayout,
  renderTreemapMarkup,
} from '../src/views/hierarchy_view.js';
import { buildGraphIndex } from '../src/data/graph.js';
import { normalizeZ3Matrix } from '../src/data/loader.js';
import { EXHIBITION_ESSAYS, resolveEssayNodes } from '../src/visuals/essays.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(WEB_DIR, '..');
const DIST_DIR = path.join(WEB_DIR, 'dist');

const SYNTHETIC_FIXTURE = {
  shard_id: 'test_fixture',
  schema_version: '1.0.0',
  eras: [
    { id: 'era_1', name: 'Hardware Caps', start_year: 1965, end_year: 1979, summary: 'Early rings & capabilities', defining_shift: 'Capability roots' },
    { id: 'era_6', name: 'Below-Kernel & CHERI', start_year: 2023, end_year: 2026, summary: 'SPTM, MIE, Rust, CHERI', defining_shift: 'Silicon TCB & 128+1 tags' },
  ],
  hardware_primitives: [
    {
      id: 'hw_apple_gl2',
      name: 'Apple GXF / GL2',
      architecture_family: 'apple_silicon',
      introduced_year: 2020,
      coupling_tier: 'custom_silicon_tcb',
      isa_contract: 'Guarded execution level below EL1 kernel.',
      registers_and_instructions: ['GXF', 'SPRR_PERM_EL1'],
      description: 'Hardware privilege level below kernel.',
      source_ids: ['src_1'],
    },
    {
      id: 'hw_cheri_128',
      name: 'CHERI 128+1 Tagged Capability',
      architecture_family: 'cheri',
      introduced_year: 2019,
      coupling_tier: 'hardware_capability',
      isa_contract: '128-bit fat capability + out-of-band 1-bit hardware validity tag.',
      registers_and_instructions: ['CSetBounds', 'CAndPerm', 'CSeal'],
      description: 'Architectural bounds and provenance enforcement.',
      source_ids: ['src_1'],
    },
  ],
  exploit_classes: [
    {
      id: 'ec_spatial_oob',
      name: 'Spatial Memory OOB',
      category: 'spatial_memory',
      severity: 'critical',
      description: 'Out-of-bounds buffer read/write.',
      historical_exemplar_cves: ['CVE-2016-5195'],
    },
  ],
  nodes: [
    {
      id: 'xnu_sptm',
      name: 'XNU Secure Page Table Monitor (SPTM)',
      short_label: 'SPTM (GL2)',
      scent_tags: ['GL2 TCB', '2026 LEAF'],
      os_lineage: 'xnu_darwin',
      era_id: 'era_6',
      year: 2023,
      end_year: null,
      is_leaf: true,
      stack_layer: 'el3_gl2_hypervisor',
      categories: ['kernel_immutability', 'code_signing_supply_chain'],
      mitigated_exploit_class_ids: ['ec_spatial_oob'],
      hardware_coupling_tier: 'custom_silicon_tcb',
      hardware_deps: ['hw_apple_gl2'],
      adoption_status: 'mandatory_default',
      maturity_score: 5,
      blast_radius_reduction: 5,
      summary: 'Below-kernel GL2 monitor enforcing immutable page table typing.',
      divergence_note: 'Vertical Apple Silicon co-design.',
      reconstruction_spec: {
        mechanism_algorithm: 'SPTM validates all stage-1 translation table updates inside GL2 via typed frame table.',
        data_structures_and_invariants: 'Frame table enforces W^X and forbids retyping locked pages once marked executable.',
        hardware_isa_contract: 'GXF/GL2 guarded execution + SPRR permission registers.',
        source_code_anchors: ['osfmk/arm64/sptm/'],
        known_bypasses_and_limits: ['Data-only attacks within writable kernel heap require MIE + kalloc_type.'],
        verification_criteria: 'Arbitrary EL1 kernel RW cannot remap executable text writable.',
      },
      claim_ids: ['clm_1'],
      source_ids: ['src_1'],
    },
    {
      id: 'cheri_morello',
      name: 'CHERI Morello & CheriABI',
      short_label: 'CHERI Morello',
      scent_tags: ['128+1 CAP', '2026 LEAF'],
      os_lineage: 'cheri',
      era_id: 'era_6',
      year: 2022,
      end_year: null,
      is_leaf: true,
      stack_layer: 'silicon_isa',
      categories: ['spatial_memory', 'control_flow'],
      mitigated_exploit_class_ids: ['ec_spatial_oob'],
      hardware_coupling_tier: 'hardware_capability',
      hardware_deps: ['hw_cheri_128'],
      adoption_status: 'research_production',
      maturity_score: 4,
      blast_radius_reduction: 5,
      summary: '128+1 hardware-tagged capabilities eliminating spatial corruption deterministically.',
      divergence_note: 'Replaces flat pointers at the ISA level.',
      reconstruction_spec: {
        mechanism_algorithm: 'Every memory dereference checks tag==1, address within compressed bounds, and permissions.',
        data_structures_and_invariants: 'Hardware monotonicity ensures derived capabilities never widen bounds or permissions.',
        hardware_isa_contract: 'Out-of-band DRAM tag controller + Concentrate compressed bounds.',
        source_code_anchors: ['sys/kern/kern_cheri.c'],
        known_bypasses_and_limits: ['Temporal UAF requires Cornucopia / CheriRevoke tag sweeps.'],
        verification_criteria: 'Forged integer pointers have tag==0 and trap deterministically.',
      },
      claim_ids: ['clm_1'],
      source_ids: ['src_1'],
    },
    {
      id: 'linux_rust',
      name: 'Rust-for-Linux',
      short_label: 'Rust-for-Linux',
      scent_tags: ['BORROW CHK', '2026 LEAF'],
      os_lineage: 'linux',
      era_id: 'era_6',
      year: 2022,
      end_year: null,
      is_leaf: true,
      stack_layer: 'kernel_core_mm',
      categories: ['spatial_memory', 'temporal_uaf'],
      mitigated_exploit_class_ids: ['ec_spatial_oob'],
      hardware_coupling_tier: 'software_only',
      hardware_deps: [],
      adoption_status: 'opt_in',
      maturity_score: 4,
      blast_radius_reduction: 4,
      summary: 'Compile-time ownership and borrow-checked kernel abstractions.',
      divergence_note: 'Language-level safety across commodity CPUs.',
      reconstruction_spec: {
        mechanism_algorithm: 'Affine ownership types enforce exclusive mutable references at compile time.',
        data_structures_and_invariants: 'Safe wrappers around kernel spinlocks, arcs, and device drivers.',
        hardware_isa_contract: 'No specialized security silicon required.',
        source_code_anchors: ['rust/kernel/'],
        known_bypasses_and_limits: ['Unsafe FFI blocks across legacy C boundaries remain TCB.'],
        verification_criteria: 'Safe Rust modules compile with zero data races or spatial OOB.',
      },
      claim_ids: ['clm_1'],
      source_ids: ['src_1'],
    },
  ],
  edges: [],
  cross_links: [
    {
      id: 'cl_1',
      from_node: 'xnu_sptm',
      to_node: 'cheri_morello',
      relation: 'contrasts_with',
      year: 2024,
      rationale: 'Below-kernel GL2 TCB vs ISA-level tagged capabilities.',
      source_ids: ['src_1'],
    },
  ],
  claims: [
    {
      id: 'clm_1',
      node_id: 'xnu_sptm',
      statement: 'SPTM isolates page-table mutations inside GL2 below XNU.',
      provenance_tier: 'VENDOR_SECURITY_GUIDE',
      verification_status: 'verified_primary',
      source_ids: ['src_1'],
    },
  ],
  sources: [
    {
      id: 'src_1',
      title: 'Apple Platform Security Guide',
      authors_or_org: 'Apple',
      year: 2025,
      source_type: 'vendor_doc',
      url: 'https://support.apple.com/guide/security/welcome/web',
      locator: 'Kernel Integrity & SPTM',
      accessed_note: '2026',
    },
  ],
};

test('Jacques Bertin semiotics render unmistakable SVG silhouettes for all 5 tiers including CHERI pip', () => {
  assert.equal(OS_LINEAGES.length, 10);
  assert.equal(HARDWARE_TIERS.length, 5);

  for (const tier of HARDWARE_TIERS) {
    const svg = renderTierBadgeSvg(tier.id, { size: 16, hue: '#4A2CC4' });
    assert.ok(svg.startsWith('<svg '), `Badge SVG missing for ${tier.id}`);
  }
  const cheriGlyph = renderTierGlyphSvg('hardware_capability', { cx: 0, cy: 0, r: 8, hue: '#4A2CC4' });
  assert.ok(cheriGlyph.includes('<polygon'), 'CHERI glyph must include double diamond polygons');
  assert.ok(cheriGlyph.includes('<rect'), 'CHERI glyph must include detached validity-tag pip rect');
});

test('Otto Neurath ISOTYPE strip repeats identical flat icons without scaling distortion', () => {
  const html = renderIsotypeStrip('shield', 4, { maxIcons: 5, size: 11, color: '#B33A22' });
  const svgMatches = html.match(/<svg class="iso-icon"/g) || [];
  assert.equal(svgMatches.length, 4, 'Expected exactly 4 repeated identical icons');
  const widths = [...html.matchAll(/width="(\d+)"/g)].map((m) => m[1]);
  assert.deepEqual(widths, ['11', '11', '11', '11'], 'All repeated ISOTYPE icons must have identical size');
});

test('Mackinlay Focus+Context fisheye & archival time axis are strictly monotonic and boundary-preserving', () => {
  let prevU = -1;
  for (let yr = 1965; yr <= 2026; yr += 1) {
    const u = yearToNormalizedU(yr);
    assert.ok(u > prevU, `Non-monotonic time axis at year ${yr}`);
    prevU = u;
  }
  assert.equal(yearToNormalizedU(1965), 0);
  assert.equal(yearToNormalizedU(2026), 1);

  const span = 1000;
  const focus = 650;
  assert.equal(applyFisheye1D(0, focus, span, 2.4), 0);
  assert.equal(applyFisheye1D(span, focus, span, 2.4), span);
  let prevF = -1;
  for (let x = 0; x <= span; x += 25) {
    const fx = applyFisheye1D(x, focus, span, 2.4);
    assert.ok(fx > prevF, `Non-monotonic fisheye at x=${x}`);
    prevF = fx;
  }
  // Magnification check: interval near focus expands more than peripheral interval
  const nearDelta = applyFisheye1D(focus + 20, focus, span, 2.4) - applyFisheye1D(focus - 20, focus, span, 2.4);
  const farDelta = applyFisheye1D(60, focus, span, 2.4) - applyFisheye1D(20, focus, span, 2.4);
  assert.ok(nearDelta > farDelta * 2, `Expected Focus+Context magnification near focus (${nearDelta} vs ${farDelta})`);
});

test('Shneiderman squarified treemap conserves total area with zero overlapping rectangles', () => {
  const bounds = { x: 10, y: 10, w: 800, h: 500 };
  const items = [
    { id: 'a', weight: 30 },
    { id: 'b', weight: 22 },
    { id: 'c', weight: 15 },
    { id: 'd', weight: 12 },
    { id: 'e', weight: 9 },
    { id: 'f', weight: 6 },
    { id: 'g', weight: 6 },
  ];
  const rects = squarifyRects(items, bounds);
  assert.equal(rects.length, items.length);

  const totalArea = rects.reduce((s, r) => s + r.w * r.h, 0);
  assert.ok(Math.abs(totalArea - bounds.w * bounds.h) < 1e-4, 'Treemap must conserve exact total area');

  for (let i = 0; i < rects.length; i += 1) {
    const a = rects[i];
    assert.ok(a.w > 0 && a.h > 0);
    for (let j = i + 1; j < rects.length; j += 1) {
      const b = rects[j];
      const overlapX = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x);
      const overlapY = Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y);
      assert.ok(overlapX <= 1e-5 || overlapY <= 1e-5, `Treemap overlap between ${a.id} and ${b.id}`);
    }
  }
});

test('Chronological DAG and Manuel Lima Radial Tree layouts produce valid non-colliding positions', () => {
  const graph = buildGraphIndex(SYNTHETIC_FIXTURE);
  const visibleIds = new Set(graph.nodes.map((n) => n.id));
  const dag = layoutChronologicalDag(graph, { visibleIds, zoom: 1.0, fisheyeEnabled: true, focusYear: 2023 });
  assert.equal(dag.nodePositions.size, 3);
  for (const pos of dag.nodePositions.values()) {
    assert.ok(Number.isFinite(pos.x) && Number.isFinite(pos.y));
    assert.ok(pos.x >= dag.leftMargin && pos.x <= dag.totalWidth);
  }

  const radial = computeRadialTreeLayout(graph, visibleIds);
  assert.equal(radial.positions.size, 3);
  for (const pos of radial.positions.values()) {
    assert.ok(Number.isFinite(pos.x) && Number.isFinite(pos.y));
  }

  const treemapSvg = renderTreemapMarkup(graph, visibleIds, { selectedNodeId: null }, 1200, 'lineage');
  assert.ok(treemapSvg.startsWith('<svg ') && treemapSvg.includes('treemap-cell'), 'Treemap markup must render valid SVG cells');

  const essaysHit = EXHIBITION_ESSAYS.map((e) => resolveEssayNodes(e, graph).length);
  assert.ok(essaysHit.some((c) => c > 0));
});

test('web/build.mjs produces clean offline web/dist/ bundle with zero PII, zero CDNs, and clean header/terminology', () => {
  if (process.env.KHA_WEB_BUILDING !== '1') {
    execFileSync(process.execPath, [path.join(WEB_DIR, 'build.mjs')], {
      stdio: 'pipe',
      env: { ...process.env, KHA_WEB_BUILDING: '1' },
    });
  }
  const indexHtml = fs.readFileSync(path.join(DIST_DIR, 'index.html'), 'utf8');
  assert.ok(fs.existsSync(path.join(DIST_DIR, 'src/main.js')));
  assert.ok(fs.existsSync(path.join(DIST_DIR, 'build_manifest.json')));

  // Minimal single-element verification seal + hover/focus popover (no verbose engine list in header)
  assert.ok(indexHtml.includes('id="proof-seal-btn"'), 'Header must expose a single minimal verification seal button');
  assert.ok(indexHtml.includes('id="proof-popover"'), 'Verification breakdown must live in an accessible popover');
  assert.ok(!indexHtml.includes('Lean 4'), 'Header HTML must not display verbose Lean 4 text directly');
  assert.ok(!indexHtml.includes('TLA+'), 'Header HTML must not display verbose TLA+ text directly');

  // Verify zero deprecated terminology across all web source & dist assets
  const deprecatedRx = new RegExp('\\ba' + 'lien\\b', 'i');
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir)) {
      const full = path.join(dir, ent);
      if (full === path.join(DIST_DIR, 'data')) continue;
      if (fs.statSync(full).isDirectory()) walk(full);
      else {
        const body = fs.readFileSync(full, 'utf8');
        assert.ok(!deprecatedRx.test(body), `Deprecated term found in ${path.relative(WEB_DIR, full)}`);
      }
    }
  };
  walk(DIST_DIR);

  const manifest = JSON.parse(fs.readFileSync(path.join(DIST_DIR, 'build_manifest.json'), 'utf8'));
  assert.ok(manifest.js_modules_checked >= 12);

  // GitHub Pages (github.io) packaging & strict CSP checks
  assert.ok(fs.existsSync(path.join(DIST_DIR, '.nojekyll')), 'web/dist/.nojekyll must exist for GitHub Pages');
  assert.ok(indexHtml.includes('http-equiv="Content-Security-Policy"'), 'HTML must declare a strict Content-Security-Policy');
  assert.ok(indexHtml.includes("script-src 'self'"), 'CSP must restrict scripts to self with zero unsafe-inline');
  assert.ok(indexHtml.includes('name="description"'), 'HTML must declare meta description for github.io previews');
  assert.ok(indexHtml.includes('property="og:title"'), 'HTML must declare OpenGraph metadata');
  assert.ok(!/(?:href|src)="\/(?!\/)/.test(indexHtml), 'HTML must use relative ./ asset URLs for /<repo>/ subpath hosting');

  const checkPerms = (dir) => {
    for (const ent of fs.readdirSync(dir)) {
      const full = path.join(dir, ent);
      const st = fs.statSync(full);
      const mode = st.mode & 0o777;
      if (st.isDirectory()) {
        assert.equal(mode, 0o755, `Expected 0755 directory mode on web/dist/${path.relative(DIST_DIR, full)}, got ${mode.toString(8)}`);
        checkPerms(full);
      } else {
        assert.equal(mode, 0o644, `Expected 0644 world-readable file mode on web/dist/${path.relative(DIST_DIR, full)}, got ${mode.toString(8)}`);
      }
    }
  };
  checkPerms(DIST_DIR);
});

test('Default dark mode, toggle markup, zero-flash boot script, and theme resolution precedence', () => {
  assert.equal(DEFAULT_THEME, 'dark');

  const indexHtml = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
  const bootScript = fs.readFileSync(path.join(WEB_DIR, 'src/visuals/theme_boot.js'), 'utf8');
  assert.match(indexHtml, /<html\s+lang="en"\s+data-theme="dark">/);
  assert.ok(indexHtml.includes('id="btn-theme"'), 'Masthead must expose the #btn-theme dark/light toggle');
  assert.ok(indexHtml.includes('id="meta-theme-color"'), 'HTML must include dynamic theme-color meta tag');
  assert.ok(indexHtml.includes('id="atlas-favicon"'), 'HTML must include dynamic favicon link');
  assert.ok(indexHtml.includes('src="./src/visuals/theme_boot.js"'), 'HTML must load external zero-flash theme_boot.js');
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(indexHtml), 'HTML must contain zero inline <script> blocks for strict CSP');
  assert.ok(bootScript.includes(THEME_STORAGE_KEY), 'Early boot script must read persisted theme key');

  // Resolution precedence: hash > localStorage > default ('dark')
  assert.equal(resolveInitialTheme({}), 'dark');
  const mem = new Map();
  const fakeStorage = {
    getItem: (k) => (mem.has(k) ? mem.get(k) : null),
    setItem: (k, v) => mem.set(k, String(v)),
  };
  assert.equal(resolveInitialTheme({ storage: fakeStorage }), 'dark');
  assert.equal(persistTheme('light', fakeStorage), true);
  assert.equal(resolveInitialTheme({ storage: fakeStorage }), 'light');
  assert.equal(resolveInitialTheme({ hash: '#view=time&theme=dark', storage: fakeStorage }), 'dark');
  assert.equal(resolveInitialTheme({ hash: '#theme=invalid', storage: fakeStorage }), 'light');
  mem.set(THEME_STORAGE_KEY, 'sepia');
  assert.equal(resolveInitialTheme({ storage: fakeStorage }), 'dark');
  assert.equal(normalizeTheme(' LIGHT '), 'light');
  assert.equal(normalizeTheme('unknown'), null);
  assert.equal(parseThemeFromHash('#lab=1&theme=light'), 'light');

  // Document synchronization (dataset, theme-color, favicon)
  const attrs = { meta: {}, favicon: {} };
  const fakeDoc = {
    documentElement: { dataset: {} },
    getElementById: (id) => {
      if (id === 'meta-theme-color') return { setAttribute: (k, v) => { attrs.meta[k] = v; } };
      if (id === 'atlas-favicon') return { setAttribute: (k, v) => { attrs.favicon[k] = v; } };
      return null;
    },
  };
  applyThemeToDocument('dark', fakeDoc);
  assert.equal(fakeDoc.documentElement.dataset.theme, 'dark');
  assert.equal(attrs.meta.content, THEME_PALETTES.dark['--paper-bg']);
  assert.equal(attrs.favicon.href, buildFaviconDataUri('dark'));

  applyThemeToDocument('light', fakeDoc);
  assert.equal(fakeDoc.documentElement.dataset.theme, 'light');
  assert.equal(attrs.meta.content, THEME_PALETTES.light['--paper-bg']);
  assert.equal(attrs.favicon.href, buildFaviconDataUri('light'));

  // ISOTYPE toggle icons & theme-reactive badge surface support
  assert.ok(renderIsotypeIcon('moon').includes('<path'));
  assert.ok(renderIsotypeIcon('sun').includes('<circle'));
  const invertedBadge = renderTierBadgeSvg('hardware_capability', {
    size: 14,
    hue: 'var(--hue-cheri-on-fill)',
    surface: 'var(--hue-cheri)',
  });
  assert.ok(invertedBadge.includes('fill="var(--hue-cheri)"'));
  assert.ok(invertedBadge.includes('stroke="var(--hue-cheri-on-fill)"'));
});

test('Harmonious dark and light palettes match tokens.css and meet WCAG AA contrast targets', () => {
  const tokensCss = fs.readFileSync(path.join(WEB_DIR, 'styles/tokens.css'), 'utf8');
  const darkBlockMatch = tokensCss.match(/:root,\s*:root\[data-theme="dark"\]\s*\{([\s\S]*?)\n\}/);
  const lightBlockMatch = tokensCss.match(/:root\[data-theme="light"\]\s*\{([\s\S]*?)\n\}/);
  assert.ok(darkBlockMatch, 'tokens.css must define default dark :root token block');
  assert.ok(lightBlockMatch, 'tokens.css must define :root[data-theme="light"] override block');

  const extractVars = (block) => {
    const out = {};
    for (const m of block.matchAll(/(--[a-z0-9-]+)\s*:\s*(#[0-9A-Fa-f]{6})\s*;/g)) {
      out[m[1]] = m[2].toUpperCase();
    }
    return out;
  };
  const cssDark = extractVars(darkBlockMatch[1]);
  const cssLight = extractVars(lightBlockMatch[1]);

  for (const [token, hex] of Object.entries(THEME_PALETTES.dark)) {
    assert.equal(cssDark[token], hex.toUpperCase(), `Dark CSS token mismatch for ${token}`);
  }
  for (const [token, hex] of Object.entries(THEME_PALETTES.light)) {
    assert.equal(cssLight[token], hex.toUpperCase(), `Light CSS token mismatch for ${token}`);
  }

  // Verify OS_LINEAGES metadata matches tokens.css & uses theme-reactive CSS vars
  for (const lin of OS_LINEAGES) {
    assert.match(lin.hue, /^var\(--hue-[a-z0-9-]+\)$/, `Lineage ${lin.id} hue must use CSS custom property`);
    assert.match(lin.softBg, /^var\(--hue-[a-z0-9-]+-soft\)$/, `Lineage ${lin.id} softBg must use CSS custom property`);
    const varName = lin.hue.slice(4, -1);
    assert.equal(lin.darkHue.toUpperCase(), THEME_PALETTES.dark[varName].toUpperCase());
    assert.equal(lin.lightHue.toUpperCase(), THEME_PALETTES.light[varName].toUpperCase());
  }

  // Strict WCAG AA (>= 4.5:1) verification across all Dark Mode inks, OS lineages, and Z3 status marks
  const dark = THEME_PALETTES.dark;
  for (const inkKey of ['--ink-primary', '--ink-secondary', '--ink-muted']) {
    for (const bgKey of ['--paper-bg', '--paper-surface', '--paper-band']) {
      const ratio = contrastRatio(dark[inkKey], dark[bgKey]);
      assert.ok(ratio >= 4.5, `Dark ${inkKey} on ${bgKey} contrast ${ratio.toFixed(2)} < 4.5`);
    }
  }

  const lineageVars = [
    '--hue-xnu', '--hue-linux', '--hue-linux-pax', '--hue-openbsd',
    '--hue-freebsd', '--hue-netbsd', '--hue-cheri', '--hue-microkernel',
    '--hue-fuchsia', '--hue-xous', '--hue-windows', '--hue-ancestral',
  ];
  for (const hv of lineageVars) {
    for (const bgKey of ['--paper-bg', '--paper-surface']) {
      const ratio = contrastRatio(dark[hv], dark[bgKey]);
      assert.ok(ratio >= 4.5, `Dark ${hv} on ${bgKey} contrast ${ratio.toFixed(2)} < 4.5`);
    }
  }
  for (const bgKey of ['--paper-bg', '--paper-surface']) {
    const ratio = contrastRatio(THEME_PALETTES.light['--hue-xous'], THEME_PALETTES.light[bgKey]);
    assert.ok(ratio >= 4.5, `Light --hue-xous on ${bgKey} contrast ${ratio.toFixed(2)} < 4.5`);
  }

  for (const [fg, bg] of [
    ['--status-unsat', '--status-unsat-bg'],
    ['--status-prob', '--status-prob-bg'],
    ['--status-sat', '--status-sat-bg'],
  ]) {
    assert.ok(contrastRatio(dark[fg], dark[bg]) >= 4.5, `Dark ${fg} on ${bg} < 4.5`);
    assert.ok(contrastRatio(dark[fg], dark['--paper-surface']) >= 4.5, `Dark ${fg} on surface < 4.5`);
  }

  for (const mode of ['dark', 'light']) {
    const pal = THEME_PALETTES[mode];
    const cheriBtnRatio = contrastRatio(pal['--hue-cheri-on-fill'], pal['--hue-cheri']);
    assert.ok(cheriBtnRatio >= 4.5, `${mode} CHERI button contrast ${cheriBtnRatio.toFixed(2)} < 4.5`);
    const cheriTagRatio = contrastRatio(pal['--hue-cheri'], pal['--hue-cheri-soft']);
    assert.ok(cheriTagRatio >= 4.5, `${mode} CHERI tag contrast ${cheriTagRatio.toFixed(2)} < 4.5`);
    const xousSoftRatio = contrastRatio(pal['--hue-xous'], pal['--hue-xous-soft']);
    assert.ok(xousSoftRatio >= 4.5, `${mode} Xous tag contrast ${xousSoftRatio.toFixed(2)} < 4.5`);
  }

  // Zero hardcoded hex or rgba colors remaining in views, controller, isotype, or non-token stylesheets
  const themeReactiveFiles = [
    'styles/layout.css',
    'styles/views.css',
    'src/main.js',
    'src/data/graph.js',
    'src/visuals/isotype.js',
    'src/views/time_dag.js',
    'src/views/hierarchy_view.js',
    'src/views/category_matrix.js',
    'src/views/location_stack.js',
    'src/views/dossier_drawer.js',
    'src/views/explorable_lab.js',
    'src/views/alphabet_lexicon.js',
  ];
  const hardcodedColorRx = /#[0-9A-Fa-f]{3,8}\b|rgba?\(/;
  for (const rel of themeReactiveFiles) {
    const body = fs.readFileSync(path.join(WEB_DIR, rel), 'utf8');
    assert.ok(!hardcodedColorRx.test(body), `Hardcoded color literal found in web/${rel}`);
  }
});

test('Live merged corpus.json & z3_exploit_matrix.json integration (when generated)', () => {
  const corpusPath = path.join(REPO_ROOT, 'data/corpus.json');
  const z3Path = path.join(REPO_ROOT, 'data/z3_exploit_matrix.json');

  if (fs.existsSync(corpusPath)) {
    const corpus = JSON.parse(fs.readFileSync(corpusPath, 'utf8'));
    const z3Raw = fs.existsSync(z3Path) ? JSON.parse(fs.readFileSync(z3Path, 'utf8')) : null;
    const z3 = z3Raw ? normalizeZ3Matrix(z3Raw) : null;
    const graph = buildGraphIndex(corpus, z3);

    assert.ok(graph.nodes.length >= 50, `Expected rich merged corpus, got ${graph.nodes.length} nodes`);
    assert.ok(graph.crossLinks.length >= 8, `Expected cross-links in corpus, got ${graph.crossLinks.length}`);

    const visibleIds = new Set(graph.nodes.map((n) => n.id));
    const dag = layoutChronologicalDag(graph, { visibleIds, zoom: 1.0 });
    assert.equal(dag.nodePositions.size, graph.nodes.length);

    const multiples = graph.buildSmallMultiplesProfiles();
    assert.equal(multiples.length, 10);
    assert.ok(multiples.some((m) => m.id === 'xous_rust' && m.nodeCount === 5 && m.leafCount === 5));

    // Every Xous 2026 leaf node must belong to dedicated greenfield `xous` lineage
    // with zero incoming edges from external lineages (e.g., seL4/microkernel_formal)
    for (const xid of [
      'xous_sv32_lending_ipc',
      'xous_pure_rust_std',
      'xous_sid_names_confinement',
      'xous_secboot_pddb',
      'xous_baochip_1x_silicon',
    ]) {
      const xnode = graph.nodeById.get(xid);
      assert.ok(xnode, `Missing Xous node ${xid} in merged corpus`);
      assert.equal(xnode.os_lineage, 'xous', `Expected ${xid} in dedicated xous lineage`);
      assert.notEqual(xnode.hardware_coupling_tier, 'formal_proof', `Greenfield Xous node ${xid} must not claim formal_proof`);
      for (const inEdge of graph.inEdges.get(xid) || []) {
        const parent = graph.nodeById.get(inEdge.from_node);
        assert.equal(parent?.os_lineage, 'xous', `Greenfield Xous node ${xid} must not inherit from external lineage ${parent?.os_lineage}`);
      }
    }

    // Every essay should resolve live nodes in the merged corpus
    assert.equal(EXHIBITION_ESSAYS.length, 7);
    for (const essay of EXHIBITION_ESSAYS) {
      const resolved = resolveEssayNodes(essay, graph);
      assert.ok(resolved.length >= 2, `Essay ${essay.id} matched too few nodes (${resolved.length})`);
    }
  }

  if (fs.existsSync(z3Path)) {
    const z3 = normalizeZ3Matrix(JSON.parse(fs.readFileSync(z3Path, 'utf8')));
    assert.equal(z3.primitives.length, 10);
    assert.equal(z3.exploit_classes.length, 8);
    assert.ok(z3.presets.length >= 17);
    const xousPreset = z3.presets.find((p) => p.id === 'xous_2026');
    assert.ok(xousPreset, 'Expected xous_2026 preset in Z3 matrix');
    assert.equal(xousPreset.os_lineage, 'xous', 'Expected xous_2026 preset to use dedicated xous lineage');
    assert.ok(z3.formal_catalog.length >= 33, `Expected >= 33 cataloged formal theorems, got ${z3.formal_catalog.length}`);
    for (const mask of [0, 1, 64, 192, 1023]) {
      const res = z3.lookupMask(mask);
      assert.ok(res && Object.keys(res).length === 8, `Expected 8 Z3 results for mask ${mask}`);
    }
  }
});
