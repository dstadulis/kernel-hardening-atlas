#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Zero-Dependency Static Web Builder & Hygiene Auditor
 *
 * Copies web/index.html, web/styles/**, web/src/**, plus merged data/corpus.json
 * and data/z3_exploit_matrix.json into web/dist/ so the site runs 100% offline
 * from any static HTTP server or `bin/kha-atlas serve` with zero CDN dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const WEB_DIR = __dirname;
const DIST_DIR = path.join(WEB_DIR, 'dist');
const DATA_DIR = path.join(REPO_ROOT, 'data');

const EXTERNAL_CDN_PATTERN = /https?:\/\/(fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com)/i;
const PII_PATTERNS = [
  /\/Users\/[A-Za-z0-9._-]+\//,
  /\.gemini\//,
];
const DISALLOWED_TERM_PATTERN = new RegExp('\\b' + 'al' + 'ien\\b', 'i');

function copyRecursive(src, dst) {
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dst, { recursive: true });
    fs.chmodSync(dst, 0o755);
    for (const entry of fs.readdirSync(src)) {
      copyRecursive(path.join(src, entry), path.join(dst, entry));
    }
  } else {
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
    fs.chmodSync(dst, 0o644);
  }
}

function collectFiles(dir, acc = []) {
  if (!fs.existsSync(dir)) return acc;
  for (const entry of fs.readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (fs.statSync(full).isDirectory()) collectFiles(full, acc);
    else acc.push(full);
  }
  return acc;
}

function main() {
  // 1. Clean and rebuild web/dist/ with normalized static hosting permissions (0755 dirs / 0644 files)
  fs.rmSync(DIST_DIR, { recursive: true, force: true });
  fs.mkdirSync(DIST_DIR, { recursive: true });
  fs.chmodSync(DIST_DIR, 0o755);

  const distIndex = path.join(DIST_DIR, 'index.html');
  fs.copyFileSync(path.join(WEB_DIR, 'index.html'), distIndex);
  fs.chmodSync(distIndex, 0o644);
  copyRecursive(path.join(WEB_DIR, 'styles'), path.join(DIST_DIR, 'styles'));
  copyRecursive(path.join(WEB_DIR, 'src'), path.join(DIST_DIR, 'src'));

  // Emit .nojekyll so GitHub Pages serves static assets verbatim without Jekyll processing
  const nojekyllPath = path.join(DIST_DIR, '.nojekyll');
  fs.writeFileSync(nojekyllPath, '', { mode: 0o644 });
  fs.chmodSync(nojekyllPath, 0o644);

  // 2. Copy live corpus & Z3 exploit matrix when present
  const distDataDir = path.join(DIST_DIR, 'data');
  fs.mkdirSync(distDataDir, { recursive: true });
  fs.chmodSync(distDataDir, 0o755);

  const dataFiles = ['corpus.json', 'z3_exploit_matrix.json'];
  const copiedData = [];
  for (const fname of dataFiles) {
    const srcPath = path.join(DATA_DIR, fname);
    if (fs.existsSync(srcPath)) {
      const raw = fs.readFileSync(srcPath, 'utf8');
      // Validate valid JSON during build
      JSON.parse(raw);
      const dstPath = path.join(distDataDir, fname);
      fs.copyFileSync(srcPath, dstPath);
      fs.chmodSync(dstPath, 0o644);
      copiedData.push(fname);
    }
  }

  // 3. Syntax-check every JS module with Node
  const distFiles = collectFiles(DIST_DIR);
  let jsChecked = 0;
  for (const file of distFiles) {
    if (file.endsWith('.js') || file.endsWith('.mjs')) {
      execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
      jsChecked += 1;
    }
  }

  // 4. Hygiene check: zero external CDN links & zero PII in web source assets
  for (const file of distFiles) {
    if (file.startsWith(distDataDir)) continue; // Data JSON legitimately holds archival source URLs
    const text = fs.readFileSync(file, 'utf8');
    if (EXTERNAL_CDN_PATTERN.test(text)) {
      throw new Error(`External CDN dependency detected in ${path.relative(REPO_ROOT, file)}`);
    }
    for (const rx of PII_PATTERNS) {
      if (rx.test(text)) {
        throw new Error(`Workstation path/PII pattern ${rx} detected in ${path.relative(REPO_ROOT, file)}`);
      }
    }
    if (DISALLOWED_TERM_PATTERN.test(text)) {
      throw new Error(`Deprecated terminology detected in ${path.relative(REPO_ROOT, file)}`);
    }
  }

  // 5. Write deterministic manifest for verification
  const manifest = {
    built_files: distFiles.map((f) => path.relative(DIST_DIR, f)).sort(),
    js_modules_checked: jsChecked,
    bundled_data: copiedData,
  };
  const manifestPath = path.join(DIST_DIR, 'build_manifest.json');
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o644 });
  fs.chmodSync(manifestPath, 0o644);

  console.log(
    `[web/build] OK: ${manifest.built_files.length} files -> web/dist/ ` +
    `(${jsChecked} JS modules syntax-checked; data bundled: ${copiedData.join(', ') || 'none yet'})`
  );

  // 6. Run automated geometry, semiotics, and live corpus smoke tests unless nested
  if (process.env.KHA_WEB_BUILDING !== '1') {
    const testFile = path.join(WEB_DIR, 'test', 'smoke.test.mjs');
    if (fs.existsSync(testFile)) {
      execFileSync(process.execPath, ['--test', testFile], {
        stdio: 'inherit',
        env: { ...process.env, KHA_WEB_BUILDING: '1' },
      });
    }
  }
}

main();
